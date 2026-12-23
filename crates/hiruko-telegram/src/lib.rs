//! Clean public multi-user Telegram bot v2 + admin alert dispatcher for Hiruko.
//! Supports:
//! - Public mode (`TELEGRAM_PUBLIC_MODE=true`) with per-user rate limiting
//! - Rich HTML cards with strict HTML escaping
//! - Interactive Inline Keyboards (`callback_query` + `answerCallbackQuery`)
//! - Zero-friction raw `0x...` EVM & base58 Solana address paste detection
//! - Commands: `/scan`, `/trace`, `/hacks`, `/bounties`, `/findings`, `/high`, `/incidents`, `/top`, `/recent`, `/status`

use anyhow::{anyhow, Result};
use hiruko_common::{
    bounty_program_url, format_fee_badge, private_watchers_enabled, Chain, FindingSeverity,
    InvariantFinding, RadarAlert,
};
use hiruko_scanner::{audit_single_address, build_scanner_http};
use hiruko_storage::Storage;
use hiruko_tracer::{
    build_tracer_http, format_latest_hacks_report, format_project_hack_history,
    format_trace_dossier, now_unix_secs, sync_defillama_hacks, trace_address,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
pub struct InlineButton {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callback_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl InlineButton {
    pub fn cb(text: impl Into<String>, data: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            callback_data: Some(data.into()),
            url: None,
        }
    }

    pub fn link(text: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            callback_data: None,
            url: Some(url.into()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BotReply {
    pub html: String,
    pub buttons: Vec<Vec<InlineButton>>,
}

impl BotReply {
    pub fn text(html: String) -> Self {
        Self {
            html,
            buttons: Vec::new(),
        }
    }

    pub fn with_buttons(html: String, buttons: Vec<Vec<InlineButton>>) -> Self {
        Self { html, buttons }
    }
}

#[derive(Debug, Deserialize)]
struct GetUpdatesResponse {
    ok: bool,
    #[serde(default)]
    result: Vec<TelegramUpdate>,
}

#[derive(Debug, Deserialize)]
struct TelegramUpdate {
    update_id: i64,
    message: Option<TelegramMessage>,
    callback_query: Option<TelegramCallbackQuery>,
}

#[derive(Debug, Deserialize)]
struct TelegramMessage {
    chat: TelegramChat,
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TelegramCallbackQuery {
    id: String,
    message: Option<TelegramMessage>,
    data: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TelegramChat {
    id: i64,
}

#[derive(Debug, Clone)]
pub enum IncomingEvent {
    Message {
        update_id: i64,
        chat_id: i64,
        text: String,
    },
    Callback {
        update_id: i64,
        callback_id: String,
        chat_id: i64,
        data: String,
    },
}

pub struct TelegramRateLimiter {
    last_sent: Mutex<Instant>,
    min_interval: Duration,
}

impl TelegramRateLimiter {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            last_sent: Mutex::new(
                Instant::now()
                    .checked_sub(min_interval)
                    .unwrap_or_else(Instant::now),
            ),
            min_interval,
        }
    }

    pub async fn wait_for_slot(&self) {
        let mut last = self.last_sent.lock().await;
        let elapsed = last.elapsed();
        if elapsed < self.min_interval {
            tokio::time::sleep(self.min_interval - elapsed).await;
        }
        *last = Instant::now();
    }
}

#[derive(Clone)]
pub struct TelegramClient {
    bot_token: String,
    admin_chat_id: String,
    public_mode: bool,
    user_cooldown_secs: u64,
    http: Client,
    limiter: Arc<TelegramRateLimiter>,
}

impl TelegramClient {
    pub fn new(bot_token: impl Into<String>, chat_id: impl Into<String>) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap_or_default();
        let public_mode = std::env::var("TELEGRAM_PUBLIC_MODE")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false);
        let user_cooldown_secs = std::env::var("TELEGRAM_RATE_LIMIT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(10);
        Self {
            bot_token: bot_token.into(),
            admin_chat_id: chat_id.into(),
            public_mode,
            user_cooldown_secs,
            http,
            limiter: Arc::new(TelegramRateLimiter::new(Duration::from_millis(800))),
        }
    }

    pub fn from_env() -> Option<Self> {
        let token = std::env::var("TELEGRAM_BOT_TOKEN").ok()?;
        let chat = std::env::var("TELEGRAM_CHAT_ID").unwrap_or_default();
        if token.trim().is_empty() {
            return None;
        }
        let client = Self::new(token.trim(), chat.trim());
        if client.admin_chat_id.is_empty() && !client.public_mode {
            return None;
        }
        Some(client)
    }

    pub fn is_admin(&self, chat_id: i64) -> bool {
        !self.admin_chat_id.is_empty() && chat_id.to_string() == self.admin_chat_id
    }

    /// Sends a plain-text push alert to the configured admin channel/chat (`TELEGRAM_CHAT_ID`).
    pub async fn send_text(&self, text: &str) -> Result<()> {
        if self.admin_chat_id.is_empty() {
            return Ok(());
        }
        self.limiter.wait_for_slot().await;
        let url = format!("https://api.telegram.org/bot{}/sendMessage", self.bot_token);
        let truncated: String = text.chars().take(3950).collect();
        let payload = json!({
            "chat_id": self.admin_chat_id,
            "text": truncated,
            "disable_web_page_preview": true
        });
        let resp = self.http.post(&url).json(&payload).send().await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Telegram HTTP {}: {}", st, body));
        }
        Ok(())
    }

    /// Sends an HTML-formatted interactive card with optional Inline Keyboard to any authorized `chat_id`.
    pub async fn send_reply(&self, chat_id: i64, reply: &BotReply) -> Result<()> {
        self.limiter.wait_for_slot().await;
        let url = format!("https://api.telegram.org/bot{}/sendMessage", self.bot_token);
        let truncated: String = reply.html.chars().take(3950).collect();
        let mut payload = json!({
            "chat_id": chat_id,
            "text": truncated,
            "parse_mode": "HTML",
            "disable_web_page_preview": true
        });
        if !reply.buttons.is_empty() {
            payload["reply_markup"] = json!({ "inline_keyboard": reply.buttons });
        }
        let resp = self.http.post(&url).json(&payload).send().await?;
        if !resp.status().is_success() {
            // Fallback to plain text if Telegram rejects truncated HTML tags
            let plain_payload = json!({
                "chat_id": chat_id,
                "text": truncated,
                "disable_web_page_preview": true
            });
            let _ = self.http.post(&url).json(&plain_payload).send().await;
        }
        Ok(())
    }

    pub async fn answer_callback(&self, callback_id: &str, text: Option<&str>) {
        let url = format!(
            "https://api.telegram.org/bot{}/answerCallbackQuery",
            self.bot_token
        );
        let mut payload = json!({ "callback_query_id": callback_id });
        if let Some(t) = text {
            payload["text"] = Value::String(t.to_string());
        }
        let _ = self.http.post(&url).json(&payload).send().await;
    }

    pub async fn poll_events(&self, offset: i64) -> Result<Vec<IncomingEvent>> {
        let url = format!(
            "https://api.telegram.org/bot{}/getUpdates?offset={}&timeout=2",
            self.bot_token, offset
        );
        let resp = self.http.get(&url).send().await?;
        if !resp.status().is_success() {
            return Ok(vec![]);
        }
        let parsed: GetUpdatesResponse = resp.json().await?;
        if !parsed.ok {
            return Ok(vec![]);
        }
        let mut out = Vec::new();
        for upd in parsed.result {
            if let Some(msg) = upd.message {
                if self.public_mode || self.is_admin(msg.chat.id) {
                    if let Some(t) = msg.text {
                        out.push(IncomingEvent::Message {
                            update_id: upd.update_id,
                            chat_id: msg.chat.id,
                            text: t,
                        });
                    }
                }
            } else if let Some(cb) = upd.callback_query {
                if let (Some(msg), Some(data)) = (cb.message, cb.data) {
                    if self.public_mode || self.is_admin(msg.chat.id) {
                        out.push(IncomingEvent::Callback {
                            update_id: upd.update_id,
                            callback_id: cb.id,
                            chat_id: msg.chat.id,
                            data,
                        });
                    }
                }
            }
        }
        Ok(out)
    }
}

pub fn format_alert(alert: &RadarAlert) -> String {
    match alert {
        RadarAlert::NewBountyProgram {
            slug,
            project,
            max_bounty_usd,
            pay_to_submit,
            submission_fee_usd,
            contracts_count,
        } => format!(
            "[NEW BOUNTY] {} {} (max ${})\nScope contracts indexed: {}\n{}",
            format_fee_badge(*pay_to_submit, *submission_fee_usd),
            project,
            fmt_usd(*max_bounty_usd),
            contracts_count,
            bounty_program_url(slug)
        ),
        RadarAlert::NewScopedContracts {
            slug,
            project,
            max_bounty_usd,
            pay_to_submit,
            submission_fee_usd,
            contracts,
        } => {
            let proj_lc = project.to_ascii_lowercase();
            let high_val_tag = if *max_bounty_usd >= 100_000
                || ["reward", "merkle", "claim", "distributor", "vault", "airdrop"]
                    .iter()
                    .any(|kw| proj_lc.contains(kw))
            {
                "[HIGH-VALUE SCOPE] "
            } else {
                ""
            };
            let mut s = format!(
                "{}[SCOPE UPDATE] {} {} (max ${}) added {} contract(s):\n",
                high_val_tag,
                format_fee_badge(*pay_to_submit, *submission_fee_usd),
                project,
                fmt_usd(*max_bounty_usd),
                contracts.len()
            );
            for (ch, addr) in contracts.iter().take(8) {
                s.push_str(&format!("- [{}] {}\n", ch, ch.explorer_address_url(addr)));
            }
            s.push_str(&bounty_program_url(slug));
            s
        }
        RadarAlert::ContractUpgraded {
            chain,
            project,
            program_slug,
            max_bounty_usd,
            pay_to_submit,
            submission_fee_usd,
            proxy_address,
            event_kind,
            old_impl,
            new_impl,
            tx_hash,
            block_or_slot,
            diff,
        } => {
            let total_logic = diff.lines_added + diff.lines_removed;
            let diff_tier = if total_logic == 0 {
                "UNVERIFIED/BYTECODE"
            } else if (15..=500).contains(&total_logic) {
                "SWEET-SPOT"
            } else if total_logic < 15 {
                "TINY PATCH"
            } else {
                "MAJOR RELEASE"
            };
            let tvl_line = if diff.estimated_tvl_usd > 0 {
                format!("Direct Proxy TVL: ~${}\n", fmt_usd(diff.estimated_tvl_usd))
            } else {
                String::new()
            };
            let mut s = format!(
                "[UPGRADE DETECTED] {} {} on {} (bounty up to ${})\n{}Event: {} at block/slot {}\nTarget: {}\nOld impl: {}\nNew impl: {}\nTx: {}\nBounty: {}\n",
                format_fee_badge(*pay_to_submit, *submission_fee_usd),
                project,
                chain,
                fmt_usd(*max_bounty_usd),
                tvl_line,
                event_kind,
                block_or_slot,
                chain.explorer_address_url(proxy_address),
                old_impl.as_deref().unwrap_or("unknown"),
                chain.explorer_address_url(new_impl),
                chain.explorer_tx_url(tx_hash),
                bounty_program_url(program_slug)
            );
            s.push_str(&format!(
                "\nDiff summary [{}]:\n- Verified source: old={} new={} (name={})\n- Bytecode size: {}B -> {}B\n",
                diff_tier,
                diff.verified_old,
                diff.verified_new,
                diff.contract_name.as_deref().unwrap_or("-"),
                diff.old_code_bytes,
                diff.new_code_bytes
            ));
            if diff.files_changed > 0 || diff.lines_added > 0 || diff.lines_removed > 0 {
                s.push_str(&format!(
                    "- Normalized logic diff: {} file(s), +{} / -{} lines\n",
                    diff.files_changed, diff.lines_added, diff.lines_removed
                ));
            }
            if !diff.added_functions.is_empty() {
                s.push_str(&format!(
                    "- New public/ext functions: {}\n",
                    diff.added_functions.iter().take(6).cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if !diff.added_selectors.is_empty() || !diff.removed_selectors.is_empty() {
                s.push_str(&format!(
                    "- Bytecode selectors: +[{}] -[{}]\n",
                    diff.added_selectors.iter().take(8).cloned().collect::<Vec<_>>().join(", "),
                    diff.removed_selectors.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if !diff.preview_lines.is_empty() {
                s.push_str("\nChanged lines preview:\n");
                for l in diff.preview_lines.iter().take(10) {
                    s.push_str(l);
                    s.push('\n');
                }
            }
            s
        }
        RadarAlert::InvariantTriggered(f) => format!(
            "[INVARIANT {}] {} on {} (bounty up to ${})\nCheck: {}\nTitle: {}\n{}\nScoped: {}\nTarget: {}\nBounty: {}",
            f.severity,
            f.project_name,
            f.chain,
            fmt_usd(f.max_bounty_usd),
            f.check_code,
            f.title,
            f.summary,
            f.chain.explorer_address_url(&f.scoped_address),
            f.chain.explorer_address_url(&f.target_address),
            bounty_program_url(&f.program_slug)
        ),
        RadarAlert::AnomalousDrainDetected(inc) => format!(
            "[ANOMALOUS OUTFLOW / EXPLOIT ALERT] {} on {} (Confidence: {}/100)\nEstimated Outflow: ~${} ({})\nSignals: {}\nVictim Contract: {}\nSuspect Recipient: {}\nTx: {}\nBounty: {}\n\n{}",
            inc.project_name,
            inc.chain,
            inc.confidence_score,
            fmt_usd(inc.amount_usd),
            inc.token_symbol,
            inc.confidence_signals.join(", "),
            inc.chain.explorer_address_url(&inc.victim_contract),
            inc.chain.explorer_address_url(&inc.suspect_recipient),
            inc.chain.explorer_tx_url(&inc.tx_hash),
            bounty_program_url(&inc.program_slug),
            format_trace_dossier(&inc.trace)
        ),
        RadarAlert::RobinhoodPriorityAlert { title, details } => format!(
            "[ROBINHOOD BOUNTY WATCH]\n{}\n\n{}",
            title, details
        ),
        RadarAlert::CustomWatchAlert {
            tag,
            title,
            details,
        } => format!("[{}] {}\n\n{}", tag, title, details),
    }
}

pub fn spawn_command_loop(client: TelegramClient, storage: Storage) {
    tokio::spawn(async move {
        let mut offset = 0i64;
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let user_rl: Arc<Mutex<HashMap<i64, Instant>>> = Arc::new(Mutex::new(HashMap::new()));

        loop {
            tick.tick().await;
            let Ok(events) = client.poll_events(offset).await else {
                continue;
            };
            for ev in events {
                match ev {
                    IncomingEvent::Message {
                        update_id,
                        chat_id,
                        text,
                    } => {
                        offset = update_id + 1;
                        let is_admin = client.is_admin(chat_id);
                        if let Some(reply) = handle_incoming_text(
                            &text,
                            chat_id,
                            is_admin,
                            client.user_cooldown_secs,
                            &user_rl,
                            &storage,
                        )
                        .await
                        {
                            let _ = client.send_reply(chat_id, &reply).await;
                        }
                    }
                    IncomingEvent::Callback {
                        update_id,
                        callback_id,
                        chat_id,
                        data,
                    } => {
                        offset = update_id + 1;
                        client.answer_callback(&callback_id, Some("Running Hiruko...")).await;
                        let is_admin = client.is_admin(chat_id);
                        if let Some(reply) = handle_callback_data(
                            &data,
                            chat_id,
                            is_admin,
                            client.user_cooldown_secs,
                            &user_rl,
                            &storage,
                        )
                        .await
                        {
                            let _ = client.send_reply(chat_id, &reply).await;
                        }
                    }
                }
            }
        }
    });
}

async fn check_user_rate_limit(
    chat_id: i64,
    is_admin: bool,
    cooldown_secs: u64,
    rl_map: &Mutex<HashMap<i64, Instant>>,
) -> Option<u64> {
    if is_admin || cooldown_secs == 0 {
        return None;
    }
    let mut map = rl_map.lock().await;
    if map.len() > 4096 {
        map.clear();
    }
    if let Some(prev) = map.get(&chat_id) {
        let elapsed = prev.elapsed().as_secs();
        if elapsed < cooldown_secs {
            return Some(cooldown_secs - elapsed);
        }
    }
    map.insert(chat_id, Instant::now());
    None
}

async fn handle_callback_data(
    data: &str,
    chat_id: i64,
    is_admin: bool,
    cooldown_secs: u64,
    rl_map: &Mutex<HashMap<i64, Instant>>,
    storage: &Storage,
) -> Option<BotReply> {
    let parts: Vec<&str> = data.split(':').collect();
    match parts.as_slice() {
        ["scan", chain_s, addr] => {
            if let Some(wait) = check_user_rate_limit(chat_id, is_admin, cooldown_secs, rl_map).await {
                return Some(BotReply::text(format!(
                    "Rate limit: please wait <b>{wait}s</b> before running another live RPC scan."
                )));
            }
            let chain = Chain::from_slug(chain_s)?;
            Some(run_live_scan_reply(chain, addr).await)
        }
        ["trace", chain_s, addr] => {
            if let Some(wait) = check_user_rate_limit(chat_id, is_admin, cooldown_secs, rl_map).await {
                return Some(BotReply::text(format!(
                    "Rate limit: please wait <b>{wait}s</b> before running another live trace."
                )));
            }
            let chain = Chain::from_slug(chain_s)?;
            Some(run_live_trace_reply(chain, addr, storage).await)
        }
        ["menu", "hacks"] => Some(build_hacks_reply(None, storage).await),
        ["menu", "bounties"] => Some(build_bounties_reply(None, storage).await),
        ["menu", "status"] => Some(build_status_reply(storage).await),
        ["clear", mode] => {
            if !is_admin {
                return Some(BotReply::text(
                    "Only the bot admin can clear persisted findings.".to_string(),
                ));
            }
            match storage.clear_findings(Some(mode)).await {
                Ok(n) => Some(BotReply::text(format!(
                    "Cleared <b>{n}</b> finding(s) (filter: <code>{}</code>).",
                    escape_html(mode)
                ))),
                Err(e) => Some(BotReply::text(format!(
                    "Failed to clear findings: <code>{}</code>",
                    escape_html(&e.to_string())
                ))),
            }
        }
        _ => None,
    }
}

async fn handle_incoming_text(
    line: &str,
    chat_id: i64,
    is_admin: bool,
    cooldown_secs: u64,
    rl_map: &Mutex<HashMap<i64, Instant>>,
    storage: &Storage,
) -> Option<BotReply> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Zero-friction UX: if user pastes a raw EVM 0x address or Solana base58 pubkey, show instant action buttons!
    if !trimmed.starts_with('/') && !trimmed.contains(' ') {
        if let Some(kind) = detect_raw_address(trimmed) {
            return Some(build_quick_address_menu(trimmed, kind));
        }
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let cmd = parts
        .first()
        .copied()
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("");

    match cmd {
        "/start" | "/help" => {
            let mut html = String::from(
                "<b>Hiruko v2.0</b> - Open-Source DeFi Security Radar, 41-Check Scanner &amp; Fund-Flow Tracer\n\n\
                 <b>Quick Start:</b> Paste any <code>0x...</code> EVM contract or Solana pubkey directly for 1-tap Scan/Trace!\n\n\
                 <b>Public Commands:</b>\n\
                 <code>/scan &lt;chain&gt; &lt;address&gt;</code> - Live 41-check audit (EVM + Solana)\n\
                 <code>/trace &lt;chain&gt; &lt;address&gt;</code> - gas-funder, peel-chain &amp; OpSec trace\n\
                 <code>/hacks [protocol]</code> - Latest DeFi hacks with exact dates &amp; protocol history\n\
                 <code>/bounties [query]</code> - Search 9-source bug bounties (Immunefi, Cantina, Sherlock, Self-Hosted)\n\
                 <code>/findings</code> / <code>/high</code> - Top persisted vulnerability findings\n\
                 <code>/incidents</code> - Recent confirmed exploit drain alerts\n\
                 <code>/top</code> / <code>/recent</code> / <code>/status</code> - Radar &amp; scope overview",
            );
            if is_admin {
                html.push_str(
                    "\n\n<b>Admin Maintenance:</b>\n\
                     <code>/clearfindings [all|high|medium|&lt;project&gt;]</code> - Clear findings from DB",
                );
            }
            if is_admin && private_watchers_enabled() {
                html.push_str(
                    "\n\n<b>Private Admin Watchers:</b>\n\
                     <code>/rh</code> - Robinhood Chain watch\n\
                     <code>/watches</code> - Custom watchers\n\
                     <code>/lending</code> - Lending/CDP radar",
                );
            }
            let buttons = vec![vec![
                InlineButton::cb("Latest DeFi Hacks", "menu:hacks"),
                InlineButton::cb("Top Bounties", "menu:bounties"),
                InlineButton::cb("Radar Status", "menu:status"),
            ]];
            Some(BotReply::with_buttons(html, buttons))
        }
        "/scan" | "/audit" => {
            if parts.len() < 3 {
                return Some(BotReply::text(
                    "Usage: <code>/scan &lt;eth|arb|base|op|sol&gt; &lt;address&gt;</code>".to_string(),
                ));
            }
            let Some(chain) = Chain::from_slug(parts[1]) else {
                return Some(BotReply::text(format!(
                    "Unsupported chain: <code>{}</code>",
                    escape_html(parts[1])
                )));
            };
            if let Some(wait) = check_user_rate_limit(chat_id, is_admin, cooldown_secs, rl_map).await {
                return Some(BotReply::text(format!(
                    "Rate limit: please wait <b>{wait}s</b> before running another live RPC scan."
                )));
            }
            Some(run_live_scan_reply(chain, parts[2]).await)
        }
        "/trace" => {
            if parts.len() < 3 {
                return Some(BotReply::text(
                    "Usage: <code>/trace &lt;eth|arb|base|op|sol&gt; &lt;address&gt;</code>".to_string(),
                ));
            }
            let Some(chain) = Chain::from_slug(parts[1]) else {
                return Some(BotReply::text(format!(
                    "Unsupported chain: <code>{}</code>",
                    escape_html(parts[1])
                )));
            };
            if let Some(wait) = check_user_rate_limit(chat_id, is_admin, cooldown_secs, rl_map).await {
                return Some(BotReply::text(format!(
                    "Rate limit: please wait <b>{wait}s</b> before running another live trace."
                )));
            }
            Some(run_live_trace_reply(chain, parts[2], storage).await)
        }
        "/hacks" => {
            let query = if parts.len() >= 2 {
                Some(parts[1..].join(" "))
            } else {
                None
            };
            Some(build_hacks_reply(query.as_deref(), storage).await)
        }
        "/bounties" => {
            let query = if parts.len() >= 2 {
                Some(parts[1..].join(" "))
            } else {
                None
            };
            Some(build_bounties_reply(query.as_deref(), storage).await)
        }
        "/status" | "/scope" => Some(build_status_reply(storage).await),
        "/findings" | "/high" => {
            let min_rank = if cmd == "/high" { 3 } else { 2 };
            let Ok(rows) = storage.top_findings(min_rank, 10).await else {
                return Some(BotReply::text("Failed to query findings.".to_string()));
            };
            if rows.is_empty() {
                return Some(BotReply::text(
                    "No matching invariant findings recorded yet.".to_string(),
                ));
            }
            let mut out = format!(
                "<b>Top Invariant Findings</b> (min={})\n\n",
                if min_rank == 3 { "HIGH" } else { "MEDIUM" }
            );
            for f in rows {
                out.push_str(&format!(
                    "• <b>[{}]</b> {} ({}, ${}): {}\n  <a href=\"{}\">{}</a>\n",
                    f.severity,
                    escape_html(&f.project_name),
                    f.chain,
                    fmt_usd(f.max_bounty_usd),
                    escape_html(&f.title),
                    f.chain.explorer_address_url(&f.target_address),
                    escape_html(&short_addr(&f.target_address))
                ));
            }
            if is_admin {
                let btns = if cmd == "/high" {
                    vec![vec![
                        InlineButton::cb("Clear HIGH", "clear:high"),
                        InlineButton::cb("Clear ALL", "clear:all"),
                    ]]
                } else {
                    vec![vec![
                        InlineButton::cb("Clear MEDIUM", "clear:medium"),
                        InlineButton::cb("Clear ALL", "clear:all"),
                    ]]
                };
                Some(BotReply::with_buttons(out, btns))
            } else {
                Some(BotReply::text(out))
            }
        }
        "/clearfindings" | "/clear" => {
            if !is_admin {
                return Some(BotReply::text(
                    "Only the bot admin can clear persisted findings.".to_string(),
                ));
            }
            let filter = if parts.len() >= 2 {
                Some(parts[1..].join(" "))
            } else {
                Some("all".to_string())
            };
            match storage.clear_findings(filter.as_deref()).await {
                Ok(n) => Some(BotReply::text(format!(
                    "Cleared <b>{n}</b> finding(s) (filter: <code>{}</code>).",
                    escape_html(filter.as_deref().unwrap_or("all"))
                ))),
                Err(e) => Some(BotReply::text(format!(
                    "Failed to clear findings: <code>{}</code>",
                    escape_html(&e.to_string())
                ))),
            }
        }
        "/incidents" => {
            let Ok(rows) = storage.recent_incidents(8).await else {
                return Some(BotReply::text("Failed to query drain incidents.".to_string()));
            };
            if rows.is_empty() {
                return Some(BotReply::text(
                    "No anomalous outflow incidents recorded yet.".to_string(),
                ));
            }
            let mut out = String::from("<b>Recent Anomalous Exploit Outflows</b>\n\n");
            for (ch, proj, victim, suspect, sym, usd, tx, _ts) in rows {
                out.push_str(&format!(
                    "• <b>{}</b> ({}): ~${} {} | <code>{}</code> -&gt; <code>{}</code> | tx <code>{}</code>\n",
                    escape_html(&proj),
                    escape_html(&ch),
                    fmt_usd(usd),
                    escape_html(&sym),
                    escape_html(&short_addr(&victim)),
                    escape_html(&short_addr(&suspect)),
                    escape_html(&short_addr(&tx))
                ));
            }
            Some(BotReply::text(out))
        }
        "/top" => {
            let Ok(rows) = storage.top_programs(10).await else {
                return Some(BotReply::text("Failed to query top programs.".to_string()));
            };
            if rows.is_empty() {
                return Some(BotReply::text("Scope is empty - run sync first.".to_string()));
            }
            let mut out = String::from("<b>Top Watched Bounty Programs</b>\n\n");
            for (proj, slug, max_b, cnt) in rows {
                out.push_str(&format!(
                    "• <a href=\"{}\">{}</a>: up to <b>${}</b> ({} contracts)\n",
                    bounty_program_url(&slug),
                    escape_html(&proj),
                    fmt_usd(max_b),
                    cnt
                ));
            }
            Some(BotReply::text(out))
        }
        "/recent" => {
            let Ok(rows) = storage.recent_upgrades(8).await else {
                return Some(BotReply::text("Failed to query recent upgrades.".to_string()));
            };
            if rows.is_empty() {
                return Some(BotReply::text("No contract upgrades recorded yet.".to_string()));
            }
            let mut out = String::from("<b>Recent In-Scope Upgrades</b>\n\n");
            for (ch, proj, proxy, new_impl, tx, ts) in rows {
                let dt = chrono::DateTime::from_timestamp(ts, 0)
                    .map(|d| d.format("%m-%d %H:%M UTC").to_string())
                    .unwrap_or_default();
                out.push_str(&format!(
                    "• [{}] <b>{}</b> ({}) <code>{}</code> -&gt; <code>{}</code> tx <code>{}</code>\n",
                    dt,
                    escape_html(&proj),
                    escape_html(&ch),
                    escape_html(&short_addr(&proxy)),
                    escape_html(&short_addr(&new_impl)),
                    escape_html(&short_addr(&tx))
                ));
            }
            Some(BotReply::text(out))
        }
        "/lending" if is_admin && private_watchers_enabled() => match storage.get_kv("lending_radar_top").await {
            Ok(Some(txt)) => Some(BotReply::text(format!("<pre>{}</pre>", escape_html(&txt)))),
            _ => Some(BotReply::text(
                "Liquidation Opportunity Radar is initializing first scan...".to_string(),
            )),
        },
        "/rh" | "/robinhood" if is_admin && private_watchers_enabled() => {
            match storage.get_kv("robinhood_monitor_summary").await {
                Ok(Some(txt)) => Some(BotReply::text(format!("<pre>{}</pre>", escape_html(&txt)))),
                _ => Some(BotReply::text(
                    "Robinhood Chain monitor is initializing first snapshot...".to_string(),
                )),
            }
        }
        "/watches" if is_admin && private_watchers_enabled() => {
            let pump = storage.get_kv("pump_docs_status").await.ok().flatten().unwrap_or_else(|| "initializing...".into());
            let rysk = storage.get_kv("rysk_wl_status").await.ok().flatten().unwrap_or_else(|| "initializing...".into());
            let spark = storage.get_kv("spark_rewards_status").await.ok().flatten().unwrap_or_else(|| "initializing...".into());
            let lending = storage.get_kv("lending_radar_status").await.ok().flatten().unwrap_or_else(|| "initializing...".into());
            Some(BotReply::text(format!(
                "<b>Custom Watchers Status</b>\n\n1) Pump.fun:\n{}\n\n2) Rysk:\n{}\n\n3) Spark:\n{}\n\n4) Lending:\n{}",
                escape_html(&pump),
                escape_html(&rysk),
                escape_html(&spark),
                escape_html(&lending)
            )))
        }
        _ => None,
    }
}

async fn run_live_scan_reply(chain: Chain, address: &str) -> BotReply {
    let Ok(http) = build_scanner_http() else {
        return BotReply::text("Failed to initialize scanner HTTP client.".to_string());
    };
    match audit_single_address(&http, chain, address).await {
        Ok(findings) => format_scan_html_card(chain, address, &findings),
        Err(e) => BotReply::text(format!("Scan failed: <code>{}</code>", escape_html(&e.to_string()))),
    }
}

fn format_scan_html_card(chain: Chain, address: &str, findings: &[InvariantFinding]) -> BotReply {
    let explorer = chain.explorer_address_url(address);
    let mut html = format!(
        "<b>Hiruko Security Audit [{}]</b>\nTarget: <a href=\"{}\"><code>{}</code></a>\n",
        chain.short_label(),
        explorer,
        escape_html(address)
    );
    if findings.is_empty() {
        html.push_str("\n<b>Result:</b> 0 edge-case misconfigurations detected across active read-only checks.");
    } else {
        html.push_str(&format!("\n<b>Findings ({}):</b>\n", findings.len()));
        for f in findings.iter().take(10) {
            let badge = match f.severity {
                FindingSeverity::Critical => "CRIT",
                FindingSeverity::High => "HIGH",
                FindingSeverity::Medium => "MED",
                FindingSeverity::Info => "INFO",
            };
            html.push_str(&format!(
                "• <b>[{} | {}]</b> {}\n  <i>{}</i>\n",
                badge,
                escape_html(&f.check_code),
                escape_html(&f.title),
                escape_html(&f.summary.chars().take(220).collect::<String>())
            ));
        }
    }

    let mut buttons = vec![vec![
        InlineButton::cb(
            "Trace Target",
            format!("trace:{}:{}", chain.short_label().to_ascii_lowercase(), address),
        ),
        InlineButton::link("Explorer", explorer),
    ]];
    buttons.push(vec![InlineButton::cb("Latest DeFi Hacks", "menu:hacks")]);
    BotReply::with_buttons(html, buttons)
}

async fn run_live_trace_reply(chain: Chain, address: &str, storage: &Storage) -> BotReply {
    let Ok(http) = build_tracer_http() else {
        return BotReply::text("Failed to initialize tracer HTTP client.".to_string());
    };
    match trace_address(&http, chain, address).await {
        Ok(rep) => {
            let _ = storage.save_trace_report(chain, &rep).await;
            let dossier = format_trace_dossier(&rep);
            let html = format!("<pre>{}</pre>", escape_html(&dossier));
            let ch_code = chain.short_label().to_ascii_lowercase();
            let mut row = vec![InlineButton::cb(
                "Run 41-Check Scan",
                format!("scan:{}:{}", ch_code, address),
            )];
            if let Some(ref gf) = rep.origin_gas_funder {
                if gf.len() <= 46 {
                    row.push(InlineButton::cb(
                        "Trace Gas Funder",
                        format!("trace:{}:{}", ch_code, gf),
                    ));
                }
            }
            BotReply::with_buttons(html, vec![row])
        }
        Err(e) => BotReply::text(format!("Trace failed: <code>{}</code>", escape_html(&e.to_string()))),
    }
}

async fn build_hacks_reply(project_query: Option<&str>, storage: &Storage) -> BotReply {
    // Auto-bootstrap hack DB if empty
    if let Ok(st) = storage.stats().await {
        if st.indexed_hacks == 0 {
            if let Ok(http) = build_tracer_http() {
                let _ = sync_defillama_hacks(&http, storage).await;
            }
        }
    }
    let now = now_unix_secs();
    let (txt, first_attacker) = if let Some(q) = project_query {
        match storage.hacks_for_project(q, 10).await {
            Ok(rows) => {
                let atk = rows
                    .iter()
                    .find(|h| !h.attacker_address.is_empty())
                    .map(|h| h.attacker_address.clone());
                (format_project_hack_history(q, &rows, now), atk)
            }
            Err(e) => (format!("Failed to query hacks: {e}"), None),
        }
    } else {
        match storage.latest_hacks(10).await {
            Ok(rows) => {
                let atk = rows
                    .iter()
                    .find(|h| !h.attacker_address.is_empty())
                    .map(|h| h.attacker_address.clone());
                (format_latest_hacks_report(&rows, now), atk)
            }
            Err(e) => (format!("Failed to query hacks: {e}"), None),
        }
    };
    let html = format!("<pre>{}</pre>", escape_html(&txt));
    if let Some(atk) = first_attacker {
        if atk.starts_with("0x") && atk.len() == 42 {
            return BotReply::with_buttons(
                html,
                vec![vec![InlineButton::cb(
                    format!("Trace Attacker {}", short_addr(&atk)),
                    format!("trace:eth:{atk}"),
                )]],
            );
        }
    }
    BotReply::text(html)
}

async fn build_bounties_reply(query: Option<&str>, storage: &Storage) -> BotReply {
    let Ok(rows) = storage.search_bounty_programs(None, None, false, query, 10).await else {
        return BotReply::text("Failed to query bug bounty directory.".to_string());
    };
    if rows.is_empty() {
        return BotReply::text("No matching bug bounty programs found (run `hiruko sync` first).".to_string());
    }
    let mut html = match query {
        Some(q) => format!("<b>Bug Bounties matching '{}'</b>\n\n", escape_html(q)),
        None => "<b>Top Multi-Source Bug Bounties</b>\n\n".to_string(),
    };
    for (p, cnt) in rows {
        html.push_str(&format!(
            "• <a href=\"{}\"><b>{}</b></a> - up to <b>${}</b> {} ({} contracts | <code>{}</code>)\n",
            p.effective_url(),
            escape_html(&p.project),
            fmt_usd(p.max_bounty_usd),
            escape_html(&format_fee_badge(p.pay_to_submit, p.submission_fee_usd)),
            cnt,
            escape_html(&p.sources)
        ));
    }
    BotReply::text(html)
}

async fn build_status_reply(storage: &Storage) -> BotReply {
    let Ok(st) = storage.stats().await else {
        return BotReply::text("Failed to query SQLite storage.".to_string());
    };
    let chains = st
        .by_chain
        .iter()
        .map(|(c, n)| format!("{}: {}", c, n))
        .collect::<Vec<_>>()
        .join(", ");
    let last_hack_line = match (st.latest_hack_date, st.latest_hack_project) {
        (Some(d), Some(p)) => format!("{} ({})", d, p),
        _ => "not synced yet (run /hacks)".to_string(),
    };
    BotReply::text(format!(
        "<b>Hiruko v2.0 Radar Status</b>\n\
         • Active bounty programs: <b>{}</b> ({} self-hosted)\n\
         • Unique watched contracts: <b>{}</b> ({})\n\
         • Identified proxies/programs: <b>{}</b>\n\
         • Upgrades captured: <b>{}</b>\n\
         • Invariant findings: <b>{}</b> ({} HIGH/CRITICAL)\n\
         • Drain incidents: <b>{}</b>\n\
         • Indexed DeFi hacks: <b>{}</b> (latest: {})",
        st.total_programs,
        st.self_hosted_programs,
        st.total_contracts,
        escape_html(&chains),
        st.known_proxies,
        st.recorded_upgrades,
        st.total_findings,
        st.high_crit_findings,
        st.recorded_incidents,
        st.indexed_hacks,
        escape_html(&last_hack_line)
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawAddressKind {
    Evm,
    Solana,
}

pub fn detect_raw_address(input: &str) -> Option<RawAddressKind> {
    let s = input.trim();
    if s.len() == 42 && (s.starts_with("0x") || s.starts_with("0X")) && s[2..].chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(RawAddressKind::Evm);
    }
    if (32..=44).contains(&s.len())
        && s.chars().all(|c| {
            matches!(c, '1'..='9' | 'A'..='H' | 'J'..='N' | 'P'..='Z' | 'a'..='k' | 'm'..='z')
        })
        && s.chars().any(|c| c.is_ascii_uppercase())
        && s.chars().any(|c| c.is_ascii_lowercase())
    {
        return Some(RawAddressKind::Solana);
    }
    None
}

fn build_quick_address_menu(addr: &str, kind: RawAddressKind) -> BotReply {
    match kind {
        RawAddressKind::Evm => {
            let lc = addr.to_ascii_lowercase();
            let html = format!(
                "Detected EVM address <code>{}</code>.\nChoose a chain to run a live 41-check audit or forensic trace:",
                escape_html(&lc)
            );
            let buttons = vec![
                vec![
                    InlineButton::cb("Scan ETH", format!("scan:eth:{lc}")),
                    InlineButton::cb("Scan ARB", format!("scan:arb:{lc}")),
                ],
                vec![
                    InlineButton::cb("Scan BASE", format!("scan:base:{lc}")),
                    InlineButton::cb("Scan OP", format!("scan:op:{lc}")),
                ],
                vec![InlineButton::cb(
                    "Trace (ETH)",
                    format!("trace:eth:{lc}"),
                )],
            ];
            BotReply::with_buttons(html, buttons)
        }
        RawAddressKind::Solana => {
            let html = format!(
                "Detected Solana address <code>{}</code>.\nChoose an action:",
                escape_html(addr)
            );
            let buttons = vec![vec![
                InlineButton::cb("Scan Solana (16 Checks)", format!("scan:sol:{addr}")),
                InlineButton::cb("Trace SOL", format!("trace:sol:{addr}")),
            ]];
            BotReply::with_buttons(html, buttons)
        }
    }
}

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn short_addr(s: &str) -> String {
    if s.len() > 14 {
        format!("{}..{}", &s[..6], &s[s.len() - 4..])
    } else {
        s.to_string()
    }
}

fn fmt_usd(v: i64) -> String {
    let s = v.abs().to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_raw_evm_and_solana_addresses_cleanly() {
        assert_eq!(
            detect_raw_address("0x794a61358D6845594F94dc1DB02A252b5b4814aD"),
            Some(RawAddressKind::Evm)
        );
        assert_eq!(
            detect_raw_address("KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD"),
            Some(RawAddressKind::Solana)
        );
        assert_eq!(detect_raw_address("hello world"), None);
        assert_eq!(detect_raw_address("/scan eth 0x123"), None);
    }

    #[test]
    fn escapes_html_special_characters() {
        assert_eq!(escape_html("a < b & c > d"), "a &lt; b &amp; c &gt; d");
    }
}
