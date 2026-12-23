use anyhow::{anyhow, Result};
use hiruko_common::{
    bounty_program_url, format_fee_badge, private_watchers_enabled, Chain, RadarAlert,
};
use hiruko_storage::Storage;
use hiruko_tracer::{build_tracer_http, format_trace_dossier, trace_address};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Debug, Serialize)]
struct SendMessagePayload<'a> {
    chat_id: &'a str,
    text: &'a str,
    disable_web_page_preview: bool,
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
}

#[derive(Debug, Deserialize)]
struct TelegramMessage {
    chat: TelegramChat,
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TelegramChat {
    id: i64,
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
    chat_id: String,
    http: Client,
    limiter: Arc<TelegramRateLimiter>,
}

impl TelegramClient {
    pub fn new(bot_token: impl Into<String>, chat_id: impl Into<String>) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(8))
            .build()
            .unwrap_or_default();
        Self {
            bot_token: bot_token.into(),
            chat_id: chat_id.into(),
            http,
            limiter: Arc::new(TelegramRateLimiter::new(Duration::from_millis(1000))),
        }
    }

    pub fn from_env() -> Option<Self> {
        let token = std::env::var("TELEGRAM_BOT_TOKEN").ok()?;
        let chat = std::env::var("TELEGRAM_CHAT_ID").ok()?;
        if token.trim().is_empty() || chat.trim().is_empty() {
            return None;
        }
        Some(Self::new(token.trim(), chat.trim()))
    }

    pub async fn send_text(&self, text: &str) -> Result<()> {
        self.limiter.wait_for_slot().await;
        let url = format!("https://api.telegram.org/bot{}/sendMessage", self.bot_token);
        let truncated: String = text.chars().take(3900).collect();
        let payload = SendMessagePayload {
            chat_id: &self.chat_id,
            text: &truncated,
            disable_web_page_preview: true,
        };
        let resp = self.http.post(&url).json(&payload).send().await?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("Telegram HTTP {}: {}", st, body));
        }
        Ok(())
    }

    pub async fn poll_authorized_commands(&self, offset: i64) -> Result<Vec<(i64, String)>> {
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
                if msg.chat.id.to_string() == self.chat_id {
                    if let Some(t) = msg.text {
                        out.push((upd.update_id, t));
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
                let hot_fns: Vec<&String> = diff
                    .added_functions
                    .iter()
                    .filter(|fn_name| {
                        let lc = fn_name.to_ascii_lowercase();
                        [
                            "claim",
                            "merkle",
                            "reward",
                            "root",
                            "whitelist",
                            "pause",
                            "unpause",
                            "role",
                            "owner",
                        ]
                        .iter()
                        .any(|kw| lc.contains(kw))
                    })
                    .collect();
                if !hot_fns.is_empty() {
                    s.push_str(&format!(
                        "- *** REWARD / CLAIM / ACCESS FUNCTIONS ADDED: {} ***\n",
                        hot_fns
                            .iter()
                            .take(6)
                            .map(|f| f.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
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
            "[ANOMALOUS OUTFLOW / EXPLOIT ALERT] {} on {}\nEstimated Outflow: ~${} ({})\nVictim Contract: {}\nSuspect Recipient: {}\nTx: {}\nBounty: {}\n\n{}",
            inc.project_name,
            inc.chain,
            fmt_usd(inc.amount_usd),
            inc.token_symbol,
            inc.chain.explorer_address_url(&inc.victim_contract),
            inc.chain.explorer_address_url(&inc.suspect_recipient),
            inc.chain.explorer_tx_url(&inc.tx_hash),
            bounty_program_url(&inc.program_slug),
            format_trace_dossier(&inc.trace)
        ),
        RadarAlert::RobinhoodPriorityAlert { title, details } => format!(
            "‼️‼️‼️ [ROBINHOOD BOUNTY WATCH] ‼️‼️‼️\n{}\n\n{}\n‼️‼️‼️",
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
        loop {
            tick.tick().await;
            let Ok(updates) = client.poll_authorized_commands(offset).await else {
                continue;
            };
            for (uid, text) in updates {
                offset = uid + 1;
                if let Some(reply) = handle_command_line(&text, &storage).await {
                    let _ = client.send_text(&reply).await;
                }
            }
        }
    });
}

async fn handle_command_line(line: &str, storage: &Storage) -> Option<String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let cmd = parts
        .first()
        .copied()
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("");

    match cmd {
        "/start" | "/help" => {
            let mut msg = String::from(
                "Hiruko - DeFi Bug-Bounty Radar, Edge-Case Scanner & Forensic Tracer\n\nCommands:\n\
                 /status - Scope, findings, upgrades & hack intelligence counters\n\
                 /findings - Top invariant & bytecode findings\n\
                 /high - Strictly HIGH & CRITICAL findings\n\
                 /trace <chain> <address> - Run live forensic trace\n\
                 /incidents - Recent anomalous outflow incidents\n\
                 /top - Top watched bounty programs\n\
                 /recent - Latest detected contract upgrades\n\
                 /help - Show this message",
            );
            if private_watchers_enabled() {
                msg.push_str(
                    "\n\nPrivate Watchers:\n\
                     /rh - Live Robinhood Chain watch\n\
                     /watches - Custom watchers status\n\
                     /lending - Fresh Lending/CDP targets",
                );
            }
            Some(msg)
        }
        "/lending" if private_watchers_enabled() => match storage.get_kv("lending_radar_top").await {
            Ok(Some(txt)) => Some(txt),
            _ => Some("Liquidation Opportunity Radar is initializing first DefiLlama scan...".to_string()),
        },
        "/rh" | "/robinhood" if private_watchers_enabled() => {
            match storage.get_kv("robinhood_monitor_summary").await {
                Ok(Some(txt)) => Some(txt),
                _ => Some("Robinhood Chain monitor is initializing first snapshot...".to_string()),
            }
        }
        "/watches" if private_watchers_enabled() => {
            let pump = storage
                .get_kv("pump_docs_status")
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "initializing...".to_string());
            let rysk = storage
                .get_kv("rysk_wl_status")
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "initializing...".to_string());
            let spark = storage
                .get_kv("spark_rewards_status")
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "initializing...".to_string());
            let lending = storage
                .get_kv("lending_radar_status")
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "initializing...".to_string());
            Some(format!(
                "Custom Watchers Status:\n\n1) Pump.fun Public Docs:\n{}\n\n2) Rysk Finance Whitelist:\n{}\n\n3) SparkRewards (OP + ETH + Wallet):\n{}\n\n4) Liquidation Opportunity Radar (DefiLlama):\n{}",
                pump, rysk, spark, lending
            ))
        }
        "/status" | "/scope" => {
            let Ok(st) = storage.stats().await else {
                return Some("Failed to query SQLite storage.".to_string());
            };
            let chains = st
                .by_chain
                .iter()
                .map(|(c, n)| format!("{}: {}", c, n))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!(
                "Hiruko Radar Status:\n- Active programs (Immunefi + Cantina + Spearbit): {}\n- Unique watched contracts: {} ({})\n- Identified proxies/programs: {}\n- Upgrades captured: {}\n- Invariant findings: {} total ({} HIGH/CRITICAL)\n- Drain incidents: {}",
                st.total_programs,
                st.total_contracts,
                chains,
                st.known_proxies,
                st.recorded_upgrades,
                st.total_findings,
                st.high_crit_findings,
                st.recorded_incidents
            ))
        }
        "/findings" | "/high" => {
            let min_rank = if cmd == "/high" { 3 } else { 2 };
            let Ok(rows) = storage.top_findings(min_rank, 10).await else {
                return Some("Failed to query findings.".to_string());
            };
            if rows.is_empty() {
                return Some("No matching invariant findings recorded yet.".to_string());
            }
            let mut out = format!(
                "Top Invariant Findings (min severity={}):\n",
                if min_rank == 3 { "HIGH" } else { "MEDIUM" }
            );
            for f in rows {
                out.push_str(&format!(
                    "- [{}] {} ({}, ${}): {}\n  {}\n",
                    f.severity,
                    f.project_name,
                    f.chain,
                    fmt_usd(f.max_bounty_usd),
                    f.title,
                    f.chain.explorer_address_url(&f.target_address)
                ));
            }
            Some(out)
        }
        "/trace" => {
            if parts.len() < 3 {
                return Some("Usage: /trace <ethereum|arbitrum|base|optimism|solana> <address>".to_string());
            }
            let Some(chain) = Chain::from_slug(parts[1]) else {
                return Some(format!("Unsupported chain: {}", parts[1]));
            };
            let addr = parts[2];
            let Ok(http) = build_tracer_http() else {
                return Some("Failed to initialize HTTP client.".to_string());
            };
            match trace_address(&http, chain, addr).await {
                Ok(rep) => {
                    let _ = storage.save_trace_report(chain, &rep).await;
                    Some(format_trace_dossier(&rep))
                }
                Err(e) => Some(format!("Trace failed: {e}")),
            }
        }
        "/incidents" => {
            let Ok(rows) = storage.recent_incidents(8).await else {
                return Some("Failed to query drain incidents.".to_string());
            };
            if rows.is_empty() {
                return Some("No anomalous outflow incidents recorded.".to_string());
            }
            let mut out = String::from("Recent Anomalous Outflows:\n");
            for (ch, proj, victim, suspect, sym, usd, tx, _ts) in rows {
                out.push_str(&format!(
                    "- {} ({}): ~${} {} | {} -> {} | tx={}\n",
                    proj,
                    ch,
                    fmt_usd(usd),
                    sym,
                    &victim[..victim.len().min(10)],
                    &suspect[..suspect.len().min(10)],
                    &tx[..tx.len().min(12)]
                ));
            }
            Some(out)
        }
        "/top" => {
            let Ok(rows) = storage.top_programs(10).await else {
                return Some("Failed to query top programs.".to_string());
            };
            if rows.is_empty() {
                return Some("Scope is empty - run sync first.".to_string());
            }
            let mut out = String::from("Top Watched Bounty Programs:\n");
            for (proj, _slug, max_b, cnt) in rows {
                out.push_str(&format!(
                    "- {}: up to ${} ({} contracts)\n",
                    proj,
                    fmt_usd(max_b),
                    cnt
                ));
            }
            Some(out)
        }
        "/recent" => {
            let Ok(rows) = storage.recent_upgrades(8).await else {
                return Some("Failed to query recent upgrades.".to_string());
            };
            if rows.is_empty() {
                return Some("No contract upgrades recorded yet.".to_string());
            }
            let mut out = String::from("Recent In-Scope Upgrades:\n");
            for (ch, proj, proxy, new_impl, tx, ts) in rows {
                let dt = chrono::DateTime::from_timestamp(ts, 0)
                    .map(|d| d.format("%m-%d %H:%M UTC").to_string())
                    .unwrap_or_default();
                let p_short = if proxy.len() > 12 { &proxy[..12] } else { &proxy };
                let i_short = if new_impl.len() > 12 { &new_impl[..12] } else { &new_impl };
                let t_short = if tx.len() > 14 { &tx[..14] } else { &tx };
                out.push_str(&format!(
                    "- [{}] {} ({}) {}.. -> {}.. tx={}..\n",
                    dt, proj, ch, p_short, i_short, t_short
                ));
            }
            Some(out)
        }
        _ => None,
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
