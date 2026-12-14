//! Lightweight custom bounty watchers wired directly into Hiruko's Telegram alert pipeline:
//! 1. Pump.fun `pump-fun/pump-public-docs` GitHub commit & IDL watcher (5-min polling).
//! 2. Rysk Finance `Whitelist` (`ProductWhitelisted`) & `Oracle` (`PricerUpdated` / `StablePriceUpdated`)
//!    watcher across Ethereum & HyperEVM with automatic on-chain `Oracle.getPrice(strikeAsset)` check.
//! 3. SparkRewards (`0xf944...ef41` Optimism + `0xbaf2...5122` Ethereum) watcher for
//!    `MerkleRootUpdated`, `EpochIsClosed`, `WalletUpdated`, and large legitimate token inflows
//!    into the Spark Rewards wallet (`0xF649...3a83`).

use chrono::Utc;
use hiruko_common::{Chain, RadarAlert};
use hiruko_scope::parse_address_from_word;
use hiruko_storage::Storage;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{info, warn};

const PUMP_DOCS_COMMITS_URL: &str =
    "https://api.github.com/repos/pump-fun/pump-public-docs/commits?per_page=10";
const PUMP_DOCS_COMMIT_BASE: &str =
    "https://api.github.com/repos/pump-fun/pump-public-docs/commits/";

const KV_PUMP_LAST_SHA: &str = "pump_public_docs_last_sha";
const KV_PUMP_ETAG: &str = "pump_public_docs_etag";
const KV_PUMP_STATUS: &str = "pump_docs_status";
const KV_RYSK_STATUS: &str = "rysk_wl_status";
const KV_SPARK_STATUS: &str = "spark_rewards_status";
const KV_LENDING_SEEN: &str = "lending_radar_seen_slugs";
const KV_LENDING_TOP: &str = "lending_radar_top";
const KV_LENDING_STATUS: &str = "lending_radar_status";

const DEFILLAMA_PROTOCOLS_URL: &str = "https://api.llama.fi/protocols";

/// SparkRewards contract & wallet addresses (Optimism + Ethereum).
pub const SPARK_REWARDS_OP: &str = "0xf94473bf6ef648638a7b1eeef354fe440721ef41";
pub const SPARK_REWARDS_ETH: &str = "0xbaf21a27622db71041bd336a573ddedc8eb65122";
pub const SPARK_REWARDS_WALLET: &str = "0xf649956f43825d4d7295a50eddbe1edc814a3a83";
const SPARK_REWARDS_WALLET_TOPIC: &str =
    "0x000000000000000000000000f649956f43825d4d7295a50eddbe1edc814a3a83";

/// keccak256("MerkleRootUpdated(bytes32,bytes32)")
pub const TOPIC_SPARK_MERKLE_ROOT_UPDATED: &str =
    "0xfd69edeceaf1d6832d935be1fba54ca93bf17e71520c6c9ffc08d6e9529f8757";
/// keccak256("EpochIsClosed(uint256,bool)")
pub const TOPIC_SPARK_EPOCH_CLOSED: &str =
    "0x4c83c06aed4ec2c7d9fad9066705dd32963b7846d63daa3283fe6ba6d2314566";
/// keccak256("WalletUpdated(address,address)")
pub const TOPIC_SPARK_WALLET_UPDATED: &str =
    "0x0f37c6733428a3a65d46b7f1853a5ce4bfa3cf92d25322507a50bf23a0b5a0a8";
/// keccak256("Transfer(address,address,uint256)")
pub const TOPIC_ERC20_TRANSFER: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// keccak256("ProductWhitelisted(bytes32,address,address,address,bool)")
pub const TOPIC_PRODUCT_WHITELISTED: &str =
    "0x0f70a67bc35edde2b5599b6d163651e02f760143df04f95b4ef233299531bf21";
/// keccak256("PricerUpdated(address,address)")
pub const TOPIC_PRICER_UPDATED: &str =
    "0xac44f446a94cf337a8403cfa1764d3ab060f166e1e6d0fb2e7ccbb4889ce948d";
/// keccak256("StablePriceUpdated(address,uint256)")
pub const TOPIC_STABLE_PRICE_UPDATED: &str =
    "0x4e5ecd60f0bbcaa2960ee093d3c7a8bf1e265338cae3032cc13adf65e95fa325";

/// 1e8 (8-decimal USD oracle price for stablecoins in Opyn/Rysk Gamma).
pub const RYSK_STABLE_PRICE_1E8: u128 = 100_000_000;

const SEL_ADDRESS_BOOK: &str = "0xf5887cdd";
const SEL_GET_ORACLE: &str = "0x833b1fce";
const SEL_GET_PRICE: &str = "0x41976e09";

#[derive(Debug, Clone)]
struct RyskChainConfig {
    chain_label: &'static str,
    kv_block_key: &'static str,
    rpc_url: String,
    fallback_rpc_urls: Vec<String>,
    explorer_tx_prefix: &'static str,
    max_chunk_blocks: u64,
    whitelists: Vec<(&'static str, &'static str)>,
}

#[derive(Debug, Deserialize)]
struct GhCommitListItem {
    sha: String,
    html_url: String,
    commit: GhCommitInner,
}

#[derive(Debug, Deserialize)]
struct GhCommitInner {
    message: String,
    author: Option<GhCommitAuthor>,
}

#[derive(Debug, Deserialize)]
struct GhCommitAuthor {
    name: Option<String>,
    date: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GhCommitDetail {
    sha: String,
    html_url: String,
    commit: GhCommitInner,
    #[serde(default)]
    files: Vec<GhCommitFile>,
}

#[derive(Debug, Deserialize)]
struct GhCommitFile {
    filename: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    additions: u64,
    #[serde(default)]
    deletions: u64,
    #[serde(default)]
    patch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedProductWhitelisted {
    pub whitelist_addr: String,
    pub underlying: String,
    pub strike: String,
    pub collateral: String,
    pub is_put: bool,
    pub block_num: u64,
    pub tx_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedOracleEvent {
    PricerUpdated {
        oracle_addr: String,
        asset: String,
        pricer: String,
        block_num: u64,
        tx_hash: String,
    },
    StablePriceUpdated {
        oracle_addr: String,
        asset: String,
        price: u128,
        block_num: u64,
        tx_hash: String,
    },
}

fn build_http_client() -> Client {
    Client::builder()
        .user_agent("HirukoRadar/0.1 (+https://github.com/a37ra/hiruko)")
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_default()
}

pub fn spawn_pump_docs_watcher(storage: Storage, alert_tx: mpsc::Sender<RadarAlert>) {
    let poll_secs: u64 = std::env::var("HIRUKO_PUMP_DOCS_POLL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);

    tokio::spawn(async move {
        let http = build_http_client();
        info!(poll_secs, "Starting Pump.fun pump-public-docs GitHub watcher");
        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs));
        loop {
            tick.tick().await;
            if let Err(e) = poll_pump_docs_once(&http, &storage, &alert_tx).await {
                warn!(error = %e, "Pump docs GitHub poll failed");
            }
        }
    });
}

async fn poll_pump_docs_once(
    http: &Client,
    storage: &Storage,
    alert_tx: &mpsc::Sender<RadarAlert>,
) -> anyhow::Result<()> {
    let mut req = http
        .get(PUMP_DOCS_COMMITS_URL)
        .header("Accept", "application/vnd.github+json");
    if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
        if !tok.trim().is_empty() {
            req = req.bearer_auth(tok.trim());
        }
    }
    if let Ok(Some(etag)) = storage.get_kv(KV_PUMP_ETAG).await {
        if !etag.trim().is_empty() {
            req = req.header("If-None-Match", etag.trim());
        }
    }

    let resp = req.send().await?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        let short_sha = storage
            .get_kv(KV_PUMP_LAST_SHA)
            .await
            .ok()
            .flatten()
            .map(|s| s.chars().take(7).collect::<String>())
            .unwrap_or_else(|| "-".to_string());
        let status_text = format!(
            "HEAD {} | 304 unchanged (checked {})",
            short_sha,
            Utc::now().format("%Y-%m-%d %H:%M UTC")
        );
        let _ = storage.set_kv(KV_PUMP_STATUS, &status_text).await;
        return Ok(());
    }
    if !resp.status().is_success() {
        anyhow::bail!("GitHub commits HTTP {}", resp.status());
    }
    if let Some(etag) = resp.headers().get("etag").and_then(|v| v.to_str().ok()) {
        let _ = storage.set_kv(KV_PUMP_ETAG, etag).await;
    }
    let commits: Vec<GhCommitListItem> = resp.json().await?;
    let Some(latest) = commits.first() else {
        return Ok(());
    };

    let last_seen = storage.get_kv(KV_PUMP_LAST_SHA).await.ok().flatten();
    let short_sha = &latest.sha[..latest.sha.len().min(7)];
    let first_line = latest
        .commit
        .message
        .lines()
        .next()
        .unwrap_or("(no message)")
        .trim();

    let status_text = format!(
        "HEAD {} | \"{}\" (checked {})",
        short_sha,
        first_line,
        Utc::now().format("%Y-%m-%d %H:%M UTC")
    );
    let _ = storage.set_kv(KV_PUMP_STATUS, &status_text).await;

    let Some(prev_sha) = last_seen else {
        // Seed baseline on first boot without spamming Telegram.
        let _ = storage.set_kv(KV_PUMP_LAST_SHA, &latest.sha).await;
        info!(sha = %short_sha, "Seeded pump-public-docs baseline commit");
        return Ok(());
    };

    if prev_sha == latest.sha {
        return Ok(());
    }

    // Collect unseen commits (newest first -> alert oldest-to-newest).
    let mut new_shas = Vec::new();
    for c in &commits {
        if c.sha == prev_sha {
            break;
        }
        new_shas.push(c.sha.clone());
    }
    new_shas.reverse();

    for sha in &new_shas {
        let details = fetch_commit_details(http, sha).await;
        let (title, body) = match details {
            Ok(d) => format_pump_commit_alert(&d),
            Err(_) => (
                format!("New commit {} in pump-fun/pump-public-docs", &sha[..sha.len().min(7)]),
                format!("Message: {}\nURL: {}", first_line, latest.html_url),
            ),
        };

        info!(sha = %sha, "Detected new pump-fun/pump-public-docs commit");
        let _ = alert_tx
            .send(RadarAlert::CustomWatchAlert {
                tag: "PUMP.FUN DOCS / IDL".to_string(),
                title,
                details: body,
            })
            .await;
    }

    let _ = storage.set_kv(KV_PUMP_LAST_SHA, &latest.sha).await;
    Ok(())
}

async fn fetch_commit_details(http: &Client, sha: &str) -> anyhow::Result<GhCommitDetail> {
    let url = format!("{}{}", PUMP_DOCS_COMMIT_BASE, sha);
    let mut req = http
        .get(&url)
        .header("Accept", "application/vnd.github+json");
    if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
        if !tok.trim().is_empty() {
            req = req.bearer_auth(tok.trim());
        }
    }
    let resp = req.send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("GitHub commit detail HTTP {}", resp.status());
    }
    Ok(resp.json().await?)
}

fn format_pump_commit_alert(detail: &GhCommitDetail) -> (String, String) {
    let short_sha = &detail.sha[..detail.sha.len().min(7)];
    let first_line = detail
        .commit
        .message
        .lines()
        .next()
        .unwrap_or("(no message)")
        .trim();
    let author = detail
        .commit
        .author
        .as_ref()
        .and_then(|a| a.name.as_deref())
        .unwrap_or("unknown");
    let date = detail
        .commit
        .author
        .as_ref()
        .and_then(|a| a.date.as_deref())
        .unwrap_or("-");

    let has_idl = detail
        .files
        .iter()
        .any(|f| f.filename.to_ascii_lowercase().contains("idl") || f.filename.ends_with(".json"));
    let badge = if has_idl { " [IDL/JSON CHANGED]" } else { "" };

    let title = format!("pump-public-docs {}{}: {}", short_sha, badge, first_line);

    let mut body = format!(
        "Author: {} ({})\nCommit: {}\nChanged files ({}):\n",
        author,
        date,
        detail.html_url,
        detail.files.len()
    );
    for f in detail.files.iter().take(10) {
        body.push_str(&format!(
            "- [{}] {} (+{}/-{})\n",
            f.status, f.filename, f.additions, f.deletions
        ));
    }

    // Add a short patch preview from the first file with a patch (preferring IDL/JSON).
    let patch_file = detail
        .files
        .iter()
        .find(|f| f.patch.is_some() && f.filename.ends_with(".json"))
        .or_else(|| detail.files.iter().find(|f| f.patch.is_some()));

    if let Some(pf) = patch_file {
        if let Some(ref patch) = pf.patch {
            body.push_str(&format!("\nPatch preview ({}):\n", pf.filename));
            for line in patch.lines().take(12) {
                let clipped: String = line.chars().take(120).collect();
                body.push_str(&clipped);
                body.push('\n');
            }
        }
    }

    (title, body)
}

pub fn spawn_rysk_whitelist_watcher(storage: Storage, alert_tx: mpsc::Sender<RadarAlert>) {
    let poll_secs: u64 = std::env::var("HIRUKO_RYSK_POLL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);

    tokio::spawn(async move {
        let http = build_http_client();
        let hyperevm_rpc = std::env::var("HYPEREVM_RPC_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "https://rpc.hyperliquid.xyz/evm".to_string());

        let chains = vec![
            RyskChainConfig {
                chain_label: "Ethereum",
                kv_block_key: "rysk_wl_last_block_eth",
                rpc_url: Chain::Ethereum.rpc_url(),
                fallback_rpc_urls: vec!["https://eth.merkle.io".to_string()],
                explorer_tx_prefix: "https://etherscan.io/tx/",
                max_chunk_blocks: 2000,
                whitelists: vec![
                    ("ETH V12", "0x6f878af459a2ebfee13bc2b047cc240d5e08540d"),
                    ("ETH LeanGamma", "0x13f2f0c950a948e1bf56ed10db4a4b203497ea2e"),
                ],
            },
            RyskChainConfig {
                chain_label: "HyperEVM",
                kv_block_key: "rysk_wl_last_block_hyperevm",
                rpc_url: hyperevm_rpc,
                fallback_rpc_urls: vec![
                    "https://rpc.hyperlend.finance".to_string(),
                    "https://hyperliquid-json-rpc.stakely.io".to_string(),
                    "https://rpc.purroofgroup.com".to_string(),
                ],
                explorer_tx_prefix: "https://hyperevmscan.io/tx/",
                max_chunk_blocks: 500,
                whitelists: vec![
                    ("HyperEVM V12", "0xd11429254441eefe066c40c54170b54179521ba0"),
                    ("HyperEVM LeanGamma", "0xc2ff02c3ce62399281f63f6d5072dc9ad8540fab"),
                ],
            },
        ];

        info!(poll_secs, "Starting Rysk Finance Whitelist watcher (ETH + HyperEVM)");
        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs));
        loop {
            tick.tick().await;
            let mut summary_parts = Vec::new();
            for cfg in &chains {
                match poll_rysk_chain_once(&http, cfg, &storage, &alert_tx).await {
                    Ok(bn) => summary_parts.push(format!("{}: block {}", cfg.chain_label, bn)),
                    Err(e) => {
                        warn!(chain = cfg.chain_label, error = %e, "Rysk Whitelist poll failed");
                        summary_parts.push(format!("{}: err", cfg.chain_label));
                    }
                }
            }
            let status = format!(
                "{} (checked {})",
                summary_parts.join(" | "),
                Utc::now().format("%Y-%m-%d %H:%M UTC")
            );
            let _ = storage.set_kv(KV_RYSK_STATUS, &status).await;
        }
    });
}

async fn poll_rysk_chain_once(
    http: &Client,
    cfg: &RyskChainConfig,
    storage: &Storage,
    alert_tx: &mpsc::Sender<RadarAlert>,
) -> anyhow::Result<u64> {
    let mut all_rpcs: Vec<&str> = Vec::with_capacity(1 + cfg.fallback_rpc_urls.len());
    all_rpcs.push(cfg.rpc_url.as_str());
    for u in &cfg.fallback_rpc_urls {
        if !u.eq_ignore_ascii_case(&cfg.rpc_url) {
            all_rpcs.push(u.as_str());
        }
    }

    let head = rpc_block_number_with_fallback(http, &all_rpcs).await?;
    let last_block = storage
        .get_kv(cfg.kv_block_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<u64>().ok());

    let Some(prev) = last_block else {
        let _ = storage.set_kv(cfg.kv_block_key, &head.to_string()).await;
        info!(chain = cfg.chain_label, head, "Seeded Rysk Whitelist baseline block");
        return Ok(head);
    };

    if head <= prev {
        return Ok(head);
    }

    // Cap catch-up window to 5000 blocks to avoid RPC rate-limit storms after long downtime.
    let mut from = (prev + 1).max(head.saturating_sub(5000));
    let wl_addresses: Vec<&str> = cfg.whitelists.iter().map(|(_, a)| *a).collect();

    // Resolve each core's Oracle address dynamically (`Whitelist.addressBook() -> getOracle()`).
    let mut oracles: Vec<(&'static str, String)> = Vec::new();
    for (name, wl_addr) in &cfg.whitelists {
        for &rpc in &all_rpcs {
            if let Ok(Some(oracle_addr)) = resolve_rysk_oracle(http, rpc, wl_addr).await {
                if !oracles.iter().any(|(_, a)| a.eq_ignore_ascii_case(&oracle_addr)) {
                    oracles.push((*name, oracle_addr));
                }
                break;
            }
        }
    }

    // Combine Whitelist + Oracle addresses into a single `eth_getLogs` call per chunk
    // to halve RPC pressure on rate-limited endpoints like HyperEVM.
    let mut combined_addresses: Vec<&str> = wl_addresses.clone();
    for (_, oa) in &oracles {
        if !combined_addresses.iter().any(|a| a.eq_ignore_ascii_case(oa)) {
            combined_addresses.push(oa.as_str());
        }
    }
    let combined_topics: &[&str] = if oracles.is_empty() {
        &[TOPIC_PRODUCT_WHITELISTED]
    } else {
        &[
            TOPIC_PRODUCT_WHITELISTED,
            TOPIC_PRICER_UPDATED,
            TOPIC_STABLE_PRICE_UPDATED,
        ]
    };

    while from <= head {
        let to = (from + cfg.max_chunk_blocks - 1).min(head);
        let logs = rpc_get_logs_with_fallback(
            http,
            &all_rpcs,
            &combined_addresses,
            combined_topics,
            from,
            to,
        )
        .await?;
        for log in &logs {
            if let Some(ev) = decode_product_whitelisted_log(log) {
                let wl_name = cfg
                    .whitelists
                    .iter()
                    .find(|(_, a)| a.eq_ignore_ascii_case(&ev.whitelist_addr))
                    .map(|(n, _)| *n)
                    .unwrap_or("Unknown Whitelist");

                let strike_price = query_rysk_strike_price(http, &cfg.rpc_url, &ev.whitelist_addr, &ev.strike)
                    .await
                    .ok()
                    .flatten();

                let is_non_1e8 = is_non_stable_strike_price(strike_price);
                let tag = if is_non_1e8 {
                    "CRITICAL RYSK BOUNTY TRIGGER"
                } else {
                    "RYSK WHITELIST UPDATE"
                };
                let price_str = match strike_price {
                    Some(0) => "0 (pricer not configured yet)".to_string(),
                    Some(p) => format!("{} ({:.6} USD @ 1e8)", p, (p as f64) / 1e8),
                    None => "unavailable (RPC error)".to_string(),
                };
                let title = if is_non_1e8 {
                    format!(
                        "{} whitelisted NON-1e8 strikeAsset! (ControllerLogic vs MarginCalculator desync)",
                        wl_name
                    )
                } else {
                    format!("{} whitelisted new product (block {})", wl_name, ev.block_num)
                };
                let details = format!(
                    "Chain: {}\nWhitelist: {} ({})\nUnderlying: {}\nStrike: {}\nCollateral: {}\nType: {}\nOracle strikePrice: {}\nTx: {}{}",
                    cfg.chain_label,
                    wl_name,
                    ev.whitelist_addr,
                    ev.underlying,
                    ev.strike,
                    ev.collateral,
                    if ev.is_put { "PUT" } else { "CALL" },
                    price_str,
                    cfg.explorer_tx_prefix,
                    ev.tx_hash
                );

                info!(
                    chain = cfg.chain_label,
                    wl = wl_name,
                    strike = %ev.strike,
                    strike_price = ?strike_price,
                    is_non_1e8,
                    "Detected Rysk ProductWhitelisted event"
                );
                let _ = alert_tx
                    .send(RadarAlert::CustomWatchAlert {
                        tag: tag.to_string(),
                        title,
                        details,
                    })
                    .await;
            } else if let Some(ev) = decode_oracle_event(log) {
                match ev {
                        DecodedOracleEvent::PricerUpdated {
                            oracle_addr,
                            asset,
                            pricer,
                            block_num,
                            tx_hash,
                        } => {
                            let core_name = oracles
                                .iter()
                                .find(|(_, a)| a.eq_ignore_ascii_case(&oracle_addr))
                                .map(|(n, _)| *n)
                                .unwrap_or("Unknown Core");
                            let cur_price = query_oracle_price(http, &cfg.rpc_url, &oracle_addr, &asset)
                                .await
                                .ok()
                                .flatten();
                            let price_str = match cur_price {
                                Some(p) => format!("{} ({:.6} USD @ 1e8)", p, (p as f64) / 1e8),
                                None => "unavailable / 0".to_string(),
                            };
                            let details = format!(
                                "Chain: {}\nCore: {} Oracle ({})\nAsset: {}\nNew Pricer: {}\nCurrent getPrice(asset): {}\nBlock: {}\nTx: {}{}",
                                cfg.chain_label,
                                core_name,
                                oracle_addr,
                                asset,
                                pricer,
                                price_str,
                                block_num,
                                cfg.explorer_tx_prefix,
                                tx_hash
                            );
                            info!(
                                chain = cfg.chain_label,
                                core = core_name,
                                asset = %asset,
                                pricer = %pricer,
                                "Detected Rysk Oracle PricerUpdated event"
                            );
                            let _ = alert_tx
                                .send(RadarAlert::CustomWatchAlert {
                                    tag: "RYSK ORACLE PRICER UPDATE".to_string(),
                                    title: format!(
                                        "{} Oracle updated pricer for {} (check if strikeAsset switched off 1e8!)",
                                        core_name, asset
                                    ),
                                    details,
                                })
                                .await;
                        }
                        DecodedOracleEvent::StablePriceUpdated {
                            oracle_addr,
                            asset,
                            price,
                            block_num,
                            tx_hash,
                        } => {
                            let core_name = oracles
                                .iter()
                                .find(|(_, a)| a.eq_ignore_ascii_case(&oracle_addr))
                                .map(|(n, _)| *n)
                                .unwrap_or("Unknown Core");
                            let is_non_1e8 = price > 0 && price != RYSK_STABLE_PRICE_1E8;
                            let tag = if is_non_1e8 {
                                "CRITICAL RYSK BOUNTY TRIGGER"
                            } else {
                                "RYSK ORACLE STABLE PRICE"
                            };
                            let details = format!(
                                "Chain: {}\nCore: {} Oracle ({})\nAsset: {}\nNew Stable Price: {} ({:.6} USD @ 1e8)\nBlock: {}\nTx: {}{}",
                                cfg.chain_label,
                                core_name,
                                oracle_addr,
                                asset,
                                price,
                                (price as f64) / 1e8,
                                block_num,
                                cfg.explorer_tx_prefix,
                                tx_hash
                            );
                            info!(
                                chain = cfg.chain_label,
                                core = core_name,
                                asset = %asset,
                                price,
                                is_non_1e8,
                                "Detected Rysk Oracle StablePriceUpdated event"
                            );
                            let _ = alert_tx
                                .send(RadarAlert::CustomWatchAlert {
                                    tag: tag.to_string(),
                                    title: if is_non_1e8 {
                                        format!(
                                            "{} Oracle set NON-1e8 StablePrice for {}! (ControllerLogic vs MarginCalculator desync)",
                                            core_name, asset
                                        )
                                    } else {
                                        format!("{} Oracle StablePriceUpdated for {} (1e8)", core_name, asset)
                                    },
                                    details,
                                })
                                .await;
                    }
                }
            }
        }
        // Persist progress after every successful chunk so partial rate-limits never loop.
        let _ = storage.set_kv(cfg.kv_block_key, &to.to_string()).await;
        from = to + 1;
        if from <= head {
            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    }

    Ok(head)
}

pub fn is_non_stable_strike_price(price: Option<u128>) -> bool {
    matches!(price, Some(p) if p > 0 && p != RYSK_STABLE_PRICE_1E8)
}

pub fn decode_product_whitelisted_log(log: &Value) -> Option<DecodedProductWhitelisted> {
    let wl = log["address"].as_str()?.to_ascii_lowercase();
    let topics = log["topics"].as_array()?;
    if topics.len() < 4 {
        return None;
    }
    let t0 = topics[0].as_str()?;
    if !t0.eq_ignore_ascii_case(TOPIC_PRODUCT_WHITELISTED) {
        return None;
    }
    let underlying = parse_address_from_word(topics[1].as_str()?)?;
    let strike = parse_address_from_word(topics[2].as_str()?)?;
    let collateral = parse_address_from_word(topics[3].as_str()?)?;

    // data = abi.encode(bytes32 productHash, bool isPut) -> 64 bytes (128 hex chars)
    let data = log["data"].as_str().unwrap_or("0x");
    let clean = data.trim().strip_prefix("0x").unwrap_or(data.trim());
    let is_put = if clean.len() >= 128 {
        clean[64..128].chars().any(|c| c != '0')
    } else {
        false
    };
    let block_num = log["blockNumber"]
        .as_str()
        .and_then(|h| u64::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).ok())
        .unwrap_or(0);
    let tx_hash = log["transactionHash"].as_str().unwrap_or("").to_string();

    Some(DecodedProductWhitelisted {
        whitelist_addr: wl,
        underlying,
        strike,
        collateral,
        is_put,
        block_num,
        tx_hash,
    })
}

async fn resolve_rysk_oracle(
    http: &Client,
    rpc_url: &str,
    whitelist: &str,
) -> anyhow::Result<Option<String>> {
    let ab_word = rpc_eth_call(http, rpc_url, whitelist, SEL_ADDRESS_BOOK).await?;
    let Some(address_book) = parse_address_from_word(&ab_word) else {
        return Ok(None);
    };
    let oracle_word = rpc_eth_call(http, rpc_url, &address_book, SEL_GET_ORACLE).await?;
    Ok(parse_address_from_word(&oracle_word))
}

async fn query_oracle_price(
    http: &Client,
    rpc_url: &str,
    oracle: &str,
    asset: &str,
) -> anyhow::Result<Option<u128>> {
    let clean_asset = asset.strip_prefix("0x").unwrap_or(asset);
    let call_data = format!("{}000000000000000000000000{}", SEL_GET_PRICE, clean_asset);
    let price_word = rpc_eth_call(http, rpc_url, oracle, &call_data).await?;
    let clean_price = price_word.trim().strip_prefix("0x").unwrap_or(price_word.trim());
    if clean_price.len() < 64 {
        return Ok(None);
    }
    let low_128 = &clean_price[clean_price.len() - 32..];
    Ok(u128::from_str_radix(low_128, 16).ok())
}

async fn query_rysk_strike_price(
    http: &Client,
    rpc_url: &str,
    whitelist: &str,
    strike_asset: &str,
) -> anyhow::Result<Option<u128>> {
    let Some(oracle) = resolve_rysk_oracle(http, rpc_url, whitelist).await? else {
        return Ok(None);
    };
    query_oracle_price(http, rpc_url, &oracle, strike_asset).await
}

pub fn decode_oracle_event(log: &Value) -> Option<DecodedOracleEvent> {
    let oracle_addr = log["address"].as_str()?.to_ascii_lowercase();
    let topics = log["topics"].as_array()?;
    let t0 = topics.first()?.as_str()?;
    let block_num = log["blockNumber"]
        .as_str()
        .and_then(|h| u64::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).ok())
        .unwrap_or(0);
    let tx_hash = log["transactionHash"].as_str().unwrap_or("").to_string();

    if t0.eq_ignore_ascii_case(TOPIC_PRICER_UPDATED) {
        if topics.len() < 3 {
            return None;
        }
        let asset = parse_address_from_word(topics[1].as_str()?)?;
        let pricer = parse_address_from_word(topics[2].as_str()?)?;
        Some(DecodedOracleEvent::PricerUpdated {
            oracle_addr,
            asset,
            pricer,
            block_num,
            tx_hash,
        })
    } else if t0.eq_ignore_ascii_case(TOPIC_STABLE_PRICE_UPDATED) {
        if topics.len() < 2 {
            return None;
        }
        let asset = parse_address_from_word(topics[1].as_str()?)?;
        let data = log["data"].as_str().unwrap_or("0x");
        let clean = data.trim().strip_prefix("0x").unwrap_or(data.trim());
        if clean.len() < 64 {
            return None;
        }
        let price = u128::from_str_radix(&clean[32..64], 16).ok()?;
        Some(DecodedOracleEvent::StablePriceUpdated {
            oracle_addr,
            asset,
            price,
            block_num,
            tx_hash,
        })
    } else {
        None
    }
}

async fn rpc_block_number_with_fallback(http: &Client, rpc_urls: &[&str]) -> anyhow::Result<u64> {
    let mut last_err = anyhow::anyhow!("no RPC URLs configured");
    for &url in rpc_urls {
        match rpc_block_number(http, url).await {
            Ok(bn) => return Ok(bn),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn rpc_get_logs_with_fallback(
    http: &Client,
    rpc_urls: &[&str],
    addresses: &[&str],
    topic0_any: &[&str],
    from_block: u64,
    to_block: u64,
) -> anyhow::Result<Vec<Value>> {
    let mut last_err = anyhow::anyhow!("no RPC URLs configured");
    for &url in rpc_urls {
        match rpc_get_logs(http, url, addresses, topic0_any, from_block, to_block).await {
            Ok(logs) => return Ok(logs),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn rpc_block_number(http: &Client, rpc_url: &str) -> anyhow::Result<u64> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_blockNumber",
        "params": []
    });
    let resp: Value = http.post(rpc_url).json(&body).send().await?.json().await?;
    let hex_str = resp["result"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing eth_blockNumber result"))?;
    Ok(u64::from_str_radix(
        hex_str.strip_prefix("0x").unwrap_or(hex_str),
        16,
    )?)
}

async fn rpc_get_logs(
    http: &Client,
    rpc_url: &str,
    addresses: &[&str],
    topic0_any: &[&str],
    from_block: u64,
    to_block: u64,
) -> anyhow::Result<Vec<Value>> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getLogs",
        "params": [{
            "address": addresses,
            "topics": [topic0_any],
            "fromBlock": format!("0x{:x}", from_block),
            "toBlock": format!("0x{:x}", to_block),
        }]
    });
    let resp: Value = http.post(rpc_url).json(&body).send().await?.json().await?;
    if let Some(err) = resp.get("error") {
        anyhow::bail!("eth_getLogs error: {}", err);
    }
    Ok(resp["result"].as_array().cloned().unwrap_or_default())
}

async fn rpc_eth_call(
    http: &Client,
    rpc_url: &str,
    to: &str,
    data: &str,
) -> anyhow::Result<String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{"to": to, "data": data}, "latest"]
    });
    let resp: Value = http.post(rpc_url).json(&body).send().await?.json().await?;
    if let Some(err) = resp.get("error") {
        anyhow::bail!("eth_call error: {}", err);
    }
    resp["result"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("missing eth_call result"))
}

// ============================================================================
// 3. SparkRewards (`MerkleRootUpdated` / `EpochIsClosed` / `WalletUpdated`)
//    + Spark Rewards Wallet (`0xF649...3a83`) Large Inflow Watcher
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct SparkWatchedToken {
    symbol: &'static str,
    address: &'static str,
    decimals: u32,
    min_whole_amount: u128,
}

#[derive(Debug, Clone)]
struct SparkChainConfig {
    chain_label: &'static str,
    kv_block_key: &'static str,
    rpc_url: String,
    explorer_tx_prefix: &'static str,
    explorer_addr_prefix: &'static str,
    rewards_contract: &'static str,
    wallet_address: &'static str,
    max_chunk_blocks: u64,
    watched_tokens: &'static [SparkWatchedToken],
}

const SPARK_OP_TOKENS: &[SparkWatchedToken] = &[
    SparkWatchedToken {
        symbol: "OP",
        address: "0x4200000000000000000000000000000000000042",
        decimals: 18,
        min_whole_amount: 1_000,
    },
    SparkWatchedToken {
        symbol: "USDC",
        address: "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
        decimals: 6,
        min_whole_amount: 5_000,
    },
    SparkWatchedToken {
        symbol: "USDT",
        address: "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58",
        decimals: 6,
        min_whole_amount: 5_000,
    },
    SparkWatchedToken {
        symbol: "WETH",
        address: "0x4200000000000000000000000000000000000006",
        decimals: 18,
        min_whole_amount: 2,
    },
];

const SPARK_ETH_TOKENS: &[SparkWatchedToken] = &[
    SparkWatchedToken {
        symbol: "RED",
        address: "0xc43c6bfeda065fe2c4c11765bf838789bd0bb5de",
        decimals: 18,
        min_whole_amount: 1_000,
    },
    SparkWatchedToken {
        symbol: "SPK",
        address: "0xc20059e0317de91738d13af027dfc4a50781b066",
        decimals: 18,
        min_whole_amount: 1_000,
    },
    SparkWatchedToken {
        symbol: "USDS",
        address: "0xdc035d45d973e3ec169d2276ddab16f1e407384f",
        decimals: 18,
        min_whole_amount: 5_000,
    },
    SparkWatchedToken {
        symbol: "USDC",
        address: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        decimals: 6,
        min_whole_amount: 5_000,
    },
    SparkWatchedToken {
        symbol: "USDT",
        address: "0xdac17f958d2ee523a2206206994597c13d831ec7",
        decimals: 6,
        min_whole_amount: 5_000,
    },
    SparkWatchedToken {
        symbol: "WETH",
        address: "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
        decimals: 18,
        min_whole_amount: 2,
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedSparkEvent {
    MerkleRootUpdated {
        old_root: String,
        new_root: String,
        block_num: u64,
        tx_hash: String,
    },
    EpochIsClosed {
        epoch: u128,
        is_closed: bool,
        block_num: u64,
        tx_hash: String,
    },
    WalletUpdated {
        old_wallet: String,
        new_wallet: String,
        block_num: u64,
        tx_hash: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSparkInflow {
    pub token_symbol: &'static str,
    pub token_addr: String,
    pub from: String,
    pub whole_amount: u128,
    pub block_num: u64,
    pub tx_hash: String,
}

fn spark_chain_configs() -> Vec<SparkChainConfig> {
    vec![
        SparkChainConfig {
            chain_label: "Optimism",
            kv_block_key: "spark_rw_last_block_op",
            rpc_url: Chain::Optimism.rpc_url(),
            explorer_tx_prefix: "https://optimistic.etherscan.io/tx/",
            explorer_addr_prefix: "https://optimistic.etherscan.io/address/",
            rewards_contract: SPARK_REWARDS_OP,
            wallet_address: SPARK_REWARDS_WALLET,
            max_chunk_blocks: 2_000,
            watched_tokens: SPARK_OP_TOKENS,
        },
        SparkChainConfig {
            chain_label: "Ethereum",
            kv_block_key: "spark_rw_last_block_eth",
            rpc_url: Chain::Ethereum.rpc_url(),
            explorer_tx_prefix: "https://etherscan.io/tx/",
            explorer_addr_prefix: "https://etherscan.io/address/",
            rewards_contract: SPARK_REWARDS_ETH,
            wallet_address: SPARK_REWARDS_WALLET,
            max_chunk_blocks: 2_000,
            watched_tokens: SPARK_ETH_TOKENS,
        },
    ]
}

pub fn spawn_spark_rewards_watcher(storage: Storage, alert_tx: mpsc::Sender<RadarAlert>) {
    let poll_secs: u64 = std::env::var("HIRUKO_SPARK_POLL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);

    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoRadar/0.2")
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap_or_default();

    let chains = spark_chain_configs();

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs));
        loop {
            tick.tick().await;
            let mut lines = Vec::new();
            for cfg in &chains {
                match poll_spark_chain_once(&http, cfg, &storage, &alert_tx).await {
                    Ok(head) => {
                        lines.push(format!(
                            "{}: head {} (rewards {} + wallet {})",
                            cfg.chain_label,
                            head,
                            &cfg.rewards_contract[..10],
                            &cfg.wallet_address[..10]
                        ));
                    }
                    Err(e) => {
                        warn!(chain = cfg.chain_label, error = %e, "SparkRewards watcher poll failed");
                        lines.push(format!("{}: error ({})", cfg.chain_label, e));
                    }
                }
            }
            let status = format!(
                "{} | checked {}",
                lines.join(" | "),
                Utc::now().format("%H:%M UTC")
            );
            let _ = storage.set_kv(KV_SPARK_STATUS, &status).await;
        }
    });
}

async fn poll_spark_chain_once(
    http: &Client,
    cfg: &SparkChainConfig,
    storage: &Storage,
    alert_tx: &mpsc::Sender<RadarAlert>,
) -> anyhow::Result<u64> {
    let head = rpc_block_number(http, &cfg.rpc_url).await?;
    let last_saved: Option<u64> = storage
        .get_kv(cfg.kv_block_key)
        .await?
        .and_then(|s| s.parse().ok());

    let Some(last_block) = last_saved else {
        // Seed baseline on first boot without historical spam.
        let _ = storage.set_kv(cfg.kv_block_key, &head.to_string()).await;
        info!(
            chain = cfg.chain_label,
            head,
            rewards = cfg.rewards_contract,
            wallet = cfg.wallet_address,
            "SparkRewards watcher seeded baseline block"
        );
        return Ok(head);
    };

    if head <= last_block {
        return Ok(head);
    }

    let token_addrs: Vec<&str> = cfg.watched_tokens.iter().map(|t| t.address).collect();

    let mut from = last_block + 1;
    while from <= head {
        let to = (from + cfg.max_chunk_blocks - 1).min(head);

        // 1. Poll SparkRewards admin/root events.
        let logs = rpc_get_logs(
            http,
            &cfg.rpc_url,
            &[cfg.rewards_contract],
            &[
                TOPIC_SPARK_MERKLE_ROOT_UPDATED,
                TOPIC_SPARK_EPOCH_CLOSED,
                TOPIC_SPARK_WALLET_UPDATED,
            ],
            from,
            to,
        )
        .await?;

        for log in &logs {
            if let Some(ev) = decode_spark_event(log) {
                match ev {
                    DecodedSparkEvent::MerkleRootUpdated {
                        old_root,
                        new_root,
                        block_num,
                        tx_hash,
                    } => {
                        let details = format!(
                            "Chain: {}\nContract: {}{}\nOld Root: {}\nNew Root: {}\nBlock: {}\nTx: {}{}\nAction: Check new Merkle tree leaves for non-EOA / PoolManager / Morpho / Vault targets!",
                            cfg.chain_label,
                            cfg.explorer_addr_prefix,
                            cfg.rewards_contract,
                            old_root,
                            new_root,
                            block_num,
                            cfg.explorer_tx_prefix,
                            tx_hash
                        );
                        info!(
                            chain = cfg.chain_label,
                            new_root = %new_root,
                            block = block_num,
                            "Detected SparkRewards MerkleRootUpdated"
                        );
                        let _ = alert_tx
                            .send(RadarAlert::CustomWatchAlert {
                                tag: "SPARK MERKLE ROOT UPDATED".to_string(),
                                title: format!(
                                    "SparkRewards ({}) set new Merkle root at block {}",
                                    cfg.chain_label, block_num
                                ),
                                details,
                            })
                            .await;
                    }
                    DecodedSparkEvent::EpochIsClosed {
                        epoch,
                        is_closed,
                        block_num,
                        tx_hash,
                    } => {
                        let state = if is_closed { "CLOSED" } else { "OPENED" };
                        let details = format!(
                            "Chain: {}\nContract: {}{}\nEpoch: {}\nStatus: {}\nBlock: {}\nTx: {}{}",
                            cfg.chain_label,
                            cfg.explorer_addr_prefix,
                            cfg.rewards_contract,
                            epoch,
                            state,
                            block_num,
                            cfg.explorer_tx_prefix,
                            tx_hash
                        );
                        let _ = alert_tx
                            .send(RadarAlert::CustomWatchAlert {
                                tag: "SPARK EPOCH UPDATE".to_string(),
                                title: format!(
                                    "SparkRewards ({}) epoch {} -> {}",
                                    cfg.chain_label, epoch, state
                                ),
                                details,
                            })
                            .await;
                    }
                    DecodedSparkEvent::WalletUpdated {
                        old_wallet,
                        new_wallet,
                        block_num,
                        tx_hash,
                    } => {
                        let details = format!(
                            "Chain: {}\nContract: {}{}\nOld Wallet: {}\nNew Wallet: {}\nBlock: {}\nTx: {}{}",
                            cfg.chain_label,
                            cfg.explorer_addr_prefix,
                            cfg.rewards_contract,
                            old_wallet,
                            new_wallet,
                            block_num,
                            cfg.explorer_tx_prefix,
                            tx_hash
                        );
                        let _ = alert_tx
                            .send(RadarAlert::CustomWatchAlert {
                                tag: "SPARK WALLET UPDATED".to_string(),
                                title: format!(
                                    "SparkRewards ({}) switched rewards wallet",
                                    cfg.chain_label
                                ),
                                details,
                            })
                            .await;
                    }
                }
            }
        }

        // 2. Poll incoming ERC-20 Transfers of known legitimate tokens into Spark Rewards wallet.
        let inflow_logs = rpc_get_transfer_logs_to(
            http,
            &cfg.rpc_url,
            &token_addrs,
            SPARK_REWARDS_WALLET_TOPIC,
            from,
            to,
        )
        .await?;

        for log in &inflow_logs {
            if let Some(inflow) = decode_spark_wallet_inflow(log, cfg.watched_tokens) {
                let details = format!(
                    "Chain: {}\nWallet: {}{}\nToken: {} ({})\nAmount: ~{} {}\nFrom: {}\nBlock: {}\nTx: {}{}",
                    cfg.chain_label,
                    cfg.explorer_addr_prefix,
                    cfg.wallet_address,
                    inflow.token_symbol,
                    inflow.token_addr,
                    inflow.whole_amount,
                    inflow.token_symbol,
                    inflow.from,
                    inflow.block_num,
                    cfg.explorer_tx_prefix,
                    inflow.tx_hash
                );
                info!(
                    chain = cfg.chain_label,
                    token = inflow.token_symbol,
                    amount = inflow.whole_amount,
                    "Detected large Spark Rewards wallet inflow"
                );
                let _ = alert_tx
                    .send(RadarAlert::CustomWatchAlert {
                        tag: "SPARK WALLET INFLOW".to_string(),
                        title: format!(
                            "Spark Rewards wallet ({}) received ~{} {}",
                            cfg.chain_label, inflow.whole_amount, inflow.token_symbol
                        ),
                        details,
                    })
                    .await;
            }
        }

        from = to + 1;
    }

    let _ = storage.set_kv(cfg.kv_block_key, &head.to_string()).await;
    Ok(head)
}

async fn rpc_get_transfer_logs_to(
    http: &Client,
    rpc_url: &str,
    token_addresses: &[&str],
    to_topic: &str,
    from_block: u64,
    to_block: u64,
) -> anyhow::Result<Vec<Value>> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getLogs",
        "params": [{
            "address": token_addresses,
            "topics": [TOPIC_ERC20_TRANSFER, Value::Null, to_topic],
            "fromBlock": format!("0x{:x}", from_block),
            "toBlock": format!("0x{:x}", to_block),
        }]
    });
    let resp: Value = http.post(rpc_url).json(&body).send().await?.json().await?;
    if let Some(err) = resp.get("error") {
        anyhow::bail!("eth_getLogs transfer inflow error: {}", err);
    }
    Ok(resp["result"].as_array().cloned().unwrap_or_default())
}

pub fn decode_spark_event(log: &Value) -> Option<DecodedSparkEvent> {
    let topics = log["topics"].as_array()?;
    let t0 = topics.first()?.as_str()?;
    let block_num = log["blockNumber"]
        .as_str()
        .and_then(|h| u64::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).ok())
        .unwrap_or(0);
    let tx_hash = log["transactionHash"].as_str().unwrap_or("").to_string();
    let data = log["data"].as_str().unwrap_or("0x");
    let clean = data.trim().strip_prefix("0x").unwrap_or(data.trim());

    if t0.eq_ignore_ascii_case(TOPIC_SPARK_MERKLE_ROOT_UPDATED) {
        if clean.len() < 128 {
            return None;
        }
        let old_root = format!("0x{}", &clean[0..64].to_ascii_lowercase());
        let new_root = format!("0x{}", &clean[64..128].to_ascii_lowercase());
        Some(DecodedSparkEvent::MerkleRootUpdated {
            old_root,
            new_root,
            block_num,
            tx_hash,
        })
    } else if t0.eq_ignore_ascii_case(TOPIC_SPARK_EPOCH_CLOSED) {
        if topics.len() < 2 || clean.len() < 64 {
            return None;
        }
        let ep_hex = topics[1].as_str()?;
        let ep_clean = ep_hex.trim().strip_prefix("0x").unwrap_or(ep_hex.trim());
        let ep_low = if ep_clean.len() >= 32 {
            &ep_clean[ep_clean.len() - 32..]
        } else {
            ep_clean
        };
        let epoch = u128::from_str_radix(ep_low, 16).ok()?;
        let is_closed = clean[0..64].chars().any(|c| c != '0');
        Some(DecodedSparkEvent::EpochIsClosed {
            epoch,
            is_closed,
            block_num,
            tx_hash,
        })
    } else if t0.eq_ignore_ascii_case(TOPIC_SPARK_WALLET_UPDATED) {
        if topics.len() < 3 {
            return None;
        }
        let old_wallet = parse_address_from_word(topics[1].as_str()?)?;
        let new_wallet = parse_address_from_word(topics[2].as_str()?)?;
        Some(DecodedSparkEvent::WalletUpdated {
            old_wallet,
            new_wallet,
            block_num,
            tx_hash,
        })
    } else {
        None
    }
}

fn decode_spark_wallet_inflow(
    log: &Value,
    watched_tokens: &[SparkWatchedToken],
) -> Option<DecodedSparkInflow> {
    let token_addr = log["address"].as_str()?.to_ascii_lowercase();
    let tok = watched_tokens
        .iter()
        .find(|t| t.address.eq_ignore_ascii_case(&token_addr))?;
    let topics = log["topics"].as_array()?;
    if topics.len() < 3 {
        return None;
    }
    if !topics[0].as_str()?.eq_ignore_ascii_case(TOPIC_ERC20_TRANSFER) {
        return None;
    }
    let from = parse_address_from_word(topics[1].as_str()?)?;
    let data = log["data"].as_str().unwrap_or("0x0");
    let clean = data
        .trim()
        .strip_prefix("0x")
        .unwrap_or(data.trim())
        .trim_start_matches('0');
    let raw_amount = if clean.is_empty() {
        0u128
    } else if clean.len() > 32 {
        u128::MAX
    } else {
        u128::from_str_radix(clean, 16).unwrap_or(0)
    };
    let scale = 10u128.saturating_pow(tok.decimals).max(1);
    let whole_amount = raw_amount / scale;
    if whole_amount < tok.min_whole_amount {
        return None;
    }
    let block_num = log["blockNumber"]
        .as_str()
        .and_then(|h| u64::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).ok())
        .unwrap_or(0);
    let tx_hash = log["transactionHash"].as_str().unwrap_or("").to_string();

    Some(DecodedSparkInflow {
        token_symbol: tok.symbol,
        token_addr,
        from,
        whole_amount,
        block_num,
        tx_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_product_whitelisted_log() {
        let log = json!({
            "address": "0x6f878Af459a2ebfee13bc2b047cc240d5e08540d",
            "topics": [
                TOPIC_PRODUCT_WHITELISTED,
                "0x000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
                "0x000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "0x000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
            ],
            "data": "0x11111111111111111111111111111111111111111111111111111111111111110000000000000000000000000000000000000000000000000000000000000001",
            "blockNumber": "0x10",
            "transactionHash": "0xabc123"
        });

        let ev = decode_product_whitelisted_log(&log).expect("should decode");
        assert_eq!(ev.whitelist_addr, "0x6f878af459a2ebfee13bc2b047cc240d5e08540d");
        assert_eq!(ev.underlying, "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2");
        assert_eq!(ev.strike, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
        assert_eq!(ev.collateral, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48");
        assert!(ev.is_put);
        assert_eq!(ev.block_num, 16);
        assert_eq!(ev.tx_hash, "0xabc123");
    }

    #[test]
    fn flags_non_1e8_strike_price() {
        assert!(!is_non_stable_strike_price(Some(100_000_000)));
        assert!(!is_non_stable_strike_price(Some(0)));
        assert!(is_non_stable_strike_price(Some(250_000_000_000))); // e.g. WETH $2500
        assert!(is_non_stable_strike_price(Some(99_000_000)));
        assert!(!is_non_stable_strike_price(None));
    }

    #[test]
    fn formats_pump_commit_with_idl_badge() {
        let detail = GhCommitDetail {
            sha: "abcdef1234567890".to_string(),
            html_url: "https://github.com/pump-fun/pump-public-docs/commit/abcdef1".to_string(),
            commit: GhCommitInner {
                message: "Update pump_amm.json IDL for v4\n\nExtra body".to_string(),
                author: Some(GhCommitAuthor {
                    name: Some("dev".to_string()),
                    date: Some("2026-12-05T00:00:00Z".to_string()),
                }),
            },
            files: vec![GhCommitFile {
                filename: "idl/pump_amm.json".to_string(),
                status: "modified".to_string(),
                additions: 42,
                deletions: 5,
                patch: Some("@@ -1,2 +1,3 @@\n+\"name\": \"buy_v4\"".to_string()),
            }],
        };
        let (title, body) = format_pump_commit_alert(&detail);
        assert!(title.contains("[IDL/JSON CHANGED]"));
        assert!(title.contains("abcdef1"));
        assert!(body.contains("idl/pump_amm.json (+42/-5)"));
        assert!(body.contains("buy_v4"));
    }

    #[test]
    fn decodes_oracle_pricer_and_stable_price_events() {
        let pricer_log = json!({
            "address": "0x1111111111111111111111111111111111111111",
            "topics": [
                TOPIC_PRICER_UPDATED,
                "0x000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "0x0000000000000000000000002222222222222222222222222222222222222222"
            ],
            "data": "0x",
            "blockNumber": "0x20",
            "transactionHash": "0xdef"
        });
        assert_eq!(
            decode_oracle_event(&pricer_log),
            Some(DecodedOracleEvent::PricerUpdated {
                oracle_addr: "0x1111111111111111111111111111111111111111".to_string(),
                asset: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".to_string(),
                pricer: "0x2222222222222222222222222222222222222222".to_string(),
                block_num: 32,
                tx_hash: "0xdef".to_string(),
            })
        );

        // 0x05f5e100 = 100_000_000 (1e8); 0x0bebc200 = 200_000_000 (2e8)
        let stable_log = json!({
            "address": "0x1111111111111111111111111111111111111111",
            "topics": [
                TOPIC_STABLE_PRICE_UPDATED,
                "0x000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
            ],
            "data": "0x000000000000000000000000000000000000000000000000000000000bebc200",
            "blockNumber": "0x21",
            "transactionHash": "0xghi"
        });
        assert_eq!(
            decode_oracle_event(&stable_log),
            Some(DecodedOracleEvent::StablePriceUpdated {
                oracle_addr: "0x1111111111111111111111111111111111111111".to_string(),
                asset: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48".to_string(),
                price: 200_000_000,
                block_num: 33,
                tx_hash: "0xghi".to_string(),
            })
        );
    }

    #[test]
    fn decodes_spark_merkle_root_and_filters_wallet_inflow() {
        let root_log = json!({
            "address": SPARK_REWARDS_OP,
            "topics": [TOPIC_SPARK_MERKLE_ROOT_UPDATED],
            "data": "0x11111111111111111111111111111111111111111111111111111111111111112222222222222222222222222222222222222222222222222222222222222222",
            "blockNumber": "0x100",
            "transactionHash": "0xsparktx"
        });
        assert_eq!(
            decode_spark_event(&root_log),
            Some(DecodedSparkEvent::MerkleRootUpdated {
                old_root: "0x1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                new_root: "0x2222222222222222222222222222222222222222222222222222222222222222".to_string(),
                block_num: 256,
                tx_hash: "0xsparktx".to_string(),
            })
        );

        // 500 OP (below 1,000 OP threshold) -> filtered out
        let dust_op = json!({
            "address": "0x4200000000000000000000000000000000000042",
            "topics": [
                TOPIC_ERC20_TRANSFER,
                "0x0000000000000000000000001111111111111111111111111111111111111111",
                SPARK_REWARDS_WALLET_TOPIC
            ],
            "data": "0x00000000000000000000000000000000000000000000001b1ae4d6e2ef500000",
            "blockNumber": "0x101",
            "transactionHash": "0xdust"
        });
        assert_eq!(decode_spark_wallet_inflow(&dust_op, SPARK_OP_TOKENS), None);

        // 50,000 OP (0xa968163f0a57b4000000) -> accepted
        let big_op = json!({
            "address": "0x4200000000000000000000000000000000000042",
            "topics": [
                TOPIC_ERC20_TRANSFER,
                "0x0000000000000000000000001111111111111111111111111111111111111111",
                SPARK_REWARDS_WALLET_TOPIC
            ],
            "data": "0x000000000000000000000000000000000000000000000a968163f0a57b400000",
            "blockNumber": "0x102",
            "transactionHash": "0xbigop"
        });
        let decoded = decode_spark_wallet_inflow(&big_op, SPARK_OP_TOKENS).expect("big OP inflow");
        assert_eq!(decoded.token_symbol, "OP");
        assert_eq!(decoded.whole_amount, 50_000);
        assert_eq!(decoded.block_num, 258);
    }

    #[test]
    fn filters_and_sorts_lending_radar_candidates() {
        let protos = vec![
            LlamaProtocol {
                name: "Huge Aave".to_string(),
                slug: "huge-aave".to_string(),
                category: Some("Lending".to_string()),
                tvl: Some(200_000_000.0), // above $50M cap
                change_7d: Some(5.0),
                chains: vec!["Base".to_string()],
                listed_at: Some(1_790_000_000),
                url: Some("https://aave.com".to_string()),
            },
            LlamaProtocol {
                name: "Fresh Base Lend".to_string(),
                slug: "fresh-base-lend".to_string(),
                category: Some("Lending".to_string()),
                tvl: Some(3_500_000.0),
                change_7d: Some(18.5),
                chains: vec!["Base".to_string()],
                listed_at: Some(1_785_000_000),
                url: Some("https://fresh.xyz".to_string()),
            },
            LlamaProtocol {
                name: "HyperCDP".to_string(),
                slug: "hypercdp".to_string(),
                category: Some("CDP".to_string()),
                tvl: Some(12_000_000.0),
                change_7d: Some(42.0),
                chains: vec!["Hyperliquid L1".to_string()],
                listed_at: Some(1_791_000_000),
                url: Some("https://hypercdp.xyz".to_string()),
            },
            LlamaProtocol {
                name: "Perp Noise".to_string(),
                slug: "perp-noise".to_string(),
                category: Some("Derivatives".to_string()),
                tvl: Some(15_000_000.0),
                change_7d: Some(10.0),
                chains: vec!["Base".to_string()],
                listed_at: Some(1_792_000_000),
                url: None,
            },
        ];

        let out = filter_lending_candidates(protos, 1_000_000.0, 50_000_000.0);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].slug, "hypercdp"); // newest listed_at first, Derivatives filtered out
        assert_eq!(out[1].slug, "fresh-base-lend");
    }
}

// ============================================================================
// 4. Liquidation Opportunity Radar (DefiLlama fresh Lending / CDP / Perps)
// ============================================================================

const LENDING_TARGET_CHAINS: &[&str] = &[
    "Base",
    "Arbitrum",
    "Optimism",
    "Hyperliquid L1",
    "HyperEVM",
    "Sonic",
    "Berachain",
    "Monad",
    "Solana",
    "Sui",
    "Unichain",
    "Ink",
];

const LENDING_TARGET_CATS: &[&str] = &["Lending", "CDP"];

#[derive(Debug, Deserialize)]
pub struct LlamaProtocol {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub tvl: Option<f64>,
    #[serde(default)]
    pub change_7d: Option<f64>,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default, rename = "listedAt")]
    pub listed_at: Option<i64>,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LendingCandidate {
    pub name: String,
    pub slug: String,
    pub category: String,
    pub tvl_usd: f64,
    pub change_7d: Option<f64>,
    pub matched_chains: Vec<String>,
    pub listed_at: i64,
    pub url: String,
}

pub fn filter_lending_candidates(
    protocols: Vec<LlamaProtocol>,
    min_tvl: f64,
    max_tvl: f64,
) -> Vec<LendingCandidate> {
    let mut out = Vec::new();
    for p in protocols {
        let Some(cat) = p.category else { continue };
        if !LENDING_TARGET_CATS.iter().any(|c| c.eq_ignore_ascii_case(&cat)) {
            continue;
        }
        let tvl = p.tvl.unwrap_or(0.0);
        if tvl < min_tvl || tvl > max_tvl {
            continue;
        }
        let matched: Vec<String> = p
            .chains
            .into_iter()
            .filter(|ch| LENDING_TARGET_CHAINS.iter().any(|tc| tc.eq_ignore_ascii_case(ch)))
            .collect();
        if matched.is_empty() || p.slug.is_empty() {
            continue;
        }
        out.push(LendingCandidate {
            name: p.name,
            slug: p.slug,
            category: cat,
            tvl_usd: tvl,
            change_7d: p.change_7d,
            matched_chains: matched,
            listed_at: p.listed_at.unwrap_or(0),
            url: p.url.unwrap_or_default(),
        });
    }
    // Sort newest listed protocols first, breaking ties by TVL descending.
    out.sort_by(|a, b| {
        b.listed_at
            .cmp(&a.listed_at)
            .then_with(|| b.tvl_usd.total_cmp(&a.tvl_usd))
    });
    out
}

fn format_lending_top_summary(cands: &[LendingCandidate]) -> String {
    if cands.is_empty() {
        return "No Lending/CDP/Perp candidates in $1M-$50M window yet.".to_string();
    }
    let mut out = format!(
        "Fresh Lending / CDP Targets ($1M-$50M TVL, {} total, newest 15):\n",
        cands.len()
    );
    for c in cands.iter().take(15) {
        let c7 = match c.change_7d {
            Some(v) => format!("{:+.1}%", v),
            None => "n/a".to_string(),
        };
        out.push_str(&format!(
            "- {} [{}] | ${:.2}M (7d {}) | {}\n  {}\n",
            c.name,
            c.category,
            c.tvl_usd / 1_000_000.0,
            c7,
            c.matched_chains.join(", "),
            if c.url.is_empty() {
                format!("https://defillama.com/protocol/{}", c.slug)
            } else {
                c.url.clone()
            }
        ));
    }
    out
}

pub fn spawn_lending_radar_watcher(storage: Storage, alert_tx: mpsc::Sender<RadarAlert>) {
    let poll_secs: u64 = std::env::var("HIRUKO_LENDING_POLL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6 * 3600);
    let min_tvl: f64 = std::env::var("HIRUKO_LENDING_MIN_TVL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000_000.0);
    let max_tvl: f64 = std::env::var("HIRUKO_LENDING_MAX_TVL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50_000_000.0);

    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoRadar/0.2")
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_default();

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs));
        loop {
            tick.tick().await;
            match poll_lending_radar_once(&http, min_tvl, max_tvl, &storage, &alert_tx).await {
                Ok((total, newly_added)) => {
                    let status = format!(
                        "{} targets in $1M-$50M window (+{} new) | checked {}",
                        total,
                        newly_added,
                        Utc::now().format("%H:%M UTC")
                    );
                    let _ = storage.set_kv(KV_LENDING_STATUS, &status).await;
                }
                Err(e) => {
                    warn!(error = %e, "DefiLlama lending radar poll failed");
                    let status = format!("error ({}) | checked {}", e, Utc::now().format("%H:%M UTC"));
                    let _ = storage.set_kv(KV_LENDING_STATUS, &status).await;
                }
            }
        }
    });
}

async fn poll_lending_radar_once(
    http: &Client,
    min_tvl: f64,
    max_tvl: f64,
    storage: &Storage,
    alert_tx: &mpsc::Sender<RadarAlert>,
) -> anyhow::Result<(usize, usize)> {
    let resp = http.get(DEFILLAMA_PROTOCOLS_URL).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("DefiLlama HTTP {}", resp.status());
    }
    let protocols: Vec<LlamaProtocol> = resp.json().await?;
    let cands = filter_lending_candidates(protocols, min_tvl, max_tvl);
    let total = cands.len();

    // Update `/lending` snapshot in SQLite.
    let top_summary = format_lending_top_summary(&cands);
    let _ = storage.set_kv(KV_LENDING_TOP, &top_summary).await;

    let saved_seen = storage.get_kv(KV_LENDING_SEEN).await?;
    let Some(seen_json) = saved_seen else {
        // First boot: seed baseline without flooding Telegram with 60+ historical protocols.
        let slugs: Vec<&str> = cands.iter().map(|c| c.slug.as_str()).collect();
        let _ = storage
            .set_kv(KV_LENDING_SEEN, &serde_json::to_string(&slugs)?)
            .await;
        info!(
            candidates = total,
            "Liquidation Opportunity Radar seeded DefiLlama baseline"
        );
        return Ok((total, 0));
    };

    let mut seen: std::collections::HashSet<String> =
        serde_json::from_str(&seen_json).unwrap_or_default();
    let mut newly_added = 0usize;

    for c in &cands {
        if seen.insert(c.slug.clone()) {
            newly_added += 1;
            if newly_added <= 5 {
                let c7 = match c.change_7d {
                    Some(v) => format!("{:+.1}%", v),
                    None => "n/a".to_string(),
                };
                let details = format!(
                    "Protocol: {} ({})\nChains: {}\nTVL: ${:.2}M (7d: {})\nURL: {}\nDefiLlama: https://defillama.com/protocol/{}\nAction: Check liquidation mechanism & bot competition before top MEV teams arrive!",
                    c.name,
                    c.category,
                    c.matched_chains.join(", "),
                    c.tvl_usd / 1_000_000.0,
                    c7,
                    c.url,
                    c.slug
                );
                let _ = alert_tx
                    .send(RadarAlert::CustomWatchAlert {
                        tag: "NEW LENDING / PERP TARGET".to_string(),
                        title: format!(
                            "{} ({}) entered $1M-$50M TVL window on {}",
                            c.name,
                            c.category,
                            c.matched_chains.join("/")
                        ),
                        details,
                    })
                    .await;
            }
        }
    }

    if newly_added > 0 {
        let all_slugs: Vec<&String> = seen.iter().collect();
        let _ = storage
            .set_kv(KV_LENDING_SEEN, &serde_json::to_string(&all_slugs)?)
            .await;
    }

    Ok((total, newly_added))
}
