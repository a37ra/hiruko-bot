//! Dedicated High-Priority Monitor & Bytecode Auto-Diff Engine for Robinhood Chain Mainnet
//! (`https://rpc.mainnet.chain.robinhood.com`, chainId 4663).
//!
//! Tracks:
//! 1. EIP-1967 proxy & Stock Beacon (`AccessControlsRegistry.implementation()`) upgrades
//!    with automatic PUSH4 + PUSH32 EVM bytecode diffing.
//! 2. `AccessControlsRegistry` role grants/revocations (including bytecode inspection of new MINTER/BURNER contracts).
//! 3. `TARGET_Proxy` non-price events, `ROUTER_Proxy`, `NEW_MINTER_Proxy`, `StockFactory` (`Deployed` ABI decode).
//! 4. Chain-wide `OraclePaused`, `OracleUnpaused`, and `UIMultiplierUpdated` events.
//! 5. `TARGET_Proxy` asset configs, caps, and `totalMinted` across all 10 key stock/ETF tokens.
//!
//! Emits `RadarAlert::RobinhoodPriorityAlert` (`‼️‼️‼️`) on any state change or event.

use anyhow::{anyhow, Result};
use hiruko_common::RadarAlert;
use hiruko_storage::Storage;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{info, warn};

const DEFAULT_ROBINHOOD_RPC: &str = "https://rpc.mainnet.chain.robinhood.com";
const STATE_KV_KEY: &str = "robinhood_monitor_state";
const SUMMARY_KV_KEY: &str = "robinhood_monitor_summary";

const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

const LOG_CHUNK_WITH_ADDR: u64 = 250_000;
const LOG_CHUNK_NO_ADDR: u64 = 25_000;

const PROXIES: &[(&str, &str)] = &[
    ("TARGET_Proxy", "0x13643b89b19245201b29d556edde5cf18f749c08"),
    ("ROUTER_Proxy", "0x160fde815b52b4c9daea79937f985f6226bdfeab"),
    ("NEW_MINTER_Proxy", "0x23e56dfe325da9de90f6e2b1e6f3f5cff76e34c8"),
    ("StockFactory", "0x4783c67b63de2b358ac5951a7d41f47a38f3c046"),
    ("L2_UpgradeExecutor", "0x2a153c6a1b66dbc930a8d7017230ab0253005c09"),
];

const ACCESS_REGISTRY: &str = "0xe10b6f6b275de231345c20d14ab812db62151b00";

const KEY_TOKENS: &[(&str, &str)] = &[
    ("SGOV", "0x92fd66527192e3e61d4ddd13322aa222de86f9b5"),
    ("NVDA", "0xd0601ce157db5bdc3162bbac2a2c8af5320d9eec"),
    ("MSFT", "0xe93237c50d904957cf27e7b1133b510c669c2e74"),
    ("SPY", "0x117cc2133c37b721f49de2a7a74833232b3b4c0c"),
    ("QQQ", "0xd5f3879160bc7c32ebb4dc785f8a4f505888de68"),
    ("GLD", "0xc9a981fee1f9dec688bb123ccdecc63d0debfc4e"),
    ("GOOGL", "0x2e0847e8910a9732eb3fb1bb4b70a580adad4fe3"),
    ("AAPL", "0xaf3d76f1834a1d425780943c99ea8a608f8a93f9"),
    ("TSLA", "0x322f0929c4625ed5bad873c95208d54e1c003b2d"),
    ("AMZN", "0x12f190a9f9d7d37a250758b26824b97ce941bf54"),
];

const TOPIC_ROLE_GRANTED: &str =
    "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d";
const TOPIC_ROLE_REVOKED: &str =
    "0xf6391f5c32d9c69d2a47ea670b442974b53935d1edc7fd64eb21e047a839171b";
const TOPIC_UPGRADED: &str =
    "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b";
const TOPIC_PAUSED_EMPTY: &str =
    "0x9e87fac88ff661f02d44f95383c817fece4bce600a3dab7a54406878b965e752";
const TOPIC_UNPAUSED_EMPTY: &str =
    "0xa45f47fdea8a1efdd9029a5691c7f759c32b7c698632b563573e155625d16933";
const TOPIC_PAUSED_ADDR: &str =
    "0x62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258";
const TOPIC_UNPAUSED_ADDR: &str =
    "0x5db9ee0a495bf2e6ff9c91a7834c1ba4fdd244a5e8aa4e537bd38aeae4b073aa";

const TOPIC_PRICE_UPDATED: &str =
    "0xf88be3e07dff19e195850c8c668d568f76ecfd90008ce39073f38bc8c732e416";
const TOPIC_PRICE_REJECTED: &str =
    "0xe3ecd87efd1b57ea2aab236e504308817f02352aff5f66653bf637e3bed9a056";

const TOPIC_FACTORY_DEPLOYED: &str =
    "0xd9b0c6a1c0de228715ad0fa09f3259686ee84f8cc675e03ef7e47a9cdafa76d6";
const TOPIC_ORACLE_PAUSED: &str =
    "0xe28b7053f432ae5400c6168140cbe15638399715519a0a39b16b505fb9fc9d9a";
const TOPIC_ORACLE_UNPAUSED: &str =
    "0xa274116fec684497d55e11cc9516edaa8d206c8b5f84c4603e32572c37f8e6dd";
const TOPIC_UI_MULTIPLIER_UPDATED: &str =
    "0x2205df4534432b2f60654a3fdb48737ffdaf3e9edb1a498bd985bc026b15b055";

const ROLE_MINTER: &str =
    "0x9f2df0fed2c77648de5860a4cc508cd0818c85b8b8a1ab4ceeef8d981c8956a6";
const ROLE_BURNER: &str =
    "0x3c11d16cbaffd01df69ce1c404f6340ee057498f5f00246190ea54220576a848";

fn role_name(hash: &str) -> Option<&'static str> {
    match hash {
        "0x0000000000000000000000000000000000000000000000000000000000000000" => {
            Some("DEFAULT_ADMIN_ROLE")
        }
        ROLE_MINTER => Some("MINTER_ROLE"),
        ROLE_BURNER => Some("BURNER_ROLE"),
        "0x65d7a28e3265b37a6474929f336521b332c1681b933f6cb9f3376673440d862a" => Some("PAUSER_ROLE"),
        "0x189ab7a9244df0848122154315af71fe140f3db0fe014031783b0946b8c9d2e3" => {
            Some("UPGRADER_ROLE")
        }
        "0xfa028a857d50dcd0f43280f9fed7c9ff13d1269521a775bbbf9f825025fb9194" => {
            Some("PRICE_FEEDER_ROLE")
        }
        "0x5e17fc5225d4a099df75359ce1f405503ca79498a8dc46a7d583235a0ee45c16" => {
            Some("LIQUIDATOR_ROLE")
        }
        "0x241ecf16d79d0f8dbfb92cbc07fe17840425976cf0667f022fe9877caa831b08" => {
            Some("MANAGER_ROLE")
        }
        "0x155fc2c2b00b801014447f9d3a1522625740f8e592e4c0b0bb7c5867c150aa11" => {
            Some("ORACLE_PAUSER_ROLE")
        }
        "0x68e417cd3a1c562f2a2d82dbe37c95515a3a5832c38416fc4b5a9d3b3a9638d7" => {
            Some("ACCOUNT_MANAGER_ROLE")
        }
        _ => None,
    }
}

fn target_event_name(t0: &str) -> Option<&'static str> {
    match t0 {
        TOPIC_PRICE_UPDATED => Some("PriceUpdated"),
        TOPIC_PRICE_REJECTED => Some("PriceRejected"),
        TOPIC_UPGRADED => Some("Upgraded"),
        TOPIC_ROLE_GRANTED => Some("RoleGranted"),
        TOPIC_ROLE_REVOKED => Some("RoleRevoked"),
        "0x125a5921f2720a26d58176b13e7ce2f1f897d55620da64b4468cfb84f4fc855f" => Some("RatiosSet"),
        "0x328841c81870d5aa2f50cd748919e4232b595a3d31cfecbf79c406f948db224a" => Some("TreasurySet"),
        "0x274baa33bffd371644cf6468986312f09a3efd7d5e7242d9f56919168ec3d683" => Some("Minted"),
        "0x91586696cc25cc7924965abd2fbc72e3547afbafe6f3a41e0a6c11daeb0fd86b" => {
            Some("CollateralWithdrawn")
        }
        "0xc7f505b2f371ae2175ee4913f4499e1f2633a7b5936321eed1cdaeb6115181d2" => Some("Initialized"),
        "0x53ad35bbb72ba7c5195c5c897e030c611d5e4013a75226a43808d70f5b5de796" => {
            Some("AssetSourceUpdated")
        }
        _ => None,
    }
}

fn new_minter_event_name(t0: &str) -> Option<&'static str> {
    match t0 {
        "0xcae1c3a344f1ceafa83fd28022c2f57a3f99b00ec7046784b2276e853118a0af" => Some("AssetAdded"),
        "0x1fac2d788f45089e4f2b9e3484b1163143fdeab5eb480ab9a44b459d2dc476a2" => {
            Some("AssetRemoved")
        }
        "0x4c1bb4eb662cb0e4cda43ab52314e0e4bb293e68d850d43b56b71f51a73c0a75" => {
            Some("AssetPausedEvent")
        }
        "0x58370ddceb6475aa53bd4af71ca5ec54d089ca76e9beefea3b095664a03f2543" => {
            Some("AssetUnpausedEvent")
        }
        "0x2103983c2aa1ba592f62c7f775583e21d65e8ad8bbe1e723d7697646a4dfb096" => {
            Some("IdConfigured")
        }
        "0xbf21d570485f1cfb43a5a717148851f8ebc081eac41b3b9e0e6e64414673e4f5" => Some("IdRemoved"),
        "0x74f88c893bcd2bc267d2d616a4c5f15fa98494d81f5f45bc40c941667606bb7e" => {
            Some("IdRenounced")
        }
        "0xea592b4b040919d39b48fa4242966dace95a74c6c21970fd3f9d257cc711c023" => Some("Minted"),
        "0xbdbaf70d5ad57b002382ab2439f43339eb5034dcb891ec13621a3009033f3e61" => Some("Redeemed"),
        TOPIC_UPGRADED => Some("Upgraded"),
        TOPIC_ROLE_GRANTED => Some("RoleGranted"),
        TOPIC_ROLE_REVOKED => Some("RoleRevoked"),
        TOPIC_PAUSED_ADDR => Some("Paused"),
        TOPIC_UNPAUSED_ADDR => Some("Unpaused"),
        _ => None,
    }
}

fn registry_event_name(t0: &str) -> Option<&'static str> {
    match t0 {
        TOPIC_ROLE_GRANTED => Some("RoleGranted"),
        TOPIC_ROLE_REVOKED => Some("RoleRevoked"),
        TOPIC_UPGRADED => Some("Upgraded"),
        TOPIC_PAUSED_EMPTY | TOPIC_PAUSED_ADDR => Some("Paused"),
        TOPIC_UNPAUSED_EMPTY | TOPIC_UNPAUSED_ADDR => Some("Unpaused"),
        _ => None,
    }
}

fn known_push4_sig(sel: &str) -> Option<&'static str> {
    match sel {
        "0x4e5b4c22" => Some("mint(address,uint256,uint256,uint256,uint256)"),
        "0xb175c91a" => Some("quoteMint(address,uint256,uint256,uint256)"),
        "0xc307a825" => Some("burn(address,uint256,uint256)"),
        "0x5773d642" => Some("withdrawExcess(address,uint256,uint256)"),
        "0xe173ea03" => Some("withdrawCollateral(address,uint256,uint256)"),
        "0x21dd3f3c" => Some("previewWithdraw(address,uint256,uint256)"),
        "0x5d19da8e" => Some("closePosition(address,uint256)"),
        "0xa69503e0" => Some("seize(address,uint256)"),
        "0x4f4e7735" => Some("isLiquidatable(address,uint256)"),
        "0x24f24735" => Some("delistAssets(address[])"),
        "0x2af9f68b" => Some("submitPrices(address[],uint192[],uint64[])"),
        "0x4d64e07a" => Some("getCachedPrice(address)"),
        "0x41976e09" => Some("getPrice(address)"),
        "0xdbbeb412" => Some("assets(address)"),
        "0x59ad95a6" => Some("assetCap(address)"),
        "0x5e0e8be1" => Some("totalMinted(address)"),
        "0x18125330" => Some("configureId(...)"),
        "0x17bfbe37" => Some("renounceIdOwnership(...)"),
        "0x16428b31" => Some("isAuthorized / isBound"),
        "0x72f22151" => Some("newMinter.mint(MintRequest)"),
        "0xdd06341d" => Some("newMinter.batchMint(MintRequest[])"),
        "0x1e9a6950" => Some("newMinter.redeem(address,uint256)"),
        "0x1d0abda7" => Some("newMinter.pauseAssets(address[])"),
        "0xfe130b8d" => Some("newMinter.unpauseAssets(address[])"),
        "0x8c2de1a5" => Some("newMinter.addAssets(address[])"),
        "0x53b9ed17" => Some("newMinter.removeAssets(address[])"),
        "0xfdc9ada2" => Some("newMinter.renounceId()"),
        _ => None,
    }
}

fn source_name(code: u64) -> String {
    match code {
        0 => "None".to_string(),
        1 => "Manual".to_string(),
        2 => "Chainlink".to_string(),
        3 => "Delisted".to_string(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AssetConfig {
    flags: u64,
    source: u64,
    mint_ratio_bps: u64,
    liquidation_ratio_bps: u64,
    category: u64,
    max_price_age: u64,
    lot_size: String,
    asset_cap: String,
    total_minted: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RobinhoodState {
    last_block: u64,
    last_checked_utc: String,
    implementations: BTreeMap<String, String>,
    code_snapshots: BTreeMap<String, String>,
    asset_configs: BTreeMap<String, AssetConfig>,
    symbol_cache: HashMap<String, String>,
}

pub fn spawn_robinhood_bounty_watcher(storage: Storage, alert_tx: mpsc::Sender<RadarAlert>) {
    let rpc_url = std::env::var("ROBINHOOD_RPC_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_ROBINHOOD_RPC.to_string());

    let poll_secs: u64 = std::env::var("ROBINHOOD_POLL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25);

    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoRobinhoodWatch/1.0")
        .timeout(Duration::from_secs(18))
        .build()
        .unwrap_or_default();

    tokio::spawn(async move {
        let mut state: RobinhoodState = match storage.get_kv(STATE_KV_KEY).await {
            Ok(Some(raw)) => serde_json::from_str(&raw).unwrap_or_default(),
            _ => RobinhoodState::default(),
        };
        for &(sym, addr) in KEY_TOKENS {
            state
                .symbol_cache
                .insert(addr.to_string(), sym.to_string());
        }

        info!(
            rpc = %rpc_url,
            poll_secs,
            resume_block = state.last_block,
            "Robinhood Chain dedicated bounty monitor active (‼️‼️‼️ alerts)"
        );

        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs.max(10)));
        loop {
            tick.tick().await;
            if let Err(e) = poll_once(&http, &rpc_url, &storage, &alert_tx, &mut state).await {
                warn!(error = %e, "Robinhood Chain monitor poll failed (will retry)");
            }
        }
    });
}

async fn poll_once(
    http: &Client,
    rpc_url: &str,
    storage: &Storage,
    alert_tx: &mpsc::Sender<RadarAlert>,
    state: &mut RobinhoodState,
) -> Result<()> {
    let blk_val = rpc_post_retry(http, rpc_url, &json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_blockNumber",
        "params": []
    }))
    .await?;
    let latest_blk = parse_hex_u64(blk_val["result"].as_str().unwrap_or("0x0"));
    if latest_blk == 0 {
        return Err(anyhow!("Robinhood RPC returned block 0"));
    }

    let is_bootstrap = state.last_block == 0;
    let mut alerts_to_send: Vec<(String, String)> = Vec::new();

    // 1. Check all 5 EIP-1967 proxies + Stock Beacon (`AccessControlsRegistry.implementation()`)
    check_implementations(http, rpc_url, state, is_bootstrap, &mut alerts_to_send).await?;

    // 2. Scan events in `(state.last_block + 1) ..= latest_blk` (skip historical replay on very first bootstrap)
    if !is_bootstrap && state.last_block < latest_blk {
        let from_blk = state.last_block + 1;
        scan_events(http, rpc_url, state, from_blk, latest_blk, &mut alerts_to_send).await?;
    }

    // 3. Check `TARGET_Proxy` asset configs, caps, and `totalMinted` for all 10 key tokens
    check_asset_configs(http, rpc_url, state, is_bootstrap, &mut alerts_to_send).await?;

    state.last_block = latest_blk;
    state.last_checked_utc = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

    if let Ok(json_str) = serde_json::to_string(state) {
        let _ = storage.set_kv(STATE_KV_KEY, &json_str).await;
    }
    let summary_text = build_status_summary(state);
    let _ = storage.set_kv(SUMMARY_KV_KEY, &summary_text).await;

    if is_bootstrap {
        info!(
            latest_block = latest_blk,
            implementations = state.implementations.len(),
            "Robinhood Chain baseline snapshot persisted to SQLite"
        );
    }

    for (title, details) in alerts_to_send {
        let _ = alert_tx
            .send(RadarAlert::RobinhoodPriorityAlert { title, details })
            .await;
    }

    Ok(())
}

async fn check_implementations(
    http: &Client,
    rpc_url: &str,
    state: &mut RobinhoodState,
    is_bootstrap: bool,
    alerts: &mut Vec<(String, String)>,
) -> Result<()> {
    let mut batch = Vec::with_capacity(PROXIES.len() + 1);
    for (idx, &(_, addr)) in PROXIES.iter().enumerate() {
        batch.push(json!({
            "jsonrpc": "2.0",
            "id": idx,
            "method": "eth_getStorageAt",
            "params": [addr, EIP1967_IMPL_SLOT, "latest"]
        }));
    }
    batch.push(json!({
        "jsonrpc": "2.0",
        "id": PROXIES.len(),
        "method": "eth_call",
        "params": [{ "to": ACCESS_REGISTRY, "data": "0x5c60da1b" }, "latest"]
    }));

    let resp = rpc_batch_retry(http, rpc_url, &batch).await?;
    let mut by_id: HashMap<usize, String> = HashMap::new();
    for item in resp {
        if let (Some(id), Some(r)) = (item["id"].as_u64(), item["result"].as_str()) {
            if let Some(a) = norm_word_addr(r) {
                by_id.insert(id as usize, a);
            }
        }
    }

    let mut targets: Vec<(&str, &str, Option<String>)> = Vec::new();
    for (idx, &(name, addr)) in PROXIES.iter().enumerate() {
        targets.push((name, addr, by_id.get(&idx).cloned()));
    }
    targets.push((
        "Stock_Beacon",
        ACCESS_REGISTRY,
        by_id.get(&PROXIES.len()).cloned(),
    ));

    for (name, proxy_addr, impl_opt) in targets {
        let Some(new_impl) = impl_opt else { continue };

        if !state.code_snapshots.contains_key(&new_impl) {
            if let Ok(code_hex) = fetch_code_hex(http, rpc_url, &new_impl).await {
                state.code_snapshots.insert(new_impl.clone(), code_hex);
            }
        }

        let old_opt = state.implementations.get(name).cloned();
        state
            .implementations
            .insert(name.to_string(), new_impl.clone());

        if !is_bootstrap {
            if let Some(old_impl) = old_opt {
                if old_impl != new_impl {
                    let old_code = state
                        .code_snapshots
                        .get(&old_impl)
                        .cloned()
                        .unwrap_or_default();
                    let new_code = state
                        .code_snapshots
                        .get(&new_impl)
                        .cloned()
                        .unwrap_or_default();
                    let diff_txt = format_bytecode_diff(&old_impl, &old_code, &new_impl, &new_code);
                    alerts.push((
                        format!("{} ({}) UPGRADED!", name, proxy_addr),
                        format!("Old impl: {}\nNew impl: {}\n\n{}", old_impl, new_impl, diff_txt),
                    ));
                }
            }
        }
    }

    Ok(())
}

async fn scan_events(
    http: &Client,
    rpc_url: &str,
    state: &mut RobinhoodState,
    from_blk: u64,
    latest_blk: u64,
    alerts: &mut Vec<(String, String)>,
) -> Result<()> {
    // A. AccessControlsRegistry
    let reg_logs =
        get_logs_chunked(http, rpc_url, from_blk, latest_blk, Some(ACCESS_REGISTRY), None).await?;
    for lg in reg_logs {
        let bn = parse_hex_u64(lg["blockNumber"].as_str().unwrap_or("0x0"));
        let tx = lg["transactionHash"].as_str().unwrap_or("");
        let topics = extract_topics(&lg);
        let t0 = topics.first().map(String::as_str).unwrap_or("");
        let ev_name = registry_event_name(t0)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Unknown({})", &t0[..t0.len().min(14)]));

        if (ev_name == "RoleGranted" || ev_name == "RoleRevoked") && topics.len() >= 4 {
            let rhash = &topics[1];
            let rname = role_name(rhash).unwrap_or(&rhash[..rhash.len().min(18)]);
            let acct = norm_word_addr(&topics[2]).unwrap_or_default();
            let sender = norm_word_addr(&topics[3]).unwrap_or_default();
            let mut detail = format!(
                "Block: {}\nEvent: {}\nRole: {}\nAccount: {}\nSender: {}\nTx: {}",
                bn, ev_name, rname, acct, sender, tx
            );
            if ev_name == "RoleGranted" && (rhash == ROLE_MINTER || rhash == ROLE_BURNER) {
                if let Ok(cd) = fetch_code_hex(http, rpc_url, &acct).await {
                    let bsize = byte_len(&cd);
                    if bsize > 0 {
                        let (p4, _) = extract_push4_push32(&cd);
                        state.code_snapshots.insert(acct.clone(), cd);
                        detail.push_str(&format!(
                            "\nNew Role Contract: size={}B, PUSH4_count={}",
                            bsize,
                            p4.len()
                        ));
                    } else {
                        detail.push_str("\nHolder is an EOA (0B code)");
                    }
                }
            }
            alerts.push((
                format!("AccessControlsRegistry: {} ({})", ev_name, rname),
                detail,
            ));
        } else if ev_name == "Upgraded" && topics.len() >= 2 {
            let new_imp = norm_word_addr(&topics[1]).unwrap_or_default();
            alerts.push((
                "AccessControlsRegistry: Stock Beacon Upgraded".to_string(),
                format!("Block: {}\nNew impl: {}\nTx: {}", bn, new_imp, tx),
            ));
        } else {
            let data = lg["data"].as_str().unwrap_or("0x");
            alerts.push((
                format!("AccessControlsRegistry: {}", ev_name),
                format!(
                    "Block: {}\nTopics: {:?}\nData: {}\nTx: {}",
                    bn,
                    &topics[1.min(topics.len())..],
                    truncate_str(data, 90),
                    tx
                ),
            ));
        }
    }

    // B. TARGET_Proxy (strictly non-price logs)
    let target_addr = PROXIES[0].1;
    let target_logs =
        get_logs_chunked(http, rpc_url, from_blk, latest_blk, Some(target_addr), None).await?;
    for lg in target_logs {
        let topics = extract_topics(&lg);
        let t0 = topics.first().map(String::as_str).unwrap_or("");
        if t0 == TOPIC_PRICE_UPDATED || t0 == TOPIC_PRICE_REJECTED {
            continue;
        }
        let bn = parse_hex_u64(lg["blockNumber"].as_str().unwrap_or("0x0"));
        let tx = lg["transactionHash"].as_str().unwrap_or("");
        let ev_name = target_event_name(t0)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Unknown({})", &t0[..t0.len().min(14)]));
        let data = lg["data"].as_str().unwrap_or("0x");
        alerts.push((
            format!("TARGET_Proxy Event: {}", ev_name),
            format!(
                "Block: {}\nContract: {}\nTopics: {:?}\nData: {}\nTx: {}",
                bn,
                target_addr,
                &topics[1.min(topics.len())..],
                truncate_str(data, 160),
                tx
            ),
        ));
    }

    // C. ROUTER_Proxy
    let router_addr = PROXIES[1].1;
    let router_logs =
        get_logs_chunked(http, rpc_url, from_blk, latest_blk, Some(router_addr), None).await?;
    for lg in router_logs {
        let bn = parse_hex_u64(lg["blockNumber"].as_str().unwrap_or("0x0"));
        let tx = lg["transactionHash"].as_str().unwrap_or("");
        let topics = extract_topics(&lg);
        let data = lg["data"].as_str().unwrap_or("0x");
        alerts.push((
            "ROUTER_Proxy Event".to_string(),
            format!(
                "Block: {}\nTopics: {:?}\nData: {}\nTx: {}",
                bn,
                topics,
                truncate_str(data, 120),
                tx
            ),
        ));
    }

    // D. NEW_MINTER_Proxy
    let nm_addr = PROXIES[2].1;
    let nm_logs =
        get_logs_chunked(http, rpc_url, from_blk, latest_blk, Some(nm_addr), None).await?;
    for lg in nm_logs {
        let bn = parse_hex_u64(lg["blockNumber"].as_str().unwrap_or("0x0"));
        let tx = lg["transactionHash"].as_str().unwrap_or("");
        let formatted = format_new_minter_log(http, rpc_url, state, &lg).await;
        alerts.push((
            "NEW_MINTER_Proxy Event".to_string(),
            format!("Block: {}\n{}\nTx: {}", bn, formatted, tx),
        ));
    }

    // E. StockFactory
    let sf_addr = PROXIES[3].1;
    let sf_logs =
        get_logs_chunked(http, rpc_url, from_blk, latest_blk, Some(sf_addr), None).await?;
    for lg in sf_logs {
        let bn = parse_hex_u64(lg["blockNumber"].as_str().unwrap_or("0x0"));
        let tx = lg["transactionHash"].as_str().unwrap_or("");
        let topics = extract_topics(&lg);
        let t0 = topics.first().map(String::as_str).unwrap_or("");
        let body = if t0 == TOPIC_FACTORY_DEPLOYED {
            decode_stock_factory_deployed(&topics, lg["data"].as_str().unwrap_or("0x"))
        } else {
            format!("t0={}\ntopics={:?}", t0, &topics[1.min(topics.len())..])
        };
        alerts.push((
            "StockFactory Event".to_string(),
            format!("Block: {}\n{}\nTx: {}", bn, body, tx),
        ));
    }

    // F. L2_UpgradeExecutor
    let ue_addr = PROXIES[4].1;
    let ue_logs =
        get_logs_chunked(http, rpc_url, from_blk, latest_blk, Some(ue_addr), None).await?;
    for lg in ue_logs {
        let bn = parse_hex_u64(lg["blockNumber"].as_str().unwrap_or("0x0"));
        let tx = lg["transactionHash"].as_str().unwrap_or("");
        let topics = extract_topics(&lg);
        let data = lg["data"].as_str().unwrap_or("0x");
        alerts.push((
            "L2_UpgradeExecutor Event!".to_string(),
            format!(
                "Block: {}\nTopics: {:?}\nData: {}\nTx: {}",
                bn,
                topics,
                truncate_str(data, 140),
                tx
            ),
        ));
    }

    // G. Chain-wide Stock OraclePaused / OracleUnpaused / UIMultiplierUpdated
    for &(label, topic) in &[
        ("OraclePaused", TOPIC_ORACLE_PAUSED),
        ("OracleUnpaused", TOPIC_ORACLE_UNPAUSED),
        ("UIMultiplierUpdated", TOPIC_UI_MULTIPLIER_UPDATED),
    ] {
        let ev_logs =
            get_logs_chunked(http, rpc_url, from_blk, latest_blk, None, Some(topic)).await?;
        for lg in ev_logs {
            let bn = parse_hex_u64(lg["blockNumber"].as_str().unwrap_or("0x0"));
            let addr = lg["address"].as_str().unwrap_or("").to_ascii_lowercase();
            let tx = lg["transactionHash"].as_str().unwrap_or("");
            let sym = resolve_symbol(http, rpc_url, state, &addr).await;
            let mut extra = String::new();
            let data = lg["data"].as_str().unwrap_or("0x");
            if label == "UIMultiplierUpdated" && data.len() >= 194 {
                let d = &data[2..];
                let old_m = parse_hex_u128(&d[0..64]) as f64 / 1e18;
                let new_m = parse_hex_u128(&d[64..128]) as f64 / 1e18;
                let eff_at = parse_hex_u64(&d[128..192]);
                extra = format!(
                    "\nold={:.8}\nnew={:.8}\neffectiveAt={}",
                    old_m, new_m, eff_at
                );
            }
            alerts.push((
                format!("Chain-Wide Stock Event: {} ({})", label, sym),
                format!("Block: {}\nToken: {} [{}]{}\nTx: {}", bn, sym, addr, extra, tx),
            ));
        }
    }

    Ok(())
}

async fn check_asset_configs(
    http: &Client,
    rpc_url: &str,
    state: &mut RobinhoodState,
    is_bootstrap: bool,
    alerts: &mut Vec<(String, String)>,
) -> Result<()> {
    let target = PROXIES[0].1;
    let mut batch = Vec::with_capacity(KEY_TOKENS.len() * 3);
    for (i, &(_, addr)) in KEY_TOKENS.iter().enumerate() {
        let arg = format!("000000000000000000000000{}", &addr[2..]);
        batch.push(json!({
            "jsonrpc": "2.0",
            "id": i * 3,
            "method": "eth_call",
            "params": [{ "to": target, "data": format!("0xdbbeb412{arg}") }, "latest"]
        }));
        batch.push(json!({
            "jsonrpc": "2.0",
            "id": i * 3 + 1,
            "method": "eth_call",
            "params": [{ "to": target, "data": format!("0x59ad95a6{arg}") }, "latest"]
        }));
        batch.push(json!({
            "jsonrpc": "2.0",
            "id": i * 3 + 2,
            "method": "eth_call",
            "params": [{ "to": target, "data": format!("0x5e0e8be1{arg}") }, "latest"]
        }));
    }

    let items = rpc_batch_retry(http, rpc_url, &batch).await?;
    let mut by_id: HashMap<usize, String> = HashMap::with_capacity(items.len());
    for item in items {
        if let (Some(id), Some(res)) = (item["id"].as_u64(), item["result"].as_str()) {
            by_id.insert(id as usize, res.to_string());
        }
    }

    for (i, &(sym, _)) in KEY_TOKENS.iter().enumerate() {
        let Some(sc_hex) = by_id.get(&(i * 3)) else { continue };
        let Some(cap_hex) = by_id.get(&(i * 3 + 1)) else { continue };
        let Some(tm_hex) = by_id.get(&(i * 3 + 2)) else { continue };

        let raw = sc_hex.strip_prefix("0x").unwrap_or(sc_hex);
        let mut words_u64 = [0u64; 6];
        for (w_idx, slot) in words_u64.iter_mut().enumerate() {
            let start = w_idx * 64;
            if raw.len() >= start + 64 {
                *slot = parse_hex_u64(&raw[start..start + 64]);
            }
        }
        let lot_size = if raw.len() >= 7 * 64 {
            parse_hex_u128(&raw[6 * 64..7 * 64]).to_string()
        } else {
            "0".to_string()
        };

        let cfg = AssetConfig {
            flags: words_u64[0],
            source: words_u64[1],
            mint_ratio_bps: words_u64[2],
            liquidation_ratio_bps: words_u64[3],
            category: words_u64[4],
            max_price_age: words_u64[5],
            lot_size,
            asset_cap: parse_hex_u128(cap_hex).to_string(),
            total_minted: parse_hex_u128(tm_hex).to_string(),
        };

        let old_opt = state.asset_configs.get(sym).cloned();
        state.asset_configs.insert(sym.to_string(), cfg.clone());

        if !is_bootstrap {
            if let Some(old) = old_opt {
                if old != cfg {
                    let diffs = diff_asset_config(&old, &cfg);
                    alerts.push((
                        format!("TARGET_Proxy Asset Config Changed: {}", sym),
                        diffs.join("\n"),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn diff_asset_config(old: &AssetConfig, new: &AssetConfig) -> Vec<String> {
    let mut out = Vec::new();
    if old.flags != new.flags {
        out.push(format!("flags: {} -> {}", old.flags, new.flags));
    }
    if old.source != new.source {
        out.push(format!(
            "source: {} ({}) -> {} ({})",
            old.source,
            source_name(old.source),
            new.source,
            source_name(new.source)
        ));
    }
    if old.mint_ratio_bps != new.mint_ratio_bps {
        out.push(format!(
            "mintRatioBps: {} -> {}",
            old.mint_ratio_bps, new.mint_ratio_bps
        ));
    }
    if old.liquidation_ratio_bps != new.liquidation_ratio_bps {
        out.push(format!(
            "liquidationRatioBps: {} -> {}",
            old.liquidation_ratio_bps, new.liquidation_ratio_bps
        ));
    }
    if old.category != new.category {
        out.push(format!("category: {} -> {}", old.category, new.category));
    }
    if old.max_price_age != new.max_price_age {
        out.push(format!(
            "maxPriceAge: {} -> {}",
            old.max_price_age, new.max_price_age
        ));
    }
    if old.lot_size != new.lot_size {
        out.push(format!("lotSize: {} -> {}", old.lot_size, new.lot_size));
    }
    if old.asset_cap != new.asset_cap {
        let o_f = old.asset_cap.parse::<f64>().unwrap_or(0.0) / 1e18;
        let n_f = new.asset_cap.parse::<f64>().unwrap_or(0.0) / 1e18;
        out.push(format!("assetCap: {:.4} -> {:.4}", o_f, n_f));
    }
    if old.total_minted != new.total_minted {
        let o_f = old.total_minted.parse::<f64>().unwrap_or(0.0) / 1e18;
        let n_f = new.total_minted.parse::<f64>().unwrap_or(0.0) / 1e18;
        out.push(format!("totalMinted: {:.6} -> {:.6}", o_f, n_f));
    }
    out
}

async fn format_new_minter_log(
    http: &Client,
    rpc_url: &str,
    state: &mut RobinhoodState,
    lg: &Value,
) -> String {
    let topics = extract_topics(lg);
    let t0 = topics.first().map(String::as_str).unwrap_or("");
    let name = new_minter_event_name(t0)
        .map(str::to_string)
        .unwrap_or_else(|| format!("Unknown({})", &t0[..t0.len().min(14)]));
    let data = lg["data"].as_str().unwrap_or("0x");

    if (name == "Minted" || name == "Redeemed") && topics.len() >= 4 {
        let eid_src = &topics[1];
        let eid = format!("0x{}", &eid_src[eid_src.len().saturating_sub(32)..]);
        let (tok, who, role_lbl) = if name == "Minted" {
            (
                norm_word_addr(&topics[2]).unwrap_or_default(),
                norm_word_addr(&topics[3]).unwrap_or_default(),
                "to",
            )
        } else {
            (
                norm_word_addr(&topics[3]).unwrap_or_default(),
                norm_word_addr(&topics[2]).unwrap_or_default(),
                "from",
            )
        };
        let amt = parse_hex_u128(data) as f64 / 1e18;
        let sym = resolve_symbol(http, rpc_url, state, &tok).await;
        return format!(
            "{}(id={}, {}={}, token={} [{}], amount={:.6})",
            name, eid, role_lbl, who, sym, tok, amt
        );
    }
    if matches!(
        name.as_str(),
        "AssetAdded" | "AssetRemoved" | "AssetPausedEvent" | "AssetUnpausedEvent"
    ) && topics.len() >= 2
    {
        let tok = norm_word_addr(&topics[1]).unwrap_or_default();
        let sym = resolve_symbol(http, rpc_url, state, &tok).await;
        return format!("{}(token={} [{}])", name, sym, tok);
    }
    if matches!(name.as_str(), "IdConfigured" | "IdRemoved" | "IdRenounced") && topics.len() >= 4 {
        let eid_src = &topics[1];
        let eid = format!("0x{}", &eid_src[eid_src.len().saturating_sub(32)..]);
        let mrec = norm_word_addr(&topics[2]).unwrap_or_default();
        let red = norm_word_addr(&topics[3]).unwrap_or_default();
        let extra = if name == "IdRenounced" && data.len() >= 66 {
            format!(", caller={}", norm_word_addr(data).unwrap_or_default())
        } else {
            String::new()
        };
        return format!(
            "{}(id={}, mintRecipient={}, redeemer={}{})",
            name, eid, mrec, red, extra
        );
    }
    if name == "Upgraded" && topics.len() >= 2 {
        return format!(
            "Upgraded(impl={})",
            norm_word_addr(&topics[1]).unwrap_or_default()
        );
    }
    if (name == "RoleGranted" || name == "RoleRevoked") && topics.len() >= 4 {
        let rhash = &topics[1];
        let rname = role_name(rhash).unwrap_or(&rhash[..rhash.len().min(18)]);
        return format!(
            "{}(role={}, account={}, sender={})",
            name,
            rname,
            norm_word_addr(&topics[2]).unwrap_or_default(),
            norm_word_addr(&topics[3]).unwrap_or_default()
        );
    }
    format!(
        "{}(topics={:?}, data={})",
        name,
        &topics[1.min(topics.len())..],
        truncate_str(data, 90)
    )
}

fn decode_stock_factory_deployed(topics: &[String], data_hex: &str) -> String {
    let uid = topics.get(1).map(String::as_str).unwrap_or("?");
    let clean = data_hex.trim().strip_prefix("0x").unwrap_or(data_hex.trim());
    if clean.len() >= 192 {
        let stock = norm_word_addr(&clean[0..64]).unwrap_or_default();
        let name = decode_abi_string(clean, 1).unwrap_or_default();
        let sym = decode_abi_string(clean, 2).unwrap_or_default();
        if !stock.is_empty() {
            return format!(
                "Deployed(uid={}..., stock={}, name={:?}, symbol={:?})",
                &uid[..uid.len().min(18)],
                stock,
                name,
                sym
            );
        }
    }
    format!("Deployed(uid={}, data={})", uid, truncate_str(data_hex, 80))
}

fn decode_abi_string(clean_hex: &str, head_word_index: usize) -> Option<String> {
    let head_pos = head_word_index * 64;
    if clean_hex.len() < head_pos + 64 {
        return None;
    }
    let byte_off = parse_hex_u64(&clean_hex[head_pos..head_pos + 64]) as usize;
    let hex_off = byte_off.checked_mul(2)?;
    if clean_hex.len() < hex_off + 64 {
        return None;
    }
    let str_len = parse_hex_u64(&clean_hex[hex_off..hex_off + 64]) as usize;
    let data_start = hex_off + 64;
    let data_end = data_start.checked_add(str_len.checked_mul(2)?)?;
    if clean_hex.len() < data_end {
        return None;
    }
    let bytes = hex::decode(&clean_hex[data_start..data_end]).ok()?;
    Some(String::from_utf8_lossy(&bytes).to_string())
}

async fn resolve_symbol(
    http: &Client,
    rpc_url: &str,
    state: &mut RobinhoodState,
    addr: &str,
) -> String {
    let low = addr.to_ascii_lowercase();
    if let Some(s) = state.symbol_cache.get(&low) {
        return s.clone();
    }
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{ "to": low, "data": "0x95d89b41" }, "latest"]
    });
    if let Ok(v) = rpc_post_retry(http, rpc_url, &req).await {
        if let Some(hex_res) = v["result"].as_str() {
            let clean = hex_res.trim().strip_prefix("0x").unwrap_or(hex_res.trim());
            if let Some(sym) = decode_abi_string(clean, 0).filter(|s| !s.is_empty()) {
                state.symbol_cache.insert(low, sym.clone());
                return sym;
            }
        }
    }
    format!("{}...", &low[..low.len().min(10)])
}

/// Iterative adaptive `eth_getLogs` fetcher with automatic range bisection on RPC limit errors.
async fn get_logs_chunked(
    http: &Client,
    rpc_url: &str,
    from_blk: u64,
    to_blk: u64,
    address: Option<&str>,
    topic0: Option<&str>,
) -> Result<Vec<Value>> {
    if from_blk > to_blk {
        return Ok(vec![]);
    }
    let chunk_size = if address.is_some() {
        LOG_CHUNK_WITH_ADDR
    } else {
        LOG_CHUNK_NO_ADDR
    };
    let mut stack: Vec<(u64, u64)> = Vec::new();
    let mut start = from_blk;
    while start <= to_blk {
        let end = (start + chunk_size - 1).min(to_blk);
        stack.push((start, end));
        start = end + 1;
    }
    stack.reverse();

    let mut out = Vec::new();
    while let Some((s, e)) = stack.pop() {
        let mut filter = json!({
            "fromBlock": format!("0x{:x}", s),
            "toBlock": format!("0x{:x}", e),
        });
        if let Some(a) = address {
            filter["address"] = json!(a);
        }
        if let Some(t) = topic0 {
            filter["topics"] = json!([t]);
        }
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getLogs",
            "params": [filter]
        });
        let v = rpc_post_retry(http, rpc_url, &req).await?;
        if let Some(err_obj) = v.get("error").filter(|x| !x.is_null()) {
            let msg = err_obj.to_string().to_ascii_lowercase();
            if s < e
                && (msg.contains("exceeds limit")
                    || msg.contains("query spans")
                    || msg.contains("too many")
                    || msg.contains("range"))
            {
                let mid = (s + e) / 2;
                stack.push((mid + 1, e));
                stack.push((s, mid));
                continue;
            }
            return Err(anyhow!("Robinhood eth_getLogs error: {}", err_obj));
        }
        if let Some(arr) = v["result"].as_array() {
            out.extend(arr.iter().cloned());
        }
    }
    Ok(out)
}

async fn fetch_code_hex(http: &Client, rpc_url: &str, addr: &str) -> Result<String> {
    let v = rpc_post_retry(
        http,
        rpc_url,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_getCode",
            "params": [addr, "latest"]
        }),
    )
    .await?;
    Ok(v["result"].as_str().unwrap_or("0x").to_string())
}

async fn rpc_post_retry(http: &Client, rpc_url: &str, body: &Value) -> Result<Value> {
    let mut last_err = String::new();
    for attempt in 0..4u64 {
        match http.post(rpc_url).json(body).send().await {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(v) => return Ok(v),
                Err(e) => last_err = e.to_string(),
            },
            Err(e) => last_err = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(600 * (attempt + 1))).await;
    }
    Err(anyhow!("Robinhood RPC failed: {last_err}"))
}

async fn rpc_batch_retry(http: &Client, rpc_url: &str, batch: &[Value]) -> Result<Vec<Value>> {
    let mut last_err = String::new();
    for attempt in 0..4u64 {
        match http.post(rpc_url).json(batch).send().await {
            Ok(resp) => match resp.json::<Vec<Value>>().await {
                Ok(v) => return Ok(v),
                Err(e) => last_err = e.to_string(),
            },
            Err(e) => last_err = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(600 * (attempt + 1))).await;
    }
    Err(anyhow!("Robinhood RPC batch failed: {last_err}"))
}

/// Walks EVM bytecode instruction-by-instruction (`PUSH1..PUSH32`), extracting all `PUSH4` and `PUSH32` immediates.
pub fn extract_push4_push32(code_hex: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let clean = code_hex.trim().strip_prefix("0x").unwrap_or(code_hex.trim());
    let bytes = hex::decode(clean).unwrap_or_default();
    let mut push4 = BTreeSet::new();
    let mut push32 = BTreeSet::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        let op = bytes[pc];
        if op == 0x63 && pc + 4 < bytes.len() {
            push4.insert(format!("0x{}", hex::encode(&bytes[pc + 1..=pc + 4])));
            pc += 5;
        } else if op == 0x7f && pc + 32 < bytes.len() {
            push32.insert(format!("0x{}", hex::encode(&bytes[pc + 1..=pc + 32])));
            pc += 33;
        } else if (0x60..=0x7f).contains(&op) {
            pc += 1 + (op - 0x5f) as usize;
        } else {
            pc += 1;
        }
    }
    (push4, push32)
}

pub fn format_bytecode_diff(
    old_addr: &str,
    old_hex: &str,
    new_addr: &str,
    new_hex: &str,
) -> String {
    let old_size = byte_len(old_hex);
    let new_size = byte_len(new_hex);
    let delta = new_size as isize - old_size as isize;

    let (old_p4, old_p32) = extract_push4_push32(old_hex);
    let (new_p4, new_p32) = extract_push4_push32(new_hex);

    let added_p4: Vec<&String> = new_p4.difference(&old_p4).collect();
    let removed_p4: Vec<&String> = old_p4.difference(&new_p4).collect();
    let added_p32: Vec<&String> = new_p32.difference(&old_p32).collect();
    let removed_p32: Vec<&String> = old_p32.difference(&new_p32).collect();

    let mut out = format!(
        "[DIFF] {} -> {}\nSize: {} B -> {} B (delta: {:+} B)\n",
        old_addr, new_addr, old_size, new_size, delta
    );

    let fmt_p4 = |s: &str| match known_push4_sig(s) {
        Some(sig) => format!("{} ({})", s, sig),
        None => s.to_string(),
    };
    let fmt_p32 = |s: &str| {
        if let Some(n) = role_name(s)
            .or_else(|| target_event_name(s))
            .or_else(|| new_minter_event_name(s))
        {
            format!("{} ({})", s, n)
        } else {
            s.to_string()
        }
    };

    out.push_str(&format!(
        "PUSH4 (+{} / -{}):\n",
        added_p4.len(),
        removed_p4.len()
    ));
    for s in added_p4.iter().take(25) {
        out.push_str(&format!("  + {}\n", fmt_p4(s)));
    }
    for s in removed_p4.iter().take(25) {
        out.push_str(&format!("  - {}\n", fmt_p4(s)));
    }

    out.push_str(&format!(
        "PUSH32 (+{} / -{}):\n",
        added_p32.len(),
        removed_p32.len()
    ));
    for s in added_p32.iter().take(15) {
        out.push_str(&format!("  + {}\n", fmt_p32(s)));
    }
    for s in removed_p32.iter().take(15) {
        out.push_str(&format!("  - {}\n", fmt_p32(s)));
    }

    out
}

fn build_status_summary(state: &RobinhoodState) -> String {
    let mut out = format!(
        "Robinhood Chain Bounty Monitor:\n- Last block: {}\n- Updated: {}\n\nImplementations:\n",
        state.last_block, state.last_checked_utc
    );
    for (k, v) in &state.implementations {
        let bsize = state
            .code_snapshots
            .get(v)
            .map(|c| byte_len(c))
            .unwrap_or(0);
        out.push_str(&format!("- {}: {} ({} B)\n", k, v, bsize));
    }
    out.push_str("\nActive Asset Configs:\n");
    for &(sym, _) in KEY_TOKENS {
        if let Some(cfg) = state.asset_configs.get(sym) {
            if cfg.flags != 0 || cfg.asset_cap != "0" || cfg.total_minted != "0" {
                let cap_f = cfg.asset_cap.parse::<f64>().unwrap_or(0.0) / 1e18;
                let tm_f = cfg.total_minted.parse::<f64>().unwrap_or(0.0) / 1e18;
                out.push_str(&format!(
                    "- {}: flags={} src={} mintBps={} liqBps={} cap={:.2} minted={:.4}\n",
                    sym,
                    cfg.flags,
                    source_name(cfg.source),
                    cfg.mint_ratio_bps,
                    cfg.liquidation_ratio_bps,
                    cap_f,
                    tm_f
                ));
            }
        }
    }
    out
}

fn extract_topics(lg: &Value) -> Vec<String> {
    lg["topics"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                .collect()
        })
        .unwrap_or_default()
}

fn norm_word_addr(word: &str) -> Option<String> {
    let clean = word.trim().strip_prefix("0x").unwrap_or(word.trim());
    if clean.len() == 40 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(format!("0x{}", clean.to_ascii_lowercase()));
    }
    if clean.len() >= 64 {
        let tail = &clean[clean.len() - 40..];
        if tail.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some(format!("0x{}", tail.to_ascii_lowercase()));
        }
    }
    None
}

fn byte_len(code_hex: &str) -> usize {
    let clean = code_hex.trim().strip_prefix("0x").unwrap_or(code_hex.trim());
    clean.len() / 2
}

fn parse_hex_u64(s: &str) -> u64 {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .unwrap_or(s.trim())
        .trim_start_matches('0');
    if clean.is_empty() {
        return 0;
    }
    if clean.len() > 16 {
        return u64::MAX;
    }
    u64::from_str_radix(clean, 16).unwrap_or(0)
}

fn parse_hex_u128(s: &str) -> u128 {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .unwrap_or(s.trim())
        .trim_start_matches('0');
    if clean.is_empty() {
        return 0;
    }
    if clean.len() > 32 {
        return u128::MAX;
    }
    u128::from_str_radix(clean, 16).unwrap_or(0)
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let part: String = s.chars().take(max).collect();
        format!("{part}..")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytecode_diff_annotates_known_push4_and_roles() {
        // old: PUSH4 0x4e5b4c22 (mint)
        let old_hex = "0x634e5b4c2200";
        // new: PUSH4 0x4e5b4c22 + PUSH4 0x24f24735 (delistAssets) + PUSH32 MINTER_ROLE
        let new_hex = format!(
            "0x634e5b4c226324f247357f{}",
            &ROLE_MINTER[2..]
        );
        let txt = format_bytecode_diff("0x1111", old_hex, "0x2222", &new_hex);
        assert!(txt.contains("0x24f24735 (delistAssets(address[]))"));
        assert!(txt.contains("MINTER_ROLE"));
    }

    #[test]
    fn decodes_stock_factory_deployed_tuple() {
        // ABI encode (address=0x92fd66527192e3e61d4ddd13322aa222de86f9b5, string="iShares", string="SGOV")
        let data = concat!(
            "0x",
            "00000000000000000000000092fd66527192e3e61d4ddd13322aa222de86f9b5",
            "0000000000000000000000000000000000000000000000000000000000000060",
            "00000000000000000000000000000000000000000000000000000000000000a0",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "6953686172657300000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000004",
            "53474f5600000000000000000000000000000000000000000000000000000000"
        );
        let topics = vec![
            TOPIC_FACTORY_DEPLOYED.to_string(),
            "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890".to_string(),
        ];
        let dec = decode_stock_factory_deployed(&topics, data);
        assert!(dec.contains("0x92fd66527192e3e61d4ddd13322aa222de86f9b5"));
        assert!(dec.contains("\"iShares\""));
        assert!(dec.contains("\"SGOV\""));
    }
}
