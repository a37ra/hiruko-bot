//! Real-time EVM anomalous liquidity outflow / exploit detector.
//! Subscribes to canonical liquid ERC-20 `Transfer` logs, filters `from` against the in-scope
//! contract map in O(1) RAM, strictly eliminates DEX swaps, aggregators, verified routers/Safes,
//! and minor whale withdrawals (<20% of pool), and runs a forensic trace on real exploits.

use crate::labels::lookup_entity;
use crate::trace_address;
use hiruko_common::{
    ws::run_resilient_ws_loop, Chain, DrainIncident, EntityCategory, ExploitConfidence, RadarAlert,
    ScopedContract,
};
use hiruko_storage::Storage;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::info;

#[derive(Debug, Clone, Copy)]
pub struct LiveAssetPrices {
    pub eth_usd: u64,
    pub btc_usd: u64,
    pub sol_usd: u64,
    pub op_usd: u64,
}

impl Default for LiveAssetPrices {
    fn default() -> Self {
        Self {
            eth_usd: 2_500,
            btc_usd: 65_000,
            sol_usd: 150,
            op_usd: 1,
        }
    }
}

/// Fetches live USD spot prices from DefiLlama Coins API with a 60-second in-memory cache.
pub async fn fetch_live_prices(http: &Client) -> LiveAssetPrices {
    static CACHE: OnceLock<Mutex<(Instant, LiveAssetPrices)>> = OnceLock::new();
    let lock = CACHE.get_or_init(|| {
        Mutex::new((
            Instant::now()
                .checked_sub(Duration::from_secs(120))
                .unwrap_or_else(Instant::now),
            LiveAssetPrices::default(),
        ))
    });
    {
        let guard = lock.lock().await;
        if guard.0.elapsed() < Duration::from_secs(60) {
            return guard.1;
        }
    }

    let url = "https://coins.llama.fi/prices/current/coingecko:ethereum,coingecko:bitcoin,coingecko:solana,coingecko:optimism";
    let mut updated = LiveAssetPrices::default();
    if let Ok(resp) = http.get(url).timeout(Duration::from_secs(6)).send().await {
        if let Ok(v) = resp.json::<Value>().await {
            let coins = &v["coins"];
            if let Some(p) = coins["coingecko:ethereum"]["price"].as_f64() {
                if p > 10.0 {
                    updated.eth_usd = p.round() as u64;
                }
            }
            if let Some(p) = coins["coingecko:bitcoin"]["price"].as_f64() {
                if p > 100.0 {
                    updated.btc_usd = p.round() as u64;
                }
            }
            if let Some(p) = coins["coingecko:solana"]["price"].as_f64() {
                if p > 1.0 {
                    updated.sol_usd = p.round() as u64;
                }
            }
            if let Some(p) = coins["coingecko:optimism"]["price"].as_f64() {
                if p >= 0.5 {
                    updated.op_usd = p.round().max(1.0) as u64;
                }
            }
        }
    }
    let mut guard = lock.lock().await;
    *guard = (Instant::now(), updated);
    updated
}

/// Flashloan event topics (`Aave V2/V3`, `Balancer V2`, `Morpho Blue`, `Uniswap V3 Flash`).
const FLASHLOAN_TOPICS: &[&str] = &[
    "0xefefaba5e921573100900a3ad9cf29f222d995fb3b6045797eaea7521bd8d6f0", // Aave V3 FlashLoan
    "0x631042c832b07452973831137f2d73e395028b44b250dedc5abb0ee766e168ac", // Aave V2 FlashLoan
    "0x0d7d75e01ab95780d3cd1c8ec0dd6c2ce19e3a20427eec8bf53283b6fb8e95f0", // Balancer V2 FlashLoan
    "0xc76f1b4fe4396ac07a9fa55a415d4ca430e72651d37d3401f3bed7cb13fc4f12", // Morpho Blue FlashLoan
    "0xbdbdb71d7860376ba52b25a5028beea23581364a40522f6bcfb86bb1f2dca633", // Uniswap V3 Flash
];

/// Emergency pause / upgrade / ownership takeover topics during active exploit window.
const EMERGENCY_ADMIN_TOPICS: &[&str] = &[
    "0x62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258", // Paused(address)
    "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b", // Upgraded(address)
    "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0", // OwnershipTransferred
];

pub const TOPIC_ERC20_TRANSFER: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// Known AMM / DEX settlement topics that indicate routine trading or LP activity.
const DEX_SWAP_AND_TRADE_TOPICS: &[&str] = &[
    "0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822", // Uniswap V2 Swap
    "0xc42079f94a6350d7e6235f29174924f928cc2ac818eb64fed8004e115fbcca67", // Uniswap V3 Swap
    "0x40e9cecb9f5f1f1c5b9c97dec2917b7ee92e57ba5563708daca94dd84ad7112f", // Uniswap V4 Swap
    "0xf208f4912782fd25c7f114ca3723a2d5dd6f3bcc3ac8db5af63baa85f711d5ec", // Uniswap V4 ModifyLiquidity
    "0xa07a543ab8a018198e99ca0184c93fe9050a79400a0a723441f84de1d972cc17", // CoW GPv2 Trade
    "0x8b3e96f2b889fa771c53c981b40daf005f63f637f1869f707052d15a3dd97140", // Curve TokenExchange
    "0x189c623b666b1b45b83d7178f39b8c087cb09774317ca2f53c2d3c3726f222a2", // Curve NG TokenExchange
    "0x2170c741c41531aec20e7c107c24eecfdd15e69c9bb0a8dd37b1840b9e0b207b", // Balancer Swap
];

/// Multisig / Timelock / Safe selectors (`execTransaction`, `execTransactionWithRole`, `executeBatch`).
const GOVERNANCE_SAFE_SELECTORS: &[&str] = &[
    "0x6a761202", // Gnosis Safe execTransaction
    "0x5645263b", // Zodiac Roles execTransactionWithRole
    "0x6c2b105b", // Zodiac Roles execTransactionWithRoleReturnData
    "0x8d80ff0a", // MultiSend multiSend
    "0x1cff79cd", // TimelockController execute
    "0xe9ae5c53", // TimelockController executeBatch
];

pub type SharedScopeMap = Arc<RwLock<HashMap<(Chain, String), ScopedContract>>>;

#[derive(Debug, Clone, Copy)]
struct WatchedAsset {
    symbol: &'static str,
    address: &'static str,
    decimals: u32,
    approx_usd_price: u64,
}

fn chain_liquid_assets(chain: Chain) -> &'static [WatchedAsset] {
    match chain {
        Chain::Ethereum => &[
            WatchedAsset { symbol: "WETH",   address: "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", decimals: 18, approx_usd_price: 3000 },
            WatchedAsset { symbol: "wstETH", address: "0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0", decimals: 18, approx_usd_price: 3500 },
            WatchedAsset { symbol: "USDC",   address: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "USDT",   address: "0xdac17f958d2ee523a2206206994597c13d831ec7", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "DAI",    address: "0x6b175474e89094c44da98b954eedeac495271d0f", decimals: 18, approx_usd_price: 1 },
            WatchedAsset { symbol: "USDS",   address: "0xdc035d45d973e3ec169d2276ddab16f1e407384f", decimals: 18, approx_usd_price: 1 },
            WatchedAsset { symbol: "sUSDS",  address: "0xa3931d71877c0e7a3148cb7eb4463524fec27fbd", decimals: 18, approx_usd_price: 1 },
            WatchedAsset { symbol: "USDe",   address: "0x4c9edd5852cd905f086c759e8383e09bff1e68b3", decimals: 18, approx_usd_price: 1 },
            WatchedAsset { symbol: "sUSDe",  address: "0x9d39a5de30e57443bff2a8307a4256c8797a3497", decimals: 18, approx_usd_price: 1 },
            WatchedAsset { symbol: "USD1",   address: "0x8d0d000ee44948fc98c9b98a4fa4921476f08b0d", decimals: 18, approx_usd_price: 1 },
            WatchedAsset { symbol: "PYUSD",  address: "0x6c3ea9036406852006290770bedfcaba0e23a0e8", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "WBTC",   address: "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", decimals: 8,  approx_usd_price: 90000 },
            WatchedAsset { symbol: "cbBTC",  address: "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf", decimals: 8,  approx_usd_price: 90000 },
            WatchedAsset { symbol: "LBTC",   address: "0x8236a87084f8b84306f72007f36f2618a5634494", decimals: 8,  approx_usd_price: 90000 },
        ],
        Chain::Arbitrum => &[
            WatchedAsset { symbol: "WETH",   address: "0x82af49447d8a07e3bd95bd0d56f35241523fbab1", decimals: 18, approx_usd_price: 3000 },
            WatchedAsset { symbol: "USDC",   address: "0xaf88d065e77c8cc2239327c5edb3a432268e5831", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "USDT",   address: "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "WBTC",   address: "0x2f2a2543b76a4166549f7aab2e75bef0aefc5b0f", decimals: 8,  approx_usd_price: 90000 },
        ],
        Chain::Base => &[
            WatchedAsset { symbol: "WETH",   address: "0x4200000000000000000000000000000000000006", decimals: 18, approx_usd_price: 3000 },
            WatchedAsset { symbol: "USDC",   address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "cbBTC",  address: "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf", decimals: 8,  approx_usd_price: 90000 },
        ],
        Chain::Optimism => &[
            WatchedAsset { symbol: "WETH",   address: "0x4200000000000000000000000000000000000006", decimals: 18, approx_usd_price: 3000 },
            WatchedAsset { symbol: "USDC",   address: "0x0b2c639c533813f4aa9d7837caf62653d097ff85", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "USDT",   address: "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", decimals: 6,  approx_usd_price: 1 },
            WatchedAsset { symbol: "OP",     address: "0x4200000000000000000000000000000000000042", decimals: 18, approx_usd_price: 1 },
        ],
        Chain::Solana => &[],
    }
}

struct BurstWindow {
    window_start: Instant,
    accumulated_usd: u128,
    alerted: bool,
}

pub fn spawn_evm_drain_watcher(
    chain: Chain,
    scope: SharedScopeMap,
    storage: Storage,
    alert_tx: mpsc::Sender<RadarAlert>,
) {
    let assets = chain_liquid_assets(chain);
    if assets.is_empty() {
        return;
    }
    // Subscribe only to the highest-liquidity core tokens so WS filters stay tiny & fast,
    // while `assets` full list is used during receipt net-flow calculation.
    let sub_tokens: Vec<&str> = assets.iter().take(5).map(|a| a.address).collect();
    let sub_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "eth_subscribe",
        "params": [
            "logs",
            {
                "address": sub_tokens,
                "topics": [TOPIC_ERC20_TRANSFER]
            }
        ]
    })
    .to_string();

    let min_drain_usd: u128 = std::env::var("HIRUKO_DRAIN_MIN_USD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let min_inflow_usd: u128 = std::env::var("HIRUKO_INFLOW_MIN_USD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(50_000);

    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoTracer/0.4")
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_default();

    let bursts: Arc<Mutex<HashMap<(String, String), BurstWindow>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let inflow_cooldown: Arc<Mutex<HashMap<String, Instant>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let ws_url = chain.ws_url();
    tokio::spawn(async move {
        let label = format!("evm-drain-watcher-{}", chain.as_str());
        run_resilient_ws_loop(label, ws_url, vec![sub_req], |txt| {
            let scope = scope.clone();
            let storage = storage.clone();
            let alert_tx = alert_tx.clone();
            let http = http.clone();
            let bursts = bursts.clone();
            let inflow_cooldown = inflow_cooldown.clone();
            async move {
                handle_transfer_frame(
                    chain,
                    &txt,
                    assets,
                    min_drain_usd,
                    min_inflow_usd,
                    &scope,
                    &bursts,
                    &inflow_cooldown,
                    &storage,
                    &http,
                    &alert_tx,
                )
                .await;
            }
        })
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn handle_transfer_frame(
    chain: Chain,
    txt: &str,
    assets: &[WatchedAsset],
    min_drain_usd: u128,
    min_inflow_usd: u128,
    scope: &SharedScopeMap,
    bursts: &Mutex<HashMap<(String, String), BurstWindow>>,
    inflow_cooldown: &Mutex<HashMap<String, Instant>>,
    storage: &Storage,
    http: &Client,
    alert_tx: &mpsc::Sender<RadarAlert>,
) {
    let Ok(v) = serde_json::from_str::<Value>(txt) else { return };
    if v["method"] != "eth_subscription" {
        return;
    }
    let log = &v["params"]["result"];
    if log["removed"].as_bool().unwrap_or(false) {
        return;
    }
    let Some(token_raw) = log["address"].as_str() else { return };
    let token_addr = token_raw.to_ascii_lowercase();
    let Some(asset) = assets.iter().find(|a| a.address == token_addr) else { return };

    let Some(topics) = log["topics"].as_array() else { return };
    if topics.len() < 3 {
        return;
    }
    let Some(from_addr) = topics[1].as_str().and_then(word_to_addr) else { return };
    let Some(to_addr) = topics[2].as_str().and_then(word_to_addr) else { return };
    if from_addr == to_addr || to_addr == "0x0000000000000000000000000000000000000000" {
        return;
    }

    let (from_contract, to_contract) = {
        let guard = scope.read().await;
        (
            guard.get(&(chain, from_addr.clone())).cloned(),
            guard.get(&(chain, to_addr.clone())).cloned(),
        )
    };

    // Large incoming funding into an in-scope reward / merkle / distributor contract
    if let Some(ref dest) = to_contract {
        if from_contract.is_none() && is_reward_distributor_contract(dest) {
            let raw_amount = parse_hex_u128(log["data"].as_str().unwrap_or("0x0"));
            let scale = 10u128.saturating_pow(asset.decimals);
            let usd_est = raw_amount
                .saturating_mul(asset.approx_usd_price as u128)
                / scale.max(1);
            if usd_est >= min_inflow_usd {
                let cd_key = format!("{}:{}:{}", chain.as_str(), to_addr, asset.symbol);
                let should_alert = {
                    let mut map = inflow_cooldown.lock().await;
                    if map.len() > 1024 {
                        map.clear();
                    }
                    match map.get(&cd_key) {
                        Some(last) if last.elapsed() < Duration::from_secs(1800) => false,
                        _ => {
                            map.insert(cd_key, Instant::now());
                            true
                        }
                    }
                };
                if should_alert {
                    let tx_hash = log["transactionHash"].as_str().unwrap_or("");
                    let details = format!(
                        "Project: {} (max bounty ${})\nChain: {}\nContract: {} ({})\nToken: {} (~${} est.)\nFrom: {}\nTx: {}\nBounty: {}",
                        dest.project_name,
                        dest.max_bounty_usd,
                        chain,
                        chain.explorer_address_url(&to_addr),
                        dest.description,
                        asset.symbol,
                        usd_est,
                        from_addr,
                        chain.explorer_tx_url(tx_hash),
                        hiruko_common::bounty_program_url(&dest.program_slug)
                    );
                    info!(
                        chain = %chain,
                        project = %dest.project_name,
                        contract = %to_addr,
                        token = asset.symbol,
                        usd = usd_est,
                        "LARGE INFLOW TO IN-SCOPE REWARD/DISTRIBUTOR CONTRACT"
                    );
                    let _ = alert_tx
                        .send(RadarAlert::CustomWatchAlert {
                            tag: "REWARD / DISTRIBUTOR INFLOW".to_string(),
                            title: format!(
                                "{} received ~${} {} on {}",
                                dest.project_name, usd_est, asset.symbol, chain
                            ),
                            details,
                        })
                        .await;
                }
            }
        }
        return;
    }

    let Some(victim) = from_contract else {
        return;
    };

    if let Some(tag) = lookup_entity(&to_addr) {
        if matches!(tag.category, EntityCategory::DefiRouter | EntityCategory::Exchange) {
            return;
        }
    }

    let prices = fetch_live_prices(http).await;
    let raw_amount = parse_hex_u128(log["data"].as_str().unwrap_or("0x0"));
    let scale = 10u128.saturating_pow(asset.decimals);
    let asset_price = live_price_for_asset(asset, prices);
    let usd_est = raw_amount
        .saturating_mul(asset_price as u128)
        / scale.max(1);
    if usd_est < 50_000 {
        return;
    }

    {
        let mut map = bursts.lock().await;
        let entry = map
            .entry((from_addr.clone(), to_addr.clone()))
            .or_insert(BurstWindow {
                window_start: Instant::now(),
                accumulated_usd: 0,
                alerted: false,
            });
        if entry.window_start.elapsed() > Duration::from_secs(300) {
            entry.window_start = Instant::now();
            entry.accumulated_usd = 0;
            entry.alerted = false;
        }
        entry.accumulated_usd = entry.accumulated_usd.saturating_add(usd_est);
        if entry.alerted || entry.accumulated_usd < min_drain_usd {
            return;
        }
        entry.alerted = true;
    }

    let tx_hash = log["transactionHash"].as_str().unwrap_or("").to_string();
    let block_num = log["blockNumber"]
        .as_str()
        .and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);

    // 1. Recipient must be a fresh EOA (nonce <= 10) OR an unverified contract
    if !is_suspicious_recipient(http, chain, &to_addr).await {
        return;
    }

    // 2. Strict Exploit Verification + multi-signal ExploitConfidence scoring (0..100)
    let Some((net_drain_usd, mut confidence)) = verify_true_exploit_outflow(
        http,
        chain,
        &tx_hash,
        &from_addr,
        asset,
        assets,
        prices,
        min_drain_usd,
    )
    .await
    else {
        return;
    };

    let trace = trace_address(http, chain, &to_addr)
        .await
        .unwrap_or_default();
    let _ = storage.save_trace_report(chain, &trace).await;

    if trace.forward_hops.iter().any(|e| {
        lookup_entity(&e.to).is_some_and(|t| {
            matches!(
                t.category,
                EntityCategory::MixerPrivacy
                    | EntityCategory::InstantSwap
                    | EntityCategory::Bridge
            )
        })
    }) {
        confidence.score = confidence.score.saturating_add(20).min(100);
        confidence.signals.push("mixer_swap_or_bridge_exit".to_string());
    }

    let min_confidence = if net_drain_usd >= 1_000_000 { 45 } else { 60 };
    if confidence.score < min_confidence {
        return;
    }

    info!(
        chain = %chain,
        project = %victim.project_name,
        victim = %from_addr,
        suspect = %to_addr,
        token = asset.symbol,
        usd = net_drain_usd,
        confidence = confidence.score,
        tx = %tx_hash,
        "CONFIRMED ANOMALOUS EXPLOIT OUTFLOW - LAUNCHING FORENSIC TRACE"
    );

    let incident = DrainIncident {
        id: format!("{}:{}:{}:{}", chain.as_str(), tx_hash, from_addr, asset.symbol),
        chain,
        program_slug: victim.program_slug,
        project_name: victim.project_name,
        max_bounty_usd: victim.max_bounty_usd,
        victim_contract: from_addr,
        suspect_recipient: to_addr,
        token_symbol: asset.symbol.to_string(),
        amount_usd: net_drain_usd.min(i64::MAX as u128) as i64,
        tx_hash,
        block_num,
        trace,
        confidence_score: confidence.score,
        confidence_signals: confidence.signals,
    };

    if storage.record_drain_incident(&incident).await.unwrap_or(false) {
        let _ = alert_tx
            .send(RadarAlert::AnomalousDrainDetected(Box::new(incident)))
            .await;
    }
}

async fn is_verified_contract(http: &Client, chain: Chain, addr: &str) -> bool {
    let bs_host = match chain {
        Chain::Ethereum => Some("https://eth.blockscout.com"),
        Chain::Arbitrum => Some("https://arbitrum.blockscout.com"),
        Chain::Base => Some("https://base.blockscout.com"),
        Chain::Optimism => Some("https://optimism.blockscout.com"),
        Chain::Solana => None,
    };
    if let Some(host) = bs_host {
        let bs_url = format!("{host}/api/v2/addresses/{addr}");
        if let Ok(r) = http.get(&bs_url).send().await {
            if let Ok(v) = r.json::<Value>().await {
                if v["is_verified"].as_bool().unwrap_or(false) {
                    return true;
                }
            }
        }
    }
    if let Some(cid) = chain.evm_chain_id() {
        let url = format!("https://sourcify.dev/server/v2/contract/{cid}/{addr}");
        if let Ok(r) = http.get(&url).send().await {
            if r.status().is_success() {
                return true;
            }
        }
    }
    false
}

async fn is_suspicious_recipient(http: &Client, chain: Chain, addr: &str) -> bool {
    let rpc_url = chain.rpc_url();
    let batch = json!([
        { "jsonrpc": "2.0", "id": 0, "method": "eth_getCode", "params": [addr, "latest"] },
        { "jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionCount", "params": [addr, "latest"] }
    ]);
    let Ok(resp) = http.post(&rpc_url).json(&batch).send().await else {
        return false;
    };
    let Ok(arr) = resp.json::<Vec<Value>>().await else {
        return false;
    };
    let mut is_contract = false;
    let mut nonce = 0u64;
    for item in arr {
        let Some(id) = item["id"].as_u64() else { continue };
        let Some(res) = item["result"].as_str() else { continue };
        let clean = res.trim_start_matches("0x").to_ascii_lowercase();
        match id {
            0 => is_contract = !clean.is_empty() && !(clean.len() == 46 && clean.starts_with("ef0100")),
            1 => nonce = u64::from_str_radix(clean.trim_start_matches('0'), 16).unwrap_or(0),
            _ => {}
        }
    }

    if !is_contract {
        return nonce <= 10;
    }

    !is_verified_contract(http, chain, addr).await
}

/// Strictly confirms an actual exploit rather than a DEX swap, CoW batch trade,
/// multisig treasury transfer, or routine whale withdrawal:
/// 1. Rejects Gnosis Safe / Timelock / Zodiac `tx.input` selectors.
/// 2. If `tx.to != victim`, rejects verified public routers/aggregators (CoW Settlement, 1inch, Bundlers).
/// 3. Rejects transactions containing AMM `Swap` / `Trade` events where `victim` also received ANY token transfer.
/// 4. Requires EITHER `>= 25%` depletion of `victim`'s token balance OR `>= $10M` uncompensated drain.
fn live_price_for_asset(asset: &WatchedAsset, prices: LiveAssetPrices) -> u64 {
    match asset.symbol {
        "WETH" => prices.eth_usd,
        "wstETH" => prices.eth_usd.saturating_mul(117) / 100,
        "WBTC" | "cbBTC" | "LBTC" => prices.btc_usd,
        "OP" => prices.op_usd,
        _ => asset.approx_usd_price,
    }
}

#[allow(clippy::too_many_arguments)]
async fn verify_true_exploit_outflow(
    http: &Client,
    chain: Chain,
    tx_hash: &str,
    victim: &str,
    drained_asset: &WatchedAsset,
    assets: &[WatchedAsset],
    prices: LiveAssetPrices,
    min_drain_usd: u128,
) -> Option<(u128, ExploitConfidence)> {
    if tx_hash.is_empty() {
        return None;
    }
    let rpc_url = chain.rpc_url();
    let bal_calldata = format!(
        "0x70a08231000000000000000000000000{}",
        victim.trim_start_matches("0x")
    );
    let batch = json!([
        { "jsonrpc": "2.0", "id": 0, "method": "eth_getTransactionByHash", "params": [tx_hash] },
        { "jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionReceipt", "params": [tx_hash] },
        { "jsonrpc": "2.0", "id": 2, "method": "eth_call", "params": [{ "to": drained_asset.address, "data": bal_calldata }, "latest"] }
    ]);
    let resp = http.post(&rpc_url).json(&batch).send().await.ok()?;
    let items: Vec<Value> = resp.json().await.ok()?;

    let mut tx_obj = &Value::Null;
    let mut rcpt_obj = &Value::Null;
    let mut remaining_raw = 0u128;
    for it in &items {
        match it["id"].as_u64() {
            Some(0) => tx_obj = &it["result"],
            Some(1) => rcpt_obj = &it["result"],
            Some(2) => remaining_raw = parse_hex_u128(it["result"].as_str().unwrap_or("0x0")),
            _ => {}
        }
    }

    // 1. Check top-level transaction target & calldata selector
    let input_hex = tx_obj["input"].as_str().unwrap_or("0x").to_ascii_lowercase();
    if input_hex.len() >= 10 {
        let sel = &input_hex[..10];
        if GOVERNANCE_SAFE_SELECTORS.contains(&sel) {
            return None;
        }
    }
    if let Some(tx_to_raw) = tx_obj["to"].as_str() {
        let tx_to = tx_to_raw.to_ascii_lowercase();
        if tx_to != victim {
            if lookup_entity(&tx_to).is_some() || is_verified_contract(http, chain, &tx_to).await {
                // Top-level entrypoint is a known/verified router, settlement contract, or Safe
                return None;
            }
        }
    }

    // 2. Inspect receipt logs for AMM swaps and multi-token inflows
    let logs = rcpt_obj["logs"].as_array()?;
    let mut out_usd: u128 = 0;
    let mut in_usd: u128 = 0;
    let mut has_swap_or_trade = false;
    let mut has_any_token_inflow_to_victim = false;
    let mut has_flashloan = false;
    let mut has_emergency_admin = false;

    for lg in logs {
        let Some(t_arr) = lg["topics"].as_array() else { continue };
        let Some(t0) = t_arr.first().and_then(|x| x.as_str()) else { continue };
        let t0_lc = t0.to_ascii_lowercase();

        if DEX_SWAP_AND_TRADE_TOPICS.contains(&t0_lc.as_str()) {
            has_swap_or_trade = true;
        }
        if FLASHLOAN_TOPICS.contains(&t0_lc.as_str()) {
            has_flashloan = true;
        }
        if EMERGENCY_ADMIN_TOPICS.contains(&t0_lc.as_str()) {
            has_emergency_admin = true;
        }
        if t_arr.len() < 3 || t0_lc != TOPIC_ERC20_TRANSFER {
            continue;
        }
        let Some(f_addr) = t_arr[1].as_str().and_then(word_to_addr) else { continue };
        let Some(t_addr) = t_arr[2].as_str().and_then(word_to_addr) else { continue };
        if t_addr == victim && f_addr != "0x0000000000000000000000000000000000000000" {
            has_any_token_inflow_to_victim = true;
        }

        let Some(tok_raw) = lg["address"].as_str() else { continue };
        let tok = tok_raw.to_ascii_lowercase();
        let Some(asset) = assets.iter().find(|a| a.address == tok) else { continue };
        let raw = parse_hex_u128(lg["data"].as_str().unwrap_or("0x0"));
        let scale = 10u128.saturating_pow(asset.decimals).max(1);
        let usd = raw.saturating_mul(live_price_for_asset(asset, prices) as u128) / scale;
        if f_addr == victim && t_addr != victim {
            out_usd = out_usd.saturating_add(usd);
        } else if t_addr == victim && f_addr != victim {
            in_usd = in_usd.saturating_add(usd);
        }
    }

    // If a DEX swap/trade occurred and `victim` received any ERC-20 token (even unlisted), it's a swap!
    if has_swap_or_trade && has_any_token_inflow_to_victim {
        return None;
    }

    let net_out = out_usd.saturating_sub(in_usd);
    if net_out < min_drain_usd || in_usd.saturating_mul(10) >= out_usd.saturating_mul(5) {
        return None;
    }

    // 3. Multi-signal ExploitConfidence calculation (0..100)
    let rem_scale = 10u128.saturating_pow(drained_asset.decimals).max(1);
    let remaining_usd =
        remaining_raw.saturating_mul(live_price_for_asset(drained_asset, prices) as u128) / rem_scale;
    if net_out < 5_000_000 && net_out.saturating_mul(3) < remaining_usd {
        return None;
    }

    let mut score: u8 = 25; // unverified / fresh recipient already confirmed
    let mut signals = vec!["suspicious_fresh_or_unverified_recipient".to_string()];

    if net_out >= 5_000_000 || net_out.saturating_mul(2) >= remaining_usd.saturating_mul(3) {
        score = score.saturating_add(40);
        signals.push("severe_reserve_depletion_ge_60pct".to_string());
    } else {
        score = score.saturating_add(30);
        signals.push("reserve_depletion_ge_25pct".to_string());
    }

    if has_flashloan {
        score = score.saturating_add(20);
        signals.push("flashloan_event_in_tx".to_string());
    }
    if has_emergency_admin {
        score = score.saturating_add(15);
        signals.push("admin_pause_or_upgrade_event".to_string());
    }

    Some((
        net_out,
        ExploitConfidence {
            score: score.min(100),
            signals,
        },
    ))
}

fn word_to_addr(word: &str) -> Option<String> {
    let clean = word.trim().strip_prefix("0x").unwrap_or(word.trim());
    if clean.len() != 64 {
        return None;
    }
    Some(format!("0x{}", clean[24..64].to_ascii_lowercase()))
}

pub fn is_reward_distributor_contract(c: &ScopedContract) -> bool {
    let hay = format!("{} {}", c.description, c.project_name).to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "reward",
        "merkle",
        "distributor",
        "claim",
        "airdrop",
        "incentive",
        "farming",
        "collector",
    ];
    KEYWORDS.iter().any(|kw| hay.contains(kw))
}

pub fn parse_hex_u128(hex_s: &str) -> u128 {
    let clean = hex_s
        .trim()
        .strip_prefix("0x")
        .unwrap_or(hex_s.trim())
        .trim_start_matches('0');
    if clean.is_empty() {
        return 0;
    }
    if clean.len() > 32 {
        return u128::MAX;
    }
    u128::from_str_radix(clean, 16).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_abi_padded_32_byte_uint256_amounts_accurately() {
        let abi_word = "0x00000000000000000000000000000000000000000000000000000000010a6b20";
        assert_eq!(parse_hex_u128(abi_word), 17_460_000);
        assert_eq!(
            parse_hex_u128("0x0000000000000000000000000000000000000000000000000000000000000000"),
            0
        );
    }

    #[test]
    fn matches_reward_and_merkle_distributor_contracts() {
        let mut sc = ScopedContract {
            chain: Chain::Optimism,
            address: "0xf94473bf6ef648638a7b1eeef354fe440721ef41".to_string(),
            program_slug: "sparklend".to_string(),
            project_name: "Spark".to_string(),
            max_bounty_usd: 5_000_000,
            pay_to_submit: false,
            submission_fee_usd: 0,
            description: "SparkRewards Merkle Distributor".to_string(),
            source_url: String::new(),
            proxy_impl: None,
            parent_factory: None,
        };
        assert!(is_reward_distributor_contract(&sc));

        sc.description = "Core Lending Pool".to_string();
        assert!(!is_reward_distributor_contract(&sc));
    }
}
