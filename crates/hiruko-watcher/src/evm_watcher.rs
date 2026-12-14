//! Real-time EVM proxy upgrade watcher (`Ethereum`, `Arbitrum`, `Base`, `Optimism`).
//! Subscribes globally by EIP-1967 upgrade topic0 hashes (~1-5 events/min chain-wide)
//! and filters emitting addresses in O(1) RAM against the Immunefi in-scope map.

use crate::source_diff::{compute_evm_upgrade_diff, estimate_evm_tvl_usd};
use hiruko_common::{ws::run_resilient_ws_loop, Chain, RadarAlert, ScopedContract};
use hiruko_scanner::scan_and_persist_one;
use hiruko_scope::parse_address_from_word;
use hiruko_storage::Storage;
use reqwest::Client;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::info;

pub const TOPIC_UPGRADED: &str =
    "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b";
pub const TOPIC_BEACON_UPGRADED: &str =
    "0x1cf3b03a6cf19fa2baba4df148e9dcabedea7f8a5c07840e207e5c089be95d3e";
pub const TOPIC_ADMIN_CHANGED: &str =
    "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f";
pub const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

// Merkle root & whitelist events across in-scope reward distributors
pub const TOPIC_MERKLE_ROOT_UPDATED_2: &str =
    "0xfd69edeceaf1d6832d935be1fba54ca93bf17e71520c6c9ffc08d6e9529f8757";
pub const TOPIC_MERKLE_ROOT_UPDATED_1: &str =
    "0x90004c04698bc3322499a575ed3752dd4abf33e0a7294c06a787a0fe01bea941";
pub const TOPIC_ROOT_UPDATED_1: &str =
    "0x2cbc14f49c068133583f7cb530018af451c87c1cf1327cf2a4ff4698c4730aa4";
pub const TOPIC_ROOT_UPDATED_2: &str =
    "0x26df13263ccd588bd14d17b939ae977c1d51960da437d7eb886d1cfb6f3d0682";
pub const TOPIC_MERKLE_ROOT_SET: &str =
    "0x42cbc405e4dbf1b691e85b9a34b08ecfcf7a9ad9078bf4d645ccfa1fac11c10b";
pub const TOPIC_CLAIMABLE_MERKLE_ROOT_UPDATED: &str =
    "0xac205096cf4e258d3c089cf77028777cb1ed1f47a4233568cb7368ee6c0ea0cc";
pub const TOPIC_WHITELIST_UPDATED: &str =
    "0xf93f9a76c1bf3444d22400a00cb9fe990e6abe9dbb333fda48859cfee864543d";

// Access-control & emergency pause events (alerted for high-bounty >= $100k contracts)
pub const TOPIC_PAUSED: &str =
    "0x62e78cea01bee320cd4e420270b5ea74000d11b0c9f74754ebdbfc544b05a258";
pub const TOPIC_UNPAUSED: &str =
    "0x5db9ee0a495bf2e6ff9c91a7834c1ba4fdd244a5e8aa4e537bd38aeae4b073aa";
pub const TOPIC_OWNERSHIP_TRANSFERRED: &str =
    "0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0";
pub const TOPIC_ROLE_GRANTED: &str =
    "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d";

const HIGH_BOUNTY_ACCESS_MIN_USD: i64 = 100_000;

pub type ScopeMap = Arc<RwLock<HashMap<(Chain, String), ScopedContract>>>;

pub fn spawn_evm_chain_watcher(
    chain: Chain,
    scope: ScopeMap,
    storage: Storage,
    alert_tx: mpsc::Sender<RadarAlert>,
) {
    let ws_url = chain.ws_url();
    let sub_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_subscribe",
        "params": [
            "logs",
            {
                "topics": [[
                    TOPIC_UPGRADED,
                    TOPIC_BEACON_UPGRADED,
                    TOPIC_ADMIN_CHANGED,
                    TOPIC_MERKLE_ROOT_UPDATED_2,
                    TOPIC_MERKLE_ROOT_UPDATED_1,
                    TOPIC_ROOT_UPDATED_1,
                    TOPIC_ROOT_UPDATED_2,
                    TOPIC_MERKLE_ROOT_SET,
                    TOPIC_CLAIMABLE_MERKLE_ROOT_UPDATED,
                    TOPIC_WHITELIST_UPDATED,
                    TOPIC_PAUSED,
                    TOPIC_UNPAUSED,
                    TOPIC_OWNERSHIP_TRANSFERRED,
                    TOPIC_ROLE_GRANTED
                ]]
            }
        ]
    })
    .to_string();

    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoRadar/0.1")
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_default();

    let seen_gov_events: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));

    tokio::spawn(async move {
        let label = format!("evm-upgrades-{}", chain.as_str());
        run_resilient_ws_loop(label, ws_url, vec![sub_req], |txt| {
            let scope = scope.clone();
            let storage = storage.clone();
            let alert_tx = alert_tx.clone();
            let http = http.clone();
            let seen_gov_events = seen_gov_events.clone();
            async move {
                handle_evm_ws_frame(
                    chain,
                    &txt,
                    &scope,
                    &storage,
                    &http,
                    &seen_gov_events,
                    &alert_tx,
                )
                .await;
            }
        })
        .await;
    });
}

async fn handle_evm_ws_frame(
    chain: Chain,
    txt: &str,
    scope: &ScopeMap,
    storage: &Storage,
    http: &Client,
    seen_gov_events: &Mutex<HashSet<String>>,
    alert_tx: &mpsc::Sender<RadarAlert>,
) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(txt) else { return };
    if v["method"] != "eth_subscription" {
        return;
    }
    let log = &v["params"]["result"];
    if log["removed"].as_bool().unwrap_or(false) {
        return;
    }
    let Some(raw_addr) = log["address"].as_str() else { return };
    let addr = raw_addr.to_ascii_lowercase();

    let target_opt = {
        let guard = scope.read().await;
        guard.get(&(chain, addr.clone())).cloned()
    };
    let Some(target) = target_opt else { return };

    let topics = log["topics"].as_array().cloned().unwrap_or_default();
    let Some(t0) = topics.first().and_then(|t| t.as_str()) else { return };
    let t0_lc = t0.to_ascii_lowercase();
    let data_hex = log["data"].as_str().unwrap_or("0x");

    let (event_kind, new_addr) = if t0_lc == TOPIC_UPGRADED {
        let parsed = topics
            .get(1)
            .and_then(|t| t.as_str())
            .and_then(parse_address_from_word)
            .or_else(|| parse_first_word_address(data_hex));
        let Some(na) = parsed else { return };
        ("Upgraded", na)
    } else if t0_lc == TOPIC_BEACON_UPGRADED {
        let parsed = topics
            .get(1)
            .and_then(|t| t.as_str())
            .and_then(parse_address_from_word)
            .or_else(|| parse_first_word_address(data_hex));
        let Some(na) = parsed else { return };
        ("BeaconUpgraded", na)
    } else if t0_lc == TOPIC_ADMIN_CHANGED {
        let Some(na) = parse_second_word_address(data_hex) else { return };
        ("AdminChanged", na)
    } else if let Some((tag, ev_name, requires_high_bounty)) =
        classify_governance_or_merkle_topic(&t0_lc)
    {
        if requires_high_bounty && target.max_bounty_usd < HIGH_BOUNTY_ACCESS_MIN_USD {
            return;
        }
        let tx_hash = log["transactionHash"].as_str().unwrap_or("").to_string();
        let block_num = log["blockNumber"]
            .as_str()
            .and_then(|h| u64::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).ok())
            .unwrap_or(0);
        let dedup_key = format!("{}:{}:{}:{}", chain.as_str(), tx_hash, addr, t0_lc);
        {
            let mut seen = seen_gov_events.lock().await;
            if seen.len() > 2048 {
                seen.clear();
            }
            if !seen.insert(dedup_key) {
                return;
            }
        }
        let extra = summarize_gov_event_data(&t0_lc, &topics, data_hex);
        let details = format!(
            "Project: {} (max bounty ${})\nChain: {}\nContract: {}\nEvent: {} at block {}\n{}\nTx: {}\nBounty: {}",
            target.project_name,
            target.max_bounty_usd,
            chain,
            chain.explorer_address_url(&addr),
            ev_name,
            block_num,
            extra,
            chain.explorer_tx_url(&tx_hash),
            hiruko_common::bounty_program_url(&target.program_slug)
        );
        info!(
            chain = %chain,
            project = %target.project_name,
            contract = %addr,
            event = ev_name,
            tx = %tx_hash,
            "IN-SCOPE MERKLE / ACCESS EVENT DETECTED"
        );
        let _ = alert_tx
            .send(RadarAlert::CustomWatchAlert {
                tag: tag.to_string(),
                title: format!("{} emitted {} on {}", target.project_name, ev_name, chain),
                details,
            })
            .await;
        return;
    } else {
        return;
    };

    let tx_hash = log["transactionHash"].as_str().unwrap_or("").to_string();
    let block_num = log["blockNumber"]
        .as_str()
        .and_then(|h| u64::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).ok())
        .unwrap_or(0);

    let old_impl = target.proxy_impl.clone().filter(|s| !s.is_empty());

    // Suppress intermediate OP Stack `StorageSetter` / multi-step atomic proxy upgrades:
    // if the proxy's live EIP-1967 implementation slot on-chain already differs from `new_addr`,
    // this log is a transient mid-tx step and the final live impl event will carry the real diff.
    if event_kind == "Upgraded" {
        let live_impl = fetch_live_eip1967_impl(http, chain, &addr).await;
        if should_suppress_intermediate_upgrade(event_kind, &new_addr, live_impl.as_deref()) {
            info!(
                chain = %chain,
                project = %target.project_name,
                proxy = %addr,
                transient_impl = %new_addr,
                live_impl = ?live_impl,
                tx = %tx_hash,
                "Suppressed intermediate multi-step/StorageSetter proxy upgrade log"
            );
            return;
        }
    }

    info!(
        chain = %chain,
        project = %target.project_name,
        proxy = %addr,
        event = event_kind,
        old_impl = ?old_impl,
        new_impl = %new_addr,
        tx = %tx_hash,
        "IN-SCOPE EVM CONTRACT UPGRADE DETECTED"
    );

    let mut diff = if event_kind == "Upgraded" {
        compute_evm_upgrade_diff(http, chain, old_impl.as_deref(), &new_addr).await
    } else {
        Default::default()
    };
    diff.estimated_tvl_usd = estimate_evm_tvl_usd(http, chain, &addr).await;

    let diff_json = serde_json::to_string(&diff).unwrap_or_else(|_| "{}".to_string());
    let is_new = storage
        .record_upgrade_event(
            chain,
            &addr,
            &target.program_slug,
            &target.project_name,
            target.max_bounty_usd,
            event_kind,
            old_impl.as_deref(),
            &new_addr,
            &tx_hash,
            block_num,
            &diff_json,
        )
        .await
        .unwrap_or(false);

    let mut updated_target = target.clone();
    if event_kind == "Upgraded" {
        let _ = storage.update_proxy_impl(chain, &addr, &new_addr).await;
        updated_target.proxy_impl = Some(new_addr.clone());
        let mut guard = scope.write().await;
        if let Some(entry) = guard.get_mut(&(chain, addr.clone())) {
            entry.proxy_impl = Some(new_addr.clone());
        }
    }

    if is_new {
        if event_kind == "Upgraded" && diff.is_immutable_only_redeploy {
            info!(
                chain = %chain,
                project = %target.project_name,
                proxy = %addr,
                "Suppressed Telegram alert for 0-line immutable-only proxy redeploy"
            );
            return;
        }

        let _ = alert_tx
            .send(RadarAlert::ContractUpgraded {
                chain,
                project: target.project_name,
                program_slug: target.program_slug,
                max_bounty_usd: target.max_bounty_usd,
                pay_to_submit: target.pay_to_submit,
                submission_fee_usd: target.submission_fee_usd,
                proxy_address: addr,
                event_kind: event_kind.to_string(),
                old_impl,
                new_impl: new_addr,
                tx_hash,
                block_or_slot: block_num,
                diff,
            })
            .await;

        // Immediately run Phase 2 invariant & bytecode scan against the freshly upgraded contract
        if let Ok((_, inv_alerts)) = scan_and_persist_one(http, storage, &updated_target).await {
            for ia in inv_alerts {
                let _ = alert_tx.send(ia).await;
            }
        }
    }
}

fn parse_first_word_address(data_hex: &str) -> Option<String> {
    let clean = data_hex.trim().strip_prefix("0x").unwrap_or(data_hex.trim());
    if clean.len() < 64 {
        return None;
    }
    parse_address_from_word(&clean[..64])
}

fn parse_second_word_address(data_hex: &str) -> Option<String> {
    let clean = data_hex.trim().strip_prefix("0x").unwrap_or(data_hex.trim());
    if clean.len() < 128 {
        return None;
    }
    parse_address_from_word(&clean[64..128])
}

async fn fetch_live_eip1967_impl(http: &Client, chain: Chain, proxy_addr: &str) -> Option<String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getStorageAt",
        "params": [proxy_addr, EIP1967_IMPL_SLOT, "latest"]
    });
    let resp = http
        .post(chain.rpc_url())
        .json(&body)
        .send()
        .await
        .ok()?
        .json::<serde_json::Value>()
        .await
        .ok()?;
    let word = resp["result"].as_str()?;
    parse_address_from_word(word)
}

pub fn classify_governance_or_merkle_topic(
    t0_lc: &str,
) -> Option<(&'static str, &'static str, bool)> {
    match t0_lc {
        TOPIC_MERKLE_ROOT_UPDATED_2 => {
            Some(("IN-SCOPE MERKLE / WHITELIST", "MerkleRootUpdated(bytes32,bytes32)", false))
        }
        TOPIC_MERKLE_ROOT_UPDATED_1 => {
            Some(("IN-SCOPE MERKLE / WHITELIST", "MerkleRootUpdated(bytes32)", false))
        }
        TOPIC_ROOT_UPDATED_1 => {
            Some(("IN-SCOPE MERKLE / WHITELIST", "RootUpdated(bytes32)", false))
        }
        TOPIC_ROOT_UPDATED_2 => {
            Some(("IN-SCOPE MERKLE / WHITELIST", "RootUpdated(bytes32,bytes32)", false))
        }
        TOPIC_MERKLE_ROOT_SET => {
            Some(("IN-SCOPE MERKLE / WHITELIST", "MerkleRootSet(bytes32)", false))
        }
        TOPIC_CLAIMABLE_MERKLE_ROOT_UPDATED => {
            Some(("IN-SCOPE MERKLE / WHITELIST", "ClaimableMerkleRootUpdated(bytes32)", false))
        }
        TOPIC_WHITELIST_UPDATED => {
            Some(("IN-SCOPE MERKLE / WHITELIST", "WhitelistUpdated(address,bool)", false))
        }
        TOPIC_PAUSED => Some(("IN-SCOPE ACCESS / PAUSE", "Paused(address)", true)),
        TOPIC_UNPAUSED => Some(("IN-SCOPE ACCESS / PAUSE", "Unpaused(address)", true)),
        TOPIC_OWNERSHIP_TRANSFERRED => {
            Some(("IN-SCOPE ACCESS / PAUSE", "OwnershipTransferred(address,address)", true))
        }
        TOPIC_ROLE_GRANTED => {
            Some(("IN-SCOPE ACCESS / PAUSE", "RoleGranted(bytes32,address,address)", true))
        }
        _ => None,
    }
}

fn summarize_gov_event_data(t0_lc: &str, topics: &[serde_json::Value], data_hex: &str) -> String {
    let clean = data_hex.trim().strip_prefix("0x").unwrap_or(data_hex.trim());
    match t0_lc {
        TOPIC_MERKLE_ROOT_UPDATED_2 | TOPIC_ROOT_UPDATED_2 if clean.len() >= 128 => {
            format!("Old Root: 0x{}\nNew Root: 0x{}", &clean[0..64], &clean[64..128])
        }
        TOPIC_MERKLE_ROOT_UPDATED_1
        | TOPIC_ROOT_UPDATED_1
        | TOPIC_MERKLE_ROOT_SET
        | TOPIC_CLAIMABLE_MERKLE_ROOT_UPDATED => {
            if let Some(t1) = topics.get(1).and_then(|v| v.as_str()) {
                format!("New Root: {t1}")
            } else if clean.len() >= 64 {
                format!("New Root: 0x{}", &clean[0..64])
            } else {
                format!("Data: {data_hex}")
            }
        }
        TOPIC_OWNERSHIP_TRANSFERRED => {
            let prev = topics
                .get(1)
                .and_then(|v| v.as_str())
                .and_then(parse_address_from_word)
                .unwrap_or_else(|| "?".to_string());
            let next = topics
                .get(2)
                .and_then(|v| v.as_str())
                .and_then(parse_address_from_word)
                .unwrap_or_else(|| "?".to_string());
            format!("Owner: {} -> {}", prev, next)
        }
        TOPIC_ROLE_GRANTED => {
            let role = topics.get(1).and_then(|v| v.as_str()).unwrap_or("?");
            let account = topics
                .get(2)
                .and_then(|v| v.as_str())
                .and_then(parse_address_from_word)
                .unwrap_or_else(|| "?".to_string());
            format!("Role: {}\nAccount: {}", role, account)
        }
        TOPIC_PAUSED | TOPIC_UNPAUSED => {
            let actor = parse_first_word_address(data_hex).unwrap_or_else(|| "?".to_string());
            format!("Actor: {}", actor)
        }
        _ => {
            let short = if data_hex.len() > 130 {
                &data_hex[..130]
            } else {
                data_hex
            };
            format!("Payload: {}", short)
        }
    }
}

pub fn should_suppress_intermediate_upgrade(
    event_kind: &str,
    new_addr: &str,
    live_impl: Option<&str>,
) -> bool {
    if event_kind != "Upgraded" {
        return false;
    }
    let Some(live) = live_impl else {
        return false;
    };
    !live.eq_ignore_ascii_case(new_addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_storage_setter_when_live_impl_differs() {
        assert!(should_suppress_intermediate_upgrade(
            "Upgraded",
            "0x1111111111111111111111111111111111111111",
            Some("0x24557a6f33333333333333333333333333333333")
        ));
    }

    #[test]
    fn allows_final_live_impl_and_rpc_fallback() {
        assert!(!should_suppress_intermediate_upgrade(
            "Upgraded",
            "0x24557a6f33333333333333333333333333333333",
            Some("0x24557A6F33333333333333333333333333333333")
        ));
        assert!(!should_suppress_intermediate_upgrade(
            "Upgraded",
            "0x1111111111111111111111111111111111111111",
            None
        ));
        assert!(!should_suppress_intermediate_upgrade(
            "BeaconUpgraded",
            "0x1111111111111111111111111111111111111111",
            Some("0x24557a6f33333333333333333333333333333333")
        ));
    }

    #[test]
    fn classifies_merkle_and_access_topics() {
        let (tag, name, hi) =
            classify_governance_or_merkle_topic(TOPIC_MERKLE_ROOT_UPDATED_2).unwrap();
        assert_eq!(tag, "IN-SCOPE MERKLE / WHITELIST");
        assert!(name.contains("MerkleRootUpdated"));
        assert!(!hi);

        let (tag2, name2, hi2) = classify_governance_or_merkle_topic(TOPIC_ROLE_GRANTED).unwrap();
        assert_eq!(tag2, "IN-SCOPE ACCESS / PAUSE");
        assert!(name2.contains("RoleGranted"));
        assert!(hi2);

        assert!(classify_governance_or_merkle_topic(TOPIC_UPGRADED).is_none());
    }
}
