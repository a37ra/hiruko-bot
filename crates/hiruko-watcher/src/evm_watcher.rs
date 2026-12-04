//! Real-time EVM proxy upgrade watcher (`Ethereum`, `Arbitrum`, `Base`, `Optimism`).
//! Subscribes globally by EIP-1967 upgrade topic0 hashes (~1-5 events/min chain-wide)
//! and filters emitting addresses in O(1) RAM against the Immunefi in-scope map.

use crate::source_diff::{compute_evm_upgrade_diff, estimate_evm_tvl_usd};
use hiruko_common::{ws::run_resilient_ws_loop, Chain, RadarAlert, ScopedContract};
use hiruko_scanner::scan_and_persist_one;
use hiruko_scope::parse_address_from_word;
use hiruko_storage::Storage;
use reqwest::Client;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::info;

pub const TOPIC_UPGRADED: &str =
    "0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b";
pub const TOPIC_BEACON_UPGRADED: &str =
    "0x1cf3b03a6cf19fa2baba4df148e9dcabedea7f8a5c07840e207e5c089be95d3e";
pub const TOPIC_ADMIN_CHANGED: &str =
    "0x7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f";
pub const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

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
                "topics": [[TOPIC_UPGRADED, TOPIC_BEACON_UPGRADED, TOPIC_ADMIN_CHANGED]]
            }
        ]
    })
    .to_string();

    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoRadar/0.1")
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_default();

    tokio::spawn(async move {
        let label = format!("evm-upgrades-{}", chain.as_str());
        run_resilient_ws_loop(label, ws_url, vec![sub_req], |txt| {
            let scope = scope.clone();
            let storage = storage.clone();
            let alert_tx = alert_tx.clone();
            let http = http.clone();
            async move {
                handle_evm_ws_frame(chain, &txt, &scope, &storage, &http, &alert_tx).await;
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
}
