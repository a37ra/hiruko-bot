//! Real-time Solana upgradeable program watcher (`BPFLoaderUpgradeab1e11111111111111111111111`).
//! Watches confirmed BPF Loader Upgradeable transactions and alerts if any account key
//! matches an in-scope Solana Immunefi program ID.

use crate::evm_watcher::ScopeMap;
use hiruko_common::{ws::run_resilient_ws_loop, Chain, DiffReport, RadarAlert};
use hiruko_scanner::scan_and_persist_one;
use hiruko_storage::Storage;
use reqwest::Client;
use tokio::sync::mpsc;
use tracing::info;

pub const BPF_UPGRADEABLE_LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";

pub fn spawn_solana_upgrade_watcher(
    scope: ScopeMap,
    storage: Storage,
    alert_tx: mpsc::Sender<RadarAlert>,
) {
    let ws_url = Chain::Solana.ws_url();
    let sub_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "logsSubscribe",
        "params": [
            { "mentions": [BPF_UPGRADEABLE_LOADER] },
            { "commitment": "confirmed" }
        ]
    })
    .to_string();

    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoRadar/0.1")
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .unwrap_or_default();

    tokio::spawn(async move {
        run_resilient_ws_loop(
            "solana-bpf-upgrades".to_string(),
            ws_url,
            vec![sub_req],
            |txt| {
                let scope = scope.clone();
                let storage = storage.clone();
                let alert_tx = alert_tx.clone();
                let http = http.clone();
                async move {
                    handle_solana_frame(&txt, &scope, &storage, &http, &alert_tx).await;
                }
            },
        )
        .await;
    });
}

async fn handle_solana_frame(
    txt: &str,
    scope: &ScopeMap,
    storage: &Storage,
    http: &Client,
    alert_tx: &mpsc::Sender<RadarAlert>,
) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(txt) else { return };
    if v["method"] != "logsNotification" {
        return;
    }
    let res = &v["params"]["result"];
    let val = &res["value"];
    if !val["err"].is_null() {
        return;
    }
    let Some(sig) = val["signature"].as_str() else { return };
    if sig.chars().all(|c| c == '1') {
        return; // simulated probe
    }
    let logs = val["logs"].as_array().cloned().unwrap_or_default();
    let upgraded_prog = logs.iter().find_map(|l| {
        let s = l.as_str()?;
        s.strip_prefix("Upgraded program ").map(|p| p.trim().to_string())
    });

    let slot = res["context"]["slot"].as_u64().unwrap_or(0);

    // Fast path: Solana runtime explicitly logs `Upgraded program <PROGRAM_ID>` on BPF upgrades!
    if let Some(pid) = upgraded_prog {
        check_and_emit_solana_upgrade(&pid, "BpfProgramUpgraded", sig, slot, scope, storage, http, alert_tx).await;
        return;
    }

    // Also inspect rare Authority/Upgrade calls where logs mention Upgrade without the summary line
    let looks_like_upgrade = logs.iter().any(|l| {
        l.as_str()
            .map(|s| s.contains("Upgrade") || s.contains("SetAuthority"))
            .unwrap_or(false)
    });
    if !looks_like_upgrade {
        return;
    }

    let rpc_url = Chain::Solana.rpc_url();
    let req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getTransaction",
        "params": [sig, { "encoding": "json", "maxSupportedTransactionVersion": 1, "commitment": "confirmed" }]
    });
    let Ok(resp) = http.post(&rpc_url).json(&req).send().await else { return };
    let Ok(tx_json) = resp.json::<serde_json::Value>().await else { return };
    let Some(keys) = tx_json["result"]["transaction"]["message"]["accountKeys"].as_array() else {
        return;
    };
    for k in keys {
        let pk_opt = k.as_str().or_else(|| k["pubkey"].as_str());
        if let Some(pk) = pk_opt {
            check_and_emit_solana_upgrade(pk, "BpfUpgradeOrAuthorityTx", sig, slot, scope, storage, http, alert_tx).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn check_and_emit_solana_upgrade(
    pid: &str,
    event_kind: &str,
    sig: &str,
    slot: u64,
    scope: &ScopeMap,
    storage: &Storage,
    http: &Client,
    alert_tx: &mpsc::Sender<RadarAlert>,
) {
    let target_opt = {
        let guard = scope.read().await;
        guard.get(&(Chain::Solana, pid.to_string())).cloned()
    };
    let Some(target) = target_opt else { return };

    info!(
        project = %target.project_name,
        program_id = %pid,
        event = event_kind,
        slot,
        sig = %sig,
        "IN-SCOPE SOLANA PROGRAM UPGRADE DETECTED"
    );

    let diff = DiffReport::default();
    let diff_json = serde_json::to_string(&diff).unwrap_or_else(|_| "{}".to_string());
    let is_new = storage
        .record_upgrade_event(
            Chain::Solana,
            pid,
            &target.program_slug,
            &target.project_name,
            target.max_bounty_usd,
            event_kind,
            None,
            pid,
            sig,
            slot,
            &diff_json,
        )
        .await
        .unwrap_or(false);

    if is_new {
        let _ = alert_tx
            .send(RadarAlert::ContractUpgraded {
                chain: Chain::Solana,
                project: target.project_name.clone(),
                program_slug: target.program_slug.clone(),
                max_bounty_usd: target.max_bounty_usd,
                pay_to_submit: target.pay_to_submit,
                submission_fee_usd: target.submission_fee_usd,
                proxy_address: pid.to_string(),
                event_kind: event_kind.to_string(),
                old_impl: None,
                new_impl: pid.to_string(),
                tx_hash: sig.to_string(),
                block_or_slot: slot,
                diff,
            })
            .await;

        if let Ok((_, inv_alerts)) = scan_and_persist_one(http, storage, &target).await {
            for ia in inv_alerts {
                let _ = alert_tx.send(ia).await;
            }
        }
    }
}
