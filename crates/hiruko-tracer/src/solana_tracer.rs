//! Solana forensic tracer:
//! - Automatic SPL Token / Token-2022 ATA-to-owner wallet unwrapping
//! - Backward SOL lamport funder walk & forward SOL/bridge outflow tracker
//! - 24h UTC operator timezone & OpSec leak fingerprinting
//! - Lightweight Solana live vault/account outflow drain watcher

use crate::drain_watcher::{fetch_live_prices, SharedScopeMap};
use crate::hacks_intel::compute_timezone_and_opsec;
use crate::labels::{is_terminal_attribution, lookup_entity};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hiruko_common::{
    Chain, CrossChainFootprint, DrainIncident, EntityCategory, ForensicTraceReport, RadarAlert,
    TraceEdge,
};
use hiruko_storage::Storage;
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::info;

const SPL_TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SPL_TOKEN_2022_PROGRAM: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

pub async fn trace_solana_address(http: &Client, raw_pk: &str) -> Result<ForensicTraceReport> {
    let initial = raw_pk.trim().to_string();
    let rpc_url = Chain::Solana.rpc_url();
    let mut subject = initial.clone();
    let mut rep = ForensicTraceReport {
        subject_address: initial.clone(),
        primary_chain: Some(Chain::Solana),
        subject_label: lookup_entity(&initial).map(|t| t.label.to_string()),
        ..Default::default()
    };

    // Account balance, executable check & SPL ATA-to-owner automatic unwrapping
    if let Some((lamports, executable, owner_opt)) =
        fetch_solana_account_meta_and_ata_owner(http, &rpc_url, &initial).await
    {
        if let Some(ata_owner) = owner_opt {
            rep.detected_patterns
                .push(format!("SPL_ATA_UNWRAPPED_TO_OWNER ({ata_owner})"));
            rep.backward_hops.push(TraceEdge {
                direction: "backward_funding".to_string(),
                hop: 0,
                chain: Chain::Solana,
                from: ata_owner.clone(),
                to: initial.clone(),
                from_label: lookup_entity(&ata_owner).map(|t| t.label.to_string()),
                to_label: rep.subject_label.clone(),
                asset: "ATA_OWNER".to_string(),
                amount_display: "spl_token_account".to_string(),
                tx_hash: String::new(),
                timestamp: 0,
                note: "SPL Token / Token-2022 ATA unwrapped to controlling wallet".to_string(),
            });
            subject = ata_owner;
        }
        rep.is_contract = executable;
        rep.cross_chain_presence.push(CrossChainFootprint {
            chain: Chain::Solana,
            native_balance: fmt_sol(lamports),
            tx_count: 0,
            is_contract: executable,
        });
    }

    // Backward SOL funding walk (up to 3 hops)
    let mut visited = HashSet::new();
    visited.insert(initial);
    visited.insert(subject.clone());
    let mut curr = subject.clone();
    let mut sampled_timestamps = Vec::new();

    for hop in 1..=3u32 {
        if let Some(tag) = lookup_entity(&curr) {
            if is_terminal_attribution(tag.category) {
                rep.origin_gas_funder = Some(curr.clone());
                rep.origin_entity_label = Some(tag.label.to_string());
                break;
            }
        }
        let sigs = fetch_signatures_with_times(http, &rpc_url, &curr, 25).await;
        if hop == 1 {
            for (_, ts) in &sigs {
                if *ts > 0 {
                    sampled_timestamps.push(*ts);
                }
            }
        }
        let Some((oldest_sig, _)) = sigs.last().cloned() else {
            break;
        };
        let Some((funder, delta_lamports, block_time)) =
            extract_sol_funder_from_tx(http, &rpc_url, &oldest_sig, &curr).await
        else {
            break;
        };
        let lbl = lookup_entity(&funder).map(|t| t.label.to_string());
        rep.backward_hops.push(TraceEdge {
            direction: "backward_funding".to_string(),
            hop,
            chain: Chain::Solana,
            from: funder.clone(),
            to: curr.clone(),
            from_label: lbl.clone(),
            to_label: lookup_entity(&curr).map(|t| t.label.to_string()),
            asset: "SOL".to_string(),
            amount_display: fmt_sol(delta_lamports),
            tx_hash: oldest_sig,
            timestamp: block_time,
            note: "Earliest sampled SOL funding".to_string(),
        });
        rep.origin_gas_funder = Some(funder.clone());
        if let Some(ref l) = lbl {
            rep.origin_entity_label = Some(l.clone());
        }
        if let Some(tag) = lookup_entity(&funder) {
            if is_terminal_attribution(tag.category) {
                if matches!(tag.category, EntityCategory::Bridge) {
                    rep.detected_patterns
                        .push(format!("PRE_HACK_GAS_FROM_BRIDGE ({})", tag.label));
                } else if matches!(tag.category, EntityCategory::Exchange) {
                    rep.detected_patterns
                        .push(format!("PRE_HACK_GAS_FROM_CEX ({})", tag.label));
                }
                break;
            }
        }
        if !visited.insert(funder.clone()) {
            break;
        }
        curr = funder;
    }

    // Forward recent outflows (top 6 recent signatures)
    let recent_sigs = fetch_signatures_with_times(http, &rpc_url, &subject, 6).await;
    for (sig, ts) in recent_sigs {
        if ts > 0 {
            sampled_timestamps.push(ts);
        }
        if let Some(edge) = extract_sol_outflow_from_tx(http, &rpc_url, &sig, &subject, 1).await {
            if let Some(tag) = lookup_entity(&edge.to) {
                if matches!(tag.category, EntityCategory::Bridge) {
                    let p = format!("CROSS_CHAIN_BRIDGE_EXIT ({})", tag.label);
                    if !rep.detected_patterns.contains(&p) {
                        rep.detected_patterns.push(p);
                    }
                } else if matches!(tag.category, EntityCategory::Exchange) {
                    let p = format!("CEX_DEPOSIT_ENDPOINT ({})", tag.label);
                    if !rep.detected_patterns.contains(&p) {
                        rep.detected_patterns.push(p);
                    }
                }
            }
            rep.forward_hops.push(edge);
        }
    }

    compute_timezone_and_opsec(&mut rep, &sampled_timestamps);
    Ok(rep)
}

/// Lightweight live Solana balance-depletion watcher for in-scope Solana vaults & treasuries.
/// Polls top high-bounty Solana accounts in a single batched `getMultipleAccounts` call every 60s
/// and triggers a forensic trace on sudden `>= 30%` & `>= $100k` SOL outflows.
pub fn spawn_solana_drain_watcher(
    scope: SharedScopeMap,
    storage: Storage,
    alert_tx: mpsc::Sender<RadarAlert>,
) {
    let min_drain_usd: u128 = std::env::var("HIRUKO_DRAIN_MIN_USD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let rpc_url = Chain::Solana.rpc_url();
    let http = Client::builder()
        .user_agent("Mozilla/5.0 HirukoSolanaDrain/2.0")
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_default();

    tokio::spawn(async move {
        let mut prev_lamports: HashMap<String, u64> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let targets: Vec<hiruko_common::ScopedContract> = {
                let guard = scope.read().await;
                let mut v: Vec<_> = guard
                    .iter()
                    .filter(|((ch, _), _)| *ch == Chain::Solana)
                    .map(|(_, c)| c.clone())
                    .collect();
                v.sort_by(|a, b| b.max_bounty_usd.cmp(&a.max_bounty_usd));
                v.truncate(80);
                v
            };
            if targets.is_empty() {
                continue;
            }
            let prices = fetch_live_prices(&http).await;
            let sol_usd = prices.sol_usd.max(1);

            for chunk in targets.chunks(40) {
                let pks: Vec<&str> = chunk.iter().map(|c| c.address.as_str()).collect();
                let req = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getMultipleAccounts",
                    "params": [pks, { "encoding": "base64", "dataSlice": { "offset": 0, "length": 0 } }]
                });
                let Ok(resp) = http.post(&rpc_url).json(&req).send().await else {
                    continue;
                };
                let Ok(val) = resp.json::<Value>().await else {
                    continue;
                };
                let Some(arr) = val["result"]["value"].as_array() else {
                    continue;
                };
                for (c, item) in chunk.iter().zip(arr.iter()) {
                    let cur_lamports = item["lamports"].as_u64().unwrap_or(0);
                    let prev = prev_lamports.insert(c.address.clone(), cur_lamports);
                    let Some(old_lamports) = prev else {
                        continue;
                    };
                    if old_lamports <= cur_lamports || old_lamports < 10_000_000_000 {
                        continue;
                    }
                    let drop_lamports = old_lamports - cur_lamports;
                    let drop_pct = (drop_lamports as u128).saturating_mul(100) / (old_lamports as u128);
                    let drop_usd = (drop_lamports as u128).saturating_mul(sol_usd as u128) / 1_000_000_000;
                    if drop_pct < 30 || drop_usd < min_drain_usd {
                        continue;
                    }

                    let recent = fetch_signatures_with_times(&http, &rpc_url, &c.address, 2).await;
                    let Some((sig, _)) = recent.first().cloned() else {
                        continue;
                    };
                    let Some(edge) =
                        extract_sol_outflow_from_tx(&http, &rpc_url, &sig, &c.address, 1).await
                    else {
                        continue;
                    };
                    if let Some(tag) = lookup_entity(&edge.to) {
                        if matches!(tag.category, EntityCategory::DefiRouter | EntityCategory::Exchange) {
                            continue;
                        }
                    }

                    info!(
                        project = %c.project_name,
                        account = %c.address,
                        suspect = %edge.to,
                        drop_pct,
                        drop_usd,
                        sig = %sig,
                        "SOLANA ANOMALOUS OUTFLOW DETECTED - RUNNING FORENSIC TRACE"
                    );

                    let trace = trace_solana_address(&http, &edge.to).await.unwrap_or_default();
                    let _ = storage.save_trace_report(Chain::Solana, &trace).await;

                    let mut signals = vec![format!("reserve_depletion_{drop_pct}pct")];
                    let mut score: u8 = if drop_pct >= 60 { 65 } else { 55 };
                    if trace.forward_hops.iter().any(|e| {
                        lookup_entity(&e.to).is_some_and(|t| {
                            matches!(
                                t.category,
                                EntityCategory::Bridge
                                    | EntityCategory::MixerPrivacy
                                    | EntityCategory::InstantSwap
                            )
                        })
                    }) {
                        score = score.saturating_add(25);
                        signals.push("bridge_or_swap_exit".to_string());
                    }

                    let incident = DrainIncident {
                        id: format!("solana:{}:{}:SOL", sig, c.address),
                        chain: Chain::Solana,
                        program_slug: c.program_slug.clone(),
                        project_name: c.project_name.clone(),
                        max_bounty_usd: c.max_bounty_usd,
                        victim_contract: c.address.clone(),
                        suspect_recipient: edge.to,
                        token_symbol: "SOL".to_string(),
                        amount_usd: drop_usd.min(i64::MAX as u128) as i64,
                        tx_hash: sig,
                        block_num: 0,
                        trace,
                        confidence_score: score.min(100),
                        confidence_signals: signals,
                    };
                    if storage.record_drain_incident(&incident).await.unwrap_or(false) {
                        let _ = alert_tx
                            .send(RadarAlert::AnomalousDrainDetected(Box::new(incident)))
                            .await;
                    }
                }
            }
        }
    });
}

/// Parses a 165B+ SPL Token or Token-2022 account and extracts its 32-byte `owner` pubkey (`data[32..64]`).
pub fn unwrap_spl_token_account_owner(program_owner: &str, data: &[u8]) -> Option<String> {
    if (program_owner == SPL_TOKEN_PROGRAM || program_owner == SPL_TOKEN_2022_PROGRAM)
        && data.len() >= 165
        && data[108] != 0
    {
        return Some(bs58::encode(&data[32..64]).into_string());
    }
    None
}

async fn fetch_solana_account_meta_and_ata_owner(
    http: &Client,
    rpc_url: &str,
    pubkey: &str,
) -> Option<(u64, bool, Option<String>)> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [pubkey, { "encoding": "base64", "dataSlice": { "offset": 0, "length": 165 } }]
    });
    let resp: Value = http
        .post(rpc_url)
        .timeout(Duration::from_secs(6))
        .json(&req)
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    let val = &resp["result"]["value"];
    if val.is_null() {
        return Some((0, false, None));
    }
    let lamports = val["lamports"].as_u64().unwrap_or(0);
    let executable = val["executable"].as_bool().unwrap_or(false);
    let owner_prog = val["owner"].as_str().unwrap_or("");
    let ata_owner = val["data"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|v| v.as_str())
        .and_then(|s| B64.decode(s).ok())
        .and_then(|raw| unwrap_spl_token_account_owner(owner_prog, &raw));
    Some((lamports, executable, ata_owner))
}

async fn fetch_signatures_with_times(
    http: &Client,
    rpc_url: &str,
    pubkey: &str,
    limit: usize,
) -> Vec<(String, u64)> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignaturesForAddress",
        "params": [pubkey, { "limit": limit }]
    });
    let Ok(resp) = http
        .post(rpc_url)
        .timeout(Duration::from_secs(7))
        .json(&req)
        .send()
        .await
    else {
        return vec![];
    };
    let Ok(val) = resp.json::<Value>().await else {
        return vec![];
    };
    val["result"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|x| x["err"].is_null())
                .filter_map(|x| {
                    let sig = x["signature"].as_str()?.to_string();
                    let ts = x["blockTime"].as_u64().unwrap_or(0);
                    Some((sig, ts))
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn extract_sol_funder_from_tx(
    http: &Client,
    rpc_url: &str,
    sig: &str,
    recipient: &str,
) -> Option<(String, u64, u64)> {
    let tx = fetch_tx(http, rpc_url, sig).await?;
    let keys = extract_account_keys(&tx)?;
    let pre = tx["meta"]["preBalances"].as_array()?;
    let post = tx["meta"]["postBalances"].as_array()?;
    let rec_idx = keys.iter().position(|k| k == recipient)?;
    let rec_gain = post
        .get(rec_idx)?
        .as_u64()?
        .checked_sub(pre.get(rec_idx)?.as_u64()?)?;
    if rec_gain == 0 {
        return None;
    }

    let mut best_sender: Option<(u64, String)> = None;
    for (idx, pk) in keys.iter().enumerate() {
        if pk == recipient {
            continue;
        }
        let pre_b = pre.get(idx).and_then(|v| v.as_u64()).unwrap_or(0);
        let post_b = post.get(idx).and_then(|v| v.as_u64()).unwrap_or(0);
        if pre_b > post_b {
            let drop = pre_b - post_b;
            if best_sender.as_ref().map(|(d, _)| drop > *d).unwrap_or(true) {
                best_sender = Some((drop, pk.clone()));
            }
        }
    }
    let (_, sender) = best_sender?;
    let ts = tx["blockTime"].as_u64().unwrap_or(0);
    Some((sender, rec_gain, ts))
}

async fn extract_sol_outflow_from_tx(
    http: &Client,
    rpc_url: &str,
    sig: &str,
    sender: &str,
    hop: u32,
) -> Option<TraceEdge> {
    let tx = fetch_tx(http, rpc_url, sig).await?;
    let keys = extract_account_keys(&tx)?;
    let pre = tx["meta"]["preBalances"].as_array()?;
    let post = tx["meta"]["postBalances"].as_array()?;
    let s_idx = keys.iter().position(|k| k == sender)?;
    let pre_s = pre.get(s_idx)?.as_u64()?;
    let post_s = post.get(s_idx)?.as_u64()?;
    if pre_s <= post_s + 5_000_000 {
        return None;
    }

    for k in &keys {
        if let Some(tag) = lookup_entity(k) {
            if matches!(tag.category, EntityCategory::Bridge) {
                return Some(TraceEdge {
                    direction: "forward_outflow".to_string(),
                    hop,
                    chain: Chain::Solana,
                    from: sender.to_string(),
                    to: k.clone(),
                    from_label: lookup_entity(sender).map(|t| t.label.to_string()),
                    to_label: Some(tag.label.to_string()),
                    asset: "SOL".to_string(),
                    amount_display: fmt_sol(pre_s - post_s),
                    tx_hash: sig.to_string(),
                    timestamp: tx["blockTime"].as_u64().unwrap_or(0),
                    note: "Cross-chain bridge invocation".to_string(),
                });
            }
        }
    }

    let mut best_rec: Option<(u64, String)> = None;
    for (idx, pk) in keys.iter().enumerate() {
        if pk == sender {
            continue;
        }
        let pre_b = pre.get(idx).and_then(|v| v.as_u64()).unwrap_or(0);
        let post_b = post.get(idx).and_then(|v| v.as_u64()).unwrap_or(0);
        if post_b > pre_b + 5_000_000 {
            let gain = post_b - pre_b;
            if best_rec.as_ref().map(|(g, _)| gain > *g).unwrap_or(true) {
                best_rec = Some((gain, pk.clone()));
            }
        }
    }
    let (gain, dest) = best_rec?;
    Some(TraceEdge {
        direction: "forward_outflow".to_string(),
        hop,
        chain: Chain::Solana,
        from: sender.to_string(),
        to: dest.clone(),
        from_label: lookup_entity(sender).map(|t| t.label.to_string()),
        to_label: lookup_entity(&dest).map(|t| t.label.to_string()),
        asset: "SOL".to_string(),
        amount_display: fmt_sol(gain),
        tx_hash: sig.to_string(),
        timestamp: tx["blockTime"].as_u64().unwrap_or(0),
        note: "SOL outflow".to_string(),
    })
}

async fn fetch_tx(http: &Client, rpc_url: &str, sig: &str) -> Option<Value> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getTransaction",
        "params": [sig, { "encoding": "json", "maxSupportedTransactionVersion": 1, "commitment": "confirmed" }]
    });
    let resp: Value = http
        .post(rpc_url)
        .timeout(Duration::from_secs(7))
        .json(&req)
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    let res = &resp["result"];
    if res.is_null() {
        None
    } else {
        Some(res.clone())
    }
}

fn extract_account_keys(tx: &Value) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let msg_keys = tx["transaction"]["message"]["accountKeys"].as_array()?;
    for k in msg_keys {
        if let Some(s) = k.as_str().or_else(|| k["pubkey"].as_str()) {
            out.push(s.to_string());
        }
    }
    if let Some(loaded_w) = tx["meta"]["loadedAddresses"]["writable"].as_array() {
        for k in loaded_w {
            if let Some(s) = k.as_str() {
                out.push(s.to_string());
            }
        }
    }
    if let Some(loaded_r) = tx["meta"]["loadedAddresses"]["readonly"].as_array() {
        for k in loaded_r {
            if let Some(s) = k.as_str() {
                out.push(s.to_string());
            }
        }
    }
    Some(out)
}

fn fmt_sol(lamports: u64) -> String {
    let whole = lamports / 1_000_000_000;
    let frac = (lamports % 1_000_000_000) / 100_000;
    format!("{whole}.{frac:04} SOL")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unwraps_spl_token_account_owner_wallet() {
        let mut ata = vec![0u8; 165];
        ata[32..64].copy_from_slice(&[7u8; 32]);
        ata[108] = 1; // Initialized
        let owner = unwrap_spl_token_account_owner(SPL_TOKEN_PROGRAM, &ata).unwrap();
        assert_eq!(owner, bs58::encode([7u8; 32]).into_string());
        assert!(unwrap_spl_token_account_owner("11111111111111111111111111111111", &ata).is_none());
    }
}
