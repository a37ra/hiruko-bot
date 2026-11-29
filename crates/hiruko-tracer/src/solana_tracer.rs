//! Solana forensic tracer: backward SOL lamport funder walk and forward SOL/bridge outflow tracker.

use crate::labels::{is_terminal_attribution, lookup_entity};
use anyhow::Result;
use hiruko_common::{
    Chain, CrossChainFootprint, EntityCategory, ForensicTraceReport, TraceEdge,
};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashSet;

pub async fn trace_solana_address(http: &Client, raw_pk: &str) -> Result<ForensicTraceReport> {
    let subject = raw_pk.trim().to_string();
    let rpc_url = Chain::Solana.rpc_url();
    let mut rep = ForensicTraceReport {
        subject_address: subject.clone(),
        primary_chain: Some(Chain::Solana),
        subject_label: lookup_entity(&subject).map(|t| t.label.to_string()),
        ..Default::default()
    };

    // Account balance & executable check
    if let Some((lamports, executable)) = fetch_solana_account_meta(http, &rpc_url, &subject).await {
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
    visited.insert(subject.clone());
    let mut curr = subject.clone();

    for hop in 1..=3u32 {
        if let Some(tag) = lookup_entity(&curr) {
            if is_terminal_attribution(tag.category) {
                rep.origin_gas_funder = Some(curr.clone());
                rep.origin_entity_label = Some(tag.label.to_string());
                break;
            }
        }
        let sigs = fetch_signatures(http, &rpc_url, &curr, 25).await;
        let Some(oldest_sig) = sigs.last().cloned() else {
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

    // Forward recent outflows (top 5 recent signatures)
    let recent_sigs = fetch_signatures(http, &rpc_url, &subject, 6).await;
    for sig in recent_sigs {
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

    Ok(rep)
}

async fn fetch_solana_account_meta(
    http: &Client,
    rpc_url: &str,
    pubkey: &str,
) -> Option<(u64, bool)> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [pubkey, { "encoding": "base64", "dataSlice": { "offset": 0, "length": 0 } }]
    });
    let resp: Value = http
        .post(rpc_url)
        .timeout(std::time::Duration::from_secs(6))
        .json(&req)
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    let val = &resp["result"]["value"];
    if val.is_null() {
        return Some((0, false));
    }
    Some((
        val["lamports"].as_u64().unwrap_or(0),
        val["executable"].as_bool().unwrap_or(false),
    ))
}

async fn fetch_signatures(
    http: &Client,
    rpc_url: &str,
    pubkey: &str,
    limit: usize,
) -> Vec<String> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignaturesForAddress",
        "params": [pubkey, { "limit": limit }]
    });
    let Ok(resp) = http
        .post(rpc_url)
        .timeout(std::time::Duration::from_secs(7))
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
                .filter_map(|x| x["signature"].as_str().map(|s| s.to_string()))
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

    // Funder is the account with the largest balance decrease in that transaction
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
        // ignore < 0.005 SOL fee-only tx
        return None;
    }

    // Check if any known bridge program was invoked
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

    // Otherwise find largest recipient gain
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
        .timeout(std::time::Duration::from_secs(7))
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
