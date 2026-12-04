//! Real-time Solana upgradeable program watcher (`BPFLoaderUpgradeab1e11111111111111111111111`).
//! Watches confirmed BPF Loader Upgradeable transactions and alerts if any account key
//! matches an in-scope Solana Immunefi program ID.

use crate::evm_watcher::ScopeMap;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hiruko_common::{ws::run_resilient_ws_loop, Chain, DiffReport, RadarAlert};
use hiruko_scanner::scan_and_persist_one;
use hiruko_storage::Storage;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use tokio::sync::mpsc;
use tracing::{info, warn};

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

    // Solana runtime explicitly logs `Upgraded program <PROGRAM_ID>` on real BPF bytecode upgrades.
    // Ignore unrelated transactions that merely include an in-scope address in LUTs alongside SPL SetAuthority.
    if let Some(pid) = upgraded_prog {
        check_and_emit_solana_upgrade(
            &pid,
            "BpfProgramUpgraded",
            sig,
            slot,
            scope,
            storage,
            http,
            alert_tx,
        )
        .await;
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

    let diff = fetch_solana_elf_diff(http, storage, pid).await;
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SolanaElfMeta {
    elf_bytes: usize,
    instructions: Vec<String>,
}

/// Fetches the upgraded program's `ProgramData` ELF64 binary, extracts exact ELF size and
/// Anchor `"Instruction: <Name>"` markers, compares against the previous snapshot in SQLite KV,
/// and drops the temporary ELF buffer immediately to stay lean on low-RAM VMs.
async fn fetch_solana_elf_diff(http: &Client, storage: &Storage, pid: &str) -> DiffReport {
    let mut diff = DiffReport::default();
    let kv_key = format!("solana_elf_meta:{}", pid);
    let prev_meta: Option<SolanaElfMeta> = storage
        .get_kv(&kv_key)
        .await
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok());

    if let Some(ref prev) = prev_meta {
        diff.old_code_bytes = prev.elf_bytes;
    }

    let rpc_url = Chain::Solana.rpc_url();
    let Ok(prog_data_addr) = fetch_program_data_address(http, &rpc_url, pid).await else {
        warn!(program_id = %pid, "Failed to resolve Solana programData address");
        return diff;
    };

    let elf_summary = match fetch_and_analyze_program_elf(http, &rpc_url, &prog_data_addr).await {
        Ok(meta) => meta,
        Err(e) => {
            warn!(program_id = %pid, error = %e, "Failed to fetch Solana ProgramData ELF");
            return diff;
        }
    };

    diff.contract_name = Some("sBPF ELF64".to_string());
    diff.new_code_bytes = elf_summary.elf_bytes;

    let new_set: BTreeSet<String> = elf_summary.instructions.iter().cloned().collect();
    if let Some(prev) = prev_meta {
        let old_set: BTreeSet<String> = prev.instructions.iter().cloned().collect();
        let added: Vec<String> = new_set.difference(&old_set).cloned().collect();
        let removed: Vec<String> = old_set.difference(&new_set).cloned().collect();
        let delta = (elf_summary.elf_bytes as i64) - (prev.elf_bytes as i64);

        diff.added_functions = added.clone();
        diff.preview_lines.push(format!(
            "ProgramData: {} (ELF delta: {:+}B, {} Anchor instructions)",
            prog_data_addr,
            delta,
            new_set.len()
        ));
        if !added.is_empty() {
            diff.preview_lines.push(format!("+ New instructions: {}", added.join(", ")));
        }
        if !removed.is_empty() {
            diff.preview_lines.push(format!("- Removed instructions: {}", removed.join(", ")));
        }
        if added.is_empty() && removed.is_empty() {
            diff.preview_lines
                .push("No new/removed Anchor instruction names (internal logic patch)".to_string());
        }
    } else {
        diff.preview_lines.push(format!(
            "ProgramData: {} (first ELF snapshot: {}B, {} Anchor instructions)",
            prog_data_addr,
            elf_summary.elf_bytes,
            new_set.len()
        ));
        if !elf_summary.instructions.is_empty() {
            let sample = elf_summary
                .instructions
                .iter()
                .take(8)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            diff.preview_lines.push(format!("Sample instructions: {}", sample));
        }
    }

    if let Ok(json_meta) = serde_json::to_string(&elf_summary) {
        let _ = storage.set_kv(&kv_key, &json_meta).await;
    }

    diff
}

async fn fetch_program_data_address(
    http: &Client,
    rpc_url: &str,
    pid: &str,
) -> anyhow::Result<String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [pid, {"encoding": "jsonParsed"}]
    });
    let resp: Value = http.post(rpc_url).json(&body).send().await?.json().await?;
    resp["result"]["value"]["data"]["parsed"]["info"]["programData"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("programData field not found"))
}

async fn fetch_and_analyze_program_elf(
    http: &Client,
    rpc_url: &str,
    program_data_addr: &str,
) -> anyhow::Result<SolanaElfMeta> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [program_data_addr, {"encoding": "base64"}]
    });
    let resp: Value = http.post(rpc_url).json(&body).send().await?.json().await?;
    let b64_str = resp["result"]["value"]["data"][0]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("base64 ProgramData payload missing"))?;
    let raw = B64.decode(b64_str)?;
    // UpgradeableLoaderState::ProgramData has a 45-byte metadata prefix before the ELF64 binary.
    if raw.len() <= 45 {
        anyhow::bail!("ProgramData account too short ({} bytes)", raw.len());
    }
    let elf = &raw[45..];
    let elf_bytes = parse_elf64_exact_size(elf);
    let trimmed_elf = &elf[..elf_bytes.min(elf.len())];
    let instructions = extract_anchor_instructions(trimmed_elf);
    Ok(SolanaElfMeta {
        elf_bytes,
        instructions,
    })
}

/// Computes exact ELF64 binary size from header (`e_shoff + e_shentsize * e_shnum`),
/// falling back to trimmed non-zero length if the ELF header is absent or malformed.
pub fn parse_elf64_exact_size(elf: &[u8]) -> usize {
    if elf.len() >= 64 && &elf[0..4] == b"\x7fELF" && elf[4] == 2 {
        let e_shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap_or([0; 8])) as usize;
        let e_shentsize = u16::from_le_bytes(elf[58..60].try_into().unwrap_or([0; 2])) as usize;
        let e_shnum = u16::from_le_bytes(elf[60..62].try_into().unwrap_or([0; 2])) as usize;
        let exact = e_shoff.saturating_add(e_shentsize.saturating_mul(e_shnum));
        if exact >= 64 && exact <= elf.len() {
            return exact;
        }
    }
    let mut end = elf.len();
    while end > 0 && elf[end - 1] == 0 {
        end -= 1;
    }
    end
}

/// Scans raw sBPF ELF bytes for Anchor log markers `"Instruction: <Name>"`.
pub fn extract_anchor_instructions(elf: &[u8]) -> Vec<String> {
    const NEEDLE: &[u8] = b"Instruction: ";
    let mut set = BTreeSet::new();
    let mut i = 0;
    while i + NEEDLE.len() < elf.len() {
        if &elf[i..i + NEEDLE.len()] == NEEDLE {
            let start = i + NEEDLE.len();
            let mut end = start;
            while end < elf.len() && end - start < 64 {
                let b = elf[end];
                if b.is_ascii_alphanumeric() || b == b'_' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end > start {
                if let Ok(name) = std::str::from_utf8(&elf[start..end]) {
                    // Filter out noisy single-char fragments
                    if name.len() >= 2 && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
                        set.insert(name.to_string());
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_elf64_exact_size_with_trailing_zeros() {
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[40..48].copy_from_slice(&(1024u64).to_le_bytes()); // e_shoff
        buf[58..60].copy_from_slice(&(64u16).to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&(10u16).to_le_bytes()); // e_shnum
        // exact = 1024 + 64 * 10 = 1664 even though tail bytes are 0
        assert_eq!(parse_elf64_exact_size(&buf), 1664);
    }

    #[test]
    fn extracts_unique_anchor_instructions() {
        let data = b"\x00Instruction: BuyV3\x00Instruction: SellV3\nInstruction: BuyV3\x00Instruction: CollectCreatorFee\x00";
        let insns = extract_anchor_instructions(data);
        assert_eq!(insns, vec!["BuyV3", "CollectCreatorFee", "SellV3"]);
    }
}
