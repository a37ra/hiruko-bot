//! Read-only Solana 16-detector invariant & binary audit engine (`SOL-001` .. `SOL-016`).

use crate::solana_edge_checks::{
    analyze_anchor_idl, analyze_sbpf_elf_binary, derive_anchor_idl_address,
    evaluate_spl_vault_findings, evaluate_squads_multisig_finding, evaluate_token2022_mint_findings,
    inspect_pyth_price_update_v2, inspect_switchboard_v2_aggregator, make_sol_finding,
    parse_address_lookup_table, parse_anchor_idl_account, parse_bpf_buffer_account,
    is_on_curve, parse_spl_token_account, parse_squads_multisig, parse_token2022_mint, short_sol_pk,
    ADDRESS_LOOKUP_TABLE_PROGRAM, PYTH_RECEIVER_PROGRAM, SPL_TOKEN_2022_PROGRAM, SPL_TOKEN_PROGRAM,
    SQUADS_V3_PROGRAM, SQUADS_V4_PROGRAM, SWITCHBOARD_V2_PROGRAM,
};
use anyhow::Result;
use base64::Engine;
use chrono::Utc;
use hiruko_common::{Chain, FindingSeverity, InvariantFinding, ScopedContract};
use reqwest::Client;
use serde_json::{json, Value};

const BPF_UPGRADEABLE_LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
const HOTFIX_WINDOW_SLOTS: u64 = 432_000; // ~48 hours at 400ms/slot

const KNOWN_MULTISIG_PROGRAMS: &[&str] = &[
    SQUADS_V4_PROGRAM,
    SQUADS_V3_PROGRAM,
    "GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw", // SPL Governance
    "GovHgfDPyQ1GwazJTDY2avSVY8GGcpmCapmmCsymRaGe", // Custom SPL Gov instance
];

#[derive(Debug, Clone)]
pub struct SolanaScanOutcome {
    pub programdata_address: Option<String>,
    pub findings: Vec<InvariantFinding>,
}

pub async fn scan_solana_contract(http: &Client, c: &ScopedContract) -> Result<SolanaScanOutcome> {
    let rpc_url = Chain::Solana.rpc_url();
    let mut findings = Vec::new();

    let Some(acct) = get_account_full_or_slice(http, &rpc_url, &c.address, Some(1024)).await? else {
        findings.push(make_sol_finding(
            c,
            &c.address,
            FindingSeverity::Info,
            "SOL-003",
            format!("In-scope Solana account {} not found on mainnet", short_sol_pk(&c.address)),
            format!(
                "Account {} listed in {} scope returned null on Solana mainnet (closed or undeployed).",
                c.address, c.project_name
            ),
            json!({ "address": c.address, "state": "missing" }),
        ));
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    };

    let executable = acct["executable"].as_bool().unwrap_or(false);
    let owner = acct["owner"].as_str().unwrap_or("");
    let raw_bytes = decode_b64_data(&acct["data"]).unwrap_or_default();

    // 1. Direct non-program account dispatching (Squads, Pyth, Switchboard, SPL Token / Token-2022, ALT)
    if owner == SQUADS_V4_PROGRAM || owner == SQUADS_V3_PROGRAM {
        if let Some(ms_info) = parse_squads_multisig(owner, &raw_bytes) {
            if let Some(f) = evaluate_squads_multisig_finding(c, &c.address, &c.address, &ms_info) {
                findings.push(f);
            }
        }
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    if owner == PYTH_RECEIVER_PROGRAM {
        if let Some(f) = inspect_pyth_price_update_v2(c, &c.address, &raw_bytes, Utc::now().timestamp()) {
            findings.push(f);
        }
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    if owner == SWITCHBOARD_V2_PROGRAM {
        if let Some(f) = inspect_switchboard_v2_aggregator(c, &c.address, &raw_bytes) {
            findings.push(f);
        }
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    if owner == SPL_TOKEN_2022_PROGRAM || owner == SPL_TOKEN_PROGRAM {
        let is_t22 = owner == SPL_TOKEN_2022_PROGRAM;
        if let Some(mint_rep) = parse_token2022_mint(&raw_bytes) {
            if is_t22 {
                findings.extend(evaluate_token2022_mint_findings(c, &c.address, &mint_rep));
            }
        } else if let Some(vault_rep) = parse_spl_token_account(is_t22, &raw_bytes) {
            let mut mint_fee_bps = None;
            if is_t22 {
                if let Ok(Some(mint_acct)) =
                    get_account_full_or_slice(http, &rpc_url, &vault_rep.mint, Some(512)).await
                {
                    if let Some(mbytes) = decode_b64_data(&mint_acct["data"]) {
                        if let Some(mrep) = parse_token2022_mint(&mbytes) {
                            mint_fee_bps = Some(mrep.transfer_fee_bps);
                        }
                    }
                }
            }
            findings.extend(evaluate_spl_vault_findings(c, &c.address, &vault_rep, mint_fee_bps));
        }
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    if owner == ADDRESS_LOOKUP_TABLE_PROGRAM {
        if let Some(alt_rep) = parse_address_lookup_table(&raw_bytes) {
            if alt_rep.deactivation_slot == u64::MAX {
                if let Some(ref auth_pk) = alt_rep.authority {
                    if is_direct_system_eoa(http, &rpc_url, auth_pk).await {
                        findings.push(make_sol_finding(
                            c,
                            &c.address,
                            FindingSeverity::Medium,
                            "SOL-015",
                            format!(
                                "Unfrozen Address Lookup Table {} controlled by single EOA {}",
                                short_sol_pk(&c.address),
                                short_sol_pk(auth_pk)
                            ),
                            format!(
                                "Active Address Lookup Table {} ({} entries) has unrevoked EOA authority {}, allowing unilateral entry extension or table deactivation.",
                                c.address, alt_rep.entry_count, auth_pk
                            ),
                            json!({
                                "alt": c.address,
                                "authority": auth_pk,
                                "entries": alt_rep.entry_count,
                            }),
                        ));
                    }
                }
            }
        }
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    // 2. BPF Upgradeable Loader accounts (Buffer tag=1 or Program tag=2)
    if owner != BPF_UPGRADEABLE_LOADER {
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    if !executable {
        if let Some((buf_auth, buf_code_len)) = parse_bpf_buffer_account(&raw_bytes) {
            findings.push(make_sol_finding(
                c,
                &c.address,
                FindingSeverity::Medium,
                "SOL-003",
                format!(
                    "Unclosed BPF staging Buffer {} ({}B) exposed in scope",
                    short_sol_pk(&c.address),
                    buf_code_len
                ),
                format!(
                    "Account {} is an open UpgradeableLoaderState::Buffer (authority: {}) holding staged SBF bytecode and reclaimable rent lamports.",
                    c.address,
                    buf_auth.as_deref().unwrap_or("none")
                ),
                json!({
                    "buffer": c.address,
                    "authority": buf_auth,
                    "staged_bytes": buf_code_len,
                }),
            ));
        }
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    let Some((programdata_addr, _)) = parse_program_account(&raw_bytes) else {
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    };

    // Fetch full ProgramData (with 64B header fallback if RPC caps large account transfer)
    let pd_acct_opt = match get_account_full_or_slice(http, &rpc_url, &programdata_addr, None).await {
        Ok(Some(v)) => Some(v),
        _ => get_account_full_or_slice(http, &rpc_url, &programdata_addr, Some(64)).await?,
    };

    let Some(pd_acct) = pd_acct_opt else {
        findings.push(make_sol_finding(
            c,
            &programdata_addr,
            FindingSeverity::Critical,
            "SOL-003",
            format!(
                "Upgradeable program {} missing ProgramData {}",
                short_sol_pk(&c.address),
                short_sol_pk(&programdata_addr)
            ),
            format!(
                "BPF Upgradeable Program {} points to ProgramData {} which does not exist on mainnet.",
                c.address, programdata_addr
            ),
            json!({
                "program": c.address,
                "programdata": programdata_addr,
            }),
        ));
        return Ok(SolanaScanOutcome {
            programdata_address: Some(programdata_addr),
            findings,
        });
    };

    let Some(pd_bytes) = decode_b64_data(&pd_acct["data"]) else {
        return Ok(SolanaScanOutcome {
            programdata_address: Some(programdata_addr),
            findings,
        });
    };
    let Some((deploy_slot, upgrade_auth_opt)) = parse_programdata_header(&pd_bytes) else {
        return Ok(SolanaScanOutcome {
            programdata_address: Some(programdata_addr),
            findings,
        });
    };

    let current_slot = fetch_current_slot(http, &rpc_url).await.unwrap_or(deploy_slot);
    let slots_since_deploy = current_slot.saturating_sub(deploy_slot);
    let is_recent_hotfix = current_slot > 0 && deploy_slot > 0 && slots_since_deploy <= HOTFIX_WINDOW_SLOTS;

    // 3. SOL-001 & SOL-002: Upgrade Authority & Squads v3/v4 Multisig Audit
    if let Some(auth_pk) = upgrade_auth_opt {
        if let Ok(Some(auth_acct)) = get_account_full_or_slice(http, &rpc_url, &auth_pk, Some(256)).await {
            let auth_owner = auth_acct["owner"].as_str().unwrap_or("");
            let auth_data = decode_b64_data(&auth_acct["data"]).unwrap_or_default();

            if auth_owner == SQUADS_V4_PROGRAM || auth_owner == SQUADS_V3_PROGRAM {
                if let Some(ms_info) = parse_squads_multisig(auth_owner, &auth_data) {
                    if let Some(f) = evaluate_squads_multisig_finding(c, &c.address, &auth_pk, &ms_info) {
                        findings.push(f);
                    }
                }
            } else if auth_owner == SYSTEM_PROGRAM {
                match inspect_multisig_governance(http, &rpc_url, &auth_pk).await {
                    // Only a key that lies on the ed25519 curve can be a plain wallet.
                    // Off-curve authorities are PDAs (Squads vaults, governance treasuries).
                    MultisigResolution::DirectEoa if is_on_curve(&auth_pk) => {
                        let sev = if c.max_bounty_usd >= 250_000 || is_recent_hotfix {
                            FindingSeverity::High
                        } else {
                            FindingSeverity::Medium
                        };
                        let hotfix_tag = if is_recent_hotfix {
                            format!(" (upgraded <48h ago at slot {})", deploy_slot)
                        } else {
                            String::new()
                        };
                        findings.push(make_sol_finding(
                            c,
                            &c.address,
                            sev,
                            "SOL-001",
                            format!(
                                "Solana program {} upgrade authority {} is a single EOA{}",
                                short_sol_pk(&c.address),
                                short_sol_pk(&auth_pk),
                                hotfix_tag
                            ),
                            format!(
                                "Program {} (ProgramData {}, deploy slot {}, age {} slots) has single-wallet upgrade authority {} without Squads or SPL Governance control.",
                                c.address, programdata_addr, deploy_slot, slots_since_deploy, auth_pk
                            ),
                            json!({
                                "program": c.address,
                                "programdata": programdata_addr,
                                "last_deploy_slot": deploy_slot,
                                "current_slot": current_slot,
                                "recent_hotfix_48h": is_recent_hotfix,
                                "upgrade_authority": auth_pk,
                            }),
                        ));
                    }
                    MultisigResolution::SquadsAccount(ms_pk) => {
                        if let Ok(Some(ms_acct)) =
                            get_account_full_or_slice(http, &rpc_url, &ms_pk, Some(256)).await
                        {
                            let ms_owner = ms_acct["owner"].as_str().unwrap_or("");
                            let ms_data = decode_b64_data(&ms_acct["data"]).unwrap_or_default();
                            if let Some(ms_info) = parse_squads_multisig(ms_owner, &ms_data) {
                                if let Some(f) =
                                    evaluate_squads_multisig_finding(c, &c.address, &ms_pk, &ms_info)
                                {
                                    findings.push(f);
                                }
                            }
                        }
                    }
                    MultisigResolution::DirectEoa | MultisigResolution::GovernedOrUnknown => {}
                }
            }
        }
    }

    // 4. SOL-005, SOL-013, SOL-016: SBF/ELF64 Binary Audit (if full ProgramData was fetched)
    let mut seen_codes: std::collections::HashSet<String> =
        findings.iter().map(|f| f.check_code.clone()).collect();
    if pd_bytes.len() > 109 {
        let elf = &pd_bytes[45..];
        let exact_len = parse_elf64_exact_size(elf).min(elf.len());
        for f in analyze_sbpf_elf_binary(c, &c.address, &programdata_addr, &elf[..exact_len]) {
            if seen_codes.insert(f.check_code.clone()) {
                findings.push(f);
            }
        }
    }
    drop(pd_bytes);

    // 5. SOL-004, SOL-006, SOL-007, SOL-014, SOL-016: Deterministic On-Chain Anchor IDL Audit
    if let Some(idl_pda) = derive_anchor_idl_address(&c.address) {
        if let Ok(Some(idl_acct)) = get_account_full_or_slice(http, &rpc_url, &idl_pda, None).await {
            if let Some(idl_bytes) = decode_b64_data(&idl_acct["data"]) {
                if let Some((idl_auth, idl_json)) = parse_anchor_idl_account(&idl_bytes) {
                    for f in analyze_anchor_idl(c, &c.address, &idl_pda, &idl_auth, &idl_json) {
                        if seen_codes.insert(f.check_code.clone()) {
                            findings.push(f);
                        }
                    }
                }
            }
        }
    }

    Ok(SolanaScanOutcome {
        programdata_address: Some(programdata_addr),
        findings,
    })
}

/// Parses `UpgradeableLoaderState::Program` (tag `2` u32 LE + 32-byte `programdata_address`).
pub fn parse_program_account(data: &[u8]) -> Option<(String, u32)> {
    if data.len() < 36 {
        return None;
    }
    let tag = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if tag != 2 {
        return None;
    }
    let pd = bs58::encode(&data[4..36]).into_string();
    Some((pd, tag))
}

/// Parses `UpgradeableLoaderState::ProgramData` header (`tag == 3` u32 LE, `slot` u64 LE, `Option<Pubkey>`).
pub fn parse_programdata_header(data: &[u8]) -> Option<(u64, Option<String>)> {
    if data.len() < 45 {
        return None;
    }
    let tag = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if tag != 3 {
        return None;
    }
    let mut slot_b = [0u8; 8];
    slot_b.copy_from_slice(&data[4..12]);
    let slot = u64::from_le_bytes(slot_b);
    let auth = match data[12] {
        0 => None,
        1 => Some(bs58::encode(&data[13..45]).into_string()),
        _ => return None,
    };
    Some((slot, auth))
}

fn parse_elf64_exact_size(elf: &[u8]) -> usize {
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

async fn fetch_current_slot(http: &Client, rpc_url: &str) -> Option<u64> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSlot",
        "params": [{ "commitment": "confirmed" }]
    });
    let resp: Value = http.post(rpc_url).json(&req).send().await.ok()?.json().await.ok()?;
    resp["result"].as_u64()
}

async fn get_account_full_or_slice(
    http: &Client,
    rpc_url: &str,
    pubkey: &str,
    slice_len: Option<usize>,
) -> Result<Option<Value>> {
    let cfg = match slice_len {
        Some(length) => json!({
            "encoding": "base64",
            "dataSlice": { "offset": 0, "length": length }
        }),
        None => json!({ "encoding": "base64" }),
    };
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [pubkey, cfg]
    });
    let mut last_err = anyhow::anyhow!("Solana getAccountInfo failed");
    for attempt in 0..3u64 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(400 * attempt)).await;
        }
        let resp = match http.post(rpc_url).json(&req).send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        if !resp.status().is_success() {
            last_err = anyhow::anyhow!("Solana RPC HTTP {}", resp.status());
            continue;
        }
        let parsed: Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        if parsed.get("error").is_some() {
            last_err = anyhow::anyhow!("Solana RPC error: {}", parsed["error"]);
            continue;
        }
        let val = &parsed["result"]["value"];
        if val.is_null() {
            return Ok(None);
        } else {
            return Ok(Some(val.clone()));
        }
    }
    Err(last_err)
}

enum MultisigResolution {
    DirectEoa,
    SquadsAccount(String),
    GovernedOrUnknown,
}

async fn is_direct_system_eoa(http: &Client, rpc_url: &str, pk: &str) -> bool {
    let Ok(Some(acct)) = get_account_full_or_slice(http, rpc_url, pk, Some(16)).await else {
        return false;
    };
    if acct["owner"].as_str().unwrap_or("") != SYSTEM_PROGRAM || !is_on_curve(pk) {
        return false;
    }
    matches!(
        inspect_multisig_governance(http, rpc_url, pk).await,
        MultisigResolution::DirectEoa
    )
}

/// Distinguishes a plain EOA wallet from a System-owned Squads v3/v4 Vault PDA or SPL Governance treasury,
/// and extracts the parent Squads multisig state account if present so `SOL-002` can verify its threshold.
async fn inspect_multisig_governance(
    http: &Client,
    rpc_url: &str,
    auth_pk: &str,
) -> MultisigResolution {
    let sig_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignaturesForAddress",
        "params": [auth_pk, { "limit": 1 }]
    });
    let Ok(resp) = http.post(rpc_url).json(&sig_req).send().await else {
        return MultisigResolution::GovernedOrUnknown;
    };
    let Ok(val) = resp.json::<Value>().await else {
        return MultisigResolution::GovernedOrUnknown;
    };
    let Some(sig) = val["result"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|x| x["signature"].as_str())
    else {
        return MultisigResolution::GovernedOrUnknown;
    };

    let tx_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "getTransaction",
        "params": [
            sig,
            {
                "encoding": "jsonParsed",
                "maxSupportedTransactionVersion": 1
            }
        ]
    });
    let Ok(tx_resp) = http.post(rpc_url).json(&tx_req).send().await else {
        return MultisigResolution::GovernedOrUnknown;
    };
    let Ok(tx_val) = tx_resp.json::<Value>().await else {
        return MultisigResolution::GovernedOrUnknown;
    };

    // Look for Squads v4 `multisigCreate` / `vaultTransactionExecute` first account (`multisig` state PDA)
    if let Some(ixs) = tx_val["result"]["transaction"]["message"]["instructions"].as_array() {
        for ix in ixs {
            let pid = ix["programId"].as_str().unwrap_or("");
            if pid == SQUADS_V4_PROGRAM || pid == SQUADS_V3_PROGRAM {
                if let Some(ms_acct) = ix["accounts"].as_array().and_then(|a| a.first()).and_then(|x| x.as_str()) {
                    return MultisigResolution::SquadsAccount(ms_acct.to_string());
                }
                return MultisigResolution::GovernedOrUnknown;
            }
        }
    }

    let raw_str = tx_val["result"].to_string();
    if KNOWN_MULTISIG_PROGRAMS.iter().any(|p| raw_str.contains(p)) {
        MultisigResolution::GovernedOrUnknown
    } else {
        MultisigResolution::DirectEoa
    }
}

fn decode_b64_data(data_field: &Value) -> Option<Vec<u8>> {
    let b64_str = data_field.as_array()?.first()?.as_str()?;
    base64::engine::general_purpose::STANDARD.decode(b64_str).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bpf_upgradeable_program_and_programdata_headers() {
        let mut prog = vec![2, 0, 0, 0]; // tag = 2 (Program)
        prog.extend_from_slice(&[7u8; 32]);
        let (pd, tag) = parse_program_account(&prog).unwrap();
        assert_eq!(tag, 2);
        assert_eq!(pd, bs58::encode([7u8; 32]).into_string());

        let mut pdata = vec![3, 0, 0, 0]; // tag = 3 (ProgramData)
        pdata.extend_from_slice(&310_000_000u64.to_le_bytes());
        pdata.push(1); // Some(authority)
        pdata.extend_from_slice(&[9u8; 32]);
        let (slot, auth) = parse_programdata_header(&pdata).unwrap();
        assert_eq!(slot, 310_000_000);
        assert_eq!(auth, Some(bs58::encode([9u8; 32]).into_string()));
    }
}
