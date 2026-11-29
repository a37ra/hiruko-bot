//! Read-only Solana BPF Upgradeable Loader state and upgrade-authority verifier.

use anyhow::Result;
use base64::Engine;
use hiruko_common::{Chain, FindingSeverity, InvariantFinding, ScopedContract};
use reqwest::Client;
use serde_json::{json, Value};

const BPF_UPGRADEABLE_LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const SYSTEM_PROGRAM: &str = "11111111111111111111111111111111";
const KNOWN_MULTISIG_PROGRAMS: &[&str] = &[
    "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf", // Squads v4
    "SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu", // Squads v3
    "GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw", // SPL Governance
    "GovHgfDPyQ1GwazJTDY2avSVY8GGcpmCapmmCsymRaGe", // Marinade / custom SPL Gov instance
];

#[derive(Debug, Clone)]
pub struct SolanaScanOutcome {
    pub programdata_address: Option<String>,
    pub findings: Vec<InvariantFinding>,
}

pub async fn scan_solana_contract(http: &Client, c: &ScopedContract) -> Result<SolanaScanOutcome> {
    let rpc_url = Chain::Solana.rpc_url();
    let mut findings = Vec::new();

    let Some(acct) = get_account_slice(http, &rpc_url, &c.address, 64).await? else {
        findings.push(InvariantFinding {
            id: format!("solana:{}:SOLANA_MISSING_ACCOUNT", c.address),
            chain: Chain::Solana,
            program_slug: c.program_slug.clone(),
            project_name: c.project_name.clone(),
            max_bounty_usd: c.max_bounty_usd,
            scoped_address: c.address.clone(),
            target_address: c.address.clone(),
            severity: FindingSeverity::Medium,
            check_code: "SOLANA_MISSING_ACCOUNT".to_string(),
            title: format!("In-scope Solana account {} not found on mainnet", short_pk(&c.address)),
            summary: format!(
                "Account {} listed in {} scope returned null on Solana mainnet (closed or undeployed).",
                c.address, c.project_name
            ),
            evidence_json: json!({ "address": c.address }).to_string(),
        });
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    };

    let executable = acct["executable"].as_bool().unwrap_or(false);
    let owner = acct["owner"].as_str().unwrap_or("");
    if !executable || owner != BPF_UPGRADEABLE_LOADER {
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    }

    let Some(prog_bytes) = decode_b64_data(&acct["data"]) else {
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    };
    let Some((programdata_addr, _)) = parse_program_account(&prog_bytes) else {
        return Ok(SolanaScanOutcome {
            programdata_address: None,
            findings,
        });
    };

    let Some(pd_acct) = get_account_slice(http, &rpc_url, &programdata_addr, 64).await? else {
        findings.push(InvariantFinding {
            id: format!("solana:{}:SOLANA_MISSING_PROGRAMDATA", programdata_addr),
            chain: Chain::Solana,
            program_slug: c.program_slug.clone(),
            project_name: c.project_name.clone(),
            max_bounty_usd: c.max_bounty_usd,
            scoped_address: c.address.clone(),
            target_address: programdata_addr.clone(),
            severity: FindingSeverity::Critical,
            check_code: "SOLANA_MISSING_PROGRAMDATA".to_string(),
            title: format!("Upgradeable program {} missing ProgramData {}", short_pk(&c.address), short_pk(&programdata_addr)),
            summary: format!(
                "BPF Upgradeable Program {} points to ProgramData {} which does not exist on mainnet.",
                c.address, programdata_addr
            ),
            evidence_json: json!({
                "program": c.address,
                "programdata": programdata_addr,
            })
            .to_string(),
        });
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

    // Inspect upgrade authority if mutable and bounty >= $250k
    if let Some(auth_pk) = upgrade_auth_opt {
        if c.max_bounty_usd >= 250_000 {
            if let Ok(Some(auth_acct)) = get_account_slice(http, &rpc_url, &auth_pk, 32).await {
                let auth_owner = auth_acct["owner"].as_str().unwrap_or("");
                if auth_owner == SYSTEM_PROGRAM && !is_multisig_controlled(http, &rpc_url, &auth_pk).await {
                    findings.push(InvariantFinding {
                        id: format!("solana:{}:SOLANA_SINGLE_KEY_UPGRADE_AUTHORITY", c.address),
                        chain: Chain::Solana,
                        program_slug: c.program_slug.clone(),
                        project_name: c.project_name.clone(),
                        max_bounty_usd: c.max_bounty_usd,
                        scoped_address: c.address.clone(),
                        target_address: c.address.clone(),
                        severity: FindingSeverity::Medium,
                        check_code: "SOLANA_SINGLE_KEY_UPGRADE_AUTHORITY".to_string(),
                        title: format!(
                            "Solana program {} upgrade authority {} appears to be a direct wallet",
                            short_pk(&c.address),
                            short_pk(&auth_pk)
                        ),
                        summary: format!(
                            "Program {} (ProgramData {}, last deployed slot {}) has upgrade authority {} owned by System Program without Squads/SPL-Governance invocation in its latest transaction.",
                            c.address, programdata_addr, deploy_slot, auth_pk
                        ),
                        evidence_json: json!({
                            "program": c.address,
                            "programdata": programdata_addr,
                            "last_deploy_slot": deploy_slot,
                            "upgrade_authority": auth_pk,
                        })
                        .to_string(),
                    });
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

async fn get_account_slice(
    http: &Client,
    rpc_url: &str,
    pubkey: &str,
    length: usize,
) -> Result<Option<Value>> {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getAccountInfo",
        "params": [
            pubkey,
            {
                "encoding": "base64",
                "dataSlice": { "offset": 0, "length": length }
            }
        ]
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

/// Checks whether a System-owned PDA is governed by Squads v3/v4 or SPL Governance by inspecting its latest tx.
async fn is_multisig_controlled(http: &Client, rpc_url: &str, auth_pk: &str) -> bool {
    let sig_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getSignaturesForAddress",
        "params": [auth_pk, { "limit": 1 }]
    });
    let Ok(resp) = http.post(rpc_url).json(&sig_req).send().await else {
        return true; // fail closed (avoid false positive on RPC hiccup)
    };
    let Ok(val) = resp.json::<Value>().await else {
        return true;
    };
    let Some(sig) = val["result"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|x| x["signature"].as_str())
    else {
        return true; // 0 direct signatures often indicates an untouched PDA vault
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
        return true;
    };
    let Ok(tx_val) = tx_resp.json::<Value>().await else {
        return true;
    };
    let raw_str = tx_val["result"].to_string();
    KNOWN_MULTISIG_PROGRAMS.iter().any(|p| raw_str.contains(p))
}

fn decode_b64_data(data_field: &Value) -> Option<Vec<u8>> {
    let b64_str = data_field.as_array()?.first()?.as_str()?;
    base64::engine::general_purpose::STANDARD.decode(b64_str).ok()
}

fn short_pk(pk: &str) -> String {
    if pk.len() >= 12 {
        format!("{}..{}", &pk[..4], &pk[pk.len() - 4..])
    } else {
        pk.to_string()
    }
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
