//! Verified Solidity/Vyper source diff (Sourcify v2 + optional Etherscan v2)
//! and EVM dispatcher 4-byte function selector diff for unverified contracts.

use anyhow::Result;
use hiruko_common::{Chain, DiffReport};
use reqwest::Client;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub struct VerifiedBundle {
    pub contract_name: Option<String>,
    pub files: BTreeMap<String, String>,
}

pub async fn compute_evm_upgrade_diff(
    http: &Client,
    chain: Chain,
    old_impl: Option<&str>,
    new_impl: &str,
) -> DiffReport {
    let mut rep = DiffReport::default();
    let rpc_url = chain.rpc_url();

    if let Some(old_a) = old_impl.filter(|s| !s.is_empty()) {
        if let Ok(code) = fetch_evm_code(http, &rpc_url, old_a).await {
            rep.old_code_bytes = code.len();
            let old_sels = extract_dispatcher_selectors(&code);
            if let Ok(new_code) = fetch_evm_code(http, &rpc_url, new_impl).await {
                rep.new_code_bytes = new_code.len();
                let new_sels = extract_dispatcher_selectors(&new_code);
                rep.added_selectors = new_sels.difference(&old_sels).cloned().collect();
                rep.removed_selectors = old_sels.difference(&new_sels).cloned().collect();
            }
        }
    } else if let Ok(new_code) = fetch_evm_code(http, &rpc_url, new_impl).await {
        rep.new_code_bytes = new_code.len();
        rep.added_selectors = extract_dispatcher_selectors(&new_code).into_iter().collect();
    }

    let Some(chain_id) = chain.evm_chain_id() else {
        return rep;
    };

    let old_src = match old_impl.filter(|s| !s.is_empty()) {
        Some(a) => fetch_verified_sources(http, chain_id, a).await,
        None => None,
    };
    let new_src = fetch_verified_sources(http, chain_id, new_impl).await;

    rep.verified_old = old_src.is_some();
    rep.verified_new = new_src.is_some();
    if let Some(ref ns) = new_src {
        rep.contract_name = ns.contract_name.clone();
    }

    if let (Some(os), Some(ns)) = (old_src, new_src) {
        diff_source_trees(&os.files, &ns.files, &mut rep);
    }

    rep
}

async fn fetch_evm_code(http: &Client, rpc_url: &str, address: &str) -> Result<Vec<u8>> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getCode",
        "params": [address, "latest"]
    });
    let v: serde_json::Value = http.post(rpc_url).json(&body).send().await?.json().await?;
    let hex_str = v["result"].as_str().unwrap_or("0x");
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    Ok(hex::decode(clean).unwrap_or_default())
}

async fn fetch_verified_sources(
    http: &Client,
    chain_id: u64,
    address: &str,
) -> Option<VerifiedBundle> {
    // 1. Try Sourcify API v2 (free, no key needed)
    let sourcify_url = format!(
        "https://sourcify.dev/server/v2/contract/{}/{}?fields=sources,compilation",
        chain_id, address
    );
    if let Ok(resp) = http.get(&sourcify_url).send().await {
        if resp.status().is_success() {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(sources) = v["sources"].as_object() {
                    let mut files = BTreeMap::new();
                    for (path, obj) in sources {
                        if let Some(content) = obj["content"].as_str() {
                            files.insert(short_source_key(path), content.to_string());
                        }
                    }
                    if !files.is_empty() {
                        let cname = v["compilation"]["name"]
                            .as_str()
                            .map(|s| s.to_string());
                        return Some(VerifiedBundle {
                            contract_name: cname,
                            files,
                        });
                    }
                }
            }
        }
    }

    // 2. Optional Etherscan API v2 fallback if ETHERSCAN_API_KEY is configured
    let api_key = std::env::var("ETHERSCAN_API_KEY").ok().filter(|k| !k.trim().is_empty())?;
    let es_url = format!(
        "https://api.etherscan.io/v2/api?chainid={}&module=contract&action=getsourcecode&address={}&apikey={}",
        chain_id, address, api_key.trim()
    );
    let v: serde_json::Value = http.get(&es_url).send().await.ok()?.json().await.ok()?;
    let item = v["result"].as_array()?.first()?;
    let raw_src = item["SourceCode"].as_str().unwrap_or("").trim();
    if raw_src.is_empty() {
        return None;
    }
    let cname = item["ContractName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let mut files = BTreeMap::new();
    // Etherscan multi-file JSON often starts with `{{` and ends with `}}`
    let trimmed = if raw_src.starts_with("{{") && raw_src.ends_with("}}") {
        &raw_src[1..raw_src.len() - 1]
    } else {
        raw_src
    };
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(sources) = parsed["sources"].as_object() {
            for (path, obj) in sources {
                if let Some(c) = obj["content"].as_str() {
                    files.insert(short_source_key(path), c.to_string());
                }
            }
        }
    }
    if files.is_empty() {
        files.insert(
            cname.clone().unwrap_or_else(|| "Contract.sol".to_string()),
            raw_src.to_string(),
        );
    }
    Some(VerifiedBundle {
        contract_name: cname,
        files,
    })
}

fn short_source_key(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

pub fn diff_source_trees(
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
    rep: &mut DiffReport,
) {
    let old_fns = collect_public_functions(old_files);
    let new_fns = collect_public_functions(new_files);
    rep.added_functions = new_fns.difference(&old_fns).cloned().collect();

    let all_keys: BTreeSet<&String> = old_files.keys().chain(new_files.keys()).collect();
    for k in all_keys {
        let o = old_files.get(k).map(|s| s.as_str()).unwrap_or("");
        let n = new_files.get(k).map(|s| s.as_str()).unwrap_or("");
        if o == n {
            continue;
        }
        rep.files_changed += 1;
        let o_set: HashSet<&str> = o.lines().map(str::trim).filter(|l| !is_noise_line(l)).collect();
        let n_set: HashSet<&str> = n.lines().map(str::trim).filter(|l| !is_noise_line(l)).collect();
        for line in n.lines().map(str::trim).filter(|l| !is_noise_line(l)) {
            if !o_set.contains(line) {
                rep.lines_added += 1;
                if rep.preview_lines.len() < 12 {
                    rep.preview_lines.push(format!("+ [{}] {}", k, truncate(line, 90)));
                }
            }
        }
        for line in o.lines().map(str::trim).filter(|l| !is_noise_line(l)) {
            if !n_set.contains(line) {
                rep.lines_removed += 1;
                if rep.preview_lines.len() < 12 {
                    rep.preview_lines.push(format!("- [{}] {}", k, truncate(line, 90)));
                }
            }
        }
    }
}

fn is_noise_line(l: &str) -> bool {
    l.is_empty() || l.starts_with("//") || l.starts_with("/*") || l.starts_with('*') || l == "{" || l == "}"
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let part: String = s.chars().take(max).collect();
        format!("{part}..")
    }
}

fn collect_public_functions(files: &BTreeMap<String, String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for src in files.values() {
        let normalized = src.replace('\n', " ");
        for chunk in normalized.split("function ") {
            let Some(end_sig) = chunk.find('{').or_else(|| chunk.find(';')) else { continue };
            let sig = &chunk[..end_sig];
            if sig.contains("external") || sig.contains("public") {
                if let Some(paren) = sig.find('(') {
                    let name = sig[..paren].trim();
                    if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        out.insert(name.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Walks EVM runtime bytecode skipping PUSH1..PUSH32 immediate operands,
/// extracting 4-byte selectors pushed via `PUSH4 <sel>` right before `EQ` (`0x14`).
pub fn extract_dispatcher_selectors(bytecode: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut pc = 0usize;
    while pc < bytecode.len() {
        let op = bytecode[pc];
        if op == 0x63 && pc + 5 < bytecode.len() {
            let sel = &bytecode[pc + 1..=pc + 4];
            let next1 = bytecode.get(pc + 5).copied().unwrap_or(0);
            let next2 = bytecode.get(pc + 6).copied().unwrap_or(0);
            // Solidity: `DUP1 PUSH4 <sel> EQ` (`op == 0x63`, `next1 == 0x14`) or `PUSH4 <sel> DUP2 EQ` (`next2 == 0x14`)
            if (next1 == 0x14 || next2 == 0x14) && sel != [0xff, 0xff, 0xff, 0xff] && sel != [0, 0, 0, 0] {
                out.insert(format!("0x{}", hex::encode(sel)));
            }
            pc += 5;
        } else if (0x60..=0x7f).contains(&op) {
            let push_len = (op - 0x5f) as usize;
            pc += 1 + push_len;
        } else {
            pc += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_selectors_without_push_data_false_positives() {
        // DUP1 (0x80), PUSH4 0xa9059cbb, EQ (0x14), PUSH32 containing fake 0x63 0x11 0x22 0x33 0x44 0x14
        let mut code = vec![0x80, 0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14, 0x7f];
        let mut push32_payload = [0u8; 32];
        push32_payload[0..6].copy_from_slice(&[0x63, 0x11, 0x22, 0x33, 0x44, 0x14]);
        code.extend_from_slice(&push32_payload);
        let sels = extract_dispatcher_selectors(&code);
        assert!(sels.contains("0xa9059cbb"));
        assert!(!sels.contains("0x11223344"));
    }

    #[test]
    fn detects_added_solidity_functions_and_lines() {
        let mut old_f = BTreeMap::new();
        old_f.insert(
            "Vault.sol".to_string(),
            "contract Vault {\n  function deposit(uint256 a) external {\n    bal += a;\n  }\n}".to_string(),
        );
        let mut new_f = BTreeMap::new();
        new_f.insert(
            "Vault.sol".to_string(),
            "contract Vault {\n  function deposit(uint256 a) external {\n    bal += a;\n  }\n  function setOracle(address o) external {\n    oracle = o;\n  }\n}".to_string(),
        );
        let mut rep = DiffReport::default();
        diff_source_trees(&old_f, &new_f, &mut rep);
        assert_eq!(rep.files_changed, 1);
        assert_eq!(rep.added_functions, vec!["setOracle".to_string()]);
        assert!(rep.lines_added >= 2);
    }
}
