//! Verified Solidity/Vyper source diff (Sourcify v2 + Blockscout v2 + optional Etherscan v2),
//! vendor-stripped normalized logic line filter, live proxy TVL estimator,
//! and EVM dispatcher 4-byte function selector diff for unverified contracts.

use anyhow::Result;
use hiruko_common::{Chain, DiffReport};
use reqwest::Client;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const VENDOR_PATH_MARKERS: &[&str] = &[
    "node_modules/",
    "@openzeppelin/",
    "openzeppelin-contracts",
    "forge-std/",
    "solmate/",
    "solady/",
    "lib/openzeppelin",
    "ds-test/",
];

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
        Some(a) => fetch_verified_sources(http, chain, chain_id, a).await,
        None => None,
    };
    let new_src = fetch_verified_sources(http, chain, chain_id, new_impl).await;

    rep.verified_old = old_src.is_some();
    rep.verified_new = new_src.is_some();
    if let Some(ref ns) = new_src {
        rep.contract_name = ns.contract_name.clone();
    }

    if let (Some(os), Some(ns)) = (old_src, new_src) {
        diff_source_trees(&os.files, &ns.files, &mut rep);
        rep.is_immutable_only_redeploy = rep.lines_added == 0
            && rep.lines_removed == 0
            && rep.added_selectors.is_empty()
            && rep.removed_selectors.is_empty();
    }

    rep
}

/// Fast single-batch USD TVL estimate on the proxy address (native ETH + canonical major tokens).
pub async fn estimate_evm_tvl_usd(http: &Client, chain: Chain, address: &str) -> i64 {
    let addr_clean = address.trim().strip_prefix("0x").unwrap_or(address.trim());
    if addr_clean.len() != 40 {
        return 0;
    }
    let tokens: &[(&str, u8, f64)] = match chain {
        Chain::Ethereum => &[
            ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6, 1.0),    // USDC
            ("0xdac17f958d2ee523a2206206994597c13d831ec7", 6, 1.0),    // USDT
            ("0x6b175474e89094c44da98b954eedeac495271d0f", 18, 1.0),   // DAI
            ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", 18, 3000.0), // WETH
            ("0x7f39c581f595b53c5cb19bd0b3f8da6c935e2ca0", 18, 3500.0), // wstETH
            ("0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", 8, 90000.0), // WBTC
        ],
        Chain::Arbitrum => &[
            ("0xaf88d065e77c8cc2239327c5edb3a432268e5831", 6, 1.0),    // USDC
            ("0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", 6, 1.0),    // USDT
            ("0x82af49447d8a07e3bd95bd0d56f35241523fbab1", 18, 3000.0), // WETH
            ("0x2f2a2543b76a4166549f7aab2e75bef0aefc5b0f", 8, 90000.0), // WBTC
        ],
        Chain::Base => &[
            ("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", 6, 1.0),    // USDC
            ("0x4200000000000000000000000000000000000006", 18, 3000.0), // WETH
            ("0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf", 8, 90000.0), // cbBTC
        ],
        Chain::Optimism => &[
            ("0x0b2c639c533813f4aa9d7837caf62653d097ff85", 6, 1.0),    // USDC
            ("0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", 6, 1.0),    // USDT
            ("0x4200000000000000000000000000000000000006", 18, 3000.0), // WETH
        ],
        Chain::Solana => return 0,
    };

    let call_data = format!("0x70a08231000000000000000000000000{}", addr_clean.to_ascii_lowercase());
    let mut batch = Vec::with_capacity(1 + tokens.len());
    batch.push(serde_json::json!({
        "jsonrpc": "2.0",
        "id": 0,
        "method": "eth_getBalance",
        "params": [address, "latest"]
    }));
    for (idx, (tok, _, _)) in tokens.iter().enumerate() {
        batch.push(serde_json::json!({
            "jsonrpc": "2.0",
            "id": idx + 1,
            "method": "eth_call",
            "params": [{ "to": tok, "data": call_data }, "latest"]
        }));
    }

    let rpc_url = chain.rpc_url();
    let Ok(resp) = http.post(&rpc_url).json(&batch).send().await else {
        return 0;
    };
    let Ok(items) = resp.json::<Vec<serde_json::Value>>().await else {
        return 0;
    };

    let mut total_usd = 0.0f64;
    for item in items {
        let Some(id) = item["id"].as_u64() else { continue };
        let Some(hex_res) = item["result"].as_str() else { continue };
        let raw = parse_u128_hex(hex_res);
        if raw == 0 {
            continue;
        }
        if id == 0 {
            total_usd += (raw as f64 / 1e18) * 3000.0;
        } else if let Some(&(_, dec, price)) = tokens.get((id - 1) as usize) {
            total_usd += (raw as f64 / 10f64.powi(dec as i32)) * price;
        }
    }
    total_usd.round() as i64
}

fn parse_u128_hex(s: &str) -> u128 {
    let clean = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    if clean.is_empty() || clean.len() > 64 {
        return 0;
    }
    let tail = if clean.len() > 32 {
        if clean[..clean.len() - 32].chars().any(|c| c != '0') {
            return u128::MAX;
        }
        &clean[clean.len() - 32..]
    } else {
        clean
    };
    u128::from_str_radix(tail, 16).unwrap_or(0)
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

fn blockscout_base_url(chain: Chain) -> Option<&'static str> {
    match chain {
        Chain::Ethereum => Some("https://eth.blockscout.com"),
        Chain::Arbitrum => Some("https://arbitrum.blockscout.com"),
        Chain::Base => Some("https://base.blockscout.com"),
        Chain::Optimism => Some("https://optimism.blockscout.com"),
        Chain::Solana => None,
    }
}

async fn fetch_verified_sources(
    http: &Client,
    chain: Chain,
    chain_id: u64,
    address: &str,
) -> Option<VerifiedBundle> {
    // 1. Sourcify API v2 (free, keyless)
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
                            files.insert(normalize_source_path(path), content.to_string());
                        }
                    }
                    if !files.is_empty() {
                        let cname = v["compilation"]["name"].as_str().map(|s| s.to_string());
                        return Some(VerifiedBundle {
                            contract_name: cname,
                            files,
                        });
                    }
                }
            }
        }
    }

    // 2. Blockscout v2 API fallback (free, keyless)
    if let Some(bs_host) = blockscout_base_url(chain) {
        let bs_url = format!("{}/api/v2/smart-contracts/{}", bs_host, address);
        if let Ok(resp) = http.get(&bs_url).send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<serde_json::Value>().await {
                    let mut files = BTreeMap::new();
                    let cname = v["name"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string());
                    if let Some(primary) = v["source_code"].as_str().filter(|s| !s.trim().is_empty())
                    {
                        let p = v["file_path"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(normalize_source_path)
                            .unwrap_or_else(|| {
                                format!(
                                    "{}.sol",
                                    cname.as_deref().unwrap_or("Contract")
                                )
                            });
                        files.insert(p, primary.to_string());
                    }
                    if let Some(extra) = v["additional_sources"].as_array() {
                        for item in extra {
                            if let (Some(fp), Some(sc)) =
                                (item["file_path"].as_str(), item["source_code"].as_str())
                            {
                                files.insert(normalize_source_path(fp), sc.to_string());
                            }
                        }
                    }
                    if !files.is_empty() {
                        return Some(VerifiedBundle {
                            contract_name: cname,
                            files,
                        });
                    }
                }
            }
        }
    }

    // 3. Optional Etherscan API v2 fallback if ETHERSCAN_API_KEY is configured
    let api_key = std::env::var("ETHERSCAN_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty())?;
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
    let trimmed = if raw_src.starts_with("{{") && raw_src.ends_with("}}") {
        &raw_src[1..raw_src.len() - 1]
    } else {
        raw_src
    };
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(sources) = parsed["sources"].as_object() {
            for (path, obj) in sources {
                if let Some(c) = obj["content"].as_str() {
                    files.insert(normalize_source_path(path), c.to_string());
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

fn normalize_source_path(path: &str) -> String {
    path.trim()
        .trim_start_matches("./")
        .trim_start_matches('/')
        .replace('\\', "/")
}

fn short_source_key(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_vendor_file(path: &str) -> bool {
    let lc = path.to_ascii_lowercase();
    VENDOR_PATH_MARKERS.iter().any(|m| lc.contains(m))
}

/// Strips block `/* ... */` and inline `// ...` comments while preserving logic lines.
fn normalize_logic_lines(src: &str) -> Vec<String> {
    let mut cleaned = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut in_block = false;
    let mut in_line = false;

    while i < bytes.len() {
        if in_block {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                in_block = false;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    cleaned.push('\n');
                }
                i += 1;
            }
        } else if in_line {
            if bytes[i] == b'\n' {
                in_line = false;
                cleaned.push('\n');
            }
            i += 1;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            in_block = true;
            i += 2;
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            in_line = true;
            i += 2;
        } else {
            cleaned.push(bytes[i] as char);
            i += 1;
        }
    }

    cleaned
        .lines()
        .map(str::trim)
        .filter(|l| !is_noise_or_boilerplate_line(l))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

fn is_noise_or_boilerplate_line(l: &str) -> bool {
    if l.is_empty() || l == "{" || l == "}" || l == "};" || l == ")" || l == ");" {
        return true;
    }
    if l.starts_with("pragma ") || l.starts_with("import ") || l.starts_with("import{") {
        return true;
    }
    let lc = l.to_ascii_lowercase();
    if (lc.contains("constant version") || lc.starts_with("string public constant version"))
        && lc.contains('=')
    {
        return true;
    }
    false
}

pub fn diff_source_trees(
    old_files: &BTreeMap<String, String>,
    new_files: &BTreeMap<String, String>,
    rep: &mut DiffReport,
) {
    let old_non_vendor: BTreeMap<String, String> = old_files
        .iter()
        .filter(|(k, _)| !is_vendor_file(k))
        .map(|(k, v)| (short_source_key(k).to_string(), v.clone()))
        .collect();
    let new_non_vendor: BTreeMap<String, String> = new_files
        .iter()
        .filter(|(k, _)| !is_vendor_file(k))
        .map(|(k, v)| (short_source_key(k).to_string(), v.clone()))
        .collect();

    let old_fns = collect_public_functions(&old_non_vendor);
    let new_fns = collect_public_functions(&new_non_vendor);
    rep.added_functions = new_fns.difference(&old_fns).cloned().collect();

    let all_keys: BTreeSet<&String> = old_non_vendor.keys().chain(new_non_vendor.keys()).collect();
    for k in all_keys {
        let o = old_non_vendor.get(k).map(|s| s.as_str()).unwrap_or("");
        let n = new_non_vendor.get(k).map(|s| s.as_str()).unwrap_or("");
        if o == n {
            continue;
        }
        let o_lines = normalize_logic_lines(o);
        let n_lines = normalize_logic_lines(n);
        if o_lines == n_lines {
            continue;
        }
        rep.files_changed += 1;
        let o_set: HashSet<&str> = o_lines.iter().map(String::as_str).collect();
        let n_set: HashSet<&str> = n_lines.iter().map(String::as_str).collect();
        for line in &n_lines {
            if !o_set.contains(line.as_str()) {
                rep.lines_added += 1;
                if rep.preview_lines.len() < 12 {
                    rep.preview_lines
                        .push(format!("+ [{}] {}", k, truncate(line, 90)));
                }
            }
        }
        for line in &o_lines {
            if !n_set.contains(line.as_str()) {
                rep.lines_removed += 1;
                if rep.preview_lines.len() < 12 {
                    rep.preview_lines
                        .push(format!("- [{}] {}", k, truncate(line, 90)));
                }
            }
        }
    }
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
        let normalized = normalize_logic_lines(src).join(" ");
        for chunk in normalized.split("function ") {
            let Some(end_sig) = chunk.find('{').or_else(|| chunk.find(';')) else {
                continue;
            };
            let sig = &chunk[..end_sig];
            if sig.contains("external") || sig.contains("public") {
                if let Some(paren) = sig.find('(') {
                    let name = sig[..paren].trim();
                    if !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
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
            if (next1 == 0x14 || next2 == 0x14)
                && sel != [0xff, 0xff, 0xff, 0xff]
                && sel != [0, 0, 0, 0]
            {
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
        let mut code = vec![0x80, 0x63, 0xa9, 0x05, 0x9c, 0xbb, 0x14, 0x7f];
        let mut push32_payload = [0u8; 32];
        push32_payload[0..6].copy_from_slice(&[0x63, 0x11, 0x22, 0x33, 0x44, 0x14]);
        code.extend_from_slice(&push32_payload);
        let sels = extract_dispatcher_selectors(&code);
        assert!(sels.contains("0xa9059cbb"));
        assert!(!sels.contains("0x11223344"));
    }

    #[test]
    fn detects_added_solidity_functions_and_strips_vendor_and_comments() {
        let mut old_f = BTreeMap::new();
        old_f.insert(
            "src/Vault.sol".to_string(),
            "// SPDX\npragma solidity ^0.8.20;\nimport {ERC20} from \"@openzeppelin/contracts/token/ERC20/ERC20.sol\";\ncontract Vault {\n  /* old comment */\n  function deposit(uint256 a) external {\n    bal += a;\n  }\n}".to_string(),
        );
        old_f.insert(
            "node_modules/@openzeppelin/contracts/token/ERC20/ERC20.sol".to_string(),
            "contract ERC20 { function transfer() external {} }".to_string(),
        );

        let mut new_f = BTreeMap::new();
        new_f.insert(
            "src/Vault.sol".to_string(),
            "// SPDX\npragma solidity ^0.8.24;\nimport {ERC20} from \"@openzeppelin/contracts/token/ERC20/ERC20.sol\";\ncontract Vault {\n  /* updated comment only */\n  function deposit(uint256 a) external {\n    bal += a;\n  }\n}".to_string(),
        );
        new_f.insert(
            "node_modules/@openzeppelin/contracts/token/ERC20/ERC20.sol".to_string(),
            "contract ERC20 { function transfer() external { /* changed vendor */ } uint256 x; }".to_string(),
        );

        let mut zero_rep = DiffReport::default();
        diff_source_trees(&old_f, &new_f, &mut zero_rep);
        assert_eq!(zero_rep.files_changed, 0);
        assert_eq!(zero_rep.lines_added, 0);
        assert_eq!(zero_rep.lines_removed, 0);

        new_f.insert(
            "src/Vault.sol".to_string(),
            "contract Vault {\n  function deposit(uint256 a) external {\n    bal += a;\n  }\n  function setOracle(address o) external {\n    oracle = o;\n  }\n}".to_string(),
        );
        let mut rep = DiffReport::default();
        diff_source_trees(&old_f, &new_f, &mut rep);
        assert_eq!(rep.files_changed, 1);
        assert_eq!(rep.added_functions, vec!["setOracle".to_string()]);
        assert!(rep.lines_added >= 2);
    }
}
