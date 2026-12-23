//! Automatic `GitHub Repository -> Verified Mainnet Addresses` hydrator:
//! - Extracts GitHub `owner/repo` references from bounty scopes
//! - Resolves Solana mainnet Program IDs from `Anchor.toml` (`[programs.mainnet]`) & `declare_id!`
//! - Resolves EVM mainnet addresses from Foundry `broadcast/`, Hardhat `deployments/`, `addresses.json`, and `README.md`
//! - Enforces a strict anti-junk path filter (`test/mocks/sepolia/devnet`) + batched on-chain bytecode gate

use crate::cantina::extract_contracts_from_markdown;
use crate::sources::merge_contract_into_catalog;
use futures_util::future::join_all;
use hiruko_common::{BountyProgram, Chain, ScopedContract};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use tracing::info;

const JUNK_PATH_SEGMENTS: &[&str] = &[
    "test",
    "tests",
    "testing",
    "mock",
    "mocks",
    "sepolia",
    "goerli",
    "holesky",
    "ropsten",
    "rinkeby",
    "kovan",
    "mumbai",
    "amoy",
    "fuji",
    "devnet",
    "testnet",
    "localnet",
    "localhost",
    "31337",
    "11155111",
    "example",
    "examples",
    "archive",
    "deprecated",
    "legacy",
];

pub fn is_clean_deployment_path(path: &str) -> bool {
    let lc = path.to_ascii_lowercase();
    for seg in lc.split(&['/', '\\', '-', '_', '.'][..]) {
        if JUNK_PATH_SEGMENTS.contains(&seg) {
            return false;
        }
    }
    true
}

/// Extracts normalized `https://github.com/<owner>/<repo>` URLs from arbitrary text or asset URLs.
pub fn extract_github_repos(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | '|')
    }) {
        let t = tok.trim_end_matches('.');
        let Some(pos) = t.find("github.com/") else {
            continue;
        };
        let after = &t[pos + "github.com/".len()..];
        let mut segs = after.split(&['/', '?', '#'][..]).filter(|s| !s.is_empty());
        let Some(owner) = segs.next() else { continue };
        let Some(repo_raw) = segs.next() else { continue };
        let repo = repo_raw.trim_end_matches(".git");
        if owner.is_empty()
            || repo.is_empty()
            || matches!(
                owner.to_ascii_lowercase().as_str(),
                "orgs" | "topics" | "settings" | "security" | "features"
            )
        {
            continue;
        }
        let canon = format!("https://github.com/{owner}/{repo}");
        if seen.insert(canon.to_ascii_lowercase()) {
            out.push(canon);
        }
    }
    out
}

/// Parses Solana mainnet Program IDs from an `Anchor.toml` file (`[programs.mainnet]` / `[programs.mainnet-beta]`).
pub fn parse_anchor_toml_mainnet_programs(anchor_toml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_mainnet_section = false;
    for raw_line in anchor_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim().to_ascii_lowercase();
            in_mainnet_section = sec == "programs.mainnet" || sec == "programs.mainnet-beta";
            continue;
        }
        if !in_mainnet_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let name = k.trim().trim_matches('"').trim_matches('\'');
            let pid = v.trim().trim_matches('"').trim_matches('\'');
            if is_valid_solana_pubkey(pid) {
                out.push((pid.to_string(), format!("Anchor program `{name}`")));
            }
        }
    }
    out
}

/// Extracts `declare_id!("<base58>")` from Rust Solana program source files.
pub fn parse_rust_declare_ids(rs_source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for marker in ["declare_id!(\"", "solana_program::declare_id!(\"", "anchor_lang::declare_id!(\""] {
        let mut rest = rs_source;
        while let Some(idx) = rest.find(marker) {
            rest = &rest[idx + marker.len()..];
            if let Some(end_q) = rest.find('"') {
                let cand = &rest[..end_q];
                if is_valid_solana_pubkey(cand) && !out.contains(&cand.to_string()) {
                    out.push(cand.to_string());
                }
                rest = &rest[end_q + 1..];
            }
        }
    }
    out
}

/// Parses Foundry `broadcast/.../<chain_id>/run-latest.json` or Hardhat `deployments/<net>/*.json`.
pub fn parse_deployment_json_blob(path: &str, json_text: &str) -> Vec<(Chain, String, String)> {
    if !is_clean_deployment_path(path) {
        return vec![];
    }
    let Ok(val) = serde_json::from_str::<Value>(json_text) else {
        return vec![];
    };
    let mut out = Vec::new();
    let path_chain = infer_chain_from_repo_path(path);

    // 1. Foundry `run-latest.json`: `{"chain": 1, "transactions": [{"contractName": "...", "contractAddress": "0x..."}]}`
    if let Some(txs) = val.get("transactions").and_then(|v| v.as_array()) {
        let cid = val
            .get("chain")
            .and_then(|c| c.as_u64().or_else(|| c.as_str().and_then(|s| s.parse().ok())));
        let ch_opt = cid.and_then(Chain::from_evm_chain_id).or(path_chain);
        if let Some(ch) = ch_opt {
            for tx in txs {
                if let Some(addr) = tx.get("contractAddress").and_then(|a| a.as_str()) {
                    if is_valid_evm_address(addr) {
                        let cname = tx
                            .get("contractName")
                            .and_then(|n| n.as_str())
                            .unwrap_or("Foundry deployment");
                        out.push((ch, addr.to_ascii_lowercase(), cname.to_string()));
                    }
                }
            }
        }
    }

    // 2. Hardhat-deploy single contract file: `{"address": "0x..."}`
    if let (Some(ch), Some(addr)) = (path_chain, val.get("address").and_then(|a| a.as_str())) {
        if is_valid_evm_address(addr) {
            let fname = path
                .rsplit('/')
                .next()
                .unwrap_or("Deployment")
                .trim_end_matches(".json");
            out.push((ch, addr.to_ascii_lowercase(), fname.to_string()));
        }
    }

    // 3. Nested address manifest (`{"1": {"Vault": "0x..."}, "arbitrum": {"Router": "0x..."}}`)
    if let Some(obj) = val.as_object() {
        for (k, sub) in obj {
            let sub_chain = k
                .parse::<u64>()
                .ok()
                .and_then(Chain::from_evm_chain_id)
                .or_else(|| Chain::from_slug(k))
                .or(path_chain);
            if let Some(ch) = sub_chain {
                collect_addresses_from_value(ch, k, sub, &mut out);
            }
        }
    }

    out
}

fn collect_addresses_from_value(
    chain: Chain,
    label: &str,
    v: &Value,
    out: &mut Vec<(Chain, String, String)>,
) {
    match v {
        Value::String(s) if chain != Chain::Solana && is_valid_evm_address(s) => {
            if is_clean_deployment_path(label) {
                out.push((chain, s.to_ascii_lowercase(), label.to_string()));
            }
        }
        Value::Object(map) => {
            for (k, child) in map {
                if is_clean_deployment_path(k) {
                    collect_addresses_from_value(chain, k, child, out);
                }
            }
        }
        _ => {}
    }
}

fn infer_chain_from_repo_path(path: &str) -> Option<Chain> {
    let lc = path.to_ascii_lowercase();
    for seg in lc.split(&['/', '\\'][..]) {
        match seg {
            "1" | "mainnet" | "ethereum" | "eth" | "homestead" => return Some(Chain::Ethereum),
            "42161" | "arbitrum" | "arbitrum-one" | "arb" => return Some(Chain::Arbitrum),
            "8453" | "base" | "base-mainnet" => return Some(Chain::Base),
            "10" | "optimism" | "optimism-mainnet" | "op" => return Some(Chain::Optimism),
            _ => {}
        }
    }
    None
}

pub fn is_valid_evm_address(s: &str) -> bool {
    let t = s.trim();
    t.len() == 42
        && (t.starts_with("0x") || t.starts_with("0X"))
        && t[2..].chars().all(|c| c.is_ascii_hexdigit())
        && !t[2..].chars().all(|c| c == '0')
        && !t[2..].chars().all(|c| c.eq_ignore_ascii_case(&'f'))
}

pub fn is_valid_solana_pubkey(s: &str) -> bool {
    let t = s.trim();
    if !(32..=44).contains(&t.len()) {
        return false;
    }
    if t == "11111111111111111111111111111111"
        || t == "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS"
    {
        // Reject System Program and default Anchor scaffold placeholder ID!
        return false;
    }
    bs58::decode(t)
        .into_vec()
        .map(|b| b.len() == 32)
        .unwrap_or(false)
}

/// Hydrates GitHub repositories for programs that lack on-chain contract addresses (or all repos when `deep == true`),
/// verifying every candidate on mainnet via batched `eth_getCode` / `getMultipleAccounts`.
pub async fn hydrate_github_repositories(
    http: &Client,
    programs: &[BountyProgram],
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
    deep: bool,
) -> usize {
    let mut existing_counts: HashMap<String, usize> = HashMap::new();
    for c in contracts_map.values() {
        *existing_counts.entry(c.program_slug.clone()).or_default() += 1;
    }

    let max_repos = if deep { 120usize } else { 35usize };
    let mut repo_jobs: Vec<(BountyProgram, String)> = Vec::new();
    let mut seen_repos = HashSet::new();

    let mut sorted_progs: Vec<&BountyProgram> = programs.iter().collect();
    sorted_progs.sort_by(|a, b| b.max_bounty_usd.cmp(&a.max_bounty_usd));

    for p in sorted_progs {
        if p.github_repos.is_empty() {
            continue;
        }
        let has_contracts = existing_counts.get(&p.slug).copied().unwrap_or(0) > 0;
        if has_contracts && !deep {
            continue;
        }
        for repo in p.github_repos.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if seen_repos.insert(repo.to_ascii_lowercase()) {
                repo_jobs.push((p.clone(), repo.to_string()));
                if repo_jobs.len() >= max_repos {
                    break;
                }
            }
        }
        if repo_jobs.len() >= max_repos {
            break;
        }
    }

    if repo_jobs.is_empty() {
        return 0;
    }

    let mut candidates: Vec<(BountyProgram, Chain, String, String, String)> = Vec::new();
    for chunk in repo_jobs.chunks(8) {
        let futs = chunk
            .iter()
            .map(|(prog, repo)| fetch_repo_candidate_contracts(http, prog, repo));
        for list in join_all(futs).await {
            candidates.extend(list);
        }
    }

    if candidates.is_empty() {
        return 0;
    }

    let unique_pairs: Vec<(Chain, String)> = candidates
        .iter()
        .map(|(_, ch, addr, _, _)| (*ch, addr.clone()))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let verified = verify_mainnet_code_batch(http, &unique_pairs).await;
    let before = contracts_map.len();
    for (prog, ch, addr, desc, src_url) in candidates {
        if verified.contains(&(ch, addr.clone())) {
            merge_contract_into_catalog(
                contracts_map,
                ScopedContract {
                    chain: ch,
                    address: addr,
                    program_slug: prog.slug,
                    project_name: prog.project,
                    max_bounty_usd: prog.max_bounty_usd,
                    pay_to_submit: prog.pay_to_submit,
                    submission_fee_usd: prog.submission_fee_usd,
                    description: desc,
                    source_url: src_url,
                    proxy_impl: None,
                    parent_factory: None,
                },
            );
        }
    }
    let added = contracts_map.len().saturating_sub(before);
    if added > 0 {
        info!(
            repos_probed = repo_jobs.len(),
            verified_mainnet_contracts = added,
            "Hydrated verified mainnet contracts from GitHub repositories"
        );
    }
    added
}

async fn fetch_repo_candidate_contracts(
    http: &Client,
    prog: &BountyProgram,
    repo_url: &str,
) -> Vec<(BountyProgram, Chain, String, String, String)> {
    let mut out = Vec::new();
    let clean = repo_url
        .trim_start_matches("https://github.com/")
        .trim_matches('/');
    let mut segs = clean.split('/');
    let (Some(owner), Some(repo)) = (segs.next(), segs.next()) else {
        return out;
    };

    for branch in ["main", "master"] {
        // 1. Check `Anchor.toml` (Solana)
        let anchor_url =
            format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}/Anchor.toml");
        if let Ok(r) = http
            .get(&anchor_url)
            .timeout(std::time::Duration::from_secs(6))
            .send()
            .await
        {
            if r.status().is_success() {
                if let Ok(txt) = r.text().await {
                    for (pid, desc) in parse_anchor_toml_mainnet_programs(&txt) {
                        out.push((
                            prog.clone(),
                            Chain::Solana,
                            pid,
                            desc,
                            anchor_url.clone(),
                        ));
                    }
                }
            }
        }

        // 2. Check standard deployment manifests (`deployments.json`, `addresses.json`, `README.md`)
        for rel in ["deployments.json", "addresses.json", "contracts.json"] {
            let raw_u =
                format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{rel}");
            if let Ok(r) = http
                .get(&raw_u)
                .timeout(std::time::Duration::from_secs(6))
                .send()
                .await
            {
                if r.status().is_success() {
                    if let Ok(txt) = r.text().await {
                        for (ch, addr, desc) in parse_deployment_json_blob(rel, &txt) {
                            out.push((prog.clone(), ch, addr, desc, raw_u.clone()));
                        }
                    }
                }
            }
        }

        let readme_u =
            format!("https://raw.githubusercontent.com/{owner}/{repo}/{branch}/README.md");
        if let Ok(r) = http
            .get(&readme_u)
            .timeout(std::time::Duration::from_secs(6))
            .send()
            .await
        {
            if r.status().is_success() {
                if let Ok(txt) = r.text().await {
                    for (ch, addr, src) in extract_contracts_from_markdown(&txt) {
                        out.push((
                            prog.clone(),
                            ch,
                            addr,
                            format!("{repo} README"),
                            src,
                        ));
                    }
                    break;
                }
            }
        }
    }
    out
}

/// Batched on-chain verification gate: returns ONLY `(Chain, address)` pairs that hold live mainnet bytecode.
pub async fn verify_mainnet_code_batch(
    http: &Client,
    items: &[(Chain, String)],
) -> HashSet<(Chain, String)> {
    let mut verified = HashSet::new();
    if items.is_empty() {
        return verified;
    }

    let mut by_chain: HashMap<Chain, Vec<String>> = HashMap::new();
    for (ch, addr) in items {
        by_chain.entry(*ch).or_default().push(addr.clone());
    }

    for (chain, addrs) in by_chain {
        let rpc_url = chain.rpc_url();
        if chain == Chain::Solana {
            for chunk in addrs.chunks(50) {
                let req = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getMultipleAccounts",
                    "params": [chunk, { "encoding": "base64", "dataSlice": { "offset": 0, "length": 0 } }]
                });
                let Ok(resp) = http.post(&rpc_url).json(&req).send().await else {
                    break;
                };
                let Ok(val) = resp.json::<Value>().await else {
                    break;
                };
                if let Some(arr) = val.pointer("/result/value").and_then(|v| v.as_array()) {
                    for (addr, entry) in chunk.iter().zip(arr.iter()) {
                        if !entry.is_null() {
                            verified.insert((Chain::Solana, addr.clone()));
                        }
                    }
                }
            }
        } else {
            for chunk in addrs.chunks(30) {
                let batch: Vec<Value> = chunk
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        json!({
                            "jsonrpc": "2.0",
                            "id": i,
                            "method": "eth_getCode",
                            "params": [a, "latest"]
                        })
                    })
                    .collect();
                let Ok(resp) = http.post(&rpc_url).json(&batch).send().await else {
                    break;
                };
                let Ok(arr) = resp.json::<Vec<Value>>().await else {
                    break;
                };
                for it in arr {
                    let Some(idx) = it["id"].as_u64().map(|v| v as usize) else {
                        continue;
                    };
                    let Some(code) = it["result"].as_str() else {
                        continue;
                    };
                    let clean = code.trim_start_matches("0x");
                    if clean.len() > 4 && idx < chunk.len() {
                        verified.insert((chain, chunk[idx].clone()));
                    }
                }
            }
        }
    }
    verified
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anchor_toml_and_rejects_scaffold_placeholder() {
        let toml = r#"
[programs.localnet]
my_dex = "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS"

[programs.mainnet]
kamino_lend = "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD"
placeholder = "Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS"
"#;
        let res = parse_anchor_toml_mainnet_programs(toml);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].0, "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD");
    }

    #[test]
    fn parses_foundry_and_hardhat_deployments_while_blocking_testnets() {
        let foundry = r#"{
            "chain": 42161,
            "transactions": [
                { "contractName": "LendingPool", "contractAddress": "0x794a61358D6845594F94dc1DB02A252b5b4814aD" }
            ]
        }"#;
        let ok = parse_deployment_json_blob("broadcast/Deploy.s.sol/42161/run-latest.json", foundry);
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].0, Chain::Arbitrum);
        assert_eq!(ok[0].1, "0x794a61358d6845594f94dc1db02a252b5b4814ad");

        // Testnet / mock paths are strictly blocked
        let blocked = parse_deployment_json_blob("deployments/sepolia/LendingPool.json", foundry);
        assert!(blocked.is_empty());
        assert!(!is_clean_deployment_path("contracts/mocks/MockVault.json"));
    }

    #[test]
    fn extracts_normalized_github_repos() {
        let md = "Scope: https://github.com/morpho-org/morpho-blue/tree/main/src and https://github.com/jito-foundation/restaking.git.";
        let repos = extract_github_repos(md);
        assert_eq!(
            repos,
            vec![
                "https://github.com/morpho-org/morpho-blue".to_string(),
                "https://github.com/jito-foundation/restaking".to_string()
            ]
        );
    }
}
