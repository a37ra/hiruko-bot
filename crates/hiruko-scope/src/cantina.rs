//! Cantina & Spearbit public bug-bounty and live audit competition scope fetcher.
//! Deduplicates strictly against Immunefi by canonical project key and `(Chain, address)`.

use crate::extract_chain_and_address;
use crate::github_hydrator::extract_github_repos;
use crate::sources::merge_csv_tokens;
use anyhow::Result;
use hiruko_common::{bounty_program_url, BountyProgram, Chain, ScopedContract};
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use tracing::{info, warn};

pub const CANTINA_BOUNTIES_URL: &str = "https://cantina.xyz/api/v0/bounties?limit=200";
pub const SPEARBIT_COMPETITIONS_URL: &str = "https://cantina.xyz/api/v0/competitions?limit=100";

#[derive(Debug, Deserialize)]
struct CantinaEntry {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(rename = "totalRewardPot", default)]
    total_reward_pot: serde_json::Value,
    #[serde(rename = "submissionFee", default)]
    submission_fee: serde_json::Value,
    #[serde(rename = "kycRequired", default)]
    kyc_required: Option<bool>,
    #[serde(rename = "createdAt", default)]
    created_at: Option<String>,
    #[serde(default)]
    company: Option<CantinaCompany>,
    #[serde(rename = "assetGroups", default)]
    asset_groups: Option<Vec<CantinaAssetGroup>>,
    #[serde(default)]
    instructions: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CantinaCompany {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    handle: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CantinaAssetGroup {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    hidden: Option<bool>,
    #[serde(default)]
    assets: Option<Vec<CantinaAsset>>,
    #[serde(rename = "subGroups", default)]
    sub_groups: Option<Vec<CantinaSubGroup>>,
    // Note: `outOfScope` is intentionally ignored so out-of-scope contracts are never indexed.
}

#[derive(Debug, Deserialize)]
struct CantinaSubGroup {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    assets: Option<Vec<CantinaAsset>>,
}

#[derive(Debug, Deserialize)]
struct CantinaAsset {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    reference: Option<String>,
    #[serde(default)]
    hidden: Option<bool>,
}

/// Curated canonical mainnet deployments for flagship Cantina/Spearbit bounties whose scope entries link to GitHub repositories.
const KNOWN_CANTINA_DEPLOYMENTS: &[(&str, &[(Chain, &str, &str)])] = &[
    (
        "uniswap",
        &[
            (
                Chain::Ethereum,
                "0x000000000004444c5dc75cb358380d2e3de08a90",
                "Uniswap v4 PoolManager",
            ),
            (
                Chain::Arbitrum,
                "0x360e68faccca8ca495c1b759fd9eee466db9fb32",
                "Uniswap v4 PoolManager",
            ),
            (
                Chain::Base,
                "0x498581ff718922c3f8e6a244956af099b2652b2b",
                "Uniswap v4 PoolManager",
            ),
            (
                Chain::Optimism,
                "0x9a13f98cb987694c9f086b1f5eb990eea8264ec3",
                "Uniswap v4 PoolManager",
            ),
            (
                Chain::Ethereum,
                "0x000000000022d473030f116ddee9f6b43ac78ba3",
                "Uniswap Permit2",
            ),
        ],
    ),
    (
        "morpho",
        &[
            (
                Chain::Ethereum,
                "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb",
                "Morpho Blue Singleton",
            ),
            (
                Chain::Base,
                "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb",
                "Morpho Blue Singleton",
            ),
        ],
    ),
    (
        "pendle",
        &[
            (
                Chain::Ethereum,
                "0x888888888889758f76e7103c6cbf23abbf58f946",
                "PendleRouterV4",
            ),
            (
                Chain::Arbitrum,
                "0x888888888889758f76e7103c6cbf23abbf58f946",
                "PendleRouterV4",
            ),
        ],
    ),
    (
        "euler",
        &[(
            Chain::Ethereum,
            "0x0c9a3dd6b8f28529d72d7f9ce918d493519ee383",
            "Ethereum Vault Connector (EVC)",
        )],
    ),
    (
        "lifinance",
        &[
            (
                Chain::Ethereum,
                "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae",
                "LI.FI Diamond",
            ),
            (
                Chain::Arbitrum,
                "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae",
                "LI.FI Diamond",
            ),
            (
                Chain::Base,
                "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae",
                "LI.FI Diamond",
            ),
            (
                Chain::Optimism,
                "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae",
                "LI.FI Diamond",
            ),
        ],
    ),
    (
        "pumpfun",
        &[
            (
                Chain::Solana,
                "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P",
                "Pump.fun Bonding Curve",
            ),
            (
                Chain::Solana,
                "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA",
                "PumpSwap AMM",
            ),
        ],
    ),
];

pub async fn merge_cantina_and_spearbit_scopes(
    http: &Client,
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
) -> (usize, usize) {
    // Map existing canonical project keys -> index in `programs` so duplicates across platforms merge cleanly
    let mut key_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, p) in programs.iter().enumerate() {
        let k = canonical_project_key(&p.project);
        if !k.is_empty() {
            key_to_idx.entry(k).or_insert(idx);
        }
        let ks = canonical_project_key(&p.slug);
        if !ks.is_empty() {
            key_to_idx.entry(ks).or_insert(idx);
        }
    }

    let before_progs = programs.len();
    let before_contracts = contracts_map.len();

    for offset in [0usize, 200] {
        let paged = format!("{CANTINA_BOUNTIES_URL}&offset={offset}");
        match fetch_and_merge_feed(
            http,
            &paged,
            "cantina",
            min_bounty_usd,
            programs,
            &mut key_to_idx,
            contracts_map,
        )
        .await
        {
            Ok(n) if n < 180 => break,
            Ok(_) => {}
            Err(e) => {
                if offset == 0 {
                    warn!(error = %e, "Cantina bounties sync skipped due to error");
                }
                break;
            }
        }
    }

    if let Err(e) = fetch_and_merge_feed(
        http,
        SPEARBIT_COMPETITIONS_URL,
        "spearbit",
        min_bounty_usd,
        programs,
        &mut key_to_idx,
        contracts_map,
    )
    .await
    {
        warn!(error = %e, "Spearbit/Cantina competitions sync skipped due to error");
    }

    let added_progs = programs.len().saturating_sub(before_progs);
    let added_contracts = contracts_map.len().saturating_sub(before_contracts);
    info!(
        added_programs = added_progs,
        added_unique_contracts = added_contracts,
        "Merged Cantina & Spearbit scopes (deduplicated)"
    );
    (added_progs, added_contracts)
}

async fn fetch_and_merge_feed(
    http: &Client,
    url: &str,
    source_prefix: &str,
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
) -> Result<usize> {
    let entries: Vec<CantinaEntry> = http
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let raw_count = entries.len();

    for entry in entries {
        let entry_id = entry.id.unwrap_or_default();
        let entry_name = entry.name.unwrap_or_default();
        let entry_kind = entry.kind.unwrap_or_default();
        let st = entry.status.unwrap_or_default().to_ascii_lowercase();
        if st != "live" && st != "active" {
            continue;
        }
        if entry_kind.eq_ignore_ascii_case("private_bounty") || entry_id.trim().is_empty() {
            continue;
        }
        let max_pot = parse_pot(&entry.total_reward_pot);
        if max_pot < min_bounty_usd {
            continue;
        }
        let cantina_fee_usd = parse_pot(&entry.submission_fee).max(0);
        let cantina_paid = cantina_fee_usd > 0;

        let company_handle = entry
            .company
            .as_ref()
            .and_then(|c| c.handle.as_deref())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let display_name = if !entry_name.trim().is_empty() {
            entry_name.trim().to_string()
        } else {
            entry
                .company
                .as_ref()
                .and_then(|c| c.name.as_deref())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| entry_id.clone())
        };

        let canon_name = canonical_project_key(&display_name);
        let canon_handle = canonical_project_key(&company_handle);

        // Merge ONLY by product/program name (`canon_name`), NEVER by `company.handle`
        // so separate sub-programs from one company (e.g. "Kiln V1 Bounty" vs "Kiln OmniVault Bounty")
        // keep their exact distinct scopes and reward caps!
        let existing_idx = (!canon_name.is_empty())
            .then(|| key_to_idx.get(&canon_name).copied())
            .flatten();

        let (prog_slug, prog_project, effective_bounty, eff_paid, eff_fee) =
            if let Some(idx) = existing_idx {
                let p = &mut programs[idx];
                if max_pot > p.max_bounty_usd {
                    p.max_bounty_usd = max_pot;
                }
                if !cantina_paid && p.pay_to_submit {
                    // Prefer FREE submission route if available across platforms
                    p.pay_to_submit = false;
                    p.submission_fee_usd = 0;
                }
                p.sources = merge_csv_tokens(&p.sources, source_prefix);
                p.ecosystems = merge_csv_tokens(&p.ecosystems, source_prefix);
                (
                    p.slug.clone(),
                    p.project.clone(),
                    p.max_bounty_usd,
                    p.pay_to_submit,
                    p.submission_fee_usd,
                )
            } else {
                let slug = format!("{source_prefix}:{}", entry_id);
                let idx = programs.len();
                programs.push(BountyProgram {
                    slug: slug.clone(),
                    project: display_name.clone(),
                    max_bounty_usd: max_pot,
                    kyc_required: entry.kyc_required.unwrap_or(false),
                    pay_to_submit: cantina_paid,
                    submission_fee_usd: cantina_fee_usd,
                    ecosystems: source_prefix.to_string(),
                    updated_date: entry.created_at.unwrap_or_default(),
                    sources: source_prefix.to_string(),
                    submission_url: bounty_program_url(&slug),
                    is_self_hosted: false,
                    github_repos: String::new(),
                });
                if !canon_name.is_empty() {
                    key_to_idx.insert(canon_name.clone(), idx);
                }
                (slug, display_name, max_pot, cantina_paid, cantina_fee_usd)
            };

        // Collect in-scope text blobs (strictly skipping `hidden` and `outOfScope`)
        let mut blobs: Vec<(String, String)> = Vec::new();
        if let Some(groups) = entry.asset_groups {
            for g in groups {
                if g.hidden.unwrap_or(false) {
                    continue;
                }
                let g_label = g.name.unwrap_or_default();
                if let Some(desc) = g.description {
                    blobs.push((g_label.clone(), desc));
                }
                if let Some(assets) = g.assets {
                    for a in assets {
                        if a.hidden.unwrap_or(false) {
                            continue;
                        }
                        let a_label = a.name.unwrap_or_else(|| g_label.clone());
                        let combined = format!(
                            "{}\n{}\n{}",
                            a_label,
                            a.description.unwrap_or_default(),
                            a.reference.unwrap_or_default()
                        );
                        blobs.push((a_label, combined));
                    }
                }
                if let Some(subs) = g.sub_groups {
                    for sg in subs {
                        let sg_label = sg.name.unwrap_or_else(|| g_label.clone());
                        if let Some(desc) = sg.description {
                            blobs.push((sg_label.clone(), desc));
                        }
                        if let Some(assets) = sg.assets {
                            for a in assets {
                                if a.hidden.unwrap_or(false) {
                                    continue;
                                }
                                let a_label = a.name.unwrap_or_else(|| sg_label.clone());
                                let combined = format!(
                                    "{}\n{}\n{}",
                                    a_label,
                                    a.description.unwrap_or_default(),
                                    a.reference.unwrap_or_default()
                                );
                                blobs.push((a_label, combined));
                            }
                        }
                    }
                }
            }
        }
        if let Some(inst) = entry.instructions {
            blobs.push(("Instructions".to_string(), inst));
        }

        let mut discovered_gh = Vec::new();
        for (label, text) in &blobs {
            for gh in extract_github_repos(text) {
                discovered_gh.push(gh);
            }
            for (chain, addr, src_url) in extract_contracts_from_markdown(text) {
                upsert_dedup_contract(
                    contracts_map,
                    ScopedContract {
                        chain,
                        address: addr,
                        program_slug: prog_slug.clone(),
                        project_name: prog_project.clone(),
                        max_bounty_usd: effective_bounty,
                        pay_to_submit: eff_paid,
                        submission_fee_usd: eff_fee,
                        description: truncate_desc(label),
                        source_url: src_url,
                        proxy_impl: None,
                        parent_factory: None,
                    },
                );
            }
        }

        if !discovered_gh.is_empty() {
            if let Some(&p_idx) = key_to_idx.get(&canon_name) {
                programs[p_idx].github_repos =
                    merge_csv_tokens(&programs[p_idx].github_repos, &discovered_gh.join(","));
            }
        }

        // Check curated deployments for GitHub-based flagship Cantina programs
        for &(key, list) in KNOWN_CANTINA_DEPLOYMENTS {
            if canon_name == key
                || canon_handle == key
                || canon_name.starts_with(key)
            {
                for &(chain, addr, desc) in list {
                    upsert_dedup_contract(
                        contracts_map,
                        ScopedContract {
                            chain,
                            address: addr.to_string(),
                            program_slug: prog_slug.clone(),
                            project_name: prog_project.clone(),
                            max_bounty_usd: effective_bounty,
                            pay_to_submit: eff_paid,
                            submission_fee_usd: eff_fee,
                            description: desc.to_string(),
                            source_url: chain.explorer_address_url(addr),
                            proxy_impl: None,
                            parent_factory: None,
                        },
                    );
                }
            }
        }
    }

    Ok(raw_count)
}

fn upsert_dedup_contract(
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
    cand: ScopedContract,
) {
    let key = (cand.chain, cand.address.clone());
    match contracts_map.get_mut(&key) {
        Some(existing) => {
            if cand.max_bounty_usd > existing.max_bounty_usd {
                existing.max_bounty_usd = cand.max_bounty_usd;
                existing.program_slug = cand.program_slug;
                existing.project_name = cand.project_name;
            }
        }
        None => {
            contracts_map.insert(key, cand);
        }
    }
}

/// Extracts explorer URLs and chain-labeled `0x...` addresses from markdown/text blobs.
pub fn extract_contracts_from_markdown(text: &str) -> Vec<(Chain, String, String)> {
    let mut out = Vec::new();
    // 1. Direct explorer URLs
    for token in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | '|')
    }) {
        if token.starts_with("http://") || token.starts_with("https://") {
            if let Some((ch, addr)) = extract_chain_and_address(token) {
                out.push((ch, addr, token.to_string()));
            }
        }
    }

    // 2. Line-contextual raw `0x` addresses (when line/header specifies chain and excludes testnets/unsupported L1s)
    let mut active_chain: Option<Chain> = None;
    for line in text.lines() {
        let lc = line.to_ascii_lowercase();
        if lc.contains("out of scope") || lc.contains("testnet") || lc.contains("sepolia") {
            continue;
        }
        if lc.starts_with('#') {
            active_chain = infer_chain_from_line(&lc);
        }
        let line_chain = infer_chain_from_line(&lc).or(active_chain);
        let Some(ch) = line_chain else { continue };
        if ch == Chain::Solana {
            continue;
        }
        // Reject lines mentioning unsupported EVM networks to prevent cross-chain misattribution
        if lc.contains("polygon")
            || lc.contains("matic")
            || lc.contains("bsc")
            || lc.contains("avalanche")
            || lc.contains("gnosis")
            || lc.contains("zksync")
            || lc.contains("linea")
            || lc.contains("scroll")
        {
            continue;
        }
        let bytes = line.as_bytes();
        if bytes.len() < 42 {
            continue;
        }
        let mut i = 0usize;
        while i + 42 <= bytes.len() {
            if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                let slice = &line[i..i + 42];
                if slice[2..].chars().all(|c| c.is_ascii_hexdigit()) {
                    let prev_ok = i == 0 || !bytes[i - 1].is_ascii_hexdigit();
                    let next_ok = i + 42 == bytes.len() || !bytes[i + 42].is_ascii_hexdigit();
                    if prev_ok && next_ok {
                        let addr = slice.to_ascii_lowercase();
                        if addr != "0x0000000000000000000000000000000000000000" {
                            let url = ch.explorer_address_url(&addr);
                            out.push((ch, addr, url));
                        }
                        i += 42;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }

    out
}

fn infer_chain_from_line(lc: &str) -> Option<Chain> {
    if lc.contains("arbitrum") {
        Some(Chain::Arbitrum)
    } else if lc.contains("optimism") || lc.contains("op mainnet") {
        Some(Chain::Optimism)
    } else if lc.contains("base mainnet") || lc.contains("on base") || lc.contains("| base |") || lc.starts_with("## base") {
        Some(Chain::Base)
    } else if lc.contains("ethereum") || lc.contains("eth mainnet") || lc.contains("l1 mainnet") {
        Some(Chain::Ethereum)
    } else {
        None
    }
}

pub fn canonical_project_key(raw: &str) -> String {
    let mut s = raw.to_ascii_lowercase();
    for noise in [
        "bug bounty",
        "bounty",
        "contracts",
        "protocol",
        "finance",
        "network",
        "labs",
    ] {
        s = s.replace(noise, " ");
    }
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

fn parse_pot(v: &serde_json::Value) -> i64 {
    match v {
        serde_json::Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        serde_json::Value::String(s) => s
            .trim()
            .parse::<f64>()
            .map(|f| f as i64)
            .unwrap_or(0),
        _ => 0,
    }
}

fn truncate_desc(s: &str) -> String {
    s.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_project_names_and_dedups_contracts() {
        assert_eq!(canonical_project_key("Pendle Bounty"), "pendle");
        assert_eq!(canonical_project_key("Pendle Finance"), "pendle");
        assert_eq!(canonical_project_key("Symbiotic Bug Bounty"), "symbiotic");
        assert_eq!(canonical_project_key("pump-fun"), "pumpfun");
        assert_eq!(canonical_project_key("Pump.fun"), "pumpfun");

        let md = "## Ethereum Mainnet\n| Vault | `0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb` |\nAlso [BaseScan](https://basescan.org/address/0x498581ff718922c3f8e6a244956af099b2652b2b)";
        let parsed = extract_contracts_from_markdown(md);
        assert!(parsed.iter().any(|(ch, a, _)| *ch == Chain::Ethereum && a == "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb"));
        assert!(parsed.iter().any(|(ch, a, _)| *ch == Chain::Base && a == "0x498581ff718922c3f8e6a244956af099b2652b2b"));
    }
}
