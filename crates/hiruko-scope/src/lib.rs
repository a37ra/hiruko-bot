//! Phase 0: Universal 9-source bug-bounty catalog indexer (>90% Web3 coverage),
//! GitHub repo mainnet address hydrator, Factory top-TVL child expander, and multi-slot proxy hydrator.

pub mod cantina;
pub mod factory_expander;
pub mod github_hydrator;
pub mod sources;

use anyhow::{Context, Result};
use hiruko_common::{bounty_program_url, BountyProgram, Chain, RadarAlert, ScopedContract};
use hiruko_storage::Storage;
use reqwest::Client;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;
use tracing::{info, warn};

pub const IMMUNEFI_API_URL: &str = "https://immunefi.com/public-api/bounties.json";
/// EIP-1967 logic implementation storage slot: `bytes32(uint256(keccak256('eip1967.proxy.implementation')) - 1)`
pub const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
/// EIP-1967 beacon storage slot: `bytes32(uint256(keccak256('eip1967.proxy.beacon')) - 1)`
pub const EIP1967_BEACON_SLOT: &str =
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
/// Legacy ZeppelinOS implementation slot: `keccak256('org.zeppelinos.proxy.implementation')`
pub const OZ_LEGACY_IMPL_SLOT: &str =
    "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
/// EIP-1822 UUPS proxiable slot: `keccak256('PROXIABLE')`
pub const EIP1822_PROXIABLE_SLOT: &str =
    "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";

#[derive(Debug, Deserialize)]
struct RawProgram {
    #[serde(default)]
    slug: String,
    #[serde(default)]
    project: String,
    #[serde(rename = "maxBounty", default)]
    max_bounty: serde_json::Value,
    #[serde(rename = "isPaused", default)]
    is_paused: bool,
    #[serde(rename = "inviteOnly", default)]
    invite_only: bool,
    #[serde(default)]
    kyc: Option<bool>,
    #[serde(default)]
    ecosystem: Option<Vec<String>>,
    #[serde(default)]
    features: Option<Vec<String>>,
    #[serde(rename = "updatedDate", default)]
    updated_date: Option<String>,
    #[serde(default)]
    assets: Option<Vec<RawAsset>>,
}

#[derive(Debug, Deserialize)]
struct RawAsset {
    #[serde(default)]
    url: String,
    #[serde(rename = "type", default)]
    asset_type: String,
    #[serde(default)]
    description: Option<String>,
}

/// Curated mainnet Program IDs for major Solana protocols whose Immunefi entries point to GitHub source files.
const KNOWN_SOLANA_PROGRAM_IDS: &[(&str, &[(&str, &str)])] = &[
    (
        "raydium",
        &[
            ("675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8", "Raydium Liquidity Pool V4"),
            ("CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK", "Raydium Concentrated Liquidity (CLMM)"),
            ("CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C", "Raydium Standard AMM (CPMM)"),
        ],
    ),
    (
        "orca",
        &[("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc", "Orca Whirlpools")],
    ),
    (
        "wormhole",
        &[("worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth", "Wormhole Core Bridge")],
    ),
    (
        "kamino",
        &[("KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD", "Kamino Lend (klend)")],
    ),
    (
        "drift",
        &[("dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH", "Drift Protocol v2")],
    ),
];

pub struct ScopeSyncOptions {
    pub min_bounty_usd: i64,
    pub hydrate_proxies: bool,
    pub deep_github: bool,
    pub expand_factories: bool,
    pub crawl_self_hosted: bool,
}

impl Default for ScopeSyncOptions {
    fn default() -> Self {
        Self {
            min_bounty_usd: 1_000,
            hydrate_proxies: true,
            deep_github: false,
            expand_factories: false,
            crawl_self_hosted: true,
        }
    }
}

pub struct ScopeSyncSummary {
    pub programs_indexed: usize,
    pub self_hosted_programs: usize,
    pub contracts_indexed: usize,
    pub github_hydrated_contracts: usize,
    pub factory_expanded_contracts: usize,
    pub proxies_hydrated: usize,
    pub alerts: Vec<RadarAlert>,
}

pub async fn sync_immunefi_scope(
    storage: &Storage,
    min_bounty_usd: i64,
    hydrate_proxies: bool,
) -> Result<ScopeSyncSummary> {
    let opts = ScopeSyncOptions {
        min_bounty_usd,
        hydrate_proxies,
        ..Default::default()
    };
    sync_universal_scope(storage, &opts).await
}

pub async fn sync_universal_scope(
    storage: &Storage,
    opts: &ScopeSyncOptions,
) -> Result<ScopeSyncSummary> {
    let min_bounty_usd = opts.min_bounty_usd;
    let hydrate_proxies = opts.hydrate_proxies;
    let api_url = std::env::var("IMMUNEFI_API_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| IMMUNEFI_API_URL.to_string());

    let http = Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) HirukoRadar/0.1")
        .timeout(Duration::from_secs(25))
        .build()?;

    info!(url = %api_url, min_bounty_usd, "Fetching Immunefi bug bounty catalog");
    let raw_list: Vec<RawProgram> = http
        .get(&api_url)
        .send()
        .await
        .context("Immunefi HTTP request failed")?
        .error_for_status()
        .context("Immunefi HTTP non-200 status")?
        .json()
        .await
        .context("Failed to deserialize Immunefi JSON")?;

    let mut programs = Vec::new();
    let mut contracts_map: HashMap<(Chain, String), ScopedContract> = HashMap::new();

    for rp in raw_list {
        if rp.is_paused || rp.invite_only || rp.slug.trim().is_empty() {
            continue;
        }
        let max_bounty = match &rp.max_bounty {
            serde_json::Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)).unwrap_or(0),
            serde_json::Value::String(s) => s.parse::<i64>().unwrap_or(0),
            _ => 0,
        };
        if max_bounty < min_bounty_usd {
            continue;
        }

        let pay_to_submit = rp
            .features
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|f| f.to_ascii_lowercase().contains("pay to submit"));
        let ecosystems = rp.ecosystem.unwrap_or_default().join(",");
        let mut gh_repos_vec = Vec::new();
        if let Some(ref assets_ref) = rp.assets {
            for a in assets_ref {
                for g in github_hydrator::extract_github_repos(&a.url) {
                    if !gh_repos_vec.contains(&g) {
                        gh_repos_vec.push(g);
                    }
                }
            }
        }
        programs.push(BountyProgram {
            slug: rp.slug.clone(),
            project: rp.project.clone(),
            max_bounty_usd: max_bounty,
            kyc_required: rp.kyc.unwrap_or(false),
            pay_to_submit,
            submission_fee_usd: 0,
            ecosystems,
            updated_date: rp.updated_date.unwrap_or_default(),
            sources: "immunefi".to_string(),
            submission_url: bounty_program_url(&rp.slug),
            is_self_hosted: false,
            github_repos: gh_repos_vec.join(","),
        });

        if let Some(assets) = rp.assets {
            for a in assets {
                if a.asset_type != "smart_contract" && a.asset_type != "blockchain_dlt" {
                    continue;
                }
                if let Some((chain, addr)) = extract_chain_and_address(&a.url) {
                    contracts_map
                        .entry((chain, addr.clone()))
                        .or_insert_with(|| ScopedContract {
                            chain,
                            address: addr,
                            program_slug: rp.slug.clone(),
                            project_name: rp.project.clone(),
                            max_bounty_usd: max_bounty,
                            pay_to_submit,
                            submission_fee_usd: 0,
                            description: a.description.unwrap_or_default(),
                            source_url: a.url,
                            proxy_impl: None,
                            parent_factory: None,
                        });
                }
            }
        }

        let slug_lc = rp.slug.to_ascii_lowercase();
        for &(known_slug, progs) in KNOWN_SOLANA_PROGRAM_IDS {
            if slug_lc == known_slug || slug_lc.starts_with(&format!("{known_slug}-")) {
                for &(pid, desc) in progs {
                    contracts_map
                        .entry((Chain::Solana, pid.to_string()))
                        .or_insert_with(|| ScopedContract {
                            chain: Chain::Solana,
                            address: pid.to_string(),
                            program_slug: rp.slug.clone(),
                            project_name: rp.project.clone(),
                            max_bounty_usd: max_bounty,
                            pay_to_submit,
                            submission_fee_usd: 0,
                            description: desc.to_string(),
                            source_url: format!("https://solscan.io/account/{pid}"),
                            proxy_impl: None,
                            parent_factory: None,
                        });
                }
            }
        }
    }

    // 2. Merge Cantina public bounties & Spearbit/Cantina live competitions without duplicates
    let (cantina_progs, cantina_contracts) = cantina::merge_cantina_and_spearbit_scopes(
        &http,
        min_bounty_usd,
        &mut programs,
        &mut contracts_map,
    )
    .await;

    // 3. Merge curated TOML registry (`bounties_registry.toml` + `custom_scopes.toml`), Sherlock, Code4rena, HackenProof, CodeHawks
    let mut key_to_idx = sources::build_program_index(&programs);
    let registry_progs =
        sources::merge_toml_registries(min_bounty_usd, &mut programs, &mut key_to_idx, &mut contracts_map);
    let sherlock_progs =
        sources::merge_sherlock_scopes(&http, min_bounty_usd, &mut programs, &mut key_to_idx, &mut contracts_map).await;
    let c4_progs =
        sources::merge_code4rena_scopes(&http, min_bounty_usd, &mut programs, &mut key_to_idx).await;
    let hp_progs =
        sources::merge_hackenproof_and_hats_scopes(&http, min_bounty_usd, &mut programs, &mut key_to_idx).await;

    // 4. Off-platform self-hosted crawler (`DefiLlama TVL >= $2M` x `SECURITY.md` / `security.txt`)
    let (crawled_self_progs, _crawled_self_contracts) = if opts.crawl_self_hosted {
        sources::crawl_defillama_self_hosted_bounties(
            &http,
            min_bounty_usd,
            &mut programs,
            &mut key_to_idx,
            &mut contracts_map,
        )
        .await
    } else {
        (0, 0)
    };

    // 5. Hydrate GitHub repositories (`Anchor.toml` / Foundry / Hardhat / manifests) with strict mainnet bytecode gate
    let github_hydrated_contracts = github_hydrator::hydrate_github_repositories(
        &http,
        &programs,
        &mut contracts_map,
        opts.deep_github,
    )
    .await;

    // 6. Optional Factory -> Top-15 live-TVL child pool expansion
    let factory_expanded_contracts = if opts.expand_factories {
        factory_expander::expand_factory_top_tvl_children(&http, &mut contracts_map).await
    } else {
        0
    };

    let self_hosted_programs = programs.iter().filter(|p| p.is_self_hosted).count();
    let contracts: Vec<ScopedContract> = contracts_map.into_values().collect();
    let alerts = storage.upsert_scope_snapshot(&programs, &contracts).await?;
    info!(
        programs = programs.len(),
        self_hosted = self_hosted_programs,
        cantina_spearbit = cantina_progs,
        registry = registry_progs,
        sherlock = sherlock_progs,
        code4rena = c4_progs,
        hackenproof_codehawks = hp_progs,
        crawled_self_hosted = crawled_self_progs,
        contracts = contracts.len(),
        cantina_contracts,
        github_hydrated = github_hydrated_contracts,
        factory_expanded = factory_expanded_contracts,
        diff_alerts = alerts.len(),
        "Universal 9-source bug-bounty scope persisted to SQLite"
    );

    let mut proxies_hydrated = 0usize;
    if hydrate_proxies {
        proxies_hydrated = hydrate_evm_proxies(&http, storage).await.unwrap_or_else(|e| {
            warn!(error = %e, "Proxy hydration partially failed");
            0
        });
    }

    Ok(ScopeSyncSummary {
        programs_indexed: programs.len(),
        self_hosted_programs,
        contracts_indexed: contracts.len(),
        github_hydrated_contracts,
        factory_expanded_contracts,
        proxies_hydrated,
        alerts,
    })
}

/// Reads EIP-1967, Beacon, ZeppelinOS, and EIP-1822 proxy slots in JSON-RPC batches.
pub async fn hydrate_evm_proxies(http: &Client, storage: &Storage) -> Result<usize> {
    let all = storage.load_scoped_contracts().await?;
    let mut by_chain: HashMap<Chain, Vec<String>> = HashMap::new();
    for c in all {
        if c.chain.evm_chain_id().is_some() && c.proxy_impl.is_none() {
            by_chain.entry(c.chain).or_default().push(c.address);
        }
    }

    let max_per_chain: usize = std::env::var("HIRUKO_PROXY_HYDRATE_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);

    let mut found = 0usize;
    for (chain, addrs) in by_chain {
        let rpc_url = chain.rpc_url();
        for chunk in addrs.into_iter().take(max_per_chain).collect::<Vec<_>>().chunks(20) {
            let mut batch: Vec<serde_json::Value> = Vec::with_capacity(chunk.len() * 5);
            for (i, addr) in chunk.iter().enumerate() {
                let base = i * 5;
                for (off, slot) in [
                    EIP1967_IMPL_SLOT,
                    EIP1967_BEACON_SLOT,
                    OZ_LEGACY_IMPL_SLOT,
                    EIP1822_PROXIABLE_SLOT,
                ]
                .iter()
                .enumerate()
                {
                    batch.push(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": base + off,
                        "method": "eth_getStorageAt",
                        "params": [addr, slot, "latest"]
                    }));
                }
                // 5th batched check: custom proxy `implementation()` (0x5c60da1b), e.g. MapleProxyFactory
                batch.push(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": base + 4,
                    "method": "eth_call",
                    "params": [{ "to": addr, "data": "0x5c60da1b" }, "latest"]
                }));
            }

            let Ok(resp) = http.post(&rpc_url).json(&batch).send().await else {
                break;
            };
            let Ok(items) = resp.json::<Vec<serde_json::Value>>().await else {
                break;
            };

            let mut results: HashMap<usize, String> = HashMap::with_capacity(items.len());
            for item in items {
                if let (Some(id), Some(val)) = (
                    item["id"].as_u64().map(|v| v as usize),
                    item["result"].as_str(),
                ) {
                    results.insert(id, val.to_string());
                }
            }

            for (i, proxy_addr) in chunk.iter().enumerate() {
                let base = i * 5;
                let direct_impl = results
                    .get(&base)
                    .and_then(|w| parse_address_from_word(w))
                    .or_else(|| results.get(&(base + 2)).and_then(|w| parse_address_from_word(w)))
                    .or_else(|| results.get(&(base + 3)).and_then(|w| parse_address_from_word(w)))
                    .or_else(|| {
                        results
                            .get(&(base + 4))
                            .and_then(|w| parse_strict_abi_address(w))
                            .filter(|imp| imp != proxy_addr)
                    });

                if let Some(impl_addr) = direct_impl {
                    let _ = storage.update_proxy_impl(chain, proxy_addr, &impl_addr).await;
                    found += 1;
                    continue;
                }

                // If EIP-1967 Beacon slot is populated, query beacon.implementation() (0x5c60da1b)
                if let Some(beacon_addr) = results
                    .get(&(base + 1))
                    .and_then(|w| parse_address_from_word(w))
                {
                    if let Some(beacon_impl) = fetch_beacon_impl(http, &rpc_url, &beacon_addr).await
                    {
                        let _ = storage
                            .update_proxy_impl(chain, proxy_addr, &beacon_impl)
                            .await;
                        found += 1;
                        continue;
                    }
                }

                let _ = storage.update_proxy_impl(chain, proxy_addr, "").await;
            }
        }
    }
    info!(found, "Multi-slot EVM proxy hydration completed");
    Ok(found)
}

async fn fetch_beacon_impl(http: &Client, rpc_url: &str, beacon: &str) -> Option<String> {
    let req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{ "to": beacon, "data": "0x5c60da1b" }, "latest"]
    });
    let resp = http.post(rpc_url).json(&req).send().await.ok()?;
    let val: serde_json::Value = resp.json().await.ok()?;
    parse_address_from_word(val["result"].as_str()?)
}

pub fn parse_strict_abi_address(word_hex: &str) -> Option<String> {
    let clean = word_hex.trim().strip_prefix("0x").unwrap_or(word_hex.trim());
    if clean.len() != 64 || !clean[..24].chars().all(|c| c == '0') {
        return None;
    }
    parse_address_from_word(word_hex)
}

pub fn parse_address_from_word(word_hex: &str) -> Option<String> {
    let clean = word_hex.trim().strip_prefix("0x").unwrap_or(word_hex.trim());
    if clean.len() != 64 {
        return None;
    }
    let addr_part = &clean[24..64];
    if addr_part.chars().all(|c| c == '0') || !addr_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("0x{}", addr_part.to_ascii_lowercase()))
}

pub fn extract_chain_and_address(url: &str) -> Option<(Chain, String)> {
    let u = url.trim();
    let u_lc = u.to_ascii_lowercase();
    if u_lc.contains("sepolia")
        || u_lc.contains("goerli")
        || u_lc.contains("testnet")
        || u_lc.contains("devnet")
        || u_lc.contains("holesky")
    {
        return None;
    }

    let host_start = u_lc.find("://").map(|i| i + 3)?;
    let rest_lc = &u_lc[host_start..];
    let rest_orig = &u[host_start..];
    let slash = rest_lc.find('/')?;
    let host = &rest_lc[..slash];
    let path_orig = &rest_orig[slash..];

    let chain = if host == "etherscan.io" || host == "www.etherscan.io" {
        Chain::Ethereum
    } else if host == "arbiscan.io" || host == "www.arbiscan.io" {
        Chain::Arbitrum
    } else if host == "basescan.org" || host == "www.basescan.org" {
        Chain::Base
    } else if host == "optimistic.etherscan.io" {
        Chain::Optimism
    } else if host == "solscan.io"
        || host == "www.solscan.io"
        || host == "explorer.solana.com"
        || host == "solana.fm"
    {
        Chain::Solana
    } else {
        return None;
    };

    if chain == Chain::Solana {
        for seg in path_orig.split(&['/', '?', '#', '&'][..]) {
            if (32..=44).contains(&seg.len())
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() && c != '0' && c != 'O' && c != 'I' && c != 'l')
                && !seg.eq_ignore_ascii_case("verified-build")
            {
                return Some((Chain::Solana, seg.to_string()));
            }
        }
        None
    } else {
        let bytes = path_orig.as_bytes();
        if bytes.len() < 42 {
            return None;
        }
        for i in 0..=(bytes.len() - 42) {
            if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                let cand = &path_orig[i..i + 42];
                if cand[2..].chars().all(|c| c.is_ascii_hexdigit()) {
                    let after_ok = i + 42 == bytes.len() || !bytes[i + 42].is_ascii_hexdigit();
                    if after_ok {
                        return Some((chain, cand.to_ascii_lowercase()));
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_evm_and_solana_explorer_urls() {
        assert_eq!(
            extract_chain_and_address(
                "https://etherscan.io/address/0xbEb5Fc579115071764c7423A4f12eDde41f106Ed#code"
            ),
            Some((
                Chain::Ethereum,
                "0xbeb5fc579115071764c7423a4f12edde41f106ed".to_string()
            ))
        );
        assert_eq!(
            extract_chain_and_address(
                "https://arbiscan.io/address/0x489ee077994B6658eAfA855C308275EAd8097C4A"
            ),
            Some((
                Chain::Arbitrum,
                "0x489ee077994b6658eafa855c308275ead8097c4a".to_string()
            ))
        );
        assert_eq!(
            extract_chain_and_address(
                "https://basescan.org/token/0x060cb087a9730E13aa191f31A6d86bFF8DfcdCC0"
            ),
            Some((
                Chain::Base,
                "0x060cb087a9730e13aa191f31a6d86bff8dfcdcc0".to_string()
            ))
        );
        assert_eq!(
            extract_chain_and_address(
                "https://solscan.io/account/whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc"
            ),
            Some((
                Chain::Solana,
                "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc".to_string()
            ))
        );
        // Rejects devnet/sepolia
        assert!(extract_chain_and_address(
            "https://explorer.solana.com/address/6EZAJVrNQdnBJU6ULxXSDaEoK6fN7C3iXTCkZKRWDdGM?cluster=devnet"
        )
        .is_none());
        assert!(extract_chain_and_address(
            "https://sepolia.etherscan.io/address/0xbEb5Fc579115071764c7423A4f12eDde41f106Ed"
        )
        .is_none());
    }

    #[test]
    fn parses_eip1967_word() {
        assert_eq!(
            parse_address_from_word(
                "0x000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec7"
            ),
            Some("0xdac17f958d2ee523a2206206994597c13d831ec7".to_string())
        );
        assert!(parse_address_from_word(
            "0x0000000000000000000000000000000000000000000000000000000000000000"
        )
        .is_none());
    }
}
