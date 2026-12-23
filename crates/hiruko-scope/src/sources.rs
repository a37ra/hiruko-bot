//! Universal multi-platform & self-hosted bug bounty aggregator (>90% Web3 coverage):
//! - Curated TOML registry (`bounties_registry.toml`) & user `custom_scopes.toml`
//! - Sherlock contests & live bug bounties
//! - Code4rena active audits & bounties
//! - HackenProof Web3 bug bounty programs
//! - Hats Finance & Cyfrin CodeHawks active pools
//! - DefiLlama (TVL >= $2M) x `SECURITY.md` / `/.well-known/security.txt` off-platform crawler

use crate::cantina::{canonical_project_key, extract_contracts_from_markdown};
use crate::github_hydrator::{extract_github_repos, verify_mainnet_code_batch};
use futures_util::future::join_all;
use hiruko_common::{bounty_program_url, BountyProgram, Chain, ScopedContract};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use tracing::{info, warn};

const EMBEDDED_REGISTRY_TOML: &str = include_str!("../../../bounties_registry.toml");

#[derive(Debug, Deserialize)]
struct RegistryFile {
    #[serde(default)]
    programs: Vec<RegistryProgram>,
}

#[derive(Debug, Deserialize)]
struct RegistryProgram {
    slug: String,
    project: String,
    #[serde(default)]
    max_bounty_usd: i64,
    #[serde(default)]
    kyc_required: bool,
    #[serde(default)]
    pay_to_submit: bool,
    #[serde(default)]
    submission_fee_usd: i64,
    #[serde(default)]
    is_self_hosted: bool,
    #[serde(default)]
    sources: String,
    #[serde(default)]
    ecosystems: String,
    #[serde(default)]
    submission_url: String,
    #[serde(default)]
    github_repos: String,
    #[serde(default)]
    contracts: Vec<RegistryContract>,
}

#[derive(Debug, Deserialize)]
struct RegistryContract {
    chain: String,
    address: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    source_url: String,
}

/// Appends comma-separated tokens to `existing` without duplicates.
pub fn merge_csv_tokens(existing: &str, incoming: &str) -> String {
    let mut seen: Vec<String> = existing
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for tok in incoming.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if !seen.iter().any(|e| e.eq_ignore_ascii_case(tok)) {
            seen.push(tok.to_string());
        }
    }
    seen.join(",")
}

/// Deduplicated multi-platform `BountyProgram` merger:
/// - Matches by canonical project key (and exact slug)
/// - Keeps highest `max_bounty_usd`
/// - Prioritizes `FREE $0` submission route when available across multiple platforms
/// - Merges `sources`, `ecosystems`, and `github_repos`
pub fn merge_program_into_catalog(
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
    cand: BountyProgram,
) -> usize {
    let canon = canonical_project_key(&cand.project);
    let slug_canon = canonical_project_key(&cand.slug);

    if let Some(&idx) = key_to_idx
        .get(&canon)
        .or_else(|| key_to_idx.get(&cand.slug))
    {
        let existing = &mut programs[idx];
        if cand.max_bounty_usd > existing.max_bounty_usd {
            existing.max_bounty_usd = cand.max_bounty_usd;
        }
        if !cand.pay_to_submit && existing.pay_to_submit {
            existing.pay_to_submit = false;
            existing.submission_fee_usd = 0;
            if !cand.submission_url.is_empty() {
                existing.submission_url = cand.submission_url.clone();
            }
        }
        if existing.submission_url.is_empty() && !cand.submission_url.is_empty() {
            existing.submission_url = cand.submission_url.clone();
        }
        existing.is_self_hosted |= cand.is_self_hosted;
        existing.sources = merge_csv_tokens(&existing.sources, &cand.sources);
        existing.ecosystems = merge_csv_tokens(&existing.ecosystems, &cand.ecosystems);
        existing.github_repos = merge_csv_tokens(&existing.github_repos, &cand.github_repos);
        return idx;
    }

    let idx = programs.len();
    if !canon.is_empty() {
        key_to_idx.insert(canon, idx);
    }
    if !slug_canon.is_empty() {
        key_to_idx.entry(slug_canon).or_insert(idx);
    }
    key_to_idx.insert(cand.slug.clone(), idx);
    programs.push(cand);
    idx
}

pub fn merge_contract_into_catalog(
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
    mut cand: ScopedContract,
) {
    if cand.chain != Chain::Solana {
        cand.address = cand.address.to_ascii_lowercase();
    }
    if cand.address.is_empty() || cand.address == "0x0000000000000000000000000000000000000000" {
        return;
    }
    if cand.source_url.is_empty() {
        cand.source_url = cand.chain.explorer_address_url(&cand.address);
    }
    let key = (cand.chain, cand.address.clone());
    match contracts_map.get_mut(&key) {
        Some(ex) => {
            if cand.max_bounty_usd > ex.max_bounty_usd {
                ex.max_bounty_usd = cand.max_bounty_usd;
                ex.program_slug = cand.program_slug;
                ex.project_name = cand.project_name;
            }
            if !cand.pay_to_submit && ex.pay_to_submit {
                ex.pay_to_submit = false;
                ex.submission_fee_usd = 0;
            }
            if ex.description.is_empty() && !cand.description.is_empty() {
                ex.description = cand.description;
            }
            if ex.parent_factory.is_none() && cand.parent_factory.is_some() {
                ex.parent_factory = cand.parent_factory;
            }
        }
        None => {
            contracts_map.insert(key, cand);
        }
    }
}

pub fn build_program_index(programs: &[BountyProgram]) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (idx, p) in programs.iter().enumerate() {
        let k = canonical_project_key(&p.project);
        if !k.is_empty() {
            map.entry(k).or_insert(idx);
        }
        let ks = canonical_project_key(&p.slug);
        if !ks.is_empty() {
            map.entry(ks).or_insert(idx);
        }
        map.entry(p.slug.clone()).or_insert(idx);
    }
    map
}

/// 1. Loads embedded + disk `bounties_registry.toml` and optional user `custom_scopes.toml`.
pub fn merge_toml_registries(
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
) -> usize {
    let before = programs.len();
    let disk_reg = std::fs::read_to_string(Path::new("bounties_registry.toml")).ok();
    let reg_raw = disk_reg.as_deref().unwrap_or(EMBEDDED_REGISTRY_TOML);
    apply_toml_blob(reg_raw, min_bounty_usd, programs, key_to_idx, contracts_map);

    if let Ok(custom_raw) = std::fs::read_to_string(Path::new("custom_scopes.toml")) {
        // User's local `custom_scopes.toml` always bypasses `min_bounty_usd`
        apply_toml_blob(&custom_raw, 0, programs, key_to_idx, contracts_map);
    }
    programs.len().saturating_sub(before)
}

fn apply_toml_blob(
    toml_str: &str,
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
) {
    let parsed: RegistryFile = match toml::from_str(toml_str) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "Failed to parse TOML bounty registry");
            return;
        }
    };
    for rp in parsed.programs {
        if rp.max_bounty_usd < min_bounty_usd {
            continue;
        }
        let sub_url = if rp.submission_url.is_empty() {
            bounty_program_url(&rp.slug)
        } else {
            rp.submission_url.clone()
        };
        let srcs = if rp.sources.is_empty() {
            if rp.is_self_hosted {
                "self-hosted".to_string()
            } else {
                "curated".to_string()
            }
        } else {
            rp.sources.clone()
        };
        let idx = merge_program_into_catalog(
            programs,
            key_to_idx,
            BountyProgram {
                slug: rp.slug,
                project: rp.project,
                max_bounty_usd: rp.max_bounty_usd,
                kyc_required: rp.kyc_required,
                pay_to_submit: rp.pay_to_submit,
                submission_fee_usd: rp.submission_fee_usd,
                ecosystems: rp.ecosystems,
                updated_date: String::new(),
                sources: srcs,
                submission_url: sub_url,
                is_self_hosted: rp.is_self_hosted,
                github_repos: rp.github_repos,
            },
        );
        let prog = programs[idx].clone();
        for rc in rp.contracts {
            if let Some(chain) = Chain::from_slug(&rc.chain) {
                merge_contract_into_catalog(
                    contracts_map,
                    ScopedContract {
                        chain,
                        address: rc.address,
                        program_slug: prog.slug.clone(),
                        project_name: prog.project.clone(),
                        max_bounty_usd: prog.max_bounty_usd,
                        pay_to_submit: prog.pay_to_submit,
                        submission_fee_usd: prog.submission_fee_usd,
                        description: rc.description,
                        source_url: rc.source_url,
                        proxy_impl: None,
                        parent_factory: None,
                    },
                );
            }
        }
    }
}

/// 2. Sherlock active contests & bug bounties (`mainnet-contest.sherlock.xyz/contests`).
pub async fn merge_sherlock_scopes(
    http: &Client,
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
) -> usize {
    let before = programs.len();
    let url = "https://mainnet-contest.sherlock.xyz/contests";
    let Ok(resp) = http.get(url).send().await else {
        return 0;
    };
    let Ok(val) = resp.json::<Value>().await else {
        return 0;
    };
    let items = val
        .as_array()
        .cloned()
        .or_else(|| val.get("items").and_then(|v| v.as_array()).cloned())
        .unwrap_or_default();

    let now_ts = chrono::Utc::now().timestamp();
    for it in items {
        let status = it["status"].as_str().unwrap_or("").to_ascii_uppercase();
        let ends_at = it["ends_at"].as_i64().unwrap_or(0);
        // Keep active contests, running bounties, or recently active (<14d) engagements
        let is_active = matches!(status.as_str(), "RUNNING" | "ACTIVE" | "CREATED" | "SHERLOCK_JUDGING" | "BOUNTY")
            || (ends_at > 0 && ends_at + 14 * 86400 >= now_ts);
        if !is_active {
            continue;
        }
        let id = it["id"]
            .as_i64()
            .map(|n| n.to_string())
            .or_else(|| it["id"].as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let title = it["title"].as_str().unwrap_or("").trim();
        if id.is_empty() || title.is_empty() {
            continue;
        }
        let prize = it["prize_pool"]
            .as_i64()
            .or_else(|| it["rewards"].as_i64())
            .unwrap_or(25_000);
        if prize < min_bounty_usd {
            continue;
        }
        let repo_name = it["template_repo_name"]
            .as_str()
            .or_else(|| it["repo"].as_str())
            .unwrap_or("");
        let gh_repo = if repo_name.starts_with("http") {
            repo_name.to_string()
        } else if repo_name.contains('/') {
            format!("https://github.com/{repo_name}")
        } else if !repo_name.is_empty() {
            format!("https://github.com/sherlock-audit/{repo_name}")
        } else {
            String::new()
        };

        let slug = format!("sherlock:{id}");
        let idx = merge_program_into_catalog(
            programs,
            key_to_idx,
            BountyProgram {
                slug: slug.clone(),
                project: title.to_string(),
                max_bounty_usd: prize,
                kyc_required: true,
                pay_to_submit: false,
                submission_fee_usd: 0,
                ecosystems: "sherlock".to_string(),
                updated_date: String::new(),
                sources: "sherlock".to_string(),
                submission_url: format!("https://audits.sherlock.xyz/contests/{id}"),
                is_self_hosted: false,
                github_repos: gh_repo,
            },
        );
        if let Some(desc) = it["short_description"].as_str() {
            let p = programs[idx].clone();
            for (ch, addr, src) in extract_contracts_from_markdown(desc) {
                merge_contract_into_catalog(
                    contracts_map,
                    ScopedContract {
                        chain: ch,
                        address: addr,
                        program_slug: p.slug.clone(),
                        project_name: p.project.clone(),
                        max_bounty_usd: p.max_bounty_usd,
                        pay_to_submit: p.pay_to_submit,
                        submission_fee_usd: p.submission_fee_usd,
                        description: "Sherlock scope".to_string(),
                        source_url: src,
                        proxy_impl: None,
                        parent_factory: None,
                    },
                );
            }
        }
    }
    programs.len().saturating_sub(before)
}

/// 3. Code4rena active audits & bounties via public GitHub org `code-423n4` recent scope repos.
pub async fn merge_code4rena_scopes(
    http: &Client,
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
) -> usize {
    let before = programs.len();
    let url = "https://api.github.com/orgs/code-423n4/repos?sort=pushed&per_page=25";
    let mut req = http.get(url).header("Accept", "application/vnd.github+json");
    if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
        if !tok.trim().is_empty() {
            req = req.bearer_auth(tok.trim());
        }
    }
    let Ok(resp) = req.send().await else {
        return 0;
    };
    let Ok(repos) = resp.json::<Vec<Value>>().await else {
        return 0;
    };
    let cutoff = chrono::Utc::now() - chrono::Duration::days(45);
    for r in repos {
        let name = r["name"].as_str().unwrap_or("");
        // Active C4 scope repos look like `2026-12-protocolname` (never `-findings` or `org`)
        if name.ends_with("-findings")
            || !name.starts_with("202")
            || r["archived"].as_bool().unwrap_or(false)
        {
            continue;
        }
        if let Some(pushed) = r["pushed_at"].as_str() {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(pushed) {
                if dt.with_timezone(&chrono::Utc) < cutoff {
                    continue;
                }
            }
        }
        let html_url = r["html_url"].as_str().unwrap_or("").to_string();
        let desc = r["description"].as_str().unwrap_or("");
        let clean_proj = name
            .split('-')
            .skip(2)
            .collect::<Vec<_>>()
            .join(" ");
        if clean_proj.trim().is_empty() {
            continue;
        }
        let pot = parse_usd_from_text(desc).unwrap_or(50_000);
        if pot < min_bounty_usd {
            continue;
        }
        let slug = format!("code4rena:{name}");
        merge_program_into_catalog(
            programs,
            key_to_idx,
            BountyProgram {
                slug,
                project: title_case(&clean_proj),
                max_bounty_usd: pot,
                kyc_required: true,
                pay_to_submit: false,
                submission_fee_usd: 0,
                ecosystems: "code4rena".to_string(),
                updated_date: r["pushed_at"].as_str().unwrap_or("").to_string(),
                sources: "code4rena".to_string(),
                submission_url: format!("https://code4rena.com/audits/{name}"),
                is_self_hosted: false,
                github_repos: html_url,
            },
        );
    }
    programs.len().saturating_sub(before)
}

/// 4. HackenProof Web3 bug bounty catalog + 5. Cyfrin CodeHawks / Hats Finance pools.
pub async fn merge_hackenproof_and_hats_scopes(
    http: &Client,
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
) -> usize {
    let before = programs.len();

    // Cyfrin CodeHawks public competitions feed
    if let Ok(resp) = http
        .get("https://www.codehawks.com/api/trpc/competitions.getAll")
        .send()
        .await
    {
        if let Ok(val) = resp.json::<Value>().await {
            let list = val
                .pointer("/result/data/json")
                .or_else(|| val.pointer("/result/data"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            for item in list.into_iter().take(20) {
                let name = item["name"].as_str().unwrap_or("").trim();
                let slug_id = item["slug"].as_str().unwrap_or("").trim();
                let reward = item["reward"]
                    .as_i64()
                    .or_else(|| item["totalReward"].as_i64())
                    .unwrap_or(0);
                let ended = item["ended"].as_bool().unwrap_or(false);
                if name.is_empty() || slug_id.is_empty() || ended || reward < min_bounty_usd {
                    continue;
                }
                let gh = item["githubUrl"].as_str().unwrap_or("").to_string();
                merge_program_into_catalog(
                    programs,
                    key_to_idx,
                    BountyProgram {
                        slug: format!("codehawks:{slug_id}"),
                        project: name.to_string(),
                        max_bounty_usd: reward,
                        kyc_required: true,
                        pay_to_submit: false,
                        submission_fee_usd: 0,
                        ecosystems: "codehawks".to_string(),
                        updated_date: String::new(),
                        sources: "codehawks".to_string(),
                        submission_url: format!("https://codehawks.cyfrin.io/c/{slug_id}"),
                        is_self_hosted: false,
                        github_repos: gh,
                    },
                );
            }
        }
    }

    // HackenProof public programs JSON / NextData extraction
    if let Ok(resp) = http
        .get("https://hackenproof.com/programs")
        .header("Accept", "application/json, text/html")
        .send()
        .await
    {
        if let Ok(body) = resp.text().await {
            for (slug_id, title, max_usd) in extract_hackenproof_programs_from_body(&body) {
                if max_usd >= min_bounty_usd {
                    merge_program_into_catalog(
                        programs,
                        key_to_idx,
                        BountyProgram {
                            slug: format!("hackenproof:{slug_id}"),
                            project: title,
                            max_bounty_usd: max_usd,
                            kyc_required: true,
                            pay_to_submit: false,
                            submission_fee_usd: 0,
                            ecosystems: "hackenproof".to_string(),
                            updated_date: String::new(),
                            sources: "hackenproof".to_string(),
                            submission_url: format!("https://hackenproof.com/programs/{slug_id}"),
                            is_self_hosted: false,
                            github_repos: String::new(),
                        },
                    );
                }
            }
        }
    }

    programs.len().saturating_sub(before)
}

/// 6. Off-Platform Self-Hosted Bug Bounty Crawler (`DefiLlama TVL >= $2M` x `SECURITY.md` / `security.txt`).
pub async fn crawl_defillama_self_hosted_bounties(
    http: &Client,
    min_bounty_usd: i64,
    programs: &mut Vec<BountyProgram>,
    key_to_idx: &mut HashMap<String, usize>,
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
) -> (usize, usize) {
    let crawl_limit: usize = std::env::var("HIRUKO_SELF_HOSTED_CRAWL_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    if crawl_limit == 0 {
        return (0, 0);
    }

    let Ok(resp) = http.get("https://api.llama.fi/protocols").send().await else {
        return (0, 0);
    };
    let Ok(mut list) = resp.json::<Vec<Value>>().await else {
        return (0, 0);
    };

    // Sort by TVL descending so highest-value DeFi protocols outside Immunefi/Cantina are discovered first
    list.sort_by(|a, b| {
        let ta = a["tvl"].as_f64().unwrap_or(0.0);
        let tb = b["tvl"].as_f64().unwrap_or(0.0);
        tb.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut candidates = Vec::new();
    for item in list {
        let tvl = item["tvl"].as_f64().unwrap_or(0.0);
        if tvl < 2_000_000.0 {
            break;
        }
        let cat = item["category"].as_str().unwrap_or("");
        if cat.eq_ignore_ascii_case("CEX") || cat.eq_ignore_ascii_case("Chain") {
            continue;
        }
        let name = item["name"].as_str().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        let canon = canonical_project_key(&name);
        if canon.is_empty() || key_to_idx.contains_key(&canon) {
            continue;
        }
        let chains_arr = item["chains"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let supported_chains: Vec<Chain> = chains_arr
            .iter()
            .filter_map(|c| c.as_str().and_then(Chain::from_slug))
            .collect();
        if supported_chains.is_empty() {
            continue;
        }
        let site_url = item["url"].as_str().unwrap_or("").trim().to_string();
        let gh_orgs: Vec<String> = item["github"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let addr_field = item["address"].as_str().unwrap_or("").trim().to_string();

        candidates.push((name, tvl, supported_chains, site_url, gh_orgs, addr_field));
        if candidates.len() >= crawl_limit {
            break;
        }
    }

    let before_progs = programs.len();
    let mut raw_discovered_contracts: Vec<(Chain, String, String, String, i64)> = Vec::new();

    for chunk in candidates.chunks(12) {
        let futs = chunk.iter().map(|(name, tvl, chains, site, ghs, addr_f)| {
            probe_single_protocol_security_policy(http, name, *tvl, chains, site, ghs, addr_f)
        });
        for res in join_all(futs).await.into_iter().flatten() {
            if res.max_bounty_usd < min_bounty_usd {
                continue;
            }
            let slug = res.program.slug.clone();
            let proj = res.program.project.clone();
            let max_b = res.program.max_bounty_usd;
            merge_program_into_catalog(programs, key_to_idx, res.program);
            for (ch, addr, desc) in res.contracts {
                raw_discovered_contracts.push((ch, addr, slug.clone(), proj.clone(), max_b));
                let _ = desc;
            }
        }
    }

    // Verify all DefiLlama-extracted contract addresses actually have mainnet bytecode
    let to_verify: Vec<(Chain, String)> = raw_discovered_contracts
        .iter()
        .map(|(ch, ad, _, _, _)| (*ch, ad.clone()))
        .collect();
    let verified_live: HashSet<(Chain, String)> = verify_mainnet_code_batch(http, &to_verify).await;
    let before_c = contracts_map.len();
    for (ch, addr, slug, proj, max_b) in raw_discovered_contracts {
        if verified_live.contains(&(ch, addr.clone())) {
            merge_contract_into_catalog(
                contracts_map,
                ScopedContract {
                    chain: ch,
                    address: addr.clone(),
                    program_slug: slug,
                    project_name: proj,
                    max_bounty_usd: max_b,
                    pay_to_submit: false,
                    submission_fee_usd: 0,
                    description: "Self-hosted bounty contract".to_string(),
                    source_url: ch.explorer_address_url(&addr),
                    proxy_impl: None,
                    parent_factory: None,
                },
            );
        }
    }

    let added_p = programs.len().saturating_sub(before_progs);
    let added_c = contracts_map.len().saturating_sub(before_c);
    if added_p > 0 {
        info!(
            self_hosted_programs = added_p,
            verified_contracts = added_c,
            "Discovered off-platform self-hosted bug bounties via SECURITY.md / security.txt"
        );
    }
    (added_p, added_c)
}

struct DiscoveredSelfHosted {
    max_bounty_usd: i64,
    program: BountyProgram,
    contracts: Vec<(Chain, String, String)>,
}

async fn probe_single_protocol_security_policy(
    http: &Client,
    name: &str,
    tvl: f64,
    chains: &[Chain],
    site_url: &str,
    gh_orgs: &[String],
    addr_field: &str,
) -> Option<DiscoveredSelfHosted> {
    let mut policy_url = String::new();
    let mut policy_text = String::new();

    // 1. Check GitHub org-level `.github/SECURITY.md`
    for org in gh_orgs.iter().take(2) {
        let clean_org = org
            .trim_start_matches("https://github.com/")
            .trim_matches('/');
        if clean_org.is_empty() {
            continue;
        }
        let raw_sec = format!(
            "https://raw.githubusercontent.com/{clean_org}/.github/main/SECURITY.md"
        );
        if let Ok(r) = http
            .get(&raw_sec)
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
        {
            if r.status().is_success() {
                if let Ok(txt) = r.text().await {
                    if looks_like_bounty_or_security_policy(&txt) {
                        policy_url = format!("https://github.com/{clean_org}/.github/blob/main/SECURITY.md");
                        policy_text = txt;
                        break;
                    }
                }
            }
        }
    }

    // 2. Fallback: RFC 9116 `/.well-known/security.txt` on protocol website
    if policy_url.is_empty() && site_url.starts_with("http") {
        if let Some(origin) = extract_origin(site_url) {
            let sec_txt_url = format!("{origin}/.well-known/security.txt");
            if let Ok(r) = http
                .get(&sec_txt_url)
                .timeout(std::time::Duration::from_secs(5))
                .send()
                .await
            {
                if r.status().is_success() {
                    if let Ok(txt) = r.text().await {
                        if txt.to_ascii_lowercase().contains("contact:")
                            && looks_like_bounty_or_security_policy(&txt)
                        {
                            policy_url = sec_txt_url;
                            policy_text = txt;
                        }
                    }
                }
            }
        }
    }

    if policy_url.is_empty() {
        return None;
    }

    // Estimate max bounty from policy text or conservative TVL tier
    let parsed_bounty = parse_usd_from_text(&policy_text).unwrap_or_else(|| {
        if tvl >= 100_000_000.0 {
            100_000
        } else if tvl >= 20_000_000.0 {
            50_000
        } else {
            15_000
        }
    });

    let mut contracts: Vec<(Chain, String, String)> = extract_contracts_from_markdown(&policy_text)
        .into_iter()
        .map(|(c, a, _)| (c, a, "SECURITY.md scope".to_string()))
        .collect();

    if let Some((ch, ad)) = parse_defillama_address(addr_field, chains) {
        contracts.push((ch, ad, "Core protocol contract".to_string()));
    }

    let gh_repos_csv = {
        let mut repos: Vec<String> = extract_github_repos(&policy_text);
        for org in gh_orgs {
            let clean = org.trim_start_matches("https://github.com/").trim_matches('/');
            if clean.contains('/') {
                repos.push(format!("https://github.com/{clean}"));
            }
        }
        repos.join(",")
    };

    let domain_key = extract_origin(site_url)
        .unwrap_or_else(|| canonical_project_key(name))
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .to_string();

    let eco_csv = chains
        .iter()
        .map(|c| c.as_str())
        .collect::<Vec<_>>()
        .join(",");

    Some(DiscoveredSelfHosted {
        max_bounty_usd: parsed_bounty,
        program: BountyProgram {
            slug: format!("self:{domain_key}"),
            project: name.to_string(),
            max_bounty_usd: parsed_bounty,
            kyc_required: false,
            pay_to_submit: false,
            submission_fee_usd: 0,
            ecosystems: eco_csv,
            updated_date: String::new(),
            sources: "self-hosted".to_string(),
            submission_url: policy_url,
            is_self_hosted: true,
            github_repos: gh_repos_csv,
        },
        contracts,
    })
}

pub fn looks_like_bounty_or_security_policy(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    if lc.contains("<html") || lc.contains("<!doctype html") {
        return false;
    }
    let has_contact = lc.contains("security@")
        || lc.contains("immunefi.com")
        || lc.contains("cantina.xyz")
        || lc.contains("hackenproof.com")
        || lc.contains("sherlock.xyz")
        || lc.contains("contact:");
    let has_bounty_terms = lc.contains("bug bounty")
        || lc.contains("bounty")
        || lc.contains("reward")
        || lc.contains("vulnerability")
        || lc.contains("responsible disclosure");
    has_contact && has_bounty_terms
}

pub fn parse_usd_from_text(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let mut best: i64 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            let mut num_s = String::new();
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b',' || bytes[j] == b'.') {
                if bytes[j] != b',' {
                    num_s.push(bytes[j] as char);
                }
                j += 1;
            }
            if let Ok(val_f) = num_s.parse::<f64>() {
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                let mult = if j < bytes.len() && (bytes[j] == b'm' || bytes[j] == b'M') {
                    1_000_000.0
                } else if j < bytes.len() && (bytes[j] == b'k' || bytes[j] == b'K') {
                    1_000.0
                } else {
                    1.0
                };
                let usd = (val_f * mult) as i64;
                if (1_000..=50_000_000).contains(&usd) && usd > best {
                    best = usd;
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    (best > 0).then_some(best)
}

fn parse_defillama_address(raw: &str, chains: &[Chain]) -> Option<(Chain, String)> {
    let s = raw.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    if let Some((prefix, addr)) = s.split_once(':') {
        let ch = Chain::from_slug(prefix)?;
        if ch == Chain::Solana && (32..=44).contains(&addr.len()) {
            return Some((Chain::Solana, addr.to_string()));
        } else if addr.len() == 42 && addr.starts_with("0x") {
            return Some((ch, addr.to_ascii_lowercase()));
        }
        None
    } else if s.len() == 42 && s.starts_with("0x") && chains.contains(&Chain::Ethereum) {
        Some((Chain::Ethereum, s.to_ascii_lowercase()))
    } else {
        None
    }
}

fn extract_origin(url: &str) -> Option<String> {
    let idx = url.find("://")?;
    let rest = &url[idx + 3..];
    let host_end = rest.find('/').unwrap_or(rest.len());
    let host = rest[..host_end].trim();
    (!host.is_empty()).then(|| format!("{}://{}", &url[..idx], host))
}

fn title_case(s: &str) -> String {
    s.split_whitespace()
        .map(|w| {
            let mut ch = w.chars();
            match ch.next() {
                None => String::new(),
                Some(f) => f.to_uppercase().collect::<String>() + ch.as_str(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_hackenproof_programs_from_body(body: &str) -> Vec<(String, String, i64)> {
    let mut out = Vec::new();
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if let Some(arr) = val.as_array().or_else(|| val["programs"].as_array()) {
            for p in arr {
                let slug = p["slug"].as_str().unwrap_or("").trim();
                let title = p["title"]
                    .as_str()
                    .or_else(|| p["name"].as_str())
                    .unwrap_or("")
                    .trim();
                let max_b = p["max_bounty"]
                    .as_i64()
                    .or_else(|| p["maxReward"].as_i64())
                    .unwrap_or(10_000);
                if !slug.is_empty() && !title.is_empty() {
                    out.push((slug.to_string(), title.to_string(), max_b));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_bounties_registry_parses_and_merges_cleanly() {
        let mut progs = Vec::new();
        let mut idx = HashMap::new();
        let mut contracts = HashMap::new();
        let added = merge_toml_registries(1_000, &mut progs, &mut idx, &mut contracts);
        assert!(added >= 18, "expected >=18 flagship registry programs, got {added}");
        assert!(
            progs.iter().any(|p| p.project == "Hyperliquid" && p.is_self_hosted),
            "Hyperliquid self-hosted entry must be present"
        );
        assert!(
            progs.iter().any(|p| p.project == "Jupiter" && p.is_self_hosted),
            "Jupiter self-hosted entry must be present"
        );
        assert!(contracts.len() >= 30);
    }

    #[test]
    fn parses_usd_amounts_and_security_policies() {
        assert_eq!(
            parse_usd_from_text("Critical smart contract bugs earn up to $250,000 USDC."),
            Some(250_000)
        );
        assert_eq!(
            parse_usd_from_text("Rewards: High $50k, Critical $1.5M max."),
            Some(1_500_000)
        );
        assert!(looks_like_bounty_or_security_policy(
            "## Responsible Disclosure\nReport any vulnerability to security@protocol.xyz for our bug bounty reward."
        ));
        assert!(!looks_like_bounty_or_security_policy("<!DOCTYPE html><html>404</html>"));
    }
}
