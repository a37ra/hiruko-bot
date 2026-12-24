//! EVM forensic tracer:
//! - Contract deployer & ENS resolution
//! - Backward pre-hack gas funder walk (external + internal txs for Tornado/Railgun/Bridge funding)
//! - Sibling cluster discovery from personal dispatcher wallets
//! - Forward peel-chain, ERC-20 dispersion, mixer & cross-chain bridge exit tracking
//! - Parallel 4-chain EOA reuse footprint (`Ethereum`, `Arbitrum`, `Base`, `Optimism`)

use crate::hacks_intel::compute_timezone_and_opsec;
use crate::labels::{is_terminal_attribution, lookup_entity};
use anyhow::Result;
use futures_util::future::join_all;
use hiruko_common::{
    Chain, CrossChainFootprint, EntityCategory, ForensicTraceReport, TraceEdge,
};
use reqwest::Client;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;

fn blockscout_base(chain: Chain) -> Option<String> {
    if let (Some(cid), Ok(key)) = (chain.evm_chain_id(), std::env::var("BLOCKSCOUT_API_KEY")) {
        let k = key.trim();
        // Blockscout Universal Pro API supports ETH (1), ARB (42161), OP (10) on the free tier;
        // Base (8453) requires a paid tier (HTTP 402), so keep public Base URL unless key works.
        if !k.is_empty() && cid != 8453 {
            return Some(format!("https://api.blockscout.com/{cid}/api/v2"));
        }
    }
    match chain {
        Chain::Ethereum => Some("https://eth.blockscout.com/api/v2".to_string()),
        Chain::Arbitrum => Some("https://arbitrum.blockscout.com/api/v2".to_string()),
        Chain::Base => Some("https://base.blockscout.com/api/v2".to_string()),
        Chain::Optimism => Some("https://explorer.optimism.io/api/v2".to_string()),
        Chain::Solana => None,
    }
}

fn with_blockscout_key(url: String) -> String {
    if url.starts_with("https://api.blockscout.com/") {
        if let Ok(key) = std::env::var("BLOCKSCOUT_API_KEY") {
            let k = key.trim();
            if !k.is_empty() {
                let sep = if url.contains('?') { '&' } else { '?' };
                return format!("{url}{sep}apikey={k}");
            }
        }
    }
    url
}

fn etherscan_compat_base(chain: Chain) -> Option<(String, String)> {
    let cid = chain.evm_chain_id()?;
    if let Ok(key) = std::env::var("ETHERSCAN_API_KEY") {
        let k = key.trim();
        if !k.is_empty() {
            return Some((
                format!("https://api.etherscan.io/v2/api?chainid={cid}"),
                k.to_string(),
            ));
        }
    }
    if let Ok(key) = std::env::var("BLOCKSCOUT_API_KEY") {
        let k = key.trim();
        if !k.is_empty() {
            return Some((
                format!("https://api.blockscout.com/v2/api?chain_id={cid}"),
                k.to_string(),
            ));
        }
    }
    None
}

fn alchemy_rpc_for_chain(chain: Chain) -> Option<String> {
    let configured = chain.rpc_url();
    if configured.contains(".alchemy.com/v2/") {
        return Some(configured);
    }
    let key = std::env::var("ALCHEMY_API_KEY").ok()?;
    let k = key.trim();
    if k.is_empty() {
        return None;
    }
    let host = match chain {
        Chain::Ethereum => "eth-mainnet.g.alchemy.com",
        Chain::Arbitrum => "arb-mainnet.g.alchemy.com",
        Chain::Base => "base-mainnet.g.alchemy.com",
        Chain::Optimism => "opt-mainnet.g.alchemy.com",
        Chain::Solana => return None,
    };
    Some(format!("https://{host}/v2/{k}"))
}

fn is_public_infra_subject(addr: &str, info: &BsAddressInfo) -> Option<String> {
    if let Some(tag) = lookup_entity(addr) {
        if matches!(
            tag.category,
            EntityCategory::Bridge
                | EntityCategory::DefiRouter
                | EntityCategory::Exchange
                | EntityCategory::InstantSwap
                | EntityCategory::MixerPrivacy
        ) {
            return Some(tag.label.to_string());
        }
    }
    if info.is_verified.unwrap_or(false) {
        if let Some(ref name) = info.name {
            let lc = name.to_ascii_lowercase();
            if [
                "router",
                "bridge",
                "depository",
                "solver",
                "settlement",
                "aggregator",
                "spokepool",
                "relayer",
            ]
            .iter()
            .any(|kw| lc.contains(kw))
            {
                return Some(name.clone());
            }
        }
    }
    None
}

#[derive(Debug, Default, Deserialize)]
struct BsAddressInfo {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ens_domain_name: Option<String>,
    #[serde(default)]
    creator_address_hash: Option<String>,
    #[serde(default)]
    creation_transaction_hash: Option<String>,
    #[serde(default)]
    is_contract: Option<bool>,
    #[serde(default)]
    is_verified: Option<bool>,
    #[serde(default)]
    public_tags: Option<Vec<BsTag>>,
}

#[derive(Debug, Deserialize)]
struct BsTag {
    #[serde(default)]
    display_name: String,
}

#[derive(Debug, Default, Deserialize)]
struct BsTxList {
    #[serde(default)]
    items: Vec<BsTxItem>,
}

#[derive(Debug, Deserialize)]
struct BsTxItem {
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    transaction_hash: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    from: Option<BsParty>,
    #[serde(default)]
    to: Option<BsParty>,
}

#[derive(Debug, Deserialize)]
struct BsParty {
    #[serde(default)]
    hash: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ens_domain_name: Option<String>,
    #[serde(default)]
    is_contract: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct BsTokenTransferList {
    #[serde(default)]
    items: Vec<BsTokenTransfer>,
}

#[derive(Debug, Deserialize)]
struct BsTokenTransfer {
    #[serde(default)]
    transaction_hash: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    to: Option<BsParty>,
    #[serde(default)]
    token: Option<BsTokenMeta>,
    #[serde(default)]
    total: Option<BsTokenTotal>,
}

#[derive(Debug, Deserialize)]
struct BsTokenMeta {
    #[serde(default)]
    symbol: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BsTokenTotal {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    decimals: Option<String>,
}

pub async fn trace_evm_address(
    http: &Client,
    chain: Chain,
    raw_addr: &str,
) -> Result<ForensicTraceReport> {
    let subject = raw_addr.trim().to_ascii_lowercase();
    let mut rep = ForensicTraceReport {
        subject_address: subject.clone(),
        primary_chain: Some(chain),
        ..Default::default()
    };

    if let Some(tag) = lookup_entity(&subject) {
        rep.subject_label = Some(tag.label.to_string());
    }

    let Some(bs_base_owned) = blockscout_base(chain) else {
        return Ok(rep);
    };
    let bs_base = bs_base_owned.as_str();

    // 1. Inspect target metadata (contract creator, ENS, verification status)
    let (info, bs_http_err) = fetch_bs_address_info(http, bs_base, &subject).await;
    rep.is_contract = info.is_contract.unwrap_or(false);
    if rep.ens_name.is_none() {
        rep.ens_name = info.ens_domain_name.clone();
    }
    if rep.subject_label.is_none() {
        rep.subject_label = info
            .public_tags
            .as_ref()
            .and_then(|v| v.first())
            .map(|t| t.display_name.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| info.name.clone().filter(|s| !s.is_empty()));
    }

    let public_infra_label = is_public_infra_subject(&subject, &info);
    if let Some(ref infra_lbl) = public_infra_label {
        push_unique(
            &mut rep.detected_patterns,
            format!("PUBLIC_INFRASTRUCTURE_HUB ({})", infra_lbl),
        );
    }

    if rep.is_contract && !info.is_verified.unwrap_or(false) {
        rep.detected_patterns
            .push("UNVERIFIED_CONTRACT_TARGET".to_string());
    }

    let mut eoa_anchor = subject.clone();
    if let Some(creator) = info.creator_address_hash.as_ref() {
        let creator_lc = creator.to_ascii_lowercase();
        let tx_h = info.creation_transaction_hash.clone().unwrap_or_default();
        rep.contract_deployer = Some(creator_lc.clone());
        rep.creation_tx = if tx_h.is_empty() { None } else { Some(tx_h.clone()) };
        rep.backward_hops.push(TraceEdge {
            direction: "backward_funding".to_string(),
            hop: 0,
            chain,
            from: creator_lc.clone(),
            to: subject.clone(),
            from_label: resolve_party_label(&creator_lc, None, None),
            to_label: rep.subject_label.clone(),
            asset: "DEPLOY".to_string(),
            amount_display: "contract_creation".to_string(),
            tx_hash: tx_h,
            timestamp: 0,
            note: "Contract deployed by EOA".to_string(),
        });
        eoa_anchor = creator_lc;
    }

    // 2. Backward Pre-Hack Gas Funder Walk (up to 3 hops)
    // Skip backward gas walk when the traced subject itself is a known public bridge/router/exchange hub.
    let mut visited_back = HashSet::new();
    visited_back.insert(subject.clone());
    visited_back.insert(eoa_anchor.clone());
    let mut curr_back = eoa_anchor.clone();
    let mut first_funder_for_siblings: Option<String> = None;

    if public_infra_label.is_none() {
        for hop in 1..=3u32 {
            if let Some(tag) = lookup_entity(&curr_back) {
                if is_terminal_attribution(tag.category) {
                    rep.origin_gas_funder = Some(curr_back.clone());
                    rep.origin_entity_label = Some(tag.label.to_string());
                    record_funding_pattern(&mut rep.detected_patterns, tag.category, tag.label);
                    break;
                }
            }

            let Some(funding_edge) = find_earliest_eth_funding(http, bs_base, chain, &curr_back, hop).await else {
                break;
            };

            let funder = funding_edge.from.clone();
            let funder_lbl = funding_edge.from_label.clone();
            rep.backward_hops.push(funding_edge);

            if hop == 1 {
                first_funder_for_siblings = Some(funder.clone());
            }
            rep.origin_gas_funder = Some(funder.clone());
            if let Some(ref lbl) = funder_lbl {
                rep.origin_entity_label = Some(lbl.clone());
            }

            if let Some(tag) = lookup_entity(&funder) {
                if is_terminal_attribution(tag.category) {
                    rep.origin_entity_label = Some(tag.label.to_string());
                    record_funding_pattern(&mut rep.detected_patterns, tag.category, tag.label);
                    break;
                }
            }
            // Stop backward walk if funder is a high-volume hub (hot wallet / bridge relayer / dispenser)
            if hop < 3 && is_high_volume_hub(http, chain, &funder, &rep.backward_hops.last().map(|e| e.amount_display.as_str()).unwrap_or("")).await {
                push_unique(
                    &mut rep.detected_patterns,
                    format!("HIGH_VOLUME_FUNDER_HUB ({})", funder),
                );
                break;
            }
            if !visited_back.insert(funder.clone()) {
                break;
            }
            curr_back = funder;
        }
    }

    // 3. Sibling Wallet Cluster Discovery (if Hop-1 funder is an unlabeled low-nonce personal wallet)
    if let Some(ref funder1) = first_funder_for_siblings {
        if lookup_entity(funder1).is_none() {
            let siblings = find_sibling_recipients(http, bs_base, funder1, &eoa_anchor).await;
            if !siblings.is_empty() {
                rep.detected_patterns.push(format!(
                    "SHARED_GAS_FUNDER_CLUSTER ({} sibling wallet(s))",
                    siblings.len()
                ));
                rep.sibling_wallets = siblings;
            }
        }
    }

    // 4. Forward Peel-Chain, Token Splits & Bridge/Mixer Exits (up to 3 hops)
    // Skip forward peel-chain on known public bridge/router/exchange hubs to avoid unrelated user swap noise.
    let mut visited_fwd = HashSet::new();
    visited_fwd.insert(subject.clone());
    let mut curr_fwd = subject.clone();
    let mut peel_hops_count = 0u32;

    if public_infra_label.is_none() {
        for hop in 1..=3u32 {
            let (edges, next_peel_candidate) =
                collect_forward_outflows(http, bs_base, chain, &curr_fwd, hop).await;
            if edges.is_empty() {
                break;
            }
            for e in edges {
                if let Some(tag) = lookup_entity(&e.to) {
                    match tag.category {
                        EntityCategory::MixerPrivacy => {
                            push_unique(
                                &mut rep.detected_patterns,
                                format!("PRIVACY_MIXER_EXIT ({})", tag.label),
                            );
                        }
                        EntityCategory::Bridge => {
                            push_unique(
                                &mut rep.detected_patterns,
                                format!("CROSS_CHAIN_BRIDGE_EXIT ({})", tag.label),
                            );
                        }
                        EntityCategory::InstantSwap => {
                            push_unique(
                                &mut rep.detected_patterns,
                                format!("INSTANT_SWAP_LAUNDERING ({})", tag.label),
                            );
                        }
                        EntityCategory::Exchange => {
                            push_unique(
                                &mut rep.detected_patterns,
                                format!("CEX_DEPOSIT_ENDPOINT ({})", tag.label),
                            );
                        }
                        _ => {}
                    }
                }
                rep.forward_hops.push(e);
            }

            if let Some(next_wallet) = next_peel_candidate {
                if lookup_entity(&next_wallet).is_none() && visited_fwd.insert(next_wallet.clone()) {
                    peel_hops_count += 1;
                    curr_fwd = next_wallet;
                    continue;
                }
            }
            break;
        }
    }

    if peel_hops_count >= 1 {
        push_unique(
            &mut rep.detected_patterns,
            format!("PEEL_CHAIN_CONTINUATION ({} intermediate hop(s))", peel_hops_count),
        );
    }

    // 5. Parallel 4-chain EOA/contract footprint on `eoa_anchor`
    let futs = Chain::evm_chains()
        .iter()
        .map(|&ch| fetch_chain_footprint(http, ch, &eoa_anchor));
    let footprints: Vec<CrossChainFootprint> = join_all(futs).await.into_iter().flatten().collect();
    // Authoritatively sync `is_contract` from RPC eth_getCode on the traced chain
    if eoa_anchor == subject {
        if let Some(primary_fp) = footprints.iter().find(|fp| fp.chain == chain) {
            if primary_fp.is_contract {
                rep.is_contract = true;
            }
        }
    }
    let active_chains: Vec<String> = footprints
        .iter()
        .filter(|fp| fp.tx_count > 0 || fp.native_balance != "0.0000 ETH" || fp.is_contract)
        .map(|fp| fp.chain.as_str().to_string())
        .collect();
    let is_any_contract = rep.is_contract || footprints.iter().any(|fp| fp.is_contract);
    if active_chains.len() >= 2 {
        let tag = if is_any_contract {
            format!("CREATE2_MULTI_CHAIN_DEPLOYMENT ({})", active_chains.join(", "))
        } else {
            format!("MULTI_CHAIN_ADDRESS_REUSE ({})", active_chains.join(", "))
        };
        push_unique(&mut rep.detected_patterns, tag);
    }
    // Surface explicit diagnostic when RPC confirms activity but history indexer was blocked / empty
    if public_infra_label.is_none()
        && rep.backward_hops.is_empty()
        && rep.forward_hops.is_empty()
    {
        if let Some(primary_fp) = footprints.iter().find(|fp| fp.chain == chain) {
            if primary_fp.tx_count > 0 {
                let reason = match bs_http_err {
                    Some(code) => format!("{} Blockscout HTTP {}", chain.as_str(), code),
                    None => format!("{} indexer returned 0 txs", chain.as_str()),
                };
                push_unique(
                    &mut rep.detected_patterns,
                    format!(
                        "INDEXER_HISTORY_UNAVAILABLE ({}; RPC nonce={} - set ETHERSCAN_API_KEY or BLOCKSCOUT_API_KEY)",
                        reason, primary_fp.tx_count
                    ),
                );
            }
        }
    }
    rep.cross_chain_presence = footprints;

    // 6. Normalize labels consistently across all edges so Explorer quirks don't drop `[SafeProxy]` on duplicate addresses
    normalize_edge_labels(&mut rep);

    // 7. 24h UTC operator timezone & OpSec leak fingerprinting (strictly outgoing txs merged across all active chains)
    let mut ts_bases: Vec<(String, Chain)> = Vec::new();
    for fp in &rep.cross_chain_presence {
        if fp.tx_count > 0 {
            if let Some(b) = blockscout_base(fp.chain) {
                ts_bases.push((b, fp.chain));
            }
        }
    }
    if ts_bases.is_empty() {
        ts_bases.push((bs_base.to_string(), chain));
    }
    let ts_futs: Vec<_> = ts_bases
        .iter()
        .map(|(b, ch)| collect_recent_tx_timestamps(http, b.as_str(), *ch, &eoa_anchor))
        .collect();
    let activity_ts: Vec<u64> = join_all(ts_futs).await.into_iter().flatten().collect();
    compute_timezone_and_opsec(&mut rep, &activity_ts);

    Ok(rep)
}

fn normalize_edge_labels(rep: &mut ForensicTraceReport) {
    let mut cache: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    if let Some(ref lbl) = rep.subject_label {
        cache.insert(rep.subject_address.clone(), lbl.clone());
    }
    for e in rep.backward_hops.iter().chain(rep.forward_hops.iter()) {
        if let Some(ref l) = e.from_label {
            cache.entry(e.from.clone()).or_insert_with(|| l.clone());
        }
        if let Some(ref l) = e.to_label {
            cache.entry(e.to.clone()).or_insert_with(|| l.clone());
        }
    }
    for e in rep.backward_hops.iter_mut().chain(rep.forward_hops.iter_mut()) {
        if e.from_label.is_none() {
            e.from_label = cache.get(&e.from).cloned();
        }
        if e.to_label.is_none() {
            e.to_label = cache.get(&e.to).cloned();
        }
    }
}

async fn is_high_volume_hub(http: &Client, chain: Chain, addr: &str, amount_display: &str) -> bool {
    // Huge single transfer >= 100 ETH in backward funding is almost always an exchange/bridge/treasury hot wallet
    if let Some(num_str) = amount_display.strip_suffix(" ETH") {
        if let Ok(eth_val) = num_str.trim().parse::<f64>() {
            if eth_val >= 100.0 {
                return true;
            }
        }
    }
    let rpc_url = chain.rpc_url();
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getTransactionCount",
        "params": [addr, "latest"]
    });
    let Ok(resp) = http
        .post(&rpc_url)
        .timeout(std::time::Duration::from_secs(5))
        .json(&req)
        .send()
        .await
    else {
        return false;
    };
    let Ok(val) = resp.json::<Value>().await else {
        return false;
    };
    let nonce = val["result"]
        .as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    nonce >= 500
}

async fn collect_recent_tx_timestamps(
    http: &Client,
    bs_base: &str,
    chain: Chain,
    addr: &str,
) -> Vec<u64> {
    let url = with_blockscout_key(format!("{bs_base}/addresses/{addr}/transactions?filter=from"));
    if let Ok(resp) = http
        .get(&url)
        .timeout(std::time::Duration::from_secs(6))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(list) = resp.json::<BsTxList>().await {
                let ts_list: Vec<u64> = list
                    .items
                    .iter()
                    .take(40)
                    .filter_map(|it| {
                        let ts = parse_iso_ts(it.timestamp.as_deref());
                        (ts > 0).then_some(ts)
                    })
                    .collect();
                if !ts_list.is_empty() {
                    return ts_list;
                }
            }
        }
    }
    // Fallback: Etherscan V2 / Blockscout Pro
    if let Some((base, key)) = etherscan_compat_base(chain) {
        let es_url = format!(
            "{base}&module=account&action=txlist&address={addr}&page=1&offset=40&sort=desc&apikey={key}"
        );
        if let Ok(resp) = http
            .get(&es_url)
            .timeout(std::time::Duration::from_secs(7))
            .send()
            .await
        {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some(arr) = val["result"].as_array() {
                    let ts_list: Vec<u64> = arr
                        .iter()
                        .filter(|it| {
                            it["from"]
                                .as_str()
                                .map(|s| s.eq_ignore_ascii_case(addr))
                                .unwrap_or(false)
                        })
                        .filter_map(|it| it["timeStamp"].as_str().and_then(|s| s.parse::<u64>().ok()))
                        .filter(|&ts| ts > 0)
                        .collect();
                    if !ts_list.is_empty() {
                        return ts_list;
                    }
                }
            }
        }
    }
    Vec::new()
}

async fn fetch_bs_address_info(
    http: &Client,
    bs_base: &str,
    addr: &str,
) -> (BsAddressInfo, Option<u16>) {
    let url = with_blockscout_key(format!("{bs_base}/addresses/{addr}"));
    let Ok(resp) = http
        .get(&url)
        .timeout(std::time::Duration::from_secs(7))
        .send()
        .await
    else {
        return (BsAddressInfo::default(), None);
    };
    let status = resp.status();
    if !status.is_success() {
        return (BsAddressInfo::default(), Some(status.as_u16()));
    }
    (resp.json::<BsAddressInfo>().await.unwrap_or_default(), None)
}

async fn find_earliest_eth_funding(
    http: &Client,
    bs_base: &str,
    chain: Chain,
    addr: &str,
    hop: u32,
) -> Option<TraceEdge> {
    // Minimum real gas funding threshold to filter out 0-ETH / 1-wei address-poisoning spam
    let min_gas_wei: u128 = match chain {
        Chain::Ethereum => 500_000_000_000_000, // 0.0005 ETH
        _ => 50_000_000_000_000,                // 0.00005 ETH on L2s
    };

    // 1. Check direct external incoming ETH transactions (`filter=to`)
    let mut best_ext: Option<TraceEdge> = None;
    let ext_url = with_blockscout_key(format!("{bs_base}/addresses/{addr}/transactions?filter=to"));
    if let Ok(resp) = http
        .get(&ext_url)
        .timeout(std::time::Duration::from_secs(7))
        .send()
        .await
    {
        if let Ok(list) = resp.json::<BsTxList>().await {
            // Items are ordered newest-first; scan in reverse for the oldest real gas transfer
            for item in list.items.iter().rev() {
                let wei = parse_u128_dec(item.value.as_deref().unwrap_or("0"));
                if wei < min_gas_wei {
                    continue;
                }
                let Some(from_p) = item.from.as_ref() else { continue };
                let from_lc = from_p.hash.to_ascii_lowercase();
                if from_lc.is_empty() || from_lc == addr {
                    continue;
                }
                let lbl = resolve_party_label(
                    &from_lc,
                    from_p.ens_domain_name.as_deref(),
                    from_p.name.as_deref(),
                );
                best_ext = Some(TraceEdge {
                    direction: "backward_funding".to_string(),
                    hop,
                    chain,
                    from: from_lc,
                    to: addr.to_string(),
                    from_label: lbl,
                    to_label: lookup_entity(addr).map(|t| t.label.to_string()),
                    asset: "ETH".to_string(),
                    amount_display: fmt_eth(wei),
                    tx_hash: item.hash.clone().unwrap_or_default(),
                    timestamp: parse_iso_ts(item.timestamp.as_deref()),
                    note: "External ETH gas funding".to_string(),
                });
                break;
            }
        }
    }

    // 2. Check internal incoming ETH transactions (captures Tornado / Railgun / Bridge relayer payouts!)
    let mut best_int: Option<TraceEdge> = None;
    let int_url = with_blockscout_key(format!("{bs_base}/addresses/{addr}/internal-transactions?filter=to"));
    if let Ok(resp) = http
        .get(&int_url)
        .timeout(std::time::Duration::from_secs(7))
        .send()
        .await
    {
        if let Ok(list) = resp.json::<BsTxList>().await {
            for item in list.items.iter().rev() {
                let wei = parse_u128_dec(item.value.as_deref().unwrap_or("0"));
                if wei < min_gas_wei {
                    continue;
                }
                let Some(from_p) = item.from.as_ref() else { continue };
                let from_lc = from_p.hash.to_ascii_lowercase();
                if from_lc.is_empty() || from_lc == addr {
                    continue;
                }
                let lbl = resolve_party_label(
                    &from_lc,
                    from_p.ens_domain_name.as_deref(),
                    from_p.name.as_deref(),
                );
                let tx_h = item
                    .transaction_hash
                    .clone()
                    .or_else(|| item.hash.clone())
                    .unwrap_or_default();
                best_int = Some(TraceEdge {
                    direction: "backward_funding".to_string(),
                    hop,
                    chain,
                    from: from_lc,
                    to: addr.to_string(),
                    from_label: lbl,
                    to_label: lookup_entity(addr).map(|t| t.label.to_string()),
                    asset: "ETH".to_string(),
                    amount_display: fmt_eth(wei),
                    tx_hash: tx_h,
                    timestamp: parse_iso_ts(item.timestamp.as_deref()),
                    note: "Internal ETH funding (contract/relayer/mixer)".to_string(),
                });
                break;
            }
        }
    }

    // Return the earliest real gas funding transaction by timestamp
    let bs_best = match (best_ext, best_int) {
        (Some(ext), Some(int)) => {
            if int.timestamp > 0 && (ext.timestamp == 0 || int.timestamp < ext.timestamp) {
                Some(int)
            } else {
                Some(ext)
            }
        }
        (Some(ext), None) => Some(ext),
        (None, Some(int)) => Some(int),
        (None, None) => None,
    };
    if bs_best.is_some() {
        return bs_best;
    }

    // 3. Fallback: Etherscan V2 / Blockscout Pro API (when public Blockscout is 403-challenged)
    if let Some(edge) =
        find_earliest_eth_funding_etherscan(http, chain, addr, hop, min_gas_wei).await
    {
        return Some(edge);
    }

    // 4. Fallback: Alchemy `alchemy_getAssetTransfers` (if Alchemy RPC or ALCHEMY_API_KEY is configured)
    find_earliest_eth_funding_alchemy(http, chain, addr, hop, min_gas_wei).await
}

async fn find_earliest_eth_funding_etherscan(
    http: &Client,
    chain: Chain,
    addr: &str,
    hop: u32,
    min_gas_wei: u128,
) -> Option<TraceEdge> {
    let (base, key) = etherscan_compat_base(chain)?;
    let mut best: Option<TraceEdge> = None;
    for (action, note) in [
        ("txlist", "External ETH gas funding"),
        ("txlistinternal", "Internal ETH funding (contract/relayer/mixer)"),
    ] {
        let url = format!(
            "{base}&module=account&action={action}&address={addr}&page=1&offset=25&sort=asc&apikey={key}"
        );
        let Ok(resp) = http
            .get(&url)
            .timeout(std::time::Duration::from_secs(8))
            .send()
            .await
        else {
            continue;
        };
        let Ok(val) = resp.json::<Value>().await else {
            continue;
        };
        let Some(arr) = val["result"].as_array() else {
            continue;
        };
        for it in arr {
            let to_s = it["to"].as_str().unwrap_or("");
            if !to_s.eq_ignore_ascii_case(addr) {
                continue;
            }
            let wei = parse_u128_dec(it["value"].as_str().unwrap_or("0"));
            if wei < min_gas_wei {
                continue;
            }
            let from_lc = it["from"].as_str().unwrap_or("").to_ascii_lowercase();
            if from_lc.is_empty() || from_lc == addr {
                continue;
            }
            let ts = it["timeStamp"]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let cand = TraceEdge {
                direction: "backward_funding".to_string(),
                hop,
                chain,
                from: from_lc.clone(),
                to: addr.to_string(),
                from_label: resolve_party_label(&from_lc, None, None),
                to_label: lookup_entity(addr).map(|t| t.label.to_string()),
                asset: "ETH".to_string(),
                amount_display: fmt_eth(wei),
                tx_hash: it["hash"].as_str().unwrap_or("").to_string(),
                timestamp: ts,
                note: note.to_string(),
            };
            let take = match best.as_ref() {
                None => true,
                Some(prev) => cand.timestamp > 0 && (prev.timestamp == 0 || cand.timestamp < prev.timestamp),
            };
            if take {
                best = Some(cand);
            }
            break;
        }
    }
    best
}

async fn find_earliest_eth_funding_alchemy(
    http: &Client,
    chain: Chain,
    addr: &str,
    hop: u32,
    min_gas_wei: u128,
) -> Option<TraceEdge> {
    let rpc = alchemy_rpc_for_chain(chain)?;
    let min_eth = (min_gas_wei as f64) / 1e18;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "alchemy_getAssetTransfers",
        "params": [{
            "fromBlock": "0x0",
            "toBlock": "latest",
            "toAddress": addr,
            "category": ["external", "internal"],
            "withMetadata": true,
            "order": "asc",
            "maxCount": "0x19"
        }]
    });
    let resp = http
        .post(&rpc)
        .timeout(std::time::Duration::from_secs(8))
        .json(&body)
        .send()
        .await
        .ok()?;
    let val = resp.json::<Value>().await.ok()?;
    let transfers = val["result"]["transfers"].as_array()?;
    for tr in transfers {
        let eth_val = tr["value"].as_f64().unwrap_or(0.0);
        if eth_val < min_eth {
            continue;
        }
        let from_lc = tr["from"].as_str().unwrap_or("").to_ascii_lowercase();
        if from_lc.is_empty() || from_lc == addr {
            continue;
        }
        let cat = tr["category"].as_str().unwrap_or("external");
        let ts = parse_iso_ts(tr["metadata"]["blockTimestamp"].as_str());
        let wei = (eth_val * 1e18) as u128;
        return Some(TraceEdge {
            direction: "backward_funding".to_string(),
            hop,
            chain,
            from: from_lc.clone(),
            to: addr.to_string(),
            from_label: resolve_party_label(&from_lc, None, None),
            to_label: lookup_entity(addr).map(|t| t.label.to_string()),
            asset: "ETH".to_string(),
            amount_display: fmt_eth(wei),
            tx_hash: tr["hash"].as_str().unwrap_or("").to_string(),
            timestamp: ts,
            note: if cat == "internal" {
                "Internal ETH funding (contract/relayer/mixer)".to_string()
            } else {
                "External ETH gas funding".to_string()
            },
        });
    }
    None
}

async fn find_sibling_recipients(
    http: &Client,
    bs_base: &str,
    funder: &str,
    exclude_child: &str,
) -> Vec<String> {
    let url = with_blockscout_key(format!("{bs_base}/addresses/{funder}/transactions?filter=from"));
    let Ok(resp) = http
        .get(&url)
        .timeout(std::time::Duration::from_secs(6))
        .send()
        .await
    else {
        return vec![];
    };
    let Ok(list) = resp.json::<BsTxList>().await else {
        return vec![];
    };
    // High-volume hubs (> 25 outgoing items on page 1) are public services/faucets rather than personal clusters
    if list.items.len() > 25 {
        return vec![];
    }
    let mut out = Vec::new();
    for item in &list.items {
        let wei = parse_u128_dec(item.value.as_deref().unwrap_or("0"));
        if wei == 0 {
            continue;
        }
        if let Some(to_p) = item.to.as_ref() {
            if to_p.is_contract.unwrap_or(false) {
                continue;
            }
            let addr = to_p.hash.to_ascii_lowercase();
            if !addr.is_empty()
                && addr != exclude_child
                && addr != funder
                && lookup_entity(&addr).is_none()
                && !out.contains(&addr)
            {
                let annotated = if let Some(ens) = to_p.ens_domain_name.as_deref() {
                    format!("{addr} ({ens})")
                } else {
                    addr
                };
                out.push(annotated);
                if out.len() >= 5 {
                    break;
                }
            }
        }
    }
    out
}

async fn collect_forward_outflows(
    http: &Client,
    bs_base: &str,
    chain: Chain,
    addr: &str,
    hop: u32,
) -> (Vec<TraceEdge>, Option<String>) {
    let mut edges = Vec::new();
    let mut largest_eoa_dest: Option<(u128, String)> = None;
    let mut total_wei_out: u128 = 0;

    // 1. Outgoing native ETH transfers
    let tx_url = with_blockscout_key(format!("{bs_base}/addresses/{addr}/transactions?filter=from"));
    if let Ok(resp) = http
        .get(&tx_url)
        .timeout(std::time::Duration::from_secs(7))
        .send()
        .await
    {
        if let Ok(list) = resp.json::<BsTxList>().await {
            for item in list.items.iter().take(12) {
                let wei = parse_u128_dec(item.value.as_deref().unwrap_or("0"));
                if wei < 5_000_000_000_000_000 {
                    // ignore tiny <0.005 ETH gas dust
                    continue;
                }
                let Some(to_p) = item.to.as_ref() else { continue };
                let to_lc = to_p.hash.to_ascii_lowercase();
                if to_lc.is_empty()
                    || to_lc == addr
                    || to_lc == "0x0000000000000000000000000000000000000000"
                    || to_lc == "0x000000000000000000000000000000000000dead"
                {
                    continue;
                }
                total_wei_out = total_wei_out.saturating_add(wei);
                let to_lbl = resolve_party_label(
                    &to_lc,
                    to_p.ens_domain_name.as_deref(),
                    to_p.name.as_deref(),
                );
                let is_eoa = !to_p.is_contract.unwrap_or(false) && lookup_entity(&to_lc).is_none();
                if is_eoa && largest_eoa_dest.as_ref().map(|(v, _)| wei > *v).unwrap_or(true) {
                    largest_eoa_dest = Some((wei, to_lc.clone()));
                }
                if edges.len() < 5 {
                    edges.push(TraceEdge {
                        direction: "forward_outflow".to_string(),
                        hop,
                        chain,
                        from: addr.to_string(),
                        to: to_lc,
                        from_label: lookup_entity(addr).map(|t| t.label.to_string()),
                        to_label: to_lbl,
                        asset: "ETH".to_string(),
                        amount_display: fmt_eth(wei),
                        tx_hash: item.hash.clone().unwrap_or_default(),
                        timestamp: parse_iso_ts(item.timestamp.as_deref()),
                        note: if is_eoa {
                            "EOA hop transfer".to_string()
                        } else {
                            "Contract/service deposit".to_string()
                        },
                    });
                }
            }
        }
    }

    // 2. Outgoing ERC-20 token transfers
    let tok_url = with_blockscout_key(format!("{bs_base}/addresses/{addr}/token-transfers?type=ERC-20&filter=from"));
    if let Ok(resp) = http
        .get(&tok_url)
        .timeout(std::time::Duration::from_secs(7))
        .send()
        .await
    {
        if let Ok(list) = resp.json::<BsTokenTransferList>().await {
            for tt in list.items.iter().take(6) {
                let Some(to_p) = tt.to.as_ref() else { continue };
                let to_lc = to_p.hash.to_ascii_lowercase();
                if to_lc.is_empty()
                    || to_lc == addr
                    || to_lc == "0x0000000000000000000000000000000000000000"
                    || to_lc == "0x000000000000000000000000000000000000dead"
                {
                    continue;
                }
                let sym = tt
                    .token
                    .as_ref()
                    .and_then(|m| m.symbol.clone())
                    .unwrap_or_else(|| "ERC20".to_string());
                let is_spoofed_sym = !sym.is_ascii()
                    || !sym.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '$' | '+' | '/')
                    });
                let raw_val = parse_u128_dec(
                    tt.total
                        .as_ref()
                        .and_then(|t| t.value.as_deref())
                        .unwrap_or("0"),
                );
                let dec: u32 = tt
                    .total
                    .as_ref()
                    .and_then(|t| t.decimals.as_deref())
                    .and_then(|d| d.parse().ok())
                    .unwrap_or(18);
                if raw_val == 0 {
                    continue;
                }
                let to_lbl = resolve_party_label(
                    &to_lc,
                    to_p.ens_domain_name.as_deref(),
                    to_p.name.as_deref(),
                );
                let is_eoa = !to_p.is_contract.unwrap_or(false) && lookup_entity(&to_lc).is_none();
                if is_eoa && !is_spoofed_sym && largest_eoa_dest.is_none() {
                    largest_eoa_dest = Some((1, to_lc.clone()));
                }
                if edges.len() < 8 {
                    let display_amt = if is_spoofed_sym {
                        format!("{} [SPOOFED_TOKEN]", fmt_units(raw_val, dec, &sym))
                    } else {
                        fmt_units(raw_val, dec, &sym)
                    };
                    edges.push(TraceEdge {
                        direction: "forward_outflow".to_string(),
                        hop,
                        chain,
                        from: addr.to_string(),
                        to: to_lc,
                        from_label: lookup_entity(addr).map(|t| t.label.to_string()),
                        to_label: to_lbl,
                        asset: sym.clone(),
                        amount_display: display_amt,
                        tx_hash: tt.transaction_hash.clone().unwrap_or_default(),
                        timestamp: parse_iso_ts(tt.timestamp.as_deref()),
                        note: if is_spoofed_sym {
                            "Spoofed / homoglyph ERC-20 token transfer".to_string()
                        } else {
                            "ERC-20 token outflow".to_string()
                        },
                    });
                }
            }
        }
    }

    if edges.is_empty() {
        // Fallback 1: Etherscan V2 / Blockscout Pro outgoing ETH + ERC-20 transfers
        if let Some((fb_edges, fb_next)) =
            collect_forward_outflows_etherscan(http, chain, addr, hop).await
        {
            if !fb_edges.is_empty() {
                return (fb_edges, fb_next);
            }
        }
        // Fallback 2: Alchemy `alchemy_getAssetTransfers` outgoing ETH + ERC-20 transfers
        if let Some((fb_edges, fb_next)) =
            collect_forward_outflows_alchemy(http, chain, addr, hop).await
        {
            if !fb_edges.is_empty() {
                return (fb_edges, fb_next);
            }
        }
    }

    let peel_next = largest_eoa_dest.and_then(|(v, dest)| {
        if total_wei_out == 0 || v.saturating_mul(100) / total_wei_out >= 50 {
            Some(dest)
        } else {
            None
        }
    });

    (edges, peel_next)
}

async fn collect_forward_outflows_etherscan(
    http: &Client,
    chain: Chain,
    addr: &str,
    hop: u32,
) -> Option<(Vec<TraceEdge>, Option<String>)> {
    let (base, key) = etherscan_compat_base(chain)?;
    let mut edges = Vec::new();
    let mut largest_eoa_dest: Option<(u128, String)> = None;
    let mut total_wei_out: u128 = 0;

    // 1. Outgoing ETH
    let tx_url = format!(
        "{base}&module=account&action=txlist&address={addr}&page=1&offset=20&sort=desc&apikey={key}"
    );
    if let Ok(resp) = http.get(&tx_url).timeout(std::time::Duration::from_secs(8)).send().await {
        if let Ok(val) = resp.json::<Value>().await {
            if let Some(arr) = val["result"].as_array() {
                for it in arr.iter().take(12) {
                    if !it["from"].as_str().map(|s| s.eq_ignore_ascii_case(addr)).unwrap_or(false) {
                        continue;
                    }
                    let wei = parse_u128_dec(it["value"].as_str().unwrap_or("0"));
                    if wei < 5_000_000_000_000_000 {
                        continue;
                    }
                    let to_lc = it["to"].as_str().unwrap_or("").to_ascii_lowercase();
                    if to_lc.is_empty()
                        || to_lc == addr
                        || to_lc == "0x0000000000000000000000000000000000000000"
                        || to_lc == "0x000000000000000000000000000000000000dead"
                    {
                        continue;
                    }
                    total_wei_out = total_wei_out.saturating_add(wei);
                    let to_lbl = resolve_party_label(&to_lc, None, None);
                    let is_eoa = lookup_entity(&to_lc).is_none();
                    if is_eoa && largest_eoa_dest.as_ref().map(|(v, _)| wei > *v).unwrap_or(true) {
                        largest_eoa_dest = Some((wei, to_lc.clone()));
                    }
                    if edges.len() < 5 {
                        edges.push(TraceEdge {
                            direction: "forward_outflow".to_string(),
                            hop,
                            chain,
                            from: addr.to_string(),
                            to: to_lc,
                            from_label: lookup_entity(addr).map(|t| t.label.to_string()),
                            to_label: to_lbl,
                            asset: "ETH".to_string(),
                            amount_display: fmt_eth(wei),
                            tx_hash: it["hash"].as_str().unwrap_or("").to_string(),
                            timestamp: it["timeStamp"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
                            note: "EOA hop transfer".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 2. Outgoing ERC-20
    let tok_url = format!(
        "{base}&module=account&action=tokentx&address={addr}&page=1&offset=20&sort=desc&apikey={key}"
    );
    if let Ok(resp) = http.get(&tok_url).timeout(std::time::Duration::from_secs(8)).send().await {
        if let Ok(val) = resp.json::<Value>().await {
            if let Some(arr) = val["result"].as_array() {
                for it in arr {
                    if !it["from"].as_str().map(|s| s.eq_ignore_ascii_case(addr)).unwrap_or(false) {
                        continue;
                    }
                    let to_lc = it["to"].as_str().unwrap_or("").to_ascii_lowercase();
                    if to_lc.is_empty()
                        || to_lc == addr
                        || to_lc == "0x0000000000000000000000000000000000000000"
                        || to_lc == "0x000000000000000000000000000000000000dead"
                    {
                        continue;
                    }
                    let sym = it["tokenSymbol"].as_str().unwrap_or("ERC20").to_string();
                    let is_spoofed_sym = !sym.is_ascii()
                        || !sym.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '$' | '+' | '/')
                        });
                    let raw_val = parse_u128_dec(it["value"].as_str().unwrap_or("0"));
                    let dec: u32 = it["tokenDecimal"]
                        .as_str()
                        .and_then(|d| d.parse().ok())
                        .unwrap_or(18);
                    if raw_val == 0 {
                        continue;
                    }
                    let to_lbl = resolve_party_label(&to_lc, None, None);
                    if lookup_entity(&to_lc).is_none() && !is_spoofed_sym && largest_eoa_dest.is_none() {
                        largest_eoa_dest = Some((1, to_lc.clone()));
                    }
                    if edges.len() < 8 {
                        let display_amt = if is_spoofed_sym {
                            format!("{} [SPOOFED_TOKEN]", fmt_units(raw_val, dec, &sym))
                        } else {
                            fmt_units(raw_val, dec, &sym)
                        };
                        edges.push(TraceEdge {
                            direction: "forward_outflow".to_string(),
                            hop,
                            chain,
                            from: addr.to_string(),
                            to: to_lc,
                            from_label: lookup_entity(addr).map(|t| t.label.to_string()),
                            to_label: to_lbl,
                            asset: sym,
                            amount_display: display_amt,
                            tx_hash: it["hash"].as_str().unwrap_or("").to_string(),
                            timestamp: it["timeStamp"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
                            note: if is_spoofed_sym {
                                "Spoofed / homoglyph ERC-20 token transfer".to_string()
                            } else {
                                "ERC-20 token outflow".to_string()
                            },
                        });
                    }
                }
            }
        }
    }

    let peel_next = largest_eoa_dest.and_then(|(v, dest)| {
        if total_wei_out == 0 || v.saturating_mul(100) / total_wei_out >= 50 {
            Some(dest)
        } else {
            None
        }
    });
    Some((edges, peel_next))
}

async fn collect_forward_outflows_alchemy(
    http: &Client,
    chain: Chain,
    addr: &str,
    hop: u32,
) -> Option<(Vec<TraceEdge>, Option<String>)> {
    let rpc = alchemy_rpc_for_chain(chain)?;
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "alchemy_getAssetTransfers",
        "params": [{
            "fromBlock": "0x0",
            "toBlock": "latest",
            "fromAddress": addr,
            "category": ["external", "erc20"],
            "withMetadata": true,
            "order": "desc",
            "maxCount": "0x14"
        }]
    });
    let resp = http
        .post(&rpc)
        .timeout(std::time::Duration::from_secs(8))
        .json(&body)
        .send()
        .await
        .ok()?;
    let val = resp.json::<Value>().await.ok()?;
    let transfers = val["result"]["transfers"].as_array()?;
    let mut edges = Vec::new();
    let mut peel_next: Option<String> = None;
    for tr in transfers {
        let to_lc = tr["to"].as_str().unwrap_or("").to_ascii_lowercase();
        if to_lc.is_empty()
            || to_lc == addr
            || to_lc == "0x0000000000000000000000000000000000000000"
            || to_lc == "0x000000000000000000000000000000000000dead"
        {
            continue;
        }
        let cat = tr["category"].as_str().unwrap_or("external");
        let amt_f = tr["value"].as_f64().unwrap_or(0.0);
        if cat == "external" && amt_f < 0.005 {
            continue;
        }
        if amt_f <= 0.0 {
            continue;
        }
        let sym = tr["asset"].as_str().unwrap_or("ERC20").to_string();
        let is_spoofed_sym = !sym.is_ascii()
            || !sym.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '$' | '+' | '/')
            });
        let display_amt = if cat == "external" {
            format!("{amt_f:.4} ETH")
        } else if is_spoofed_sym {
            format!("{amt_f:.2} {sym} [SPOOFED_TOKEN]")
        } else {
            format!("{amt_f:.2} {sym}")
        };
        if lookup_entity(&to_lc).is_none() && !is_spoofed_sym && peel_next.is_none() {
            peel_next = Some(to_lc.clone());
        }
        if edges.len() < 8 {
            edges.push(TraceEdge {
                direction: "forward_outflow".to_string(),
                hop,
                chain,
                from: addr.to_string(),
                to: to_lc.clone(),
                from_label: lookup_entity(addr).map(|t| t.label.to_string()),
                to_label: resolve_party_label(&to_lc, None, None),
                asset: sym,
                amount_display: display_amt,
                tx_hash: tr["hash"].as_str().unwrap_or("").to_string(),
                timestamp: parse_iso_ts(tr["metadata"]["blockTimestamp"].as_str()),
                note: if cat == "external" {
                    "EOA hop transfer".to_string()
                } else {
                    "ERC-20 token outflow".to_string()
                },
            });
        }
    }
    Some((edges, peel_next))
}

async fn fetch_chain_footprint(
    http: &Client,
    chain: Chain,
    addr: &str,
) -> Option<CrossChainFootprint> {
    let rpc_url = chain.rpc_url();
    let batch = json!([
        { "jsonrpc": "2.0", "id": 0, "method": "eth_getBalance", "params": [addr, "latest"] },
        { "jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionCount", "params": [addr, "latest"] },
        { "jsonrpc": "2.0", "id": 2, "method": "eth_getCode", "params": [addr, "latest"] }
    ]);
    let resp = http
        .post(&rpc_url)
        .timeout(std::time::Duration::from_secs(6))
        .json(&batch)
        .send()
        .await
        .ok()?;
    let arr = resp.json::<Vec<Value>>().await.ok()?;
    let mut bal_wei = 0u128;
    let mut tx_cnt = 0u64;
    let mut is_contract = false;
    for item in arr {
        let Some(id) = item["id"].as_u64() else { continue };
        let Some(hex_s) = item["result"].as_str() else { continue };
        let clean = hex_s.trim_start_matches("0x").to_ascii_lowercase();
        match id {
            0 => bal_wei = u128::from_str_radix(clean.trim_start_matches('0'), 16).unwrap_or(0),
            1 => tx_cnt = u64::from_str_radix(clean.trim_start_matches('0'), 16).unwrap_or(0),
            2 => is_contract = !clean.is_empty() && !(clean.len() == 46 && clean.starts_with("ef0100")),
            _ => {}
        }
    }
    Some(CrossChainFootprint {
        chain,
        native_balance: fmt_eth(bal_wei),
        tx_count: tx_cnt,
        is_contract,
    })
}

fn resolve_party_label(
    addr: &str,
    ens_opt: Option<&str>,
    explorer_name: Option<&str>,
) -> Option<String> {
    if let Some(tag) = lookup_entity(addr) {
        return Some(tag.label.to_string());
    }
    if let Some(ens) = ens_opt.filter(|s| !s.trim().is_empty()) {
        return Some(format!("ENS:{ens}"));
    }
    explorer_name
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
}

fn record_funding_pattern(patterns: &mut Vec<String>, cat: EntityCategory, label: &str) {
    let msg = match cat {
        EntityCategory::MixerPrivacy => format!("PRE_HACK_GAS_FROM_MIXER ({label})"),
        EntityCategory::InstantSwap => format!("PRE_HACK_GAS_FROM_INSTANT_SWAP ({label})"),
        EntityCategory::Bridge => format!("PRE_HACK_GAS_FROM_BRIDGE ({label})"),
        EntityCategory::Exchange => format!("PRE_HACK_GAS_FROM_CEX ({label})"),
        _ => return,
    };
    push_unique(patterns, msg);
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

pub fn parse_u128_dec(s: &str) -> u128 {
    s.trim().parse::<u128>().unwrap_or(0)
}

pub fn fmt_eth(wei: u128) -> String {
    let whole = wei / 1_000_000_000_000_000_000;
    let frac = (wei % 1_000_000_000_000_000_000) / 100_000_000_000_000;
    format!("{whole}.{frac:04} ETH")
}

pub fn fmt_units(raw: u128, dec: u32, sym: &str) -> String {
    let scale = 10u128.saturating_pow(dec.min(30));
    if scale == 0 {
        return format!("{raw} {sym}");
    }
    let whole = raw / scale;
    let frac = (raw % scale) / (scale / 100).max(1);
    format!("{whole}.{frac:02} {sym}")
}

fn parse_iso_ts(opt: Option<&str>) -> u64 {
    let Some(s) = opt else { return 0 };
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.timestamp().max(0) as u64)
        .unwrap_or(0)
}
