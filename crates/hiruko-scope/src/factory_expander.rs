//! Smart `Factory / Registry -> Top-TVL Child Pools & Vaults` expander.
//! Expands in-scope factory contracts without polluting the DB with empty dust pools:
//! probes indexed children (`allPairs` / `allVaults` / `markets`) and keeps only Top-15 children
//! per factory holding `>= $25,000` in liquid reserve assets.

use crate::parse_strict_abi_address;
use crate::sources::merge_contract_into_catalog;
use hiruko_common::{Chain, ScopedContract};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashMap;
use tracing::info;

const MIN_CHILD_TVL_USD: u128 = 25_000;
const MAX_CHILDREN_PER_FACTORY: usize = 15;

/// Common factory enumeration pairs: `(length_selector, item_at_index_selector)`
const FACTORY_ENUMERATORS: &[(&str, &str)] = &[
    ("0x574f2ba3", "0x1e3dd18b"), // allPairsLength() / allPairs(uint256)
    ("0xefde4e64", "0x49c1a378"), // totalVaults() / allVaults(uint256)
    ("0x64b3bb65", "0xd3f42723"), // marketCount() / markets(uint256)
];

pub fn is_likely_factory_contract(c: &ScopedContract) -> bool {
    if c.chain == Chain::Solana || c.parent_factory.is_some() {
        return false;
    }
    let lc = c.description.to_ascii_lowercase();
    lc.contains("factory") || lc.contains("registry") || lc.contains("deployer")
}

pub async fn expand_factory_top_tvl_children(
    http: &Client,
    contracts_map: &mut HashMap<(Chain, String), ScopedContract>,
) -> usize {
    let mut factories: Vec<ScopedContract> = contracts_map
        .values()
        .filter(|c| is_likely_factory_contract(c))
        .cloned()
        .collect();
    factories.sort_by(|a, b| b.max_bounty_usd.cmp(&a.max_bounty_usd));
    factories.truncate(25);

    if factories.is_empty() {
        return 0;
    }

    let before = contracts_map.len();
    for fac in factories {
        let children = enumerate_factory_children(http, fac.chain, &fac.address).await;
        if children.is_empty() {
            continue;
        }
        let mut scored = estimate_children_liquid_tvl_usd(http, fac.chain, &children).await;
        scored.retain(|(_, tvl)| *tvl >= MIN_CHILD_TVL_USD);
        scored.sort_by(|a, b| b.1.cmp(&a.1));
        for (child_addr, tvl_usd) in scored.into_iter().take(MAX_CHILDREN_PER_FACTORY) {
            merge_contract_into_catalog(
                contracts_map,
                ScopedContract {
                    chain: fac.chain,
                    address: child_addr.clone(),
                    program_slug: fac.program_slug.clone(),
                    project_name: fac.project_name.clone(),
                    max_bounty_usd: fac.max_bounty_usd,
                    pay_to_submit: fac.pay_to_submit,
                    submission_fee_usd: fac.submission_fee_usd,
                    description: format!(
                        "{} Child Pool (~${}k TVL)",
                        fac.description,
                        tvl_usd / 1_000
                    ),
                    source_url: fac.chain.explorer_address_url(&child_addr),
                    proxy_impl: None,
                    parent_factory: Some(fac.address.clone()),
                },
            );
        }
    }

    let added = contracts_map.len().saturating_sub(before);
    if added > 0 {
        info!(
            expanded_children = added,
            "Expanded high-TVL child pools/vaults from in-scope Factory contracts"
        );
    }
    added
}

async fn enumerate_factory_children(http: &Client, chain: Chain, factory: &str) -> Vec<String> {
    let rpc_url = chain.rpc_url();
    let batch: Vec<Value> = FACTORY_ENUMERATORS
        .iter()
        .enumerate()
        .map(|(i, (len_sel, _))| {
            json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "eth_call",
                "params": [{ "to": factory, "data": len_sel }, "latest"]
            })
        })
        .collect();
    let Ok(resp) = http.post(&rpc_url).json(&batch).send().await else {
        return vec![];
    };
    let Ok(arr) = resp.json::<Vec<Value>>().await else {
        return vec![];
    };

    let mut matched: Option<(usize, u64)> = None;
    for it in arr {
        let Some(idx) = it["id"].as_u64().map(|v| v as usize) else {
            continue;
        };
        let Some(hex_res) = it["result"].as_str() else {
            continue;
        };
        let clean = hex_res.trim_start_matches("0x");
        if clean.len() == 64 {
            if let Ok(len) = u64::from_str_radix(clean.trim_start_matches('0'), 16) {
                if (1..=100_000).contains(&len) {
                    matched = Some((idx, len));
                    break;
                }
            }
        }
    }

    let Some((enum_idx, total_len)) = matched else {
        return vec![];
    };
    let item_sel = FACTORY_ENUMERATORS[enum_idx].1;

    // Sample up to 30 indices (15 earliest flagship pools + 15 newest pools)
    let mut indices: Vec<u64> = (0..total_len.min(15)).collect();
    let tail_start = total_len.saturating_sub(15);
    for idx in tail_start..total_len {
        if !indices.contains(&idx) {
            indices.push(idx);
        }
    }

    let calls: Vec<Value> = indices
        .iter()
        .enumerate()
        .map(|(i, idx)| {
            json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "eth_call",
                "params": [{
                    "to": factory,
                    "data": format!("{}{:064x}", item_sel, idx)
                }, "latest"]
            })
        })
        .collect();
    let Ok(r2) = http.post(&rpc_url).json(&calls).send().await else {
        return vec![];
    };
    let Ok(items) = r2.json::<Vec<Value>>().await else {
        return vec![];
    };

    let mut out = Vec::new();
    for it in items {
        if let Some(w) = it["result"].as_str() {
            if let Some(addr) = parse_strict_abi_address(w) {
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

fn core_reserve_tokens(chain: Chain) -> &'static [(&'static str, u32, u128)] {
    match chain {
        Chain::Ethereum => &[
            ("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", 18, 1_500), // WETH conservative floor
            ("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6, 1),      // USDC
            ("0xdac17f958d2ee523a2206206994597c13d831ec7", 6, 1),      // USDT
            ("0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", 8, 45_000), // WBTC
        ],
        Chain::Arbitrum => &[
            ("0x82af49447d8a07e3bd95bd0d56f35241523fbab1", 18, 1_500),
            ("0xaf88d065e77c8cc2239327c5edb3a432268e5831", 6, 1),
            ("0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", 6, 1),
        ],
        Chain::Base => &[
            ("0x4200000000000000000000000000000000000006", 18, 1_500),
            ("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", 6, 1),
        ],
        Chain::Optimism => &[
            ("0x4200000000000000000000000000000000000006", 18, 1_500),
            ("0x0b2c639c533813f4aa9d7837caf62653d097ff85", 6, 1),
        ],
        Chain::Solana => &[],
    }
}

async fn estimate_children_liquid_tvl_usd(
    http: &Client,
    chain: Chain,
    children: &[String],
) -> Vec<(String, u128)> {
    let tokens = core_reserve_tokens(chain);
    if tokens.is_empty() || children.is_empty() {
        return vec![];
    }
    let rpc_url = chain.rpc_url();
    let mut batch = Vec::with_capacity(children.len() * tokens.len());
    for (ci, child) in children.iter().enumerate() {
        let padded = child.trim_start_matches("0x");
        for (ti, (tok, _, _)) in tokens.iter().enumerate() {
            batch.push(json!({
                "jsonrpc": "2.0",
                "id": ci * tokens.len() + ti,
                "method": "eth_call",
                "params": [{
                    "to": tok,
                    "data": format!("0x70a08231000000000000000000000000{padded}")
                }, "latest"]
            }));
        }
    }
    let Ok(resp) = http.post(&rpc_url).json(&batch).send().await else {
        return vec![];
    };
    let Ok(arr) = resp.json::<Vec<Value>>().await else {
        return vec![];
    };

    let mut tvls = vec![0u128; children.len()];
    for it in arr {
        let Some(id) = it["id"].as_u64().map(|v| v as usize) else {
            continue;
        };
        let ci = id / tokens.len();
        let ti = id % tokens.len();
        if ci >= children.len() || ti >= tokens.len() {
            continue;
        }
        if let Some(hex_res) = it["result"].as_str() {
            let clean = hex_res.trim_start_matches("0x").trim_start_matches('0');
            if !clean.is_empty() && clean.len() <= 32 {
                if let Ok(raw) = u128::from_str_radix(clean, 16) {
                    let (_, dec, px) = tokens[ti];
                    let scale = 10u128.saturating_pow(dec).max(1);
                    tvls[ci] = tvls[ci].saturating_add(raw.saturating_mul(px) / scale);
                }
            }
        }
    }

    children.iter().cloned().zip(tvls).collect()
}
