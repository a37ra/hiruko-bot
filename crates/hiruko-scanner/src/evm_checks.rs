//! Deep read-only EVM state, proxy, vault, AMM, oracle, and access-control checks.

use crate::bytecode::{
    analyze_bytecode, BytecodeProfile, SEL_LATEST_ANSWER, SEL_LATEST_ROUND_DATA, SEL_SKIM,
};
use crate::evm_edge_checks::run_evm_and_hiruko_edge_checks;
use crate::oracle_vault_checks::{
    check_chainlink_min_max_clamp, check_lending_accrual_health, run_oracle_edge_checks,
    run_vault_edge_checks,
};
use crate::rpc::{
    decode_abi_address, decode_abi_address_allow_zero, decode_abi_bool, decode_abi_string,
    decode_hex_bytes, decode_latest_round_data, decode_reserves, decode_u128_saturating,
    encode_call_addr, encode_call_u128, execute_batch, is_zero_word, RoundData, RpcCall,
};
use anyhow::Result;
use hiruko_common::{Chain, FindingSeverity, InvariantFinding, ScopedContract};
use reqwest::Client;
use serde_json::json;

/// EIP-1967 admin slot: `bytes32(uint256(keccak256('eip1967.proxy.admin')) - 1)`
const EIP1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
/// OpenZeppelin v5 ERC-7201 `openzeppelin.storage.Initializable` namespace root slot.
const OZ_V5_INITIALIZABLE_SLOT: &str =
    "0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00";
const SLOT_ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

const DEAD_PROBE_ADDR: &str = "0x000000000000000000000000000000000000dead";
const HAS_ROLE_ZERO_ADMIN_CALLDATA: &str =
    "0x91d1485400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const HAS_ROLE_CANARY_CALLDATA: &str =
    "0x91d14854000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000deadbeef";

fn chain_major_tokens(chain: Chain) -> &'static [(&'static str, &'static str, u32)] {
    match chain {
        Chain::Ethereum => &[
            ("WETH", "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", 18),
            ("USDC", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", 6),
            ("USDT", "0xdac17f958d2ee523a2206206994597c13d831ec7", 6),
        ],
        Chain::Arbitrum => &[
            ("WETH", "0x82af49447d8a07e3bd95bd0d56f35241523fbab1", 18),
            ("USDC", "0xaf88d065e77c8cc2239327c5edb3a432268e5831", 6),
            ("USDT", "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", 6),
        ],
        Chain::Base => &[
            ("WETH", "0x4200000000000000000000000000000000000006", 18),
            ("USDC", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", 6),
        ],
        Chain::Optimism => &[
            ("WETH", "0x4200000000000000000000000000000000000006", 18),
            ("USDC", "0x0b2c639c533813f4aa9d7837caf62653d097ff85", 6),
            ("USDT", "0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", 6),
        ],
        Chain::Solana => &[],
    }
}

pub async fn scan_evm_contract(http: &Client, c: &ScopedContract) -> Result<Vec<InvariantFinding>> {
    let primary_rpc = c.chain.rpc_url();
    let fallback_rpc = c.chain.fallback_rpc_url().unwrap_or(primary_rpc.as_str());
    let urls = [primary_rpc.as_str(), fallback_rpc];
    let addr = &c.address;
    let mut findings = Vec::new();

    // Round 1: Single 16-call classification & baseline batch
    let round1 = vec![
        RpcCall::GetCode { addr: addr.clone() },
        RpcCall::GetBalance { addr: addr.clone() },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0xbad0beef".to_string(),
        },
        RpcCall::GetStorageAt {
            addr: addr.clone(),
            slot: EIP1967_ADMIN_SLOT.to_string(),
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: HAS_ROLE_ZERO_ADMIN_CALLDATA.to_string(),
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: HAS_ROLE_CANARY_CALLDATA.to_string(),
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x38d52e0f".to_string(), // asset()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x01e1d114".to_string(), // totalAssets()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x18160ddd".to_string(), // totalSupply()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x0dfe1681".to_string(), // token0()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0xd21220a7".to_string(), // token1()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x0902f1ac".to_string(), // getReserves()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0xfeaf968c".to_string(), // latestRoundData()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x7dc0d1d0".to_string(), // oracle()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x741bef1a".to_string(), // priceFeed()
        },
        RpcCall::EthCall {
            to: addr.clone(),
            data: "0x245a7bfc".to_string(), // aggregator()
        },
    ];

    let (r1, rpc_url) = match execute_batch(http, urls[0], &round1).await {
        Ok(res) => (res, urls[0].to_string()),
        Err(_) if urls[1] != urls[0] => (
            execute_batch(http, urls[1], &round1).await?,
            urls[1].to_string(),
        ),
        Err(e) => return Err(e),
    };
    let raw_code = r1[0].as_deref().and_then(decode_hex_bytes).unwrap_or_default();
    let eth_wei = r1[1].as_deref().and_then(decode_u128_saturating).unwrap_or(0);

    // Check 1: Empty / Counterfactual In-Scope Address
    if raw_code.is_empty() {
        check_empty_scoped_address(http, &rpc_url, c, eth_wei, &mut findings).await;
        return Ok(findings);
    }

    let self_profile = analyze_bytecode(&raw_code);
    // Permissive fallback guard: if `0xbad0beef` returns >= 32 bytes without revert, ignore ABI view guesses
    let permissive_fallback = r1[2]
        .as_deref()
        .and_then(decode_hex_bytes)
        .map(|b| b.len() >= 32)
        .unwrap_or(false);

    // Check 2: OpenZeppelin AccessControl `DEFAULT_ADMIN_ROLE` set to `address(0)`
    // In EVM nobody controls `msg.sender == address(0)`, so `_setupRole(DEFAULT_ADMIN_ROLE, address(0))`
    // acts as an adminless/renounced configuration (or pre-OZ-4.6 implementation lock) rather than takeover.
    if !permissive_fallback {
        if let (Some(true), Some(false)) = (
            r1[4].as_deref().and_then(decode_abi_bool),
            r1[5].as_deref().and_then(decode_abi_bool),
        ) {
            findings.push(make_finding(
                c,
                addr,
                FindingSeverity::Info,
                "DEFAULT_ADMIN_ZERO_ADDRESS",
                "AccessControl DEFAULT_ADMIN_ROLE set to address(0) (renounced/locked)".to_string(),
                format!(
                    "Contract {} returns hasRole(0x00..00, address(0)) == true while canary check returns false (admin renounced or locked to zero address).",
                    addr
                ),
                json!({
                    "has_role_zero_addr": true,
                    "has_role_canary": false,
                }),
            ));
        }
    }

    // Resolve implementation (either EIP-1967/Beacon/OZ/UUPS from DB or EIP-1167 minimal clone)
    let db_impl = c
        .proxy_impl
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let is_eip1167_clone = self_profile.eip1167_target.is_some();
    let effective_impl = db_impl.or_else(|| self_profile.eip1167_target.clone());
    let eip1967_admin = r1[3].as_deref().and_then(decode_abi_address);

    // Check 3: Proxy Implementation & Admin Inspection
    let mut impl_profile_opt: Option<(String, BytecodeProfile)> = None;
    if effective_impl.is_some() || eip1967_admin.is_some() {
        impl_profile_opt = check_proxy_and_implementation(
            http,
            &rpc_url,
            c,
            effective_impl.as_deref(),
            is_eip1167_clone,
            eip1967_admin.as_deref(),
            &mut findings,
        )
        .await;
    }

    // Effective logic bytecode profile (proxy's implementation if resolved, else self)
    let (logic_addr, logic_profile) = match impl_profile_opt.as_ref() {
        Some((ia, prof)) => (ia.as_str(), prof),
        None => (addr.as_str(), &self_profile),
    };

    // Check 4: Deprecated Chainlink `latestAnswer()` selector without `latestRoundData()`
    if logic_profile.selectors.contains(&SEL_LATEST_ANSWER)
        && !logic_profile.selectors.contains(&SEL_LATEST_ROUND_DATA)
    {
        let l2_note = if c.chain != Chain::Ethereum {
            " On L2 networks this pattern also frequently omits Chainlink Sequencer Uptime Feed verification."
        } else {
            ""
        };
        findings.push(make_finding(
            c,
            logic_addr,
            FindingSeverity::Medium,
            "ORACLE_DEPRECATED_LATEST_ANSWER",
            format!("Deprecated Chainlink latestAnswer() selector in {}", short_addr(logic_addr)),
            format!(
                "Bytecode at {} (scoped {}) embeds selector 0x50d25bcd (latestAnswer) without 0xfeaf968c (latestRoundData), risking consumption of stale or incomplete oracle rounds.{}",
                logic_addr, addr, l2_note
            ),
            json!({
                "scoped_contract": addr,
                "logic_contract": logic_addr,
                "has_latest_answer": true,
                "has_latest_round_data": false,
            }),
        ));
    }

    // Check 5: Unverified DEX/Flashloan Callback Attack Surface
    let callbacks = logic_profile.matched_callbacks();
    if !callbacks.is_empty() {
        check_unverified_callback_surface(
            http,
            &rpc_url,
            c,
            logic_addr,
            eth_wei,
            &callbacks,
            &mut findings,
        )
        .await;
    }

    // Modern EVM Bytecode, EIP-7702, EIP-1153 & Hiruko Signature Suite (`EVM-001..010`, `HRK-001..003`)
    run_evm_and_hiruko_edge_checks(
        http,
        &rpc_url,
        c,
        &self_profile,
        logic_addr,
        logic_profile,
        effective_impl.as_deref(),
        eip1967_admin.as_deref(),
        eth_wei,
        permissive_fallback,
        &mut findings,
    )
    .await;

    if permissive_fallback {
        return Ok(findings);
    }

    // Check 6: ERC-4626 Vault Share Inflation, Orphan Donation & Insolvency
    if let (Some(asset_addr), Some(total_assets), Some(total_supply)) = (
        r1[6].as_deref().and_then(decode_abi_address),
        r1[7].as_deref().and_then(decode_u128_saturating),
        r1[8].as_deref().and_then(decode_u128_saturating),
    ) {
        if asset_addr != *addr {
            check_erc4626_vault(
                http,
                &rpc_url,
                c,
                &asset_addr,
                total_assets,
                total_supply,
                &mut findings,
            )
            .await;
        }
    }

    // Check 7: AMM / Liquidity Pool Reserve Deficit & Skimmable Surplus
    let mut is_amm_pool_self = false;
    if let (Some(token0), Some(token1), Some((res0, res1, last_ts))) = (
        r1[9].as_deref().and_then(decode_abi_address),
        r1[10].as_deref().and_then(decode_abi_address),
        r1[11].as_deref().and_then(decode_reserves),
    ) {
        if token0 != token1 && last_ts > 1_500_000_000 {
            is_amm_pool_self = true;
            let has_skim = logic_profile.selectors.contains(&SEL_SKIM)
                || self_profile.selectors.contains(&SEL_SKIM);
            check_amm_reserves(
                http,
                &rpc_url,
                c,
                &token0,
                &token1,
                res0,
                res1,
                has_skim,
                &mut findings,
            )
            .await;
        }
    }

    // Edge-Case Oracle Suite (`ORA-001` .. `ORA-007`) & Lending Accrual Health (`VLT-004`)
    run_oracle_edge_checks(
        http,
        &rpc_url,
        c,
        logic_addr,
        logic_profile,
        is_amm_pool_self,
        &mut findings,
    )
    .await;
    check_lending_accrual_health(http, &rpc_url, c, logic_profile, &mut findings).await;

    // Check 8: Live Chainlink / Aggregator Feed Health (direct or referenced via oracle/priceFeed/aggregator)
    if let Some(rd) = r1[12].as_deref().and_then(decode_latest_round_data) {
        evaluate_round_data(http, &rpc_url, c, addr, rd, &mut findings).await;
    }
    let mut seen_oracles = Vec::new();
    for idx in [13usize, 14, 15] {
        if let Some(ora) = r1[idx].as_deref().and_then(decode_abi_address) {
            if ora != *addr && !seen_oracles.contains(&ora) {
                seen_oracles.push(ora.clone());
                probe_external_oracle(http, &rpc_url, c, &ora, &mut findings).await;
            }
        }
    }

    Ok(findings)
}

async fn check_empty_scoped_address(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    eth_wei: u128,
    findings: &mut Vec<InvariantFinding>,
) {
    let tokens = chain_major_tokens(c.chain);
    let mut batch = vec![RpcCall::GetTxCount {
        addr: c.address.clone(),
    }];
    for &(_, t_addr, _) in tokens {
        batch.push(RpcCall::EthCall {
            to: t_addr.to_string(),
            data: encode_call_addr("0x70a08231", &c.address),
        });
    }
    let Ok(res) = execute_batch(http, rpc_url, &batch).await else {
        return;
    };
    let nonce = res
        .first()
        .and_then(|o| o.as_deref())
        .and_then(decode_u128_saturating)
        .unwrap_or(1);

    let mut approx_usd: u128 = (eth_wei / 1_000_000_000_000_000) * 2500 / 1000; // conservative ~$2,500/ETH
    let mut held = Vec::new();
    if eth_wei > 0 {
        held.push(format!("eth_wei={eth_wei}"));
    }
    for (i, &(sym, _, dec)) in tokens.iter().enumerate() {
        let bal = res
            .get(i + 1)
            .and_then(|o| o.as_deref())
            .and_then(decode_u128_saturating)
            .unwrap_or(0);
        if bal > 0 {
            let unit = 10u128.pow(dec);
            let usd = if sym == "WETH" {
                (bal / 1_000_000_000_000_000) * 2500 / 1000
            } else {
                bal / unit
            };
            approx_usd = approx_usd.saturating_add(usd);
            held.push(format!("{sym}={bal}"));
        }
    }

    if nonce == 0 && approx_usd >= 1_000 {
        findings.push(make_finding(
            c,
            &c.address,
            FindingSeverity::High,
            "COUNTERFACTUAL_FUNDED_ADDRESS",
            format!("Undeployed counterfactual address holds ~${approx_usd}"),
            format!(
                "In-scope address {} on {} has 0 runtime bytecode and 0 outgoing transactions (nonce=0), yet holds ~${} ({}). Verify cross-chain CREATE2 / Safe deployment replay exposure.",
                c.address,
                c.chain,
                approx_usd,
                held.join(", ")
            ),
            json!({
                "code_bytes": 0,
                "tx_nonce": nonce,
                "approx_usd": approx_usd,
                "balances": held,
            }),
        ));
    }
}

async fn check_proxy_and_implementation(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    impl_addr_opt: Option<&str>,
    is_eip1167_clone: bool,
    admin_addr_opt: Option<&str>,
    findings: &mut Vec<InvariantFinding>,
) -> Option<(String, BytecodeProfile)> {
    let mut calls = Vec::new();
    if let Some(ia) = impl_addr_opt {
        calls.push(RpcCall::GetCode { addr: ia.to_string() }); // 0
        calls.push(RpcCall::GetStorageAt {
            addr: ia.to_string(),
            slot: SLOT_ZERO.to_string(),
        }); // 1
        calls.push(RpcCall::GetStorageAt {
            addr: ia.to_string(),
            slot: OZ_V5_INITIALIZABLE_SLOT.to_string(),
        }); // 2
        calls.push(RpcCall::EthCall {
            to: ia.to_string(),
            data: "0x8da5cb5b".to_string(), // owner()
        }); // 3
        calls.push(RpcCall::GetBalance {
            addr: ia.to_string(),
        }); // 4
    }
    let admin_call_idx = if let Some(adm) = admin_addr_opt {
        let idx = calls.len();
        calls.push(RpcCall::GetCode {
            addr: adm.to_string(),
        });
        Some(idx)
    } else {
        None
    };

    let Ok(res) = execute_batch(http, rpc_url, &calls).await else {
        return None;
    };

    // Check EOA Direct Proxy Admin on high-bounty programs (>= $500k)
    if let (Some(adm), Some(idx)) = (admin_addr_opt, admin_call_idx) {
        if c.max_bounty_usd >= 500_000 {
            let adm_code = res[idx].as_deref().and_then(decode_hex_bytes).unwrap_or_default();
            if adm_code.is_empty() {
                findings.push(make_finding(
                    c,
                    &c.address,
                    FindingSeverity::Medium,
                    "EOA_DIRECT_PROXY_ADMIN",
                    format!("EIP-1967 proxy admin is a raw EOA ({})", short_addr(adm)),
                    format!(
                        "Proxy {} in {} (max bounty ${}) has EIP-1967 admin slot pointing directly to EOA {} (0 contract bytes) rather than a ProxyAdmin, Multisig, or Timelock.",
                        c.address, c.project_name, c.max_bounty_usd, adm
                    ),
                    json!({
                        "proxy": c.address,
                        "eip1967_admin": adm,
                        "admin_code_bytes": 0,
                    }),
                ));
            }
        }
    }

    let ia = impl_addr_opt?;
    let impl_code = res[0].as_deref().and_then(decode_hex_bytes).unwrap_or_default();
    if impl_code.is_empty() {
        findings.push(make_finding(
            c,
            ia,
            FindingSeverity::Critical,
            "DANGLING_PROXY_IMPLEMENTATION",
            format!("Proxy {} points to empty implementation {}", short_addr(&c.address), short_addr(ia)),
            format!(
                "Proxy {} resolves to implementation {} which has 0 runtime bytes on {}. Check for selfdestructed logic or counterfactual CREATE2 takeover risk.",
                c.address, ia, c.chain
            ),
            json!({
                "proxy": c.address,
                "implementation": ia,
                "impl_code_bytes": 0,
            }),
        ));
        return None;
    }

    let prof = analyze_bytecode(&impl_code);
    let slot0_zero = res[1].as_deref().map(is_zero_word).unwrap_or(false);
    let oz5_zero = res[2].as_deref().map(is_zero_word).unwrap_or(false);
    let owner_opt = res[3].as_deref().and_then(decode_abi_address_allow_zero);
    let impl_eth_wei = res[4].as_deref().and_then(decode_u128_saturating).unwrap_or(0);
    let owner_unclaimed = match owner_opt.as_deref() {
        None => true,
        Some("0x0000000000000000000000000000000000000000") => true,
        Some(_) => false,
    };
    let init_names = prof.matched_initializers();

    // Post-Dencun (EIP-6780): standalone implementation SELFDESTRUCT cannot delete bytecode.
    // Uninitialized implementation is HIGH/CRITICAL ONLY if the implementation address itself holds
    // real value (>= $500 in ETH or major ERC-20s) that an attacker taking ownership could sweep;
    // otherwise record as INFO hardening note rather than polluting HIGH/MEDIUM triage.
    if !is_eip1167_clone && slot0_zero && oz5_zero && owner_unclaimed && !init_names.is_empty() {
        let mut impl_usd: u128 = (impl_eth_wei / 1_000_000_000_000_000) * 2500 / 1000;
        let tokens = chain_major_tokens(c.chain);
        let tok_calls: Vec<RpcCall> = tokens
            .iter()
            .map(|&(_, t_addr, _)| RpcCall::EthCall {
                to: t_addr.to_string(),
                data: encode_call_addr("0x70a08231", ia),
            })
            .collect();
        if let Ok(bals) = execute_batch(http, rpc_url, &tok_calls).await {
            for (i, &(sym, _, dec)) in tokens.iter().enumerate() {
                let bal = bals
                    .get(i)
                    .and_then(|o| o.as_deref())
                    .and_then(decode_u128_saturating)
                    .unwrap_or(0);
                if bal > 0 {
                    let unit = 10u128.pow(dec);
                    let usd = if sym == "WETH" {
                        (bal / 1_000_000_000_000_000) * 2500 / 1000
                    } else {
                        bal / unit
                    };
                    impl_usd = impl_usd.saturating_add(usd);
                }
            }
        }

        let sev = if impl_usd >= 500 {
            FindingSeverity::High
        } else {
            FindingSeverity::Info
        };
        let code = if impl_usd >= 500 {
            "FUNDED_UNINITIALIZED_IMPLEMENTATION"
        } else {
            "UNLOCKED_IMPLEMENTATION_INITIALIZER"
        };
        findings.push(make_finding(
            c,
            ia,
            sev,
            code,
            format!(
                "Implementation {} missing _disableInitializers() (held ~${})",
                short_addr(ia),
                impl_usd
            ),
            format!(
                "Implementation {} (used by {}) exposes {:?} with zeroed OZ v4/v5 Initializable slots, unclaimed owner, held value ~${} (dynamic_delegatecall={}, lib_delegatecall={}, selfdestruct={}).",
                ia, c.address, init_names, impl_usd, prof.has_dynamic_delegatecall, prof.has_library_delegatecall, prof.has_selfdestruct
            ),
            json!({
                "proxy": c.address,
                "implementation": ia,
                "impl_held_usd": impl_usd,
                "owner": owner_opt,
                "has_dynamic_delegatecall": prof.has_dynamic_delegatecall,
                "has_library_delegatecall": prof.has_library_delegatecall,
                "has_selfdestruct": prof.has_selfdestruct,
                "initializers": init_names,
            }),
        ));
    }

    Some((ia.to_string(), prof))
}

async fn check_erc4626_vault(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    asset_addr: &str,
    total_assets: u128,
    total_supply: u128,
    findings: &mut Vec<InvariantFinding>,
) {
    // Round 2a: verify asset has code, get asset decimals, vault asset balance, and maxDeposit
    let batch1 = vec![
        RpcCall::GetCode {
            addr: asset_addr.to_string(),
        },
        RpcCall::EthCall {
            to: asset_addr.to_string(),
            data: "0x313ce567".to_string(), // decimals()
        },
        RpcCall::EthCall {
            to: asset_addr.to_string(),
            data: encode_call_addr("0x70a08231", &c.address), // asset.balanceOf(vault)
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_addr("0x402d267d", DEAD_PROBE_ADDR), // maxDeposit(dead)
        },
    ];
    let Ok(r2a) = execute_batch(http, rpc_url, &batch1).await else {
        return;
    };
    let asset_code = r2a[0].as_deref().and_then(decode_hex_bytes).unwrap_or_default();
    if asset_code.is_empty() {
        return;
    }
    let Some(asset_dec) = r2a[1]
        .as_deref()
        .and_then(decode_u128_saturating)
        .filter(|&d| d <= 36)
    else {
        return;
    };
    let vault_raw_bal = r2a[2].as_deref().and_then(decode_u128_saturating).unwrap_or(0);
    let max_deposit = r2a[3].as_deref().and_then(decode_u128_saturating).unwrap_or(0);

    let one_unit = 10u128.saturating_pow(asset_dec as u32);
    let batch2 = vec![
        RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_u128("0xc6e6f592", one_unit), // convertToShares(1 unit)
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_u128("0x07a2d13a", total_supply.min(u128::MAX / 2)), // convertToAssets(totalSupply)
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_u128("0xef8b30f7", 1), // previewDeposit(1 wei)
        },
    ];
    let Ok(r2b) = execute_batch(http, rpc_url, &batch2).await else {
        return;
    };
    let Some(shares_for_one_unit) = r2b[0].as_deref().and_then(decode_u128_saturating) else {
        return;
    };
    let redeemable_assets = r2b[1].as_deref().and_then(decode_u128_saturating);
    let preview_one_wei = r2b[2].as_deref().and_then(decode_u128_saturating);

    // Subcheck A: Empty or Dust ERC-4626 Vault without Virtual Shares Offset
    if total_supply < 10_000 && max_deposit > 0 {
        let has_virtual_offset = shares_for_one_unit >= one_unit.saturating_mul(1_000);
        if vault_raw_bal >= one_unit && total_supply == 0 {
            findings.push(make_finding(
                c,
                &c.address,
                FindingSeverity::Critical,
                "ERC4626_ORPHAN_BALANCE_EMPTY_SUPPLY",
                format!("Empty ERC-4626 vault {} holds unbacked underlying tokens", short_addr(&c.address)),
                format!(
                    "ERC-4626 vault {} (asset {}) has totalSupply == 0 with deposits enabled, yet holds {} raw asset units (totalAssets={}). First depositor share calculation or sweep exposure should be audited.",
                    c.address, asset_addr, vault_raw_bal, total_assets
                ),
                json!({
                    "vault": c.address,
                    "asset": asset_addr,
                    "asset_decimals": asset_dec,
                    "total_supply": total_supply,
                    "total_assets": total_assets,
                    "raw_asset_balance": vault_raw_bal,
                    "shares_per_unit": shares_for_one_unit,
                }),
            ));
        } else if !has_virtual_offset && preview_one_wei.unwrap_or(0) > 0 {
            // Separate live dust-funded vaults (real TVL / active 1-wei state -> HIGH) from $0-TVL empty vaults (INFO watch-list)
            let has_live_tvl = total_supply > 0 && total_assets >= one_unit;
            let (sev, code) = if has_live_tvl {
                (FindingSeverity::High, "ERC4626_DUST_SUPPLY_INFLATION_RISK")
            } else {
                (FindingSeverity::Info, "ERC4626_EMPTY_ZERO_TVL_VAULT")
            };
            findings.push(make_finding(
                c,
                &c.address,
                sev,
                code,
                format!(
                    "ERC-4626 vault {} (supply={}, assets={}) lacks virtual shares offset",
                    short_addr(&c.address),
                    total_supply,
                    total_assets
                ),
                format!(
                    "ERC-4626 vault {} has totalSupply={} (<10k wei), totalAssets={}, maxDeposit>0, previewDeposit(1)={:?}, and convertToShares(10^{})={} (no >=1e3 virtual shares offset).",
                    c.address, total_supply, total_assets, preview_one_wei, asset_dec, shares_for_one_unit
                ),
                json!({
                    "vault": c.address,
                    "asset": asset_addr,
                    "asset_decimals": asset_dec,
                    "total_supply": total_supply,
                    "total_assets": total_assets,
                    "preview_deposit_1wei": preview_one_wei,
                    "shares_for_one_unit": shares_for_one_unit,
                }),
            ));
        }
    }

    // Subcheck B: Donation-skewed vault where 1 full underlying token converts to 0 shares!
    if total_supply > 0 && max_deposit > 0 && one_unit > 0 && shares_for_one_unit == 0 {
        findings.push(make_finding(
            c,
            &c.address,
            FindingSeverity::High,
            "ERC4626_DONATION_INFLATED",
            format!("ERC-4626 vault {} rounds 1 full token deposit to 0 shares", short_addr(&c.address)),
            format!(
                "Vault {} has totalSupply={} and totalAssets={}, causing convertToShares(10^{}) == 0 while deposits remain open. Small deposits truncate to zero shares.",
                c.address, total_supply, total_assets, asset_dec
            ),
            json!({
                "vault": c.address,
                "asset": asset_addr,
                "total_supply": total_supply,
                "total_assets": total_assets,
                "one_unit": one_unit,
            }),
        ));
    }

    // Subcheck C: Accounting insolvency (shares exist with 0 totalAssets, or convertToAssets(totalSupply) > totalAssets)
    if total_supply >= 1_000_000 && total_assets == 0 {
        findings.push(make_finding(
            c,
            &c.address,
            FindingSeverity::High,
            "ERC4626_ZERO_BACKING",
            format!("ERC-4626 vault {} has non-zero supply with 0 totalAssets", short_addr(&c.address)),
            format!(
                "Vault {} reports totalSupply={} while totalAssets() == 0 (raw asset balance={}).",
                c.address, total_supply, vault_raw_bal
            ),
            json!({
                "vault": c.address,
                "asset": asset_addr,
                "total_supply": total_supply,
                "total_assets": total_assets,
                "raw_asset_balance": vault_raw_bal,
            }),
        ));
    } else if let Some(redeem_all) = redeemable_assets {
        if total_assets > 1_000_000 && redeem_all > total_assets.saturating_mul(101) / 100 {
            findings.push(make_finding(
                c,
                &c.address,
                FindingSeverity::High,
                "ERC4626_INSOLVENT_ACCOUNTING",
                format!("ERC-4626 vault {} convertToAssets(totalSupply) > totalAssets", short_addr(&c.address)),
                format!(
                    "Vault {} reports convertToAssets(totalSupply)={} exceeding totalAssets()={} by >1%.",
                    c.address, redeem_all, total_assets
                ),
                json!({
                    "vault": c.address,
                    "total_supply": total_supply,
                    "total_assets": total_assets,
                    "convert_all_shares": redeem_all,
                }),
            ));
        }
    }

    // Edge-Case ERC-4626 Rounding Loop, Direct Donation Coupling & Pause Invariant (`VLT-001`, `VLT-003`, `VLT-005`)
    run_vault_edge_checks(
        http,
        rpc_url,
        c,
        asset_addr,
        asset_dec,
        total_assets,
        total_supply,
        vault_raw_bal,
        max_deposit,
        findings,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn check_amm_reserves(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    token0: &str,
    token1: &str,
    res0: u128,
    res1: u128,
    has_skim: bool,
    findings: &mut Vec<InvariantFinding>,
) {
    let calls = vec![
        RpcCall::EthCall {
            to: token0.to_string(),
            data: encode_call_addr("0x70a08231", &c.address),
        },
        RpcCall::EthCall {
            to: token1.to_string(),
            data: encode_call_addr("0x70a08231", &c.address),
        },
    ];
    let Ok(r) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };
    let (Some(bal0), Some(bal1)) = (
        r[0].as_deref().and_then(decode_u128_saturating),
        r[1].as_deref().and_then(decode_u128_saturating),
    ) else {
        return;
    };

    if (res0 > 1_000 && bal0 < res0) || (res1 > 1_000 && bal1 < res1) {
        findings.push(make_finding(
            c,
            &c.address,
            FindingSeverity::Critical,
            "AMM_RESERVE_DEFICIT",
            format!("Pool {} actual ERC-20 balance is below recorded reserves", short_addr(&c.address)),
            format!(
                "Pair/pool {} reports reserves ({}, {}), but live token balances are ({}, {}). Deficit indicates negative rebase desync or accounting insolvency.",
                c.address, res0, res1, bal0, bal1
            ),
            json!({
                "pool": c.address,
                "token0": token0,
                "token1": token1,
                "reserve0": res0.to_string(),
                "balance0": bal0.to_string(),
                "reserve1": res1.to_string(),
                "balance1": bal1.to_string(),
            }),
        ));
    } else if has_skim {
        let sur0 = bal0.saturating_sub(res0);
        let sur1 = bal1.saturating_sub(res1);
        let sig0 = res0 > 1_000_000 && sur0 > res0 / 20; // >5% excess
        let sig1 = res1 > 1_000_000 && sur1 > res1 / 20;
        if sig0 || sig1 {
            findings.push(make_finding(
                c,
                &c.address,
                FindingSeverity::Medium,
                "AMM_SKIMMABLE_SURPLUS",
                format!("Pool {} holds >5% unbacked surplus with skim() selector", short_addr(&c.address)),
                format!(
                    "Pool {} exposes skim(address) and holds token balances ({}, {}) >5% above reserves ({}, {}).",
                    c.address, bal0, bal1, res0, res1
                ),
                json!({
                    "pool": c.address,
                    "token0": token0,
                    "token1": token1,
                    "reserve0": res0.to_string(),
                    "balance0": bal0.to_string(),
                    "reserve1": res1.to_string(),
                    "balance1": bal1.to_string(),
                }),
            ));
        }
    }
}

async fn probe_external_oracle(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    oracle_addr: &str,
    findings: &mut Vec<InvariantFinding>,
) {
    let calls = vec![RpcCall::EthCall {
        to: oracle_addr.to_string(),
        data: "0xfeaf968c".to_string(),
    }];
    let Ok(r) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };
    if let Some(rd) = r[0].as_deref().and_then(decode_latest_round_data) {
        evaluate_round_data(http, rpc_url, c, oracle_addr, rd, findings).await;
    }
}

async fn evaluate_round_data(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    oracle_addr: &str,
    rd: RoundData,
    findings: &mut Vec<InvariantFinding>,
) {
    if rd.round_id == 0 {
        return;
    }
    // Sanity check timestamp: must be 0 or >= Jan 1, 2020 and <= now + 3600
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    if rd.updated_at != 0 && (rd.updated_at < 1_577_836_800 || rd.updated_at > now + 3600) {
        return;
    }

    // Confirm decimals() <= 36 so arbitrary 5-tuple functions are never misclassified as Chainlink feeds
    let meta_calls = vec![
        RpcCall::EthCall {
            to: oracle_addr.to_string(),
            data: "0x313ce567".to_string(), // decimals()
        },
        RpcCall::EthCall {
            to: oracle_addr.to_string(),
            data: "0x7284e416".to_string(), // description()
        },
    ];
    let Ok(meta) = execute_batch(http, rpc_url, &meta_calls).await else {
        return;
    };
    let Some(dec) = meta[0]
        .as_deref()
        .and_then(decode_u128_saturating)
        .filter(|&d| d <= 36)
    else {
        return;
    };
    let feed_desc = meta[1]
        .as_deref()
        .and_then(decode_abi_string)
        .unwrap_or_else(|| "unknown-feed".to_string());

    if !rd.answer_positive || rd.answered_in_round < rd.round_id || rd.updated_at == 0 {
        findings.push(make_finding(
            c,
            oracle_addr,
            FindingSeverity::Critical,
            "ORACLE_INVALID_PRICE",
            format!("Oracle {} ({}) returned invalid/non-positive round", short_addr(oracle_addr), feed_desc),
            format!(
                "Price feed {} ({}, referenced by {}) returned answer_positive={}, answer_abs={}, roundId={}, answeredInRound={}, updatedAt={}.",
                oracle_addr, feed_desc, c.address, rd.answer_positive, rd.answer_abs, rd.round_id, rd.answered_in_round, rd.updated_at
            ),
            json!({
                "scoped_contract": c.address,
                "oracle": oracle_addr,
                "feed": feed_desc,
                "decimals": dec,
                "answer_positive": rd.answer_positive,
                "answer_abs": rd.answer_abs.to_string(),
                "round_id": rd.round_id.to_string(),
                "answered_in_round": rd.answered_in_round.to_string(),
                "updated_at": rd.updated_at,
            }),
        ));
        return;
    }

    // ORA-002: Check minAnswer / maxAnswer circuit-breaker clamp on live aggregator
    check_chainlink_min_max_clamp(http, rpc_url, c, oracle_addr, &feed_desc, rd, findings).await;

    let age_secs = now.saturating_sub(rd.updated_at);
    if age_secs > 90_000 {
        let sev = if age_secs > 7 * 86_400 {
            FindingSeverity::High
        } else {
            FindingSeverity::Medium
        };
        let hours = age_secs / 3600;
        findings.push(make_finding(
            c,
            oracle_addr,
            sev,
            "ORACLE_STALE_FEED",
            format!("Stale oracle {} ({}) - last update {}h ago", short_addr(oracle_addr), feed_desc, hours),
            format!(
                "Oracle {} ({}, decimals={}, referenced by {}) has not updated for {} hours (updatedAt={}). Verify whether consumer enforces max staleness or fallback.",
                oracle_addr, feed_desc, dec, c.address, hours, rd.updated_at
            ),
            json!({
                "scoped_contract": c.address,
                "oracle": oracle_addr,
                "feed": feed_desc,
                "decimals": dec,
                "age_hours": hours,
                "updated_at": rd.updated_at,
                "answer_abs": rd.answer_abs.to_string(),
            }),
        ));
    }
}

async fn check_unverified_callback_surface(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    logic_addr: &str,
    eth_wei: u128,
    callbacks: &[&str],
    findings: &mut Vec<InvariantFinding>,
) {
    let Some(chain_id) = c.chain.evm_chain_id() else {
        return;
    };
    // Query Sourcify v2: if verified (HTTP 200), skip unverified warning
    let sourcify_url = format!("https://sourcify.dev/server/v2/contract/{chain_id}/{logic_addr}");
    if let Ok(resp) = http.get(&sourcify_url).send().await {
        if resp.status().is_success() {
            return;
        }
    } else {
        return;
    }

    // Compute approximate held TVL on scoped contract
    let tokens = chain_major_tokens(c.chain);
    let calls: Vec<RpcCall> = tokens
        .iter()
        .map(|&(_, t_addr, _)| RpcCall::EthCall {
            to: t_addr.to_string(),
            data: encode_call_addr("0x70a08231", &c.address),
        })
        .collect();
    let mut approx_usd: u128 = (eth_wei / 1_000_000_000_000_000) * 2500 / 1000;
    if let Ok(bals) = execute_batch(http, rpc_url, &calls).await {
        for (i, &(sym, _, dec)) in tokens.iter().enumerate() {
            let bal = bals
                .get(i)
                .and_then(|o| o.as_deref())
                .and_then(decode_u128_saturating)
                .unwrap_or(0);
            if bal > 0 {
                let unit = 10u128.pow(dec);
                let usd = if sym == "WETH" {
                    (bal / 1_000_000_000_000_000) * 2500 / 1000
                } else {
                    bal / unit
                };
                approx_usd = approx_usd.saturating_add(usd);
            }
        }
    }

    let sev = if approx_usd >= 10_000 {
        FindingSeverity::High
    } else {
        FindingSeverity::Medium
    };
    findings.push(make_finding(
        c,
        logic_addr,
        sev,
        "UNVERIFIED_CALLBACK_SURFACE",
        format!(
            "Unverified contract {} exposes DEX/flashloan callbacks (~${})",
            short_addr(logic_addr),
            approx_usd
        ),
        format!(
            "Contract {} (scoped {}, held value ~${}) is not verified on Sourcify and implements callback selector(s) {:?}. Prime target for bytecode msg.sender validation audit.",
            logic_addr, c.address, approx_usd, callbacks
        ),
        json!({
            "scoped_contract": c.address,
            "logic_contract": logic_addr,
            "callbacks": callbacks,
            "approx_usd": approx_usd,
        }),
    ));
}

fn make_finding(
    c: &ScopedContract,
    target_addr: &str,
    severity: FindingSeverity,
    check_code: &str,
    title: String,
    summary: String,
    evidence: serde_json::Value,
) -> InvariantFinding {
    let target = target_addr.to_ascii_lowercase();
    InvariantFinding {
        id: format!("{}:{}:{}", c.chain.as_str(), target, check_code),
        chain: c.chain,
        program_slug: c.program_slug.clone(),
        project_name: c.project_name.clone(),
        max_bounty_usd: c.max_bounty_usd,
        scoped_address: c.address.clone(),
        target_address: target,
        severity,
        check_code: check_code.to_string(),
        title,
        summary,
        evidence_json: evidence.to_string(),
    }
}

fn short_addr(a: &str) -> String {
    if a.len() >= 12 {
        format!("{}..{}", &a[..6], &a[a.len() - 4..])
    } else {
        a.to_string()
    }
}
