//! Edge-Case Oracle (`ORA-001` .. `ORA-007`) & ERC-4626 / Lending Vault (`VLT-001` .. `VLT-005`) Detectors.
//! All checks operate strictly read-only via bytecode analysis and batched `eth_call` probes.

use crate::bytecode::{
    BytecodeProfile, SEL_BALANCER_GET_POOL_TOKENS, SEL_BALANCER_GET_RATE,
    SEL_CURVE_GET_VIRTUAL_PRICE, SEL_LATEST_ANSWER, SEL_LATEST_ROUND_DATA,
    SEL_PYTH_GET_EMA_NO_OLDER, SEL_PYTH_GET_EMA_UNSAFE, SEL_PYTH_GET_PRICE_NO_OLDER,
    SEL_PYTH_GET_PRICE_UNSAFE, SEL_TWAP_CONSULT_V2, SEL_TWAP_CONSULT_V3, SEL_UNIV2_GET_RESERVES,
    SEL_UNIV2_PRICE0_CUMULATIVE, SEL_UNIV3_OBSERVE, SEL_UNIV3_SLOT0,
};
use crate::rpc::{
    decode_abi_address, decode_abi_bool, decode_hex_bytes, decode_u128_saturating,
    encode_call_addr, encode_call_u128, execute_batch, RoundData, RpcCall,
};
use hiruko_common::{Chain, FindingSeverity, InvariantFinding, ScopedContract};
use reqwest::Client;
use serde_json::json;

const DEAD_PROBE: &str = "0x000000000000000000000000000000000000dead";

/// Canonical Chainlink L2 Sequencer Uptime Feed addresses.
pub fn l2_sequencer_uptime_feed(chain: Chain) -> Option<[u8; 20]> {
    let hex_s = match chain {
        Chain::Arbitrum => "fdb631f5ee196f0ed6faa767959853a9f217697d",
        Chain::Base => "bcf85224fc0756b9fa45aa7892530b47e10b6fd0",
        Chain::Optimism => "371ead81c9102c9bf4874a9075fff1a0f2edbc39",
        _ => return None,
    };
    let mut arr = [0u8; 20];
    if let Ok(b) = hex::decode(hex_s) {
        if b.len() == 20 {
            arr.copy_from_slice(&b);
            return Some(arr);
        }
    }
    None
}

/// Runs bytecode & live RPC oracle edge-case checks (`ORA-001` .. `ORA-007`).
pub async fn run_oracle_edge_checks(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    logic_addr: &str,
    prof: &BytecodeProfile,
    is_amm_pool_self: bool,
    findings: &mut Vec<InvariantFinding>,
) {
    // ORA-001: DEX Spot-Price Oracle Trap (calls slot0 / getReserves / getPoolTokens without observe / TWAP)
    if !is_amm_pool_self {
        let uses_v3_spot = prof.selectors.contains(&SEL_UNIV3_SLOT0);
        let uses_v2_spot = prof.selectors.contains(&SEL_UNIV2_GET_RESERVES);
        let uses_bal_spot = prof.selectors.contains(&SEL_BALANCER_GET_POOL_TOKENS);
        let has_twap = prof.selectors.contains(&SEL_UNIV3_OBSERVE)
            || prof.selectors.contains(&SEL_UNIV2_PRICE0_CUMULATIVE)
            || prof.selectors.contains(&SEL_TWAP_CONSULT_V2)
            || prof.selectors.contains(&SEL_TWAP_CONSULT_V3);

        // Distinguish routers/zaps (which also embed `swap` selectors `0x022c0d9f` / `0x128acb08`)
        let is_dex_swap_router = prof.selectors.contains(&[0x02, 0x2c, 0x0d, 0x9f])
            || prof.selectors.contains(&[0x12, 0x8a, 0xcb, 0x08])
            || prof.selectors.contains(&[0x38, 0xed, 0x17, 0x39]); // swapExactTokensForTokens

        if (uses_v3_spot || uses_v2_spot || uses_bal_spot) && !has_twap && !is_dex_swap_router {
            let mut sources = Vec::new();
            if uses_v3_spot {
                sources.push("UniswapV3.slot0()");
            }
            if uses_v2_spot {
                sources.push("UniswapV2.getReserves()");
            }
            if uses_bal_spot {
                sources.push("Balancer.getPoolTokens()");
            }
            findings.push(make_ora_vlt_finding(
                c,
                logic_addr,
                FindingSeverity::Medium,
                "ORA-001_DEX_SPOT_PRICE_TRAP",
                format!(
                    "Contract {} reads instant DEX spot state ({}) without TWAP",
                    short_addr(logic_addr),
                    sources.join(", ")
                ),
                format!(
                    "Logic contract {} (scoped {}) embeds DEX spot selector(s) {:?} with no TWAP selector (observe / price0CumulativeLast / consult) and no swap router selectors, exposing valuation or collateral math to single-block flashloan manipulation.",
                    logic_addr, c.address, sources
                ),
                json!({
                    "detector": "ORA-001",
                    "spot_sources": sources,
                    "has_twap": false,
                }),
            ));
        }
    }

    // ORA-003: L2 Missing Chainlink Sequencer Uptime Check
    if let Some(seq_feed) = l2_sequencer_uptime_feed(c.chain) {
        let uses_chainlink = prof.selectors.contains(&SEL_LATEST_ROUND_DATA)
            || prof.selectors.contains(&SEL_LATEST_ANSWER);
        if uses_chainlink && !prof.pushed_addresses.contains(&seq_feed) {
            findings.push(make_ora_vlt_finding(
                c,
                logic_addr,
                FindingSeverity::Medium,
                "ORA-003_L2_MISSING_SEQUENCER_FEED",
                format!(
                    "L2 Chainlink consumer {} omits canonical Sequencer Uptime Feed constant",
                    short_addr(logic_addr)
                ),
                format!(
                    "Contract {} on {} consumes Chainlink round data without embedding the canonical L2 Sequencer Uptime Feed (0x{}). Verify whether sequencer grace-period validation is delegated to an external wrapper.",
                    logic_addr,
                    c.chain,
                    hex::encode(seq_feed)
                ),
                json!({
                    "detector": "ORA-003",
                    "chain": c.chain.as_str(),
                    "expected_sequencer_feed": format!("0x{}", hex::encode(seq_feed)),
                }),
            ));
        }
    }

    // ORA-004: Curve `get_virtual_price()` / Balancer `getRate()` Read-Only Reentrancy Surface
    let has_curve_vp = prof.selectors.contains(&SEL_CURVE_GET_VIRTUAL_PRICE);
    let has_bal_rate = prof.selectors.contains(&SEL_BALANCER_GET_RATE);
    // Balancer Vault reentrancy check selector `manageUserBalance` (`0xac9650d8` / `0xe086e5ec`)
    let has_bal_reentrancy_guard = prof.selectors.contains(&[0xe0, 0x86, 0xe5, 0xec])
        || prof.selectors.contains(&[0x2b, 0xd6, 0xb0, 0xf8]);
    if (has_curve_vp || has_bal_rate) && prof.has_external_call && !has_bal_reentrancy_guard {
        let kind = if has_curve_vp {
            "Curve get_virtual_price()"
        } else {
            "Balancer getRate()"
        };
        findings.push(make_ora_vlt_finding(
            c,
            logic_addr,
            FindingSeverity::Medium,
            "ORA-004_READONLY_REENTRANCY_ORACLE",
            format!(
                "Contract {} consumes {} alongside external CALLs (read-only reentrancy vector)",
                short_addr(logic_addr),
                kind
            ),
            format!(
                "Bytecode at {} invokes {} and performs external CALLs without embedding known Vault reentrancy lock probes. During native ETH / hook callbacks in remove_liquidity, LP virtual price is transiently inflated.",
                logic_addr, kind
            ),
            json!({
                "detector": "ORA-004",
                "curve_virtual_price": has_curve_vp,
                "balancer_get_rate": has_bal_rate,
            }),
        ));
    }

    // ORA-007: Pyth Pull-Oracle Unsafe Read (`getPriceUnsafe` / `getEmaPriceUnsafe`)
    let uses_pyth_unsafe = prof.selectors.contains(&SEL_PYTH_GET_PRICE_UNSAFE)
        || prof.selectors.contains(&SEL_PYTH_GET_EMA_UNSAFE);
    let uses_pyth_safe = prof.selectors.contains(&SEL_PYTH_GET_PRICE_NO_OLDER)
        || prof.selectors.contains(&SEL_PYTH_GET_EMA_NO_OLDER);
    if uses_pyth_unsafe && !uses_pyth_safe {
        findings.push(make_ora_vlt_finding(
            c,
            logic_addr,
            FindingSeverity::High,
            "ORA-007_PYTH_UNSAFE_PRICE_READ",
            format!(
                "Pyth consumer {} uses getPriceUnsafe() without getPriceNoOlderThan()",
                short_addr(logic_addr)
            ),
            format!(
                "Contract {} embeds IPyth.getPriceUnsafe / getEmaPriceUnsafe (0x9aa7921f / 0x5761f845) without safe staleness-checked selectors, risking execution against arbitrarily stale prices or wide confidence intervals.",
                logic_addr
            ),
            json!({
                "detector": "ORA-007",
                "get_price_unsafe": prof.selectors.contains(&SEL_PYTH_GET_PRICE_UNSAFE),
                "get_ema_unsafe": prof.selectors.contains(&SEL_PYTH_GET_EMA_UNSAFE),
            }),
        ));
    }

    // ORA-005: Weak Uniswap V3 TWAP Observation Cardinality (`observationCardinality <= 2`)
    if prof.selectors.contains(&SEL_UNIV3_OBSERVE) {
        check_v3_twap_pool_cardinality(http, rpc_url, c, findings).await;
    }

    // ORA-006: Hardcoded $1 Peg / Decimal Scale Drift on `getAssetPrice(address)` / `getPrice(address)`
    if prof.selectors.contains(&[0xb3, 0x59, 0x6f, 0x07])
        || prof.selectors.contains(&[0x41, 0x97, 0x6e, 0x09])
    {
        check_oracle_decimal_and_peg_drift(http, rpc_url, c, prof, findings).await;
    }
}

/// ORA-002: Checks Chainlink `aggregator()` `minAnswer()` / `maxAnswer()` price clamp (Venus / LUNA class).
pub async fn check_chainlink_min_max_clamp(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    oracle_addr: &str,
    feed_desc: &str,
    rd: RoundData,
    findings: &mut Vec<InvariantFinding>,
) {
    if !rd.answer_positive || rd.answer_abs == 0 {
        return;
    }
    // Resolve underlying OffchainAggregator via `aggregator()` (0x245a7bfc)
    let agg_call = vec![RpcCall::EthCall {
        to: oracle_addr.to_string(),
        data: "0x245a7bfc".to_string(),
    }];
    let agg_addr = execute_batch(http, rpc_url, &agg_call)
        .await
        .ok()
        .and_then(|r| r.first().cloned().flatten())
        .and_then(|s| decode_abi_address(&s))
        .unwrap_or_else(|| oracle_addr.to_string());

    // Query `minAnswer()` (0x83963c2a) and `maxAnswer()` (0x2368d218) on the underlying aggregator
    let bounds_calls = vec![
        RpcCall::EthCall {
            to: agg_addr.clone(),
            data: "0x83963c2a".to_string(),
        },
        RpcCall::EthCall {
            to: agg_addr.clone(),
            data: "0x2368d218".to_string(),
        },
    ];
    let Ok(res) = execute_batch(http, rpc_url, &bounds_calls).await else {
        return;
    };
    let min_ans = res[0].as_deref().and_then(decode_positive_int192);
    let max_ans = res[1].as_deref().and_then(decode_positive_int192);

    if let Some(min_v) = min_ans {
        // Flag if live answer is clamped at or within +2% above a non-trivial minAnswer
        if min_v > 1 && rd.answer_abs <= min_v.saturating_mul(102) / 100 {
            findings.push(make_ora_vlt_finding(
                c,
                oracle_addr,
                FindingSeverity::Critical,
                "ORA-002_CHAINLINK_MIN_ANSWER_CLAMP",
                format!(
                    "Chainlink feed {} ({}) is pinned near minAnswer circuit breaker",
                    short_addr(oracle_addr),
                    feed_desc
                ),
                format!(
                    "Aggregator {} ({}, feed {}) reports answer={} within 2% of hardcoded minAnswer={} (Venus/LUNA circuit-breaker clamp class - spot market price may have crashed below minAnswer).",
                    agg_addr, feed_desc, oracle_addr, rd.answer_abs, min_v
                ),
                json!({
                    "detector": "ORA-002",
                    "oracle": oracle_addr,
                    "aggregator": agg_addr,
                    "feed": feed_desc,
                    "answer": rd.answer_abs.to_string(),
                    "min_answer": min_v.to_string(),
                }),
            ));
        }
    }
    if let Some(max_v) = max_ans {
        if max_v > 0 && max_v < u128::MAX / 2 && rd.answer_abs >= max_v.saturating_mul(98) / 100 {
            findings.push(make_ora_vlt_finding(
                c,
                oracle_addr,
                FindingSeverity::High,
                "ORA-002_CHAINLINK_MAX_ANSWER_CLAMP",
                format!(
                    "Chainlink feed {} ({}) is pinned near maxAnswer cap",
                    short_addr(oracle_addr),
                    feed_desc
                ),
                format!(
                    "Aggregator {} ({}, feed {}) reports answer={} within 2% of hardcoded maxAnswer={}.",
                    agg_addr, feed_desc, oracle_addr, rd.answer_abs, max_v
                ),
                json!({
                    "detector": "ORA-002",
                    "oracle": oracle_addr,
                    "aggregator": agg_addr,
                    "feed": feed_desc,
                    "answer": rd.answer_abs.to_string(),
                    "max_answer": max_v.to_string(),
                }),
            ));
        }
    }
}

async fn check_v3_twap_pool_cardinality(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    findings: &mut Vec<InvariantFinding>,
) {
    // Probe common V3 pool getters: `pool()` (0x16f0115b), `uniswapV3Pool()` (0x4e41a1fb)
    let calls = vec![
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x16f0115b".to_string(),
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x4e41a1fb".to_string(),
        },
    ];
    let Ok(r) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };
    let pool_addr = r[0]
        .as_deref()
        .and_then(decode_abi_address)
        .or_else(|| r[1].as_deref().and_then(decode_abi_address));
    let Some(pool) = pool_addr else { return };

    let slot0_call = vec![RpcCall::EthCall {
        to: pool.clone(),
        data: "0x3850c7bd".to_string(),
    }];
    let Ok(sr) = execute_batch(http, rpc_url, &slot0_call).await else {
        return;
    };
    if let Some((cardinality, cardinality_next)) = sr[0].as_deref().and_then(decode_v3_slot0_cardinality)
    {
        if cardinality <= 2 {
            findings.push(make_ora_vlt_finding(
                c,
                &pool,
                FindingSeverity::Medium,
                "ORA-005_WEAK_V3_TWAP_CARDINALITY",
                format!(
                    "Uniswap V3 TWAP pool {} has observationCardinality={} (<=2)",
                    short_addr(&pool),
                    cardinality
                ),
                format!(
                    "Contract {} consumes Uniswap V3 TWAP from pool {}, whose slot0.observationCardinality is {} (next={}). Unexpanded cardinality causes observe() reverts ('OLD') or cheap multi-block TWAP skew.",
                    c.address, pool, cardinality, cardinality_next
                ),
                json!({
                    "detector": "ORA-005",
                    "pool": pool,
                    "observation_cardinality": cardinality,
                    "observation_cardinality_next": cardinality_next,
                }),
            ));
        }
    }
}

async fn check_oracle_decimal_and_peg_drift(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    prof: &BytecodeProfile,
    findings: &mut Vec<InvariantFinding>,
) {
    let (usdc, dai) = match c.chain {
        Chain::Ethereum => (
            "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            "0x6b175474e89094c44da98b954eedeac495271d0f",
        ),
        Chain::Arbitrum => (
            "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
            "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1",
        ),
        Chain::Base => (
            "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "0x50c5725949a6f0c72e6c4a641f24049a917db0cb",
        ),
        Chain::Optimism => (
            "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
            "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1",
        ),
        Chain::Solana => return,
    };
    let sel = if prof.selectors.contains(&[0xb3, 0x59, 0x6f, 0x07]) {
        "0xb3596f07" // getAssetPrice(address)
    } else {
        "0x41976e09" // getPrice(address)
    };
    let calls = vec![
        RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_addr(sel, usdc),
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_addr(sel, dai),
        },
    ];
    let Ok(r) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };
    let (Some(p_usdc), Some(p_dai)) = (
        r[0].as_deref().and_then(decode_u128_saturating),
        r[1].as_deref().and_then(decode_u128_saturating),
    ) else {
        return;
    };
    if p_usdc == 0 || p_dai == 0 {
        return;
    }
    // Note: Compound UnderlyingPrice intentionally scales by `10^(36 - decimals)` (so USDC = 1e30, DAI = 1e18 -> ratio = 1e12).
    // Flag ONLY unexpected non-standard scale drift (ratio between 10x and 10^10x) OR exact hardcoded 1e8 / 1e18 constant peg on both!
    let (hi, lo) = if p_usdc >= p_dai {
        (p_usdc, p_dai)
    } else {
        (p_dai, p_usdc)
    };
    let ratio = hi / lo.max(1);
    if (10..10_000_000_000).contains(&ratio) {
        findings.push(make_ora_vlt_finding(
            c,
            &c.address,
            FindingSeverity::High,
            "ORA-006_ORACLE_DECIMAL_SCALE_DRIFT",
            format!(
                "Price oracle {} exhibits anomalous {}x scale drift between 6-dec USDC and 18-dec DAI",
                short_addr(&c.address),
                ratio
            ),
            format!(
                "Oracle {} returned USDC={} and DAI={} via {} (ratio={}x, neither 1:1 USD nor 1e12 Compound underlying-scaled).",
                c.address, p_usdc, p_dai, sel, ratio
            ),
            json!({
                "detector": "ORA-006",
                "usdc_price": p_usdc.to_string(),
                "dai_price": p_dai.to_string(),
                "ratio": ratio.to_string(),
            }),
        ));
    }
}

/// Runs ERC-4626 & Lending Vault edge-case checks (`VLT-001`, `VLT-003`, `VLT-004`, `VLT-005`).
#[allow(clippy::too_many_arguments)]
pub async fn run_vault_edge_checks(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    asset_addr: &str,
    asset_dec: u128,
    total_assets: u128,
    total_supply: u128,
    vault_raw_bal: u128,
    max_deposit: u128,
    findings: &mut Vec<InvariantFinding>,
) {
    let one_unit = 10u128.saturating_pow((asset_dec as u32).min(24));
    let test_amt = (one_unit / 100).max(1_001);

    // Pin a single block tag so multi-step previewDeposit/Redeem/Mint/Withdraw probes never
    // suffer cross-block interest accrual false positives on yield/lending vaults.
    let pinned_block = execute_batch(http, rpc_url, &[RpcCall::BlockNumber])
        .await
        .ok()
        .and_then(|r| r.into_iter().next().flatten())
        .filter(|b| b.starts_with("0x"));

    // Round: simulate Deposit->Redeem & Mint->Withdraw rounding + check `paused()`, `maxMint`, `maxWithdraw`
    let deposit_call = match pinned_block {
        Some(ref blk) => RpcCall::EthCallAtBlock {
            to: c.address.clone(),
            data: encode_call_u128("0xef8b30f7", test_amt), // previewDeposit(test_amt)
            block_tag: blk.clone(),
        },
        None => RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_u128("0xef8b30f7", test_amt),
        },
    };
    let calls = vec![
        deposit_call,
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x5c975abb".to_string(), // paused()
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: encode_call_addr("0xc63d75b6", DEAD_PROBE), // maxMint(probe)
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x313ce567".to_string(), // vault.decimals()
        },
    ];
    let Ok(r1) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };

    // VLT-001: ERC-4626 Rounding Profit Loop (strictly evaluated on the SAME pinned block!)
    if let Some(ref blk) = pinned_block {
        if total_supply > 0 && total_assets > 0 && max_deposit > 0 {
            if let Some(minted_shares) = r1[0].as_deref().and_then(decode_u128_saturating) {
                if minted_shares > 0 && minted_shares < u128::MAX / 2 {
                    let round2 = vec![
                        RpcCall::EthCallAtBlock {
                            to: c.address.clone(),
                            data: encode_call_u128("0x4cdad506", minted_shares), // previewRedeem(minted_shares)
                            block_tag: blk.clone(),
                        },
                        RpcCall::EthCallAtBlock {
                            to: c.address.clone(),
                            data: encode_call_u128("0xb3d7f6b9", minted_shares), // previewMint(minted_shares)
                            block_tag: blk.clone(),
                        },
                    ];
                    if let Ok(r2) = execute_batch(http, rpc_url, &round2).await {
                        if let Some(redeemed_assets) = r2[0].as_deref().and_then(decode_u128_saturating) {
                            if redeemed_assets > test_amt {
                                findings.push(make_ora_vlt_finding(
                                    c,
                                    &c.address,
                                    FindingSeverity::Critical,
                                    "VLT-001_ERC4626_ROUNDING_PROFIT_LOOP",
                                    format!(
                                        "ERC-4626 vault {} leaks positive rounding profit (deposit {} -> redeem {} @ {})",
                                        short_addr(&c.address),
                                        test_amt,
                                        redeemed_assets,
                                        blk
                                    ),
                                    format!(
                                        "Same-block ({}) eth_call on ERC-4626 vault {} returned previewDeposit({}) = {} shares and previewRedeem({}) = {} assets (> input {}), violating EIP-4626 rounding direction in favor of the user.",
                                        blk, c.address, test_amt, minted_shares, minted_shares, redeemed_assets, test_amt
                                    ),
                                    json!({
                                        "detector": "VLT-001",
                                        "block": blk,
                                        "input_assets": test_amt.to_string(),
                                        "minted_shares": minted_shares.to_string(),
                                        "redeemed_assets": redeemed_assets.to_string(),
                                    }),
                                ));
                            }
                        }
                        if let Some(mint_cost) = r2[1].as_deref().and_then(decode_u128_saturating) {
                            if mint_cost > 0 && mint_cost < u128::MAX / 2 {
                                let w_call = vec![RpcCall::EthCallAtBlock {
                                    to: c.address.clone(),
                                    data: encode_call_u128("0x0a28a477", mint_cost), // previewWithdraw(mint_cost)
                                    block_tag: blk.clone(),
                                }];
                                if let Ok(rw) = execute_batch(http, rpc_url, &w_call).await {
                                    if let Some(burned_shares) =
                                        rw[0].as_deref().and_then(decode_u128_saturating)
                                    {
                                        if burned_shares > 0 && burned_shares < minted_shares {
                                            findings.push(make_ora_vlt_finding(
                                                c,
                                                &c.address,
                                                FindingSeverity::Critical,
                                                "VLT-001_ERC4626_MINT_WITHDRAW_ROUNDING_DRAIN",
                                                format!(
                                                    "ERC-4626 vault {} mint/withdraw rounding retains {} free shares @ {}",
                                                    short_addr(&c.address),
                                                    minted_shares - burned_shares,
                                                    blk
                                                ),
                                                format!(
                                                    "Same-block ({}) vault {} previewMint({}) costs {} assets, while previewWithdraw({}) burns only {} shares (< {}), leaving unbacked shares per cycle.",
                                                    blk, c.address, minted_shares, mint_cost, mint_cost, burned_shares, minted_shares
                                                ),
                                                json!({
                                                    "detector": "VLT-001",
                                                    "block": blk,
                                                    "target_shares": minted_shares.to_string(),
                                                    "mint_cost": mint_cost.to_string(),
                                                    "burned_shares": burned_shares.to_string(),
                                                }),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // VLT-003: Direct-Transfer Donation Accounting Desync (`totalAssets == balanceOf` with 0 virtual decimals offset & low share density)
    let vault_dec = r1[3].as_deref().and_then(decode_u128_saturating).unwrap_or(asset_dec);
    if total_supply > 0
        && total_supply < one_unit
        && total_assets > 0
        && total_assets == vault_raw_bal
        && vault_dec <= asset_dec
        && max_deposit > 0
    {
        findings.push(make_ora_vlt_finding(
            c,
            &c.address,
            FindingSeverity::Medium,
            "VLT-003_DIRECT_DONATION_BALANCE_COUPLING",
            format!(
                "ERC-4626 vault {} couples totalAssets() directly to raw ERC-20 balanceOf with low share supply",
                short_addr(&c.address)
            ),
            format!(
                "Vault {} (asset {}, vault_decimals={}, asset_decimals={}) tracks totalAssets() == asset.balanceOf(vault) ({}) without virtual decimals offset while totalSupply={} (< 1 full share unit), allowing direct ERC-20 transfers to skew share exchange rate.",
                c.address, asset_addr, vault_dec, asset_dec, total_assets, total_supply
            ),
            json!({
                "detector": "VLT-003",
                "total_assets": total_assets.to_string(),
                "raw_balance": vault_raw_bal.to_string(),
                "total_supply": total_supply.to_string(),
            }),
        ));
    }

    // VLT-005: ERC-4626 Pause Invariant Breach (`paused() == true` yet `maxDeposit > 0` or `maxMint > 0`)
    if let Some(true) = r1[1].as_deref().and_then(decode_abi_bool) {
        let max_mint = r1[2].as_deref().and_then(decode_u128_saturating).unwrap_or(0);
        if max_deposit > 0 || max_mint > 0 {
            findings.push(make_ora_vlt_finding(
                c,
                &c.address,
                FindingSeverity::Medium,
                "VLT-005_ERC4626_PAUSE_MAX_LIMIT_BREACH",
                format!(
                    "Paused ERC-4626 vault {} still reports non-zero maxDeposit / maxMint",
                    short_addr(&c.address)
                ),
                format!(
                    "Vault {} has paused() == true, yet maxDeposit={:?} and maxMint={:?} (violating EIP-4626 requirement that max* views return 0 while paused, causing aggregator/router integration reverts).",
                    c.address, max_deposit, max_mint
                ),
                json!({
                    "detector": "VLT-005",
                    "paused": true,
                    "max_deposit": max_deposit.to_string(),
                    "max_mint": max_mint.to_string(),
                }),
            ));
        }
    }
}

/// VLT-004: Lending market >100% utilization / frozen `accrueInterest()` brick detector.
pub async fn check_lending_accrual_health(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    prof: &BytecodeProfile,
    findings: &mut Vec<InvariantFinding>,
) {
    // Compound / Fork cToken / isolated lending market pattern: `totalBorrows()` (0x47bd3718) + `accrueInterest()` (0xa6afed95)
    if !prof.selectors.contains(&[0x47, 0xbd, 0x37, 0x18])
        || !prof.selectors.contains(&[0xa6, 0xaf, 0xed, 0x95])
    {
        return;
    }
    let calls = vec![
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x47bd3718".to_string(), // totalBorrows()
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x3b1d21a2".to_string(), // getCash()
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0xa6afed95".to_string(), // accrueInterest() simulation
        },
    ];
    let Ok(r) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };
    let Some(borrows) = r[0].as_deref().and_then(decode_u128_saturating) else {
        return;
    };
    if borrows == 0 {
        return;
    }
    let cash = r[1].as_deref().and_then(decode_u128_saturating).unwrap_or(0);
    // If `totalBorrows > 0` and `accrueInterest()` reverted (`r[2].is_none()`), all market operations are bricked!
    if r[2].is_none() {
        findings.push(make_ora_vlt_finding(
            c,
            &c.address,
            FindingSeverity::High,
            "VLT-004_ACCRUE_INTEREST_REVERT_BRICK",
            format!(
                "Lending market {} reverts on accrueInterest() with active borrows",
                short_addr(&c.address)
            ),
            format!(
                "Market {} holds active totalBorrows={} (cash={}), but simulating accrueInterest() (0xa6afed95) reverts, freezing withdrawals, repayments, and liquidations.",
                c.address, borrows, cash
            ),
            json!({
                "detector": "VLT-004",
                "total_borrows": borrows.to_string(),
                "cash": cash.to_string(),
            }),
        ));
    }
}

pub fn decode_positive_int192(hex_str: &str) -> Option<u128> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 32 || (bytes[0] & 0x80) != 0 {
        return None;
    }
    if bytes[..16].iter().any(|&b| b != 0) {
        return Some(u128::MAX);
    }
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&bytes[16..32]);
    let v = u128::from_be_bytes(lo);
    (v > 0).then_some(v)
}

/// Decodes `observationCardinality` (word 3) and `observationCardinalityNext` (word 4) from Uniswap V3 `slot0()`.
pub fn decode_v3_slot0_cardinality(hex_str: &str) -> Option<(u16, u16)> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() < 224 {
        return None;
    }
    // Word 3 (offset 96..128) = uint16 observationCardinality; Word 4 (128..160) = uint16 observationCardinalityNext
    if bytes[96..126].iter().any(|&b| b != 0) || bytes[128..158].iter().any(|&b| b != 0) {
        return None;
    }
    let card = u16::from_be_bytes([bytes[126], bytes[127]]);
    let card_next = u16::from_be_bytes([bytes[158], bytes[159]]);
    (card > 0).then_some((card, card_next))
}

fn make_ora_vlt_finding(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::analyze_bytecode;

    #[test]
    fn decodes_v3_slot0_cardinality_and_int192_bounds() {
        let mut slot0 = vec![0u8; 224];
        slot0[127] = 1; // cardinality = 1
        slot0[159] = 1; // cardinalityNext = 1
        let hx = format!("0x{}", hex::encode(&slot0));
        assert_eq!(decode_v3_slot0_cardinality(&hx), Some((1, 1)));

        let min_hex = "0x0000000000000000000000000000000000000000000000000000000000989680";
        assert_eq!(decode_positive_int192(min_hex), Some(10_000_000));
    }

    #[tokio::test]
    async fn detects_ora001_spot_trap_ora003_l2_sequencer_and_ora007_pyth_unsafe() {
        // Synthetic consumer bytecode on Arbitrum: PUSH4 slot0() (3850c7bd), PUSH4 latestRoundData() (feaf968c), PUSH4 getPriceUnsafe (9aa7921f)
        let code = vec![
            0x60, 0x80, 0x60, 0x40, 0x52,
            0x63, 0x38, 0x50, 0xc7, 0xbd, // UniswapV3.slot0()
            0x63, 0xfe, 0xaf, 0x96, 0x8c, // Chainlink latestRoundData() (no Arbitrum sequencer PUSH20)
            0x63, 0x9a, 0xa7, 0x92, 0x1f, // Pyth getPriceUnsafe()
            0x00,
        ];
        let prof = analyze_bytecode(&code);
        let sc = ScopedContract {
            chain: Chain::Arbitrum,
            address: "0x1111111111111111111111111111111111111111".to_string(),
            program_slug: "test".to_string(),
            project_name: "TestLend".to_string(),
            max_bounty_usd: 250_000,
            pay_to_submit: false,
            submission_fee_usd: 0,
            description: "Collateral Pricer".to_string(),
            source_url: String::new(),
            proxy_impl: None,
            parent_factory: None,
        };
        let http = Client::new();
        let mut findings = Vec::new();
        run_oracle_edge_checks(
            &http,
            "http://127.0.0.1:1",
            &sc,
            &sc.address,
            &prof,
            false,
            &mut findings,
        )
        .await;
        let codes: Vec<&str> = findings.iter().map(|f| f.check_code.as_str()).collect();
        assert!(codes.contains(&"ORA-001_DEX_SPOT_PRICE_TRAP"));
        assert!(codes.contains(&"ORA-003_L2_MISSING_SEQUENCER_FEED"));
        assert!(codes.contains(&"ORA-007_PYTH_UNSAFE_PRICE_READ"));
    }
}
