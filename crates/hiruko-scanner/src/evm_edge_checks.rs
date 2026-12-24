//! Modern EVM Bytecode, Proxy, Governance (`EVM-001` .. `EVM-010`) &
//! Hiruko Signature Cross-Chain / Staking (`HRK-001` .. `HRK-003`) Edge-Case Detectors.

use crate::bytecode::{
    analyze_bytecode, BytecodeProfile, SEL_MULTICALL_BYTES, SEL_MULTICALL_DEADLINE,
    SEL_PROXIABLE_UUID,
};
use crate::rpc::{
    decode_abi_address, decode_abi_address_allow_zero, decode_hex_bytes, decode_u128_saturating,
    encode_call_addr, execute_batch, RpcCall,
};
use hiruko_common::{Chain, FindingSeverity, InvariantFinding, ScopedContract};
use reqwest::Client;
use serde_json::json;

const DEAD_CALLER: &str = "0x000000000000000000000000000000000000dead";
const CANONICAL_EIP1967_SLOT_HEX: &str =
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/// Known legitimate EIP-7702 smart-wallet delegators (suppresses false phishing alerts on admin EOAs).
const KNOWN_EIP7702_WALLET_DELEGATORS: &[&str] = &[
    "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", // MetaMask EIP-7702 Delegator
    "0x000000009b1d0af20d8c6d0a44e162d11f9b8f00", // Uniswap / Standard 7702 Wallet
    "0x4cd241e8d1510e30b2076397afc7508ae59c66c9", // OKX / Standard 7702 Wallet
];

#[allow(clippy::too_many_arguments)]
pub async fn run_evm_and_hiruko_edge_checks(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    self_prof: &BytecodeProfile,
    logic_addr: &str,
    logic_prof: &BytecodeProfile,
    impl_addr_opt: Option<&str>,
    eip1967_admin_opt: Option<&str>,
    eth_wei: u128,
    permissive_fallback: bool,
    findings: &mut Vec<InvariantFinding>,
) {
    // 1. Static / Opcode Edge-Case Suite (`EVM-001`, `EVM-002`, `EVM-003`, `EVM-010`)
    run_static_opcode_edge_checks(c, self_prof, logic_addr, logic_prof, findings);

    if permissive_fallback {
        return;
    }

    // 2. EVM-004 & EVM-005: Live `eth_call` Uninitialized Implementation & UUPS `upgradeTo` / Slot Clash
    if let Some(ia) = impl_addr_opt {
        if self_prof.eip1167_target.is_none() {
            check_live_impl_takeover_and_uups(http, rpc_url, c, ia, logic_prof, findings).await;
        }
    }

    // 3. EVM-006: Live Unauthenticated Swap / Flashloan / V4 Hook Callback Probe (`eth_call` from `DEAD_CALLER`)
    if !logic_prof.matched_callbacks().is_empty() {
        check_live_unauthenticated_callbacks(http, rpc_url, c, logic_prof, eth_wei, findings).await;
    }

    // 4. EVM-007: Arbitrary External Call Router / Zap Holding Unspent Assets
    check_arbitrary_call_funded_router(http, rpc_url, c, logic_addr, logic_prof, eth_wei, findings)
        .await;

    // 5. EVM-008: `ecrecover` Zero-Address Forgery Surface (`signer() == address(0)` / `owner() == address(0)`)
    if logic_prof.has_ecrecover_call {
        check_ecrecover_zero_signer(http, rpc_url, c, logic_addr, logic_prof, findings).await;
    }

    // 6. EVM-009 & HRK-002: Weak Admin Hygiene (Bare EOA / EIP-7702 Delegated Admin / `1-of-N` Gnosis Safe + Sweep Surface)
    check_admin_safe_hygiene_and_sweep(
        http,
        rpc_url,
        c,
        logic_addr,
        logic_prof,
        eip1967_admin_opt,
        findings,
    )
    .await;

    // 7. HRK-003: Insolvent Staking / Reward Distributor Brick (`StakingRewards` principal lock)
    check_staking_rewards_insolvency(http, rpc_url, c, logic_prof, findings).await;

    // 8. HRK-001: Cross-Chain Ghost Twin & Uninitialized L2 Mirror (for flagship scopes >= $100k)
    if c.max_bounty_usd >= 100_000 {
        check_cross_chain_ghost_twin(http, c, findings).await;
    }
}

pub fn run_static_opcode_edge_checks(
    c: &ScopedContract,
    self_prof: &BytecodeProfile,
    logic_addr: &str,
    prof: &BytecodeProfile,
    findings: &mut Vec<InvariantFinding>,
) {
    // EVM-001: Payable `multicall` + `DELEGATECALL` + `CALLVALUE` read (`msg.value` reuse in batch loop)
    let has_multicall = prof.selectors.contains(&SEL_MULTICALL_BYTES)
        || prof.selectors.contains(&SEL_MULTICALL_DEADLINE);
    if has_multicall && prof.has_dynamic_delegatecall && prof.has_payable_msg_value_read {
        findings.push(make_edge_finding(
            c,
            logic_addr,
            FindingSeverity::Medium,
            "EVM-001_PAYABLE_MULTICALL_MSG_VALUE_REUSE",
            format!(
                "Contract {} combines multicall(), DELEGATECALL, and payable msg.value reads",
                short_addr(logic_addr)
            ),
            format!(
                "Bytecode at {} (scoped {}) exposes multicall (0xac9650d8 / 0x5ae401dc), dynamic DELEGATECALL, and non-guard CALLVALUE reads. Verify msg.value is not credited multiple times across batched sub-calls (Opyn / SushiSwap / Thirdweb class).",
                logic_addr, c.address
            ),
            json!({
                "detector": "EVM-001",
                "has_multicall": true,
                "has_dynamic_delegatecall": true,
                "has_payable_msg_value_read": true,
            }),
        ));
    }

    // EVM-002a: Active EIP-7702 Delegation Designator (`0xef0100 || target`) on Scoped Address
    if let Some(ref delegate) = self_prof.eip7702_delegate {
        findings.push(make_edge_finding(
            c,
            &c.address,
            FindingSeverity::High,
            "EVM-002_EIP7702_DELEGATED_SCOPED_EOA",
            format!(
                "Scoped address {} carries active EIP-7702 code delegation to {}",
                short_addr(&c.address),
                short_addr(delegate)
            ),
            format!(
                "In-scope account {} has an active Pectra EIP-7702 delegation designator (0xef0100) pointing to {}. Any call to this EOA executes delegated contract code in the EOA's context.",
                c.address, delegate
            ),
            json!({
                "detector": "EVM-002",
                "scoped_eoa": c.address,
                "eip7702_delegate": delegate,
            }),
        ));
    }

    // EVM-002b: `tx.origin == msg.sender` (`ORIGIN + CALLER + EQ`) EOA-only check broken by EIP-7702
    if prof.has_origin_eq_caller {
        findings.push(make_edge_finding(
            c,
            logic_addr,
            FindingSeverity::Medium,
            "EVM-002_EIP7702_ORIGIN_EQ_CALLER_BYPASS",
            format!(
                "Contract {} relies on tx.origin == msg.sender guard (bypassable via EIP-7702)",
                short_addr(logic_addr)
            ),
            format!(
                "Bytecode at {} contains the ORIGIN (0x32) == CALLER (0x33) pattern traditionally used to block flashloans or reentrancy. Under EIP-7702, an EOA with delegated code satisfies tx.origin == msg.sender while executing arbitrary atomic contract logic.",
                logic_addr
            ),
            json!({
                "detector": "EVM-002",
                "has_origin_eq_caller": true,
            }),
        ));
    }

    // EVM-003: EIP-1153 Transient Storage (`TLOAD`/`TSTORE`) combined with `multicall` or external callbacks
    if (prof.has_tload || prof.has_tstore) && (has_multicall || !prof.matched_callbacks().is_empty())
    {
        findings.push(make_edge_finding(
            c,
            logic_addr,
            FindingSeverity::Medium,
            "EVM-003_TRANSIENT_STORAGE_MULTICALL_HOOK_SURFACE",
            format!(
                "Contract {} uses EIP-1153 TLOAD/TSTORE alongside multicall or callback hooks",
                short_addr(logic_addr)
            ),
            format!(
                "Bytecode at {} uses EIP-1153 transient storage opcodes (tload={}, tstore={}) while exposing multicall={} or callbacks={:?}. Audit for dirty transient slots persisting across multiple invocations within one transaction.",
                logic_addr,
                prof.has_tload,
                prof.has_tstore,
                has_multicall,
                prof.matched_callbacks()
            ),
            json!({
                "detector": "EVM-003",
                "tload": prof.has_tload,
                "tstore": prof.has_tstore,
                "has_multicall": has_multicall,
            }),
        ));
    }

    // EVM-010: Metamorphic `CREATE2` + `SELFDESTRUCT` / `EXTCODECOPY` Factory Footprint
    if prof.has_create2 && prof.has_selfdestruct {
        findings.push(make_edge_finding(
            c,
            logic_addr,
            FindingSeverity::Medium,
            "EVM-010_METAMORPHIC_CREATE2_SELFDESTRUCT",
            format!(
                "Contract {} embeds both CREATE2 and SELFDESTRUCT opcodes",
                short_addr(logic_addr)
            ),
            format!(
                "Executable bytecode at {} contains CREATE2 (0xf5) and SELFDESTRUCT (0xff) (extcodecopy={}). Verify deterministic child addresses cannot be redeployed or destroyed within the same transaction.",
                logic_addr, prof.has_extcodecopy
            ),
            json!({
                "detector": "EVM-010",
                "create2": true,
                "selfdestruct": true,
                "extcodecopy": prof.has_extcodecopy,
            }),
        ));
    }
}

async fn check_live_impl_takeover_and_uups(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    impl_addr: &str,
    prof: &BytecodeProfile,
    findings: &mut Vec<InvariantFinding>,
) {
    let mut calls = Vec::new();
    let mut labels = Vec::new();

    // EVM-004: Simulate common `initialize(...)` variants directly against the implementation!
    if prof.selectors.contains(&[0x81, 0x29, 0xfc, 0x1c]) {
        calls.push(RpcCall::EthCallFrom {
            from: DEAD_CALLER.to_string(),
            to: impl_addr.to_string(),
            data: "0x8129fc1c".to_string(), // initialize()
        });
        labels.push("initialize()");
    }
    if prof.selectors.contains(&[0xc4, 0xd6, 0x6d, 0xe8]) {
        calls.push(RpcCall::EthCallFrom {
            from: DEAD_CALLER.to_string(),
            to: impl_addr.to_string(),
            data: encode_call_addr("0xc4d66de8", DEAD_CALLER), // initialize(address)
        });
        labels.push("initialize(address)");
    }
    if prof.selectors.contains(&[0x48, 0x5c, 0xc9, 0x55]) {
        let p = DEAD_CALLER.trim_start_matches("0x");
        calls.push(RpcCall::EthCallFrom {
            from: DEAD_CALLER.to_string(),
            to: impl_addr.to_string(),
            data: format!(
                "0x485cc955000000000000000000000000{p}000000000000000000000000{p}"
            ),
        });
        labels.push("initialize(address,address)");
    }

    let uups_uuid_idx = if prof.selectors.contains(&SEL_PROXIABLE_UUID) {
        let idx = calls.len();
        calls.push(RpcCall::EthCall {
            to: impl_addr.to_string(),
            data: "0x52d1902d".to_string(), // proxiableUUID()
        });
        calls.push(RpcCall::EthCallFrom {
            from: DEAD_CALLER.to_string(),
            to: impl_addr.to_string(),
            data: encode_call_addr("0x3659cfe6", DEAD_CALLER), // upgradeTo(address)
        });
        Some(idx)
    } else {
        None
    };

    if calls.is_empty() {
        return;
    }
    let Ok(res) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };

    for (idx, &fn_sig) in labels.iter().enumerate() {
        if res.get(idx).and_then(|o| o.as_ref()).is_some() {
            let dangerous_uups_or_dc =
                prof.selectors.contains(&SEL_PROXIABLE_UUID) || prof.has_dynamic_delegatecall;
            let sev = if dangerous_uups_or_dc {
                FindingSeverity::Critical
            } else {
                FindingSeverity::Medium
            };
            findings.push(make_edge_finding(
                c,
                impl_addr,
                sev,
                "EVM-004_LIVE_CALLABLE_IMPL_INITIALIZER",
                format!(
                    "Implementation {} accepts live {} call from arbitrary EOA",
                    short_addr(impl_addr),
                    fn_sig
                ),
                format!(
                    "Simulating {} on implementation {} (behind proxy {}) from {} succeeded without revert (uups={}, dynamic_delegatecall={}).",
                    fn_sig,
                    impl_addr,
                    c.address,
                    DEAD_CALLER,
                    prof.selectors.contains(&SEL_PROXIABLE_UUID),
                    prof.has_dynamic_delegatecall
                ),
                json!({
                    "detector": "EVM-004",
                    "proxy": c.address,
                    "implementation": impl_addr,
                    "callable_initializer": fn_sig,
                    "uups": prof.selectors.contains(&SEL_PROXIABLE_UUID),
                    "dynamic_delegatecall": prof.has_dynamic_delegatecall,
                }),
            ));
            break;
        }
    }

    // EVM-005: UUPS `proxiableUUID()` slot mismatch or directly callable `upgradeTo()` on implementation
    if let Some(u_idx) = uups_uuid_idx {
        if let Some(uuid_hex) = res.get(u_idx).and_then(|o| o.as_deref()) {
            let clean = uuid_hex.trim_start_matches("0x").to_ascii_lowercase();
            if clean.len() == 64 && clean != CANONICAL_EIP1967_SLOT_HEX {
                findings.push(make_edge_finding(
                    c,
                    impl_addr,
                    FindingSeverity::Medium,
                    "EVM-005_UUPS_NONSTANDARD_PROXIABLE_UUID",
                    format!(
                        "UUPS implementation {} returns non-EIP1967 proxiableUUID()",
                        short_addr(impl_addr)
                    ),
                    format!(
                        "Implementation {} returned proxiableUUID=0x{} instead of canonical EIP-1967 0x{}, risking storage slot collision or bricked UUPS upgrades.",
                        impl_addr, clean, CANONICAL_EIP1967_SLOT_HEX
                    ),
                    json!({
                        "detector": "EVM-005",
                        "implementation": impl_addr,
                        "proxiable_uuid": format!("0x{clean}"),
                    }),
                ));
            }
        }
        if res.get(u_idx + 1).and_then(|o| o.as_ref()).is_some() {
            findings.push(make_edge_finding(
                c,
                impl_addr,
                FindingSeverity::Critical,
                "EVM-005_UUPS_UNPROTECTED_UPGRADE_TO",
                format!(
                    "UUPS implementation {} allows unauthenticated upgradeTo()!",
                    short_addr(impl_addr)
                ),
                format!(
                    "Live eth_call simulation of upgradeTo({}) directly on UUPS implementation {} from {} succeeded without revert (Wormhole-class implementation takeover).",
                    DEAD_CALLER, impl_addr, DEAD_CALLER
                ),
                json!({
                    "detector": "EVM-005",
                    "proxy": c.address,
                    "implementation": impl_addr,
                }),
            ));
        }
    }
}

async fn check_live_unauthenticated_callbacks(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    prof: &BytecodeProfile,
    eth_wei: u128,
    findings: &mut Vec<InvariantFinding>,
) {
    let z64 = "0000000000000000000000000000000000000000000000000000000000000000";
    let off96 = "0000000000000000000000000000000000000000000000000000000000000060";
    let off160 = "00000000000000000000000000000000000000000000000000000000000000a0";
    let dead_w = "000000000000000000000000000000000000000000000000000000000000dead";

    let mut probes: Vec<(&str, String)> = Vec::new();
    for &(sel, name) in &[
        ([0xfa, 0x46, 0x1e, 0x33], "uniswapV3SwapCallback"),
        ([0x23, 0xa6, 0x9e, 0x75], "pancakeV3SwapCallback"),
        ([0x2c, 0x89, 0x58, 0xf6], "algebraSwapCallback"),
    ] {
        if prof.selectors.contains(&sel) {
            probes.push((
                name,
                format!("0x{}{z64}{z64}{off96}{z64}", hex::encode(sel)),
            ));
        }
    }
    if prof.selectors.contains(&[0x10, 0xd1, 0xe8, 0x5c]) {
        // uniswapV2Call(address,uint256,uint256,bytes)
        let off128 = "0000000000000000000000000000000000000000000000000000000000000080";
        probes.push((
            "uniswapV2Call",
            format!("0x10d1e85c{dead_w}{z64}{z64}{off128}{z64}"),
        ));
    }
    if prof.selectors.contains(&[0x23, 0xe3, 0x0c, 0x8b]) {
        // ERC-3156 onFlashLoan(address,address,uint256,uint256,bytes)
        probes.push((
            "onFlashLoan",
            format!("0x23e30c8b{dead_w}{dead_w}{z64}{z64}{off160}{z64}"),
        ));
    }
    if prof.selectors.contains(&[0x91, 0xdd, 0x73, 0x46]) {
        // Uniswap V4 unlockCallback(bytes)
        let off32 = "0000000000000000000000000000000000000000000000000000000000000020";
        probes.push(("unlockCallback", format!("0x91dd7346{off32}{z64}")));
    }

    if probes.is_empty() {
        return;
    }

    let calls: Vec<RpcCall> = probes
        .iter()
        .map(|(_, data)| RpcCall::EthCallFrom {
            from: DEAD_CALLER.to_string(),
            to: c.address.clone(),
            data: data.clone(),
        })
        .collect();
    let Ok(res) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };

    let mut open_hooks = Vec::new();
    for ((name, _), out) in probes.iter().zip(res.iter()) {
        if out.is_some() {
            open_hooks.push(*name);
        }
    }
    if !open_hooks.is_empty() {
        let sev = if eth_wei > 0 {
            FindingSeverity::Critical
        } else {
            FindingSeverity::High
        };
        findings.push(make_edge_finding(
            c,
            &c.address,
            sev,
            "EVM-006_UNAUTHENTICATED_LIVE_CALLBACK",
            format!(
                "Contract {} did NOT revert when {} was called from an unprivileged EOA",
                short_addr(&c.address),
                open_hooks.join(", ")
            ),
            format!(
                "Simulating callback(s) {:?} on {} with msg.sender={} succeeded without revert, indicating missing or permissive pool/vault caller authentication.",
                open_hooks, c.address, DEAD_CALLER
            ),
            json!({
                "detector": "EVM-006",
                "unauthenticated_callbacks": open_hooks,
                "simulated_caller": DEAD_CALLER,
            }),
        ));
    }
}

async fn check_arbitrary_call_funded_router(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    logic_addr: &str,
    prof: &BytecodeProfile,
    eth_wei: u128,
    findings: &mut Vec<InvariantFinding>,
) {
    // Must perform external CALL, embed ERC-20 `transferFrom` (0x23b872dd), and expose generic execution/route selectors
    let has_transfer_from = prof.selectors.contains(&[0x23, 0xb8, 0x72, 0xdd]);
    let has_arb_exec = prof.selectors.contains(&[0x1c, 0xff, 0x79, 0xcd]) // execute(address,bytes)
        || prof.selectors.contains(&[0xb6, 0x1d, 0x27, 0xf6]) // execute(address,uint256,bytes)
        || prof.selectors.contains(&[0x35, 0x93, 0x56, 0x4c]); // UniversalRouter execute(bytes,bytes[],uint256)
    // Skip Gnosis Safe / Timelock contracts (`getThreshold` 0xe75235b8 or `getMinDelay` 0xf27a0c92)
    let is_safe_or_timelock = prof.selectors.contains(&[0xe7, 0x52, 0x35, 0xb8])
        || prof.selectors.contains(&[0xf2, 0x7a, 0x0c, 0x92]);

    if !prof.has_external_call || !has_transfer_from || !has_arb_exec || is_safe_or_timelock {
        return;
    }

    let usdc = match c.chain {
        Chain::Ethereum => "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        Chain::Arbitrum => "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
        Chain::Base => "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        Chain::Optimism => "0x0b2c639c533813f4aa9d7837caf62653d097ff85",
        Chain::Solana => return,
    };
    let bal_call = vec![RpcCall::EthCall {
        to: usdc.to_string(),
        data: encode_call_addr("0x70a08231", &c.address),
    }];
    let usdc_usd = execute_batch(http, rpc_url, &bal_call)
        .await
        .ok()
        .and_then(|r| r.first().cloned().flatten())
        .and_then(|s| decode_u128_saturating(&s))
        .unwrap_or(0)
        / 1_000_000;
    let eth_usd = (eth_wei / 1_000_000_000_000_000) * 1500 / 1000;
    let held_usd = usdc_usd.saturating_add(eth_usd);

    if held_usd >= 2_500 {
        findings.push(make_edge_finding(
            c,
            logic_addr,
            FindingSeverity::High,
            "EVM-007_FUNDED_ARBITRARY_CALL_ROUTER",
            format!(
                "Router/executor {} exposes arbitrary call + transferFrom while holding ~${}",
                short_addr(&c.address),
                held_usd
            ),
            format!(
                "Contract {} (logic {}) embeds execute(...) + transferFrom() + external CALLs while holding ~${} in residual ETH/USDC (LI.FI / Socket / RouteProcessor residual-balance & approval drain class).",
                c.address, logic_addr, held_usd
            ),
            json!({
                "detector": "EVM-007",
                "held_usd_approx": held_usd,
            }),
        ));
    }
}

async fn check_ecrecover_zero_signer(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    logic_addr: &str,
    prof: &BytecodeProfile,
    findings: &mut Vec<InvariantFinding>,
) {
    let has_sig_ep = prof.selectors.contains(&[0xd5, 0x05, 0xac, 0xcf]) // permit(...)
        || prof.selectors.contains(&[0x0c, 0x53, 0xc5, 0x1c]) // executeMetaTransaction
        || prof.selectors.contains(&[0x23, 0x8a, 0xc9, 0x33]); // signer()
    if !has_sig_ep {
        return;
    }
    let calls = vec![
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x238ac933".to_string(), // signer()
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x8da5cb5b".to_string(), // owner()
        },
    ];
    let Ok(r) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };
    let signer_zero = r[0]
        .as_deref()
        .and_then(decode_abi_address_allow_zero)
        .map(|a| a == "0x0000000000000000000000000000000000000000")
        .unwrap_or(false);
    if signer_zero {
        findings.push(make_edge_finding(
            c,
            logic_addr,
            FindingSeverity::Critical,
            "EVM-008_ECRECOVER_ZERO_SIGNER",
            format!(
                "Signature verifier {} uses ecrecover while signer() == address(0)",
                short_addr(&c.address)
            ),
            format!(
                "Contract {} invokes ecrecover (0x01) and currently returns signer() == address(0). Because ecrecover returns address(0) on malformed signatures, any invalid (v,r,s) matches signer() == address(0) unless explicitly guarded.",
                c.address
            ),
            json!({
                "detector": "EVM-008",
                "signer": "0x0000000000000000000000000000000000000000",
            }),
        ));
    }
    let _ = &r[1];
}

async fn check_admin_safe_hygiene_and_sweep(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    logic_addr: &str,
    prof: &BytecodeProfile,
    eip1967_admin_opt: Option<&str>,
    findings: &mut Vec<InvariantFinding>,
) {
    // Resolve `owner()` (0x8da5cb5b) or fallback to EIP-1967 admin
    let owner_call = vec![RpcCall::EthCall {
        to: c.address.clone(),
        data: "0x8da5cb5b".to_string(),
    }];
    let resolved_owner = execute_batch(http, rpc_url, &owner_call)
        .await
        .ok()
        .and_then(|r| r.first().cloned().flatten())
        .and_then(|s| decode_abi_address(&s))
        .or_else(|| eip1967_admin_opt.map(|s| s.to_string()));

    let Some(admin_addr) = resolved_owner else {
        return;
    };
    if admin_addr == c.address {
        return;
    }

    // Inspect the admin address: code (EOA vs EIP-7702 vs Safe) + Safe `getThreshold()` (0xe75235b8)
    let adm_calls = vec![
        RpcCall::GetCode {
            addr: admin_addr.clone(),
        },
        RpcCall::EthCall {
            to: admin_addr.clone(),
            data: "0xe75235b8".to_string(), // Gnosis Safe getThreshold()
        },
    ];
    let Ok(ar) = execute_batch(http, rpc_url, &adm_calls).await else {
        return;
    };
    let adm_code = ar[0].as_deref().and_then(decode_hex_bytes).unwrap_or_default();
    let adm_prof = analyze_bytecode(&adm_code);
    let safe_threshold = ar[1].as_deref().and_then(decode_u128_saturating);

    // Check if contract exposes privileged sweep / rescue / emergency selectors (`HRK-002`)
    let has_sweep = prof.selectors.contains(&[0xdf, 0x13, 0x3b, 0xca]) // sweepToken
        || prof.selectors.contains(&[0x00, 0xae, 0x3b, 0xf8]) // rescueTokens
        || prof.selectors.contains(&[0xdb, 0x2e, 0x21, 0xbc]) // emergencyWithdraw
        || prof.selectors.contains(&[0x8f, 0xd3, 0xab, 0x80]); // migrate

    if let Some(ref del) = adm_prof.eip7702_delegate {
        let is_known_wallet = KNOWN_EIP7702_WALLET_DELEGATORS
            .iter()
            .any(|&w| w.eq_ignore_ascii_case(del));
        if !is_known_wallet {
            findings.push(make_edge_finding(
                c,
                &admin_addr,
                FindingSeverity::High,
                "EVM-009_ADMIN_EOA_EIP7702_DELEGATED",
                format!(
                    "Owner/admin {} of {} has active EIP-7702 delegation to {}",
                    short_addr(&admin_addr),
                    short_addr(&c.address),
                    short_addr(del)
                ),
                format!(
                    "Privileged admin EOA {} controlling {} has an active EIP-7702 code delegation to {}. Confirm this delegation was not planted via phishing signature.",
                    admin_addr, c.address, del
                ),
                json!({
                    "detector": "EVM-009",
                    "admin": admin_addr,
                    "eip7702_delegate": del,
                }),
            ));
        }
    } else if safe_threshold == Some(1) && c.max_bounty_usd >= 100_000 {
        findings.push(make_edge_finding(
            c,
            &admin_addr,
            FindingSeverity::Medium,
            "EVM-009_GNOSIS_SAFE_1_OF_N_ADMIN",
            format!(
                "Multisig owner {} of {} uses a 1-of-N threshold",
                short_addr(&admin_addr),
                short_addr(&c.address)
            ),
            format!(
                "Contract {} (max bounty ${}) is governed by Safe multisig {} configured with getThreshold() == 1 (single-signer compromise risk, sweep_surface={}).",
                c.address, c.max_bounty_usd, admin_addr, has_sweep
            ),
            json!({
                "detector": "EVM-009",
                "safe_admin": admin_addr,
                "threshold": 1,
                "has_sweep_surface": has_sweep,
            }),
        ));
    }

    if has_sweep && (adm_code.is_empty() || safe_threshold == Some(1)) && c.max_bounty_usd >= 100_000
    {
        findings.push(make_edge_finding(
            c,
            logic_addr,
            FindingSeverity::Medium,
            "HRK-002_SINGLE_KEY_SWEEP_MIGRATE_SURFACE",
            format!(
                "Single-key admin controls sweep/emergencyWithdraw/migrate on {}",
                short_addr(&c.address)
            ),
            format!(
                "Contract {} exposes privileged sweep/emergency/migrate functions under single-key authority {} (eoa={}, safe_1_of_n={}).",
                c.address,
                admin_addr,
                adm_code.is_empty(),
                safe_threshold == Some(1)
            ),
            json!({
                "detector": "HRK-002",
                "admin": admin_addr,
                "is_eoa": adm_code.is_empty(),
            }),
        ));
    }
}

/// HRK-003: Synthetix-style `StakingRewards` principal / reward balance deficit brick.
async fn check_staking_rewards_insolvency(
    http: &Client,
    rpc_url: &str,
    c: &ScopedContract,
    prof: &BytecodeProfile,
    findings: &mut Vec<InvariantFinding>,
) {
    // Require `stakingToken()` (0x72f702f3) + `rewardsToken()` (0xd1af0c7d) + `totalSupply()` (0x18160ddd)
    if !prof.selectors.contains(&[0x72, 0xf7, 0x02, 0xf3])
        || !prof.selectors.contains(&[0xd1, 0xaf, 0x0c, 0x7d])
    {
        return;
    }
    let calls = vec![
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x72f702f3".to_string(), // stakingToken()
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0xd1af0c7d".to_string(), // rewardsToken()
        },
        RpcCall::EthCall {
            to: c.address.clone(),
            data: "0x18160ddd".to_string(), // totalSupply() (staked principal)
        },
    ];
    let Ok(r) = execute_batch(http, rpc_url, &calls).await else {
        return;
    };
    let (Some(stake_tok), Some(rew_tok), Some(staked_supply)) = (
        r[0].as_deref().and_then(decode_abi_address),
        r[1].as_deref().and_then(decode_abi_address),
        r[2].as_deref().and_then(decode_u128_saturating),
    ) else {
        return;
    };
    if staked_supply == 0 || stake_tok != rew_tok {
        return;
    }
    // Same-token staking + reward contract: if `stake_tok.balanceOf(staking) < staked_supply`, rewards cannibalized user principal!
    let bal_call = vec![RpcCall::EthCall {
        to: stake_tok.clone(),
        data: encode_call_addr("0x70a08231", &c.address),
    }];
    let Ok(br) = execute_batch(http, rpc_url, &bal_call).await else {
        return;
    };
    if let Some(actual_bal) = br[0].as_deref().and_then(decode_u128_saturating) {
        if actual_bal < staked_supply {
            findings.push(make_edge_finding(
                c,
                &c.address,
                FindingSeverity::Critical,
                "HRK-003_STAKING_REWARDS_PRINCIPAL_DEFICIT",
                format!(
                    "Same-token StakingRewards {} balance < staked totalSupply (principal cannibalized!)",
                    short_addr(&c.address)
                ),
                format!(
                    "Staking contract {} uses {} as both stakingToken and rewardsToken: actual balance ({}) is below staked principal totalSupply ({}), locking last withdrawers.",
                    c.address, stake_tok, actual_bal, staked_supply
                ),
                json!({
                    "detector": "HRK-003",
                    "token": stake_tok,
                    "actual_balance": actual_bal.to_string(),
                    "staked_supply": staked_supply.to_string(),
                }),
            ));
        }
    }
}

/// HRK-001: Cross-Chain Ghost Twin & Uninitialized L2 Mirror check.
async fn check_cross_chain_ghost_twin(
    http: &Client,
    c: &ScopedContract,
    findings: &mut Vec<InvariantFinding>,
) {
    for &sib_chain in Chain::evm_chains() {
        if sib_chain == c.chain {
            continue;
        }
        let sib_rpc = sib_chain.rpc_url();
        let calls = vec![
            RpcCall::GetCode {
                addr: c.address.clone(),
            },
            RpcCall::EthCallFrom {
                from: DEAD_CALLER.to_string(),
                to: c.address.clone(),
                data: "0x8129fc1c".to_string(), // initialize()
            },
        ];
        let Ok(r) = execute_batch(http, &sib_rpc, &calls).await else {
            continue;
        };
        let sib_code = r[0].as_deref().and_then(decode_hex_bytes).unwrap_or_default();
        if sib_code.len() > 45 {
            let sib_prof = analyze_bytecode(&sib_code);
            if sib_prof.selectors.contains(&[0x81, 0x29, 0xfc, 0x1c]) && r[1].is_some() {
                findings.push(make_edge_finding(
                    c,
                    &c.address,
                    FindingSeverity::High,
                    "HRK-001_CROSSCHAIN_UNINITIALIZED_TWIN",
                    format!(
                        "Cross-chain CREATE2 twin of {} on {} accepts live initialize()!",
                        short_addr(&c.address),
                        sib_chain
                    ),
                    format!(
                        "Address {} (in-scope on {}) also holds live contract bytecode on {} where initialize() (0x8129fc1c) succeeded without revert.",
                        c.address, c.chain, sib_chain
                    ),
                    json!({
                        "detector": "HRK-001",
                        "primary_chain": c.chain.as_str(),
                        "twin_chain": sib_chain.as_str(),
                        "address": c.address,
                    }),
                ));
            }
        }
    }
}

fn make_edge_finding(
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

    fn dummy_contract() -> ScopedContract {
        ScopedContract {
            chain: Chain::Ethereum,
            address: "0x2222222222222222222222222222222222222222".to_string(),
            program_slug: "test".to_string(),
            project_name: "TestProto".to_string(),
            max_bounty_usd: 500_000,
            pay_to_submit: false,
            submission_fee_usd: 0,
            description: "Router".to_string(),
            source_url: String::new(),
            proxy_impl: None,
            parent_factory: None,
        }
    }

    #[test]
    fn detects_evm001_payable_multicall_delegatecall_and_ignores_nonpayable_guard() {
        let c = dummy_contract();
        // Case 1: Non-payable compiler guard `34 80 15` + multicall + delegatecall -> MUST NOT fire!
        let nonpayable = vec![
            0x60, 0x80, 0x60, 0x40, 0x52,
            0x34, 0x80, 0x15, // non-payable `require(msg.value == 0)`
            0x63, 0xac, 0x96, 0x50, 0xd8, // PUSH4 multicall(bytes[])
            0x60, 0x00, 0x54, 0x5a, 0xf4, // dynamic DELEGATECALL
        ];
        let p1 = analyze_bytecode(&nonpayable);
        assert!(!p1.has_payable_msg_value_read);
        let mut f1 = Vec::new();
        run_static_opcode_edge_checks(&c, &p1, &c.address, &p1, &mut f1);
        assert!(f1.is_empty(), "Non-payable multicall must not trigger EVM-001");

        // Case 2: Payable msg.value read (`34 60 00 55`) + multicall + delegatecall -> MUST fire EVM-001!
        let payable = vec![
            0x60, 0x80, 0x60, 0x40, 0x52,
            0x63, 0xac, 0x96, 0x50, 0xd8, // PUSH4 multicall(bytes[])
            0x34, 0x60, 0x00, 0x55,       // SSTORE(0, msg.value)
            0x60, 0x00, 0x54, 0x5a, 0xf4, // dynamic DELEGATECALL
        ];
        let p2 = analyze_bytecode(&payable);
        let mut f2 = Vec::new();
        run_static_opcode_edge_checks(&c, &p2, &c.address, &p2, &mut f2);
        assert!(f2.iter().any(|x| x.check_code == "EVM-001_PAYABLE_MULTICALL_MSG_VALUE_REUSE"));
    }

    #[test]
    fn detects_evm002_eip7702_delegation_and_origin_eq_caller_and_evm003_transient() {
        let c = dummy_contract();

        // EIP-7702 designator `0xef0100 || 20B`
        let mut raw_7702 = vec![0xef, 0x01, 0x00];
        raw_7702.extend_from_slice(&[0xab; 20]);
        let p_7702 = analyze_bytecode(&raw_7702);
        assert_eq!(
            p_7702.eip7702_delegate.as_deref(),
            Some("0xabababababababababababababababababababab")
        );

        // ORIGIN (0x32) + CALLER (0x33) + EQ (0x14) + TSTORE (0x5d) + unlockCallback (0x91dd7346)
        let code = vec![
            0x60, 0x80, 0x60, 0x40, 0x52,
            0x32, 0x33, 0x14,             // tx.origin == msg.sender
            0x5d,                         // EIP-1153 TSTORE
            0x63, 0x91, 0xdd, 0x73, 0x46, // V4 unlockCallback(bytes)
        ];
        let prof = analyze_bytecode(&code);
        let mut findings = Vec::new();
        run_static_opcode_edge_checks(&c, &p_7702, &c.address, &prof, &mut findings);
        let codes: Vec<&str> = findings.iter().map(|f| f.check_code.as_str()).collect();
        assert!(codes.contains(&"EVM-002_EIP7702_DELEGATED_SCOPED_EOA"));
        assert!(codes.contains(&"EVM-002_EIP7702_ORIGIN_EQ_CALLER_BYPASS"));
        assert!(codes.contains(&"EVM-003_TRANSIENT_STORAGE_MULTICALL_HOOK_SURFACE"));
    }
}
