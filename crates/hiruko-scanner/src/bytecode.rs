//! EVM runtime bytecode analyzer: nested child-creation & CBOR metadata tail stripper,
//! EIP-1167 clone parser, linear opcode walker with library-PUSH20 window filter,
//! and `PUSH4` function selector extractor.

use std::collections::BTreeSet;

#[derive(Debug, Clone, Default)]
pub struct BytecodeProfile {
    pub code_bytes: usize,
    pub exec_bytes: usize,
    pub eip1167_target: Option<String>,
    pub eip7702_delegate: Option<String>,
    pub has_selfdestruct: bool,
    /// True only when a `DELEGATECALL` is NOT preceded by a hardcoded `PUSH20 <library_addr>` in the recent opcode window.
    pub has_dynamic_delegatecall: bool,
    /// True when at least one `PUSH20 <const_lib> ... DELEGATECALL` Solidity library call was seen.
    pub has_library_delegatecall: bool,
    pub has_callcode: bool,
    pub has_external_call: bool,
    pub has_create2: bool,
    pub has_extcodecopy: bool,
    /// True when `CALLVALUE (0x34)` is read as a value (excluding `34 80 15` non-payable compiler guards).
    pub has_payable_msg_value_read: bool,
    /// True when `ORIGIN (0x32)` and `CALLER (0x33)` are compared via `EQ (0x14)` (broken under EIP-7702).
    pub has_origin_eq_caller: bool,
    /// EIP-1153 transient storage opcodes (`0x5c` / `0x5d`).
    pub has_tload: bool,
    pub has_tstore: bool,
    pub has_ecrecover_call: bool,
    pub selectors: BTreeSet<[u8; 4]>,
    pub pushed_addresses: BTreeSet<[u8; 20]>,
}

/// Known initializer 4-byte selectors commonly used in OpenZeppelin / DeFi upgradeable contracts.
pub const INITIALIZER_SELECTORS: &[([u8; 4], &str)] = &[
    ([0x81, 0x29, 0xfc, 0x1c], "initialize()"),
    ([0xc4, 0xd6, 0x6d, 0xe8], "initialize(address)"),
    ([0x48, 0x5c, 0xc9, 0x55], "initialize(address,address)"),
    ([0xf8, 0xc8, 0x76, 0x5e], "initialize(address,address,address,address)"),
    ([0xfe, 0x4b, 0x84, 0xdf], "initialize(uint256)"),
    ([0x4c, 0xd8, 0x8b, 0x76], "initialize(string,string)"),
    ([0x14, 0x59, 0x45, 0x7a], "__Ownable_init()"),
    ([0x17, 0x94, 0xbb, 0x3c], "init(address)"),
];

/// High-risk DEX swap & flashloan callback selectors that frequently suffer missing `msg.sender` checks.
pub const CALLBACK_SELECTORS: &[([u8; 4], &str)] = &[
    ([0xfa, 0x46, 0x1e, 0x33], "uniswapV3SwapCallback"),
    ([0x23, 0xa6, 0x9e, 0x75], "pancakeV3SwapCallback"),
    ([0x2c, 0x89, 0x58, 0xf6], "algebraSwapCallback"),
    ([0x10, 0xd1, 0xe8, 0x5c], "uniswapV2Call"),
    ([0x23, 0xe3, 0x0c, 0x8b], "onFlashLoan"),
    ([0x92, 0x0f, 0x5c, 0x84], "executeOperation(address[],uint256[],uint256[],address,bytes)"),
    ([0x1b, 0x11, 0xd0, 0xff], "executeOperation(address,uint256,uint256,address,bytes)"),
    ([0xee, 0xa9, 0xfe, 0x26], "onMorphoFlashLoan"),
    ([0x91, 0xdd, 0x73, 0x46], "unlockCallback(bytes)"),
    ([0xf0, 0x4f, 0x27, 0x07], "receiveFlashLoan(address[],uint256[],uint256[],bytes)"),
];

pub const SEL_PROXIABLE_UUID: [u8; 4] = [0x52, 0xd1, 0x90, 0x2d];
pub const SEL_LATEST_ANSWER: [u8; 4] = [0x50, 0xd2, 0x5b, 0xcd];
pub const SEL_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];
pub const SEL_SKIM: [u8; 4] = [0xbc, 0x25, 0xcf, 0x77];

// Spot-price & TWAP / Pull-Oracle 4-byte selectors (`ORA-001..007`)
pub const SEL_UNIV3_SLOT0: [u8; 4] = [0x38, 0x50, 0xc7, 0xbd];
pub const SEL_UNIV3_OBSERVE: [u8; 4] = [0x88, 0x3b, 0xdb, 0xfd];
pub const SEL_UNIV2_GET_RESERVES: [u8; 4] = [0x09, 0x02, 0xf1, 0xac];
pub const SEL_UNIV2_PRICE0_CUMULATIVE: [u8; 4] = [0x59, 0x09, 0xc0, 0xd5];
pub const SEL_BALANCER_GET_POOL_TOKENS: [u8; 4] = [0xf9, 0x4d, 0x46, 0x68];
pub const SEL_CURVE_GET_VIRTUAL_PRICE: [u8; 4] = [0xbb, 0x7b, 0x8b, 0x80];
pub const SEL_BALANCER_GET_RATE: [u8; 4] = [0x67, 0x9a, 0xef, 0xce];
pub const SEL_TWAP_CONSULT_V2: [u8; 4] = [0x3d, 0xda, 0xc9, 0x53];
pub const SEL_TWAP_CONSULT_V3: [u8; 4] = [0xa2, 0xe6, 0x20, 0x45];
pub const SEL_PYTH_GET_PRICE_UNSAFE: [u8; 4] = [0x9a, 0xa7, 0x92, 0x1f];
pub const SEL_PYTH_GET_EMA_UNSAFE: [u8; 4] = [0x57, 0x61, 0xf8, 0x45];
pub const SEL_PYTH_GET_PRICE_NO_OLDER: [u8; 4] = [0x31, 0xd9, 0x8b, 0x3f];
pub const SEL_PYTH_GET_EMA_NO_OLDER: [u8; 4] = [0xbe, 0x99, 0xc5, 0x76];
pub const SEL_MULTICALL_BYTES: [u8; 4] = [0xac, 0x96, 0x50, 0xd8];
pub const SEL_MULTICALL_DEADLINE: [u8; 4] = [0x5a, 0xe4, 0x01, 0xdc];

pub fn analyze_bytecode(raw: &[u8]) -> BytecodeProfile {
    let mut profile = BytecodeProfile {
        code_bytes: raw.len(),
        ..Default::default()
    };
    if raw.is_empty() {
        return profile;
    }

    if let Some(delegate) = parse_eip7702_delegation(raw) {
        profile.exec_bytes = raw.len();
        profile.eip7702_delegate = Some(delegate);
        return profile;
    }

    if let Some(target) = parse_eip1167_clone(raw) {
        profile.exec_bytes = raw.len();
        profile.eip1167_target = Some(target);
        profile.has_dynamic_delegatecall = true;
        return profile;
    }

    let exec_slice = strip_non_executable_tail(raw);
    profile.exec_bytes = exec_slice.len();

    // Track instruction index of most recent constant `PUSH20 <non-mask-address>` to distinguish linked library calls
    let mut op_index: usize = 0;
    let mut last_const_push20_op: Option<usize> = None;
    let mut last_origin_op: Option<usize> = None;
    let mut last_caller_op: Option<usize> = None;
    let mut last_push1_one_op: Option<usize> = None;

    let mut i = 0usize;
    while i < exec_slice.len() {
        let op = exec_slice[i];
        match op {
            0x32 => {
                last_origin_op = Some(op_index);
                i += 1;
            }
            0x33 => {
                last_caller_op = Some(op_index);
                i += 1;
            }
            0x14 => {
                if let (Some(o_idx), Some(c_idx)) = (last_origin_op, last_caller_op) {
                    if op_index.saturating_sub(o_idx) <= 6 && op_index.saturating_sub(c_idx) <= 6 {
                        profile.has_origin_eq_caller = true;
                    }
                }
                i += 1;
            }
            0x34 => {
                // Solidity's non-payable check compiles to `34 80 15` (`CALLVALUE DUP1 ISZERO`).
                let is_nonpayable_guard =
                    i + 2 < exec_slice.len() && exec_slice[i + 1] == 0x80 && exec_slice[i + 2] == 0x15;
                if !is_nonpayable_guard {
                    profile.has_payable_msg_value_read = true;
                }
                i += 1;
            }
            0x3c => {
                profile.has_extcodecopy = true;
                i += 1;
            }
            0x5c => {
                profile.has_tload = true;
                i += 1;
            }
            0x5d => {
                profile.has_tstore = true;
                i += 1;
            }
            // PUSH1 (0x60) .. PUSH32 (0x7f)
            0x60..=0x7f => {
                let push_len = (op - 0x5f) as usize;
                if op == 0x60 && i + 1 < exec_slice.len() && exec_slice[i + 1] == 0x01 {
                    last_push1_one_op = Some(op_index);
                } else if op == 0x63 && i + 4 < exec_slice.len() {
                    let mut sel = [0u8; 4];
                    sel.copy_from_slice(&exec_slice[i + 1..i + 5]);
                    if sel != [0x00, 0x00, 0x00, 0x00] && sel != [0xff, 0xff, 0xff, 0xff] {
                        profile.selectors.insert(sel);
                    }
                } else if op == 0x73 && i + 20 < exec_slice.len() {
                    let addr_bytes = &exec_slice[i + 1..i + 21];
                    let is_bitmask = addr_bytes.iter().all(|&b| b == 0xff);
                    let is_zero = addr_bytes.iter().all(|&b| b == 0x00);
                    if !is_bitmask && !is_zero {
                        last_const_push20_op = Some(op_index);
                        let mut arr = [0u8; 20];
                        arr.copy_from_slice(addr_bytes);
                        profile.pushed_addresses.insert(arr);
                        if arr[..19].iter().all(|&b| b == 0) && arr[19] == 0x01 {
                            last_push1_one_op = Some(op_index);
                        }
                    }
                }
                i += 1 + push_len;
            }
            0xf1 => {
                profile.has_external_call = true;
                if last_push1_one_op
                    .map(|p| op_index.saturating_sub(p) <= 10)
                    .unwrap_or(false)
                {
                    profile.has_ecrecover_call = true;
                }
                i += 1;
            }
            0xfa => {
                if last_push1_one_op
                    .map(|p| op_index.saturating_sub(p) <= 10)
                    .unwrap_or(false)
                {
                    profile.has_ecrecover_call = true;
                }
                i += 1;
            }
            0xf2 => {
                profile.has_callcode = true;
                i += 1;
            }
            0xf4 => {
                // In Solidity external library calls, `PUSH20 <lib>` precedes `GAS DELEGATECALL`
                // by 1..32 instructions (stack setup, DUP/SWAP, optional EXTCODESIZE check, GAS).
                let is_lib_call = last_const_push20_op
                    .map(|p_idx| op_index.saturating_sub(p_idx) <= 32)
                    .unwrap_or(false);
                if is_lib_call {
                    profile.has_library_delegatecall = true;
                } else {
                    profile.has_dynamic_delegatecall = true;
                }
                i += 1;
            }
            0xf5 => {
                profile.has_create2 = true;
                i += 1;
            }
            0xff => {
                profile.has_selfdestruct = true;
                i += 1;
            }
            // Note: bare 0xfe (INVALID) is NOT a stop marker because `solc < 0.8` compiles `assert()` to 0xfe!
            _ => {
                i += 1;
            }
        }
        op_index += 1;
    }
    profile
}

/// Strips embedded child-contract creation bytecode (`0xfe` + `6080604052`/`6060604052`)
/// and Solidity CBOR metadata sections (`a264697066735822...` / `a165627a7a72...` / `a265627a7a72...`),
/// without breaking on normal `assert()` (`0xfe`) instructions inside contract functions.
pub fn strip_non_executable_tail(raw: &[u8]) -> &[u8] {
    if raw.len() < 12 {
        return raw;
    }

    let mut cut = raw.len();

    // 1. Scan opcodes properly (skipping PUSH immediates!) so we never match signatures inside PUSH data!
    let mut i = 0usize;
    while i < raw.len() {
        let op = raw[i];
        if (0x60..=0x7f).contains(&op) {
            let push_len = (op - 0x5f) as usize;
            i += 1 + push_len;
            continue;
        }

        if i > 8 {
            // Pattern A: `INVALID (0xfe)` immediately followed by nested Solidity creation prologue
            // `60 80 60 40 52` or `60 60 60 40 52` (e.g. factories calling `new Proxy()`).
            if op == 0xfe
                && i + 6 <= raw.len()
                && raw[i + 1] == 0x60
                && (raw[i + 2] == 0x80 || raw[i + 2] == 0x60)
                && raw[i + 3] == 0x60
                && raw[i + 4] == 0x40
                && raw[i + 5] == 0x52
            {
                cut = cut.min(i);
                break;
            }

            // Pattern B: Solc >= 0.6 IPFS CBOR metadata header `a2 64 69 70 66 73 58 22` (`{"ipfs": b32...`)
            if i + 8 <= raw.len() && raw[i..i + 8] == [0xa2, 0x64, 0x69, 0x70, 0x66, 0x73, 0x58, 0x22] {
                cut = cut.min(i);
                break;
            }

            // Pattern C: Solc 0.4/0.5 Swarm CBOR metadata header `a1/a2 65 62 7a 7a 72` (`{"bzzr...`)
            if i + 6 <= raw.len()
                && (raw[i] == 0xa1 || raw[i] == 0xa2)
                && raw[i + 1..i + 6] == [0x65, 0x62, 0x7a, 0x7a, 0x72]
            {
                cut = cut.min(i);
                break;
            }
        }

        i += 1;
    }

    if cut < raw.len() {
        return &raw[..cut];
    }

    // Fallback: standard trailing `<cbor_map> <u16_be_len>` footer
    let meta_len = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) as usize;
    if (20..=120).contains(&meta_len) && raw.len() > meta_len + 2 {
        let start = raw.len() - 2 - meta_len;
        if (0xa1..=0xa4).contains(&raw[start]) {
            return &raw[..start];
        }
    }
    raw
}

/// Detects EIP-7702 EOA delegation designator (`0xef0100 || <20-byte target>`).
pub fn parse_eip7702_delegation(raw: &[u8]) -> Option<String> {
    if raw.len() == 23 && raw[0] == 0xef && raw[1] == 0x01 && raw[2] == 0x00 {
        return Some(format!("0x{}", hex::encode(&raw[3..23])));
    }
    None
}

/// Detects canonical EIP-1167 minimal proxy clone (`363d3d373d3d3d363d73<20B>5af43d82803e903d91602b57fd5bf3`).
pub fn parse_eip1167_clone(raw: &[u8]) -> Option<String> {
    const PREFIX: [u8; 10] = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    const SUFFIX: [u8; 15] = [
        0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3,
    ];
    if raw.len() == 45 && raw.starts_with(&PREFIX) && raw[30..45] == SUFFIX {
        return Some(format!("0x{}", hex::encode(&raw[10..30])));
    }
    None
}

impl BytecodeProfile {
    pub fn matched_initializers(&self) -> Vec<&'static str> {
        INITIALIZER_SELECTORS
            .iter()
            .filter(|(sel, _)| self.selectors.contains(sel))
            .map(|(_, name)| *name)
            .collect()
    }

    pub fn matched_callbacks(&self) -> Vec<&'static str> {
        CALLBACK_SELECTORS
            .iter()
            .filter(|(sel, _)| self.selectors.contains(sel))
            .map(|(_, name)| *name)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_mid_code_assert_0xfe_while_stripping_child_creation_and_cbor() {
        // Prologue 6080604052, mid-contract `assert()` (0xfe followed by JUMPDEST 0x5b),
        // then PUSH4 0x8129fc1c (initialize()) AFTER the 0xfe!
        let mut code = vec![
            0x60, 0x80, 0x60, 0x40, 0x52, // prologue
            0xfe, 0x5b,                   // mid-function solc <0.8 assert() + JUMPDEST
            0x63, 0x81, 0x29, 0xfc, 0x1c, // PUSH4 initialize() - MUST still be seen!
            0x00,
        ];
        // Append embedded child proxy creation code (`fe 60 80 60 40 52 ... f4`)
        code.extend_from_slice(&[0xfe, 0x60, 0x80, 0x60, 0x40, 0x52, 0x5a, 0xf4, 0xff]);

        let prof = analyze_bytecode(&code);
        assert_eq!(
            prof.matched_initializers(),
            vec!["initialize()"],
            "Must NOT stop on mid-contract assert() 0xfe"
        );
        assert!(
            !prof.has_dynamic_delegatecall && !prof.has_selfdestruct,
            "Must strip child creation bytecode after fe6080604052"
        );
    }

    #[test]
    fn distinguishes_library_push20_window_from_dynamic_delegatecall() {
        // PUSH20 <BorrowLogic> (0x73 + 20 bytes), PUSH1 0x00, DUP1, DUP5, GAS (0x5a), DELEGATECALL (0xf4)
        let mut lib_call = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x73];
        lib_call.extend_from_slice(&[0x97; 20]);
        lib_call.extend_from_slice(&[0x60, 0x00, 0x80, 0x84, 0x5a, 0xf4, 0x00]);
        let prof_lib = analyze_bytecode(&lib_call);
        assert!(prof_lib.has_library_delegatecall);
        assert!(!prof_lib.has_dynamic_delegatecall);

        // Dynamic DELEGATECALL with no constant PUSH20 (e.g. SLOAD / CALLDATALOAD target)
        let dyn_call = vec![0x60, 0x00, 0x54, 0x5a, 0xf4];
        let prof_dyn = analyze_bytecode(&dyn_call);
        assert!(prof_dyn.has_dynamic_delegatecall);
        assert!(!prof_dyn.has_library_delegatecall);
    }

    #[test]
    fn parses_canonical_eip1167_minimal_clone() {
        let raw = hex::decode(
            "363d3d373d3d3d363d73beb5fc579115071764c7423a4f12edde41f106ed5af43d82803e903d91602b57fd5bf3",
        )
        .unwrap();
        let prof = analyze_bytecode(&raw);
        assert_eq!(
            prof.eip1167_target.as_deref(),
            Some("0xbeb5fc579115071764c7423a4f12edde41f106ed")
        );
        assert!(prof.has_dynamic_delegatecall);
    }
}
