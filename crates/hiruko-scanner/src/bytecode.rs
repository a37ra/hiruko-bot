//! EVM runtime bytecode analyzer: CBOR metadata stripper, EIP-1167 clone parser,
//! linear opcode walker, and `PUSH4` function selector extractor.

use std::collections::BTreeSet;

#[derive(Debug, Clone, Default)]
pub struct BytecodeProfile {
    pub code_bytes: usize,
    pub eip1167_target: Option<String>,
    pub has_selfdestruct: bool,
    pub has_delegatecall: bool,
    pub has_callcode: bool,
    pub selectors: BTreeSet<[u8; 4]>,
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
];

pub const SEL_PROXIABLE_UUID: [u8; 4] = [0x52, 0xd1, 0x90, 0x2d];
pub const SEL_LATEST_ANSWER: [u8; 4] = [0x50, 0xd2, 0x5b, 0xcd];
pub const SEL_LATEST_ROUND_DATA: [u8; 4] = [0xfe, 0xaf, 0x96, 0x8c];
pub const SEL_SKIM: [u8; 4] = [0xbc, 0x25, 0xcf, 0x77];

pub fn analyze_bytecode(raw: &[u8]) -> BytecodeProfile {
    let mut profile = BytecodeProfile {
        code_bytes: raw.len(),
        ..Default::default()
    };
    if raw.is_empty() {
        return profile;
    }

    if let Some(target) = parse_eip1167_clone(raw) {
        profile.eip1167_target = Some(target);
        profile.has_delegatecall = true;
        return profile;
    }

    let exec_slice = strip_cbor_metadata(raw);
    let mut i = 0usize;
    while i < exec_slice.len() {
        let op = exec_slice[i];
        match op {
            // PUSH1 (0x60) .. PUSH32 (0x7f)
            0x60..=0x7f => {
                let push_len = (op - 0x5f) as usize;
                if op == 0x63 && i + 4 < exec_slice.len() {
                    let mut sel = [0u8; 4];
                    sel.copy_from_slice(&exec_slice[i + 1..i + 5]);
                    if sel != [0x00, 0x00, 0x00, 0x00] && sel != [0xff, 0xff, 0xff, 0xff] {
                        profile.selectors.insert(sel);
                    }
                }
                i += 1 + push_len;
            }
            0xf2 => {
                profile.has_callcode = true;
                i += 1;
            }
            0xf4 => {
                profile.has_delegatecall = true;
                i += 1;
            }
            0xff => {
                profile.has_selfdestruct = true;
                i += 1;
            }
            // INVALID (0xfe) often separates executable code from embedded constants/Auxdata
            0xfe => {
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    profile
}

/// Strips Solidity / Vyper trailing CBOR metadata section (`... <cbor_bytes> <u16_be_len>`).
pub fn strip_cbor_metadata(raw: &[u8]) -> &[u8] {
    if raw.len() < 12 {
        return raw;
    }
    let meta_len = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) as usize;
    // Standard Solc CBOR metadata length is between 32 and 96 bytes and starts with CBOR map prefix 0xa1..0xa4
    if (20..=120).contains(&meta_len) && raw.len() > meta_len + 2 {
        let start = raw.len() - 2 - meta_len;
        if (0xa1..=0xa4).contains(&raw[start]) {
            return &raw[..start];
        }
    }
    raw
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
    fn skips_push_immediates_and_strips_cbor_metadata() {
        // PUSH4 0x8129fc1c (initialize()), PUSH2 0xfff4 (data bytes that look like SELFDESTRUCT+DELEGATECALL!), STOP
        let mut code = vec![0x63, 0x81, 0x29, 0xfc, 0x1c, 0x61, 0xff, 0xf4, 0x00];
        // Append fake 34-byte Solc CBOR metadata starting with 0xa2 and containing 0xff, ending with 0x0022 (len=34)
        let mut cbor = vec![0xa2, 0x64, 0x69, 0x70, 0x66, 0x73, 0xff, 0xf4];
        cbor.resize(34, 0x11);
        code.extend_from_slice(&cbor);
        code.extend_from_slice(&[0x00, 0x22]);

        let prof = analyze_bytecode(&code);
        assert!(!prof.has_selfdestruct, "PUSH/CBOR 0xff must not trigger selfdestruct");
        assert!(!prof.has_delegatecall, "PUSH/CBOR 0xf4 must not trigger delegatecall");
        assert_eq!(prof.matched_initializers(), vec!["initialize()"]);

        // Real DELEGATECALL (0xf4) + SELFDESTRUCT (0xff) outside PUSH
        let destructive = vec![0x60, 0x01, 0xf4, 0xff];
        let prof2 = analyze_bytecode(&destructive);
        assert!(prof2.has_delegatecall);
        assert!(prof2.has_selfdestruct);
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
        assert!(prof.has_delegatecall);
    }
}
