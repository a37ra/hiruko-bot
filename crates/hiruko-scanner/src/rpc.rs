//! Lightweight batched JSON-RPC client and 256-bit ABI word helpers.

use anyhow::{anyhow, Result};
use reqwest::Client;
use serde_json::{json, Value};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub enum RpcCall {
    BlockNumber,
    EthCall { to: String, data: String },
    EthCallAtBlock { to: String, data: String, block_tag: String },
    EthCallFrom { from: String, to: String, data: String },
    GetStorageAt { addr: String, slot: String },
    GetCode { addr: String },
    GetBalance { addr: String },
    GetTxCount { addr: String },
}

pub async fn execute_batch(http: &Client, rpc_url: &str, calls: &[RpcCall]) -> Result<Vec<Option<String>>> {
    if calls.is_empty() {
        return Ok(vec![]);
    }
    let payload: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(idx, call)| match call {
            RpcCall::BlockNumber => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_blockNumber",
                "params": []
            }),
            RpcCall::EthCall { to, data } => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_call",
                "params": [{ "to": to, "data": data }, "latest"]
            }),
            RpcCall::EthCallAtBlock { to, data, block_tag } => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_call",
                "params": [{ "to": to, "data": data }, block_tag]
            }),
            RpcCall::EthCallFrom { from, to, data } => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_call",
                "params": [{ "from": from, "to": to, "data": data }, "latest"]
            }),
            RpcCall::GetStorageAt { addr, slot } => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_getStorageAt",
                "params": [addr, slot, "latest"]
            }),
            RpcCall::GetCode { addr } => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_getCode",
                "params": [addr, "latest"]
            }),
            RpcCall::GetBalance { addr } => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_getBalance",
                "params": [addr, "latest"]
            }),
            RpcCall::GetTxCount { addr } => json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "eth_getTransactionCount",
                "params": [addr, "latest"]
            }),
        })
        .collect();

    let mut last_err = anyhow!("RPC batch unattempted");
    for attempt in 0..3u64 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(350 * attempt)).await;
        }
        let resp = match http.post(rpc_url).json(&payload).send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        if !resp.status().is_success() {
            last_err = anyhow!("RPC HTTP {}", resp.status());
            continue;
        }
        let body: Value = match resp.json().await {
            Ok(b) => b,
            Err(e) => {
                last_err = e.into();
                continue;
            }
        };
        let Some(arr) = body.as_array() else {
            last_err = anyhow!("RPC batch did not return JSON array");
            continue;
        };

        let mut map: HashMap<usize, String> = HashMap::with_capacity(arr.len());
        for item in arr {
            if item.get("error").is_some() {
                continue;
            }
            if let (Some(id), Some(res)) = (
                item["id"].as_u64().map(|v| v as usize),
                item["result"].as_str(),
            ) {
                map.insert(id, res.to_string());
            }
        }
        return Ok((0..calls.len()).map(|i| map.remove(&i)).collect());
    }
    Err(last_err)
}

pub fn decode_hex_bytes(hex_str: &str) -> Option<Vec<u8>> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    if clean.is_empty() {
        return Some(vec![]);
    }
    if clean.len() % 2 != 0 {
        let padded = format!("0{clean}");
        hex::decode(padded).ok()
    } else {
        hex::decode(clean).ok()
    }
}

/// Parses a strict ABI-encoded `address` return word (32 bytes with 12 leading zero bytes).
pub fn decode_abi_address(hex_str: &str) -> Option<String> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 32 {
        return None;
    }
    if bytes[..12].iter().any(|&b| b != 0) {
        return None;
    }
    if bytes[12..32].iter().all(|&b| b == 0) {
        return None;
    }
    Some(format!("0x{}", hex::encode(&bytes[12..32])))
}

/// Parses a 32-byte word where even `address(0)` is distinguished from invalid ABI length.
pub fn decode_abi_address_allow_zero(hex_str: &str) -> Option<String> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 32 || bytes[..12].iter().any(|&b| b != 0) {
        return None;
    }
    Some(format!("0x{}", hex::encode(&bytes[12..32])))
}

pub fn is_zero_word(hex_str: &str) -> bool {
    let Some(bytes) = decode_hex_bytes(hex_str) else {
        return false;
    };
    bytes.len() == 32 && bytes.iter().all(|&b| b == 0)
}

/// Parses a 32-byte unsigned word into `u128` (saturating to `u128::MAX` if upper 16 bytes are non-zero).
pub fn decode_u128_saturating(hex_str: &str) -> Option<u128> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.is_empty() || bytes.len() > 32 {
        return None;
    }
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(&bytes);
    if word[..16].iter().any(|&b| b != 0) {
        return Some(u128::MAX);
    }
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&word[16..32]);
    Some(u128::from_be_bytes(lo))
}

/// Parses a strict 32-byte ABI `bool` (`0` or `1`).
pub fn decode_abi_bool(hex_str: &str) -> Option<bool> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 32 || bytes[..31].iter().any(|&b| b != 0) {
        return None;
    }
    match bytes[31] {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Decodes an ABI-encoded `string` (dynamic offset + length + UTF-8 payload).
pub fn decode_abi_string(hex_str: &str) -> Option<String> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() < 64 {
        return None;
    }
    let offset = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]) as usize;
    if offset + 32 > bytes.len() {
        return None;
    }
    let len = u32::from_be_bytes([
        bytes[offset + 28],
        bytes[offset + 29],
        bytes[offset + 30],
        bytes[offset + 31],
    ]) as usize;
    if len > 256 || offset + 32 + len > bytes.len() {
        return None;
    }
    String::from_utf8(bytes[offset + 32..offset + 32 + len].to_vec())
        .ok()
        .map(|s| s.trim().to_string())
}

/// Decodes Chainlink `latestRoundData()` `(uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound)`.
#[derive(Debug, Clone, Copy)]
pub struct RoundData {
    pub round_id: u128,
    pub answer_positive: bool,
    pub answer_abs: u128,
    pub updated_at: u64,
    pub answered_in_round: u128,
}

pub fn decode_latest_round_data(hex_str: &str) -> Option<RoundData> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 160 {
        return None;
    }
    let word_u128 = |off: usize| -> u128 {
        if bytes[off..off + 16].iter().any(|&b| b != 0) {
            return u128::MAX;
        }
        let mut lo = [0u8; 16];
        lo.copy_from_slice(&bytes[off + 16..off + 32]);
        u128::from_be_bytes(lo)
    };

    let round_id = word_u128(0);
    // Word 1 (32..64) is signed int256
    let is_neg = (bytes[32] & 0x80) != 0;
    let is_all_zero = bytes[32..64].iter().all(|&b| b == 0);
    let answer_positive = !is_neg && !is_all_zero;
    let answer_abs = if is_neg { 0 } else { word_u128(32) };

    // Word 3 (96..128) is updatedAt
    if bytes[96..120].iter().any(|&b| b != 0) {
        return None;
    }
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&bytes[120..128]);
    let updated_at = u64::from_be_bytes(ts_bytes);
    let answered_in_round = word_u128(128);

    Some(RoundData {
        round_id,
        answer_positive,
        answer_abs,
        updated_at,
        answered_in_round,
    })
}

/// Decodes UniswapV2 `getReserves()` `(uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast)`.
pub fn decode_reserves(hex_str: &str) -> Option<(u128, u128, u64)> {
    let bytes = decode_hex_bytes(hex_str)?;
    if bytes.len() != 96 {
        return None;
    }
    // Upper 18 bytes of uint112 word MUST be 0
    if bytes[0..18].iter().any(|&b| b != 0) || bytes[32..50].iter().any(|&b| b != 0) {
        return None;
    }
    if bytes[64..92].iter().any(|&b| b != 0) {
        return None;
    }
    let mut r0 = [0u8; 16];
    r0[2..16].copy_from_slice(&bytes[18..32]);
    let mut r1 = [0u8; 16];
    r1[2..16].copy_from_slice(&bytes[50..64]);
    let ts = u32::from_be_bytes([bytes[92], bytes[93], bytes[94], bytes[95]]) as u64;
    Some((u128::from_be_bytes(r0), u128::from_be_bytes(r1), ts))
}

pub fn encode_call_addr(selector_hex: &str, addr: &str) -> String {
    let clean_sel = selector_hex.trim_start_matches("0x");
    let clean_addr = addr.trim_start_matches("0x").to_ascii_lowercase();
    format!("0x{clean_sel}000000000000000000000000{clean_addr}")
}

pub fn encode_call_u128(selector_hex: &str, val: u128) -> String {
    let clean_sel = selector_hex.trim_start_matches("0x");
    format!("0x{clean_sel}00000000000000000000000000000000{:032x}", val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_strict_abi_words_and_rejects_dirty_padding() {
        let valid_addr = "0x000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
        assert_eq!(
            decode_abi_address(valid_addr).as_deref(),
            Some("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
        );
        let dirty_addr = "0x010000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
        assert!(decode_abi_address(dirty_addr).is_none());

        assert_eq!(
            decode_abi_bool("0x0000000000000000000000000000000000000000000000000000000000000001"),
            Some(true)
        );
        assert_eq!(
            decode_abi_bool("0x0000000000000000000000000000000000000000000000000000000000000002"),
            None
        );
    }

    #[test]
    fn decodes_abi_string_and_round_data() {
        // ABI string "ETH / USD" (len 9)
        let s_hex = concat!(
            "0x",
            "0000000000000000000000000000000000000000000000000000000000000020",
            "0000000000000000000000000000000000000000000000000000000000000009",
            "455448202f205553440000000000000000000000000000000000000000000000"
        );
        assert_eq!(decode_abi_string(s_hex).as_deref(), Some("ETH / USD"));

        let rd_hex = concat!(
            "0x",
            "000000000000000000000000000000000000000000000000000000000000000a", // round 10
            "0000000000000000000000000000000000000000000000000000005af3107a40", // +390625000000
            "0000000000000000000000000000000000000000000000000000000067490000", // startedAt
            "0000000000000000000000000000000000000000000000000000000067490010", // updatedAt
            "000000000000000000000000000000000000000000000000000000000000000a"  // answeredInRound 10
        );
        let rd = decode_latest_round_data(rd_hex).unwrap();
        assert_eq!(rd.round_id, 10);
        assert!(rd.answer_positive);
        assert_eq!(rd.answered_in_round, 10);
    }
}
