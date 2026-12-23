//! Deep read-only Solana edge-case vulnerability detectors (`SOL-002` .. `SOL-016`):
//! - Squads v3/v4 multisig `1-of-N` threshold & zero-timelock decoding (`SOL-002`)
//! - Open `UpgradeableLoaderState::Buffer` staging hijack surface (`SOL-003`)
//! - Deterministic `anchor:idl` PDA derivation, `zlib` decompression & missing-signer analysis (`SOL-004`)
//! - SBF/ELF64 binary analysis for Wormhole-class `Sysvar` spoofing (`SOL-005`), unpinned CPI (`SOL-006`),
//!   account resurrection / `init_if_needed` (`SOL-013`), and non-canonical PDA bump shadow accounts (`SOL-016`)
//! - Rich Anchor IDL structural checks for Cashio-class unverified collateral roots (`SOL-007`) and
//!   Crema-class unpinned CLMM `TickArray` / `BinArray` accounts (`SOL-014`)
//! - Pyth `PriceUpdateV2` partial guardian signatures / wide confidence / staleness (`SOL-008`)
//! - Switchboard V2 `AggregatorAccountData` single-oracle quorum (`SOL-009`)
//! - SPL Token-2022 TLV extension scanner (`PermanentDelegate`, `TransferHook`, mutable `TransferFee`) (`SOL-010`, `SOL-011`)
//! - SPL Token / Token-2022 vault lingering `delegate` & external `close_authority` (`SOL-012`)
//! - Unfrozen EOA-controlled Address Lookup Table (`ALT`) poisoning surface (`SOL-015`)

use curve25519_dalek::edwards::CompressedEdwardsY;
use flate2::read::ZlibDecoder;
use hiruko_common::{Chain, FindingSeverity, InvariantFinding, ScopedContract};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

pub const SQUADS_V4_PROGRAM: &str = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf";
pub const SQUADS_V3_PROGRAM: &str = "SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu";
pub const SPL_TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
pub const SPL_TOKEN_2022_PROGRAM: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
pub const ADDRESS_LOOKUP_TABLE_PROGRAM: &str = "AddressLookupTab1e1111111111111111111111111";
pub const PYTH_RECEIVER_PROGRAM: &str = "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ";
pub const PYTH_LEGACY_PROGRAM: &str = "FsJ3A3u2vn5cTVofAjvy6y5kwABJAqYWpe4975bi2epH";
pub const SWITCHBOARD_V2_PROGRAM: &str = "SW1TCH7qEPTdLsDHRgPuMQjbQxKdH2aBStViMFnt64f";

const SQUADS_V4_MULTISIG_DISC: [u8; 8] = [224, 116, 121, 186, 68, 161, 79, 236];
const PYTH_PRICE_UPDATE_V2_DISC: [u8; 8] = [34, 241, 35, 99, 157, 126, 244, 205];
const SWITCHBOARD_V2_AGGREGATOR_DISC: [u8; 8] = [217, 230, 65, 101, 201, 162, 27, 125];
const SYSVAR_INSTRUCTIONS_BYTES: [u8; 32] = [
    6, 167, 213, 23, 24, 123, 209, 108, 53, 218, 212, 4, 85, 253, 194, 192, 193, 36, 198, 143, 33,
    86, 117, 165, 219, 186, 203, 95, 8, 0, 0, 0,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquadsMultisigInfo {
    pub version: &'static str,
    pub threshold: u16,
    pub member_count: u32,
    pub time_lock_secs: u32,
}

#[derive(Debug, Clone)]
pub struct Token2022MintReport {
    pub mint_authority: Option<String>,
    pub freeze_authority: Option<String>,
    pub permanent_delegate: Option<String>,
    pub transfer_hook_program: Option<String>,
    pub transfer_fee_bps: u16,
    pub transfer_fee_authority: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SplTokenAccountReport {
    pub mint: String,
    pub owner: String,
    pub amount: u64,
    pub delegate: Option<String>,
    pub delegated_amount: u64,
    pub close_authority: Option<String>,
    pub withheld_fee_amount: u64,
}

#[derive(Debug, Clone)]
pub struct AltMetaReport {
    pub deactivation_slot: u64,
    pub authority: Option<String>,
    pub entry_count: usize,
}

pub fn make_sol_finding(
    c: &ScopedContract,
    target_address: &str,
    severity: FindingSeverity,
    check_code: &str,
    title: String,
    summary: String,
    evidence: Value,
) -> InvariantFinding {
    InvariantFinding {
        id: format!("solana:{}:{}", target_address, check_code),
        chain: Chain::Solana,
        program_slug: c.program_slug.clone(),
        project_name: c.project_name.clone(),
        max_bounty_usd: c.max_bounty_usd,
        scoped_address: c.address.clone(),
        target_address: target_address.to_string(),
        severity,
        check_code: check_code.to_string(),
        title,
        summary,
        evidence_json: evidence.to_string(),
    }
}

pub fn short_sol_pk(pk: &str) -> String {
    if pk.len() >= 12 {
        format!("{}..{}", &pk[..4], &pk[pk.len() - 4..])
    } else {
        pk.to_string()
    }
}

/// Deterministically derives Anchor's canonical on-chain IDL account (`anchor:idl`) for `program_id`.
/// Step 1: `base = Pubkey::find_program_address(&[], program_id).0`
/// Step 2: `idl  = Pubkey::create_with_seed(&base, "anchor:idl", program_id)`
pub fn derive_anchor_idl_address(program_id_b58: &str) -> Option<String> {
    let prog_vec = bs58::decode(program_id_b58).into_vec().ok()?;
    if prog_vec.len() != 32 {
        return None;
    }
    let mut prog_bytes = [0u8; 32];
    prog_bytes.copy_from_slice(&prog_vec);

    let (base, _) = find_program_address(&[], &prog_bytes)?;
    let mut hasher = Sha256::new();
    hasher.update(base);
    hasher.update(b"anchor:idl");
    hasher.update(prog_bytes);
    let idl_bytes: [u8; 32] = hasher.finalize().into();
    Some(bs58::encode(idl_bytes).into_string())
}

pub fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> Option<([u8; 32], u8)> {
    for bump in (0..=255u8).rev() {
        let mut hasher = Sha256::new();
        for s in seeds {
            hasher.update(s);
        }
        hasher.update([bump]);
        hasher.update(program_id);
        hasher.update(b"ProgramDerivedAddress");
        let digest: [u8; 32] = hasher.finalize().into();
        if CompressedEdwardsY(digest).decompress().is_none() {
            return Some((digest, bump));
        }
    }
    None
}

/// True when the 32-byte pubkey lies on the ed25519 curve, i.e. it can have a private key (a wallet).
/// Program Derived Addresses (Squads vaults, governance treasuries) are always off-curve.
pub fn is_on_curve(pk_b58: &str) -> bool {
    let Ok(raw) = bs58::decode(pk_b58).into_vec() else {
        return false;
    };
    let Ok(bytes) = <[u8; 32]>::try_from(raw.as_slice()) else {
        return false;
    };
    CompressedEdwardsY(bytes).decompress().is_some()
}

/// Parses an on-chain Anchor `IdlAccount` (`8B disc + 32B authority + u32 LE data_len + zlib JSON`).
pub fn parse_anchor_idl_account(data: &[u8]) -> Option<(String, Value)> {
    if data.len() < 45 {
        return None;
    }
    let authority = bs58::encode(&data[8..40]).into_string();
    let declared_len = u32::from_le_bytes(data[40..44].try_into().ok()?) as usize;
    if declared_len == 0 || 44 + declared_len > data.len() {
        return None;
    }
    let compressed = &data[44..44 + declared_len];
    let mut decoder = ZlibDecoder::new(compressed);
    let mut inflated = Vec::new();
    if decoder.read_to_end(&mut inflated).is_ok() && !inflated.is_empty() {
        if let Ok(val) = serde_json::from_slice::<Value>(&inflated) {
            return Some((authority, val));
        }
    }
    // Fallback in case an IDL payload was stored uncompressed JSON
    if let Ok(val) = serde_json::from_slice::<Value>(compressed) {
        return Some((authority, val));
    }
    None
}

/// Parses `UpgradeableLoaderState::Buffer` (`tag == 1` u32 LE + `Option<Pubkey>` authority).
pub fn parse_bpf_buffer_account(data: &[u8]) -> Option<(Option<String>, usize)> {
    if data.len() < 37 {
        return None;
    }
    let tag = u32::from_le_bytes(data[0..4].try_into().ok()?);
    if tag != 1 {
        return None;
    }
    let auth = match data[4] {
        0 => None,
        1 => Some(bs58::encode(&data[5..37]).into_string()),
        _ => return None,
    };
    Some((auth, data.len().saturating_sub(37)))
}

/// Decodes Squads v4 (`Multisig`) or Squads v3 (`Ms`) account threshold, member count, and timelock.
pub fn parse_squads_multisig(owner: &str, data: &[u8]) -> Option<SquadsMultisigInfo> {
    if owner == SQUADS_V4_PROGRAM && data.len() >= 100 && data[0..8] == SQUADS_V4_MULTISIG_DISC {
        let threshold = u16::from_le_bytes(data[72..74].try_into().ok()?);
        let time_lock_secs = u32::from_le_bytes(data[74..78].try_into().ok()?);
        // offset 94: Option<Pubkey> rent_collector (1 byte if None, 33 bytes if Some), followed by bump (1B) + Vec len (4B)
        let members_len_offset = match data[94] {
            0 => 94 + 1 + 1,
            1 => 94 + 33 + 1,
            _ => return None,
        };
        if members_len_offset + 4 > data.len() {
            return None;
        }
        let member_count = u32::from_le_bytes(
            data[members_len_offset..members_len_offset + 4]
                .try_into()
                .ok()?,
        );
        if threshold == 0 || member_count == 0 || member_count > 512 {
            return None;
        }
        return Some(SquadsMultisigInfo {
            version: "v4",
            threshold,
            member_count,
            time_lock_secs,
        });
    }

    if owner == SQUADS_V3_PROGRAM && data.len() >= 60 {
        let threshold = u16::from_le_bytes(data[8..10].try_into().ok()?);
        let member_count = u32::from_le_bytes(data[56..60].try_into().ok()?);
        if threshold == 0 || member_count == 0 || threshold as u32 > member_count || member_count > 512 {
            return None;
        }
        return Some(SquadsMultisigInfo {
            version: "v3",
            threshold,
            member_count,
            time_lock_secs: 0,
        });
    }

    None
}

pub fn evaluate_squads_multisig_finding(
    c: &ScopedContract,
    target_address: &str,
    multisig_address: &str,
    info: &SquadsMultisigInfo,
) -> Option<InvariantFinding> {
    if info.threshold == 1 {
        let sev = if c.max_bounty_usd >= 100_000 {
            FindingSeverity::High
        } else {
            FindingSeverity::Medium
        };
        return Some(make_sol_finding(
            c,
            target_address,
            sev,
            "SOL-002",
            format!(
                "Squads {} multisig {} configured with 1-of-{} single-signer threshold",
                info.version,
                short_sol_pk(multisig_address),
                info.member_count
            ),
            format!(
                "Target {} is governed by Squads {} multisig {} with threshold 1-of-{} (timelock={}s). Compromise of any single member key enables unilateral execution.",
                target_address, info.version, multisig_address, info.member_count, info.time_lock_secs
            ),
            json!({
                "multisig": multisig_address,
                "version": info.version,
                "threshold": info.threshold,
                "members": info.member_count,
                "time_lock_secs": info.time_lock_secs,
            }),
        ));
    }

    if info.version == "v4" && info.time_lock_secs == 0 && info.threshold <= 2 && c.max_bounty_usd >= 250_000 {
        return Some(make_sol_finding(
            c,
            target_address,
            FindingSeverity::Medium,
            "SOL-002",
            format!(
                "Squads v4 multisig {} ({}-of-{}) has 0-second timelock on high-value target",
                short_sol_pk(multisig_address),
                info.threshold,
                info.member_count
            ),
            format!(
                "Target {} uses Squads v4 multisig {} ({}-of-{}) with time_lock=0s, allowing instant upgrade/admin execution without user exit window.",
                target_address, multisig_address, info.threshold, info.member_count
            ),
            json!({
                "multisig": multisig_address,
                "version": info.version,
                "threshold": info.threshold,
                "members": info.member_count,
                "time_lock_secs": 0,
            }),
        ));
    }

    None
}

#[derive(Debug, Clone)]
struct FlatIdlAccount {
    name: String,
    is_signer: bool,
    is_writable: bool,
    has_pinned_address: bool,
    has_pda: bool,
    has_relations: bool,
}

fn flatten_idl_accounts(arr: &[Value], out: &mut Vec<FlatIdlAccount>) {
    for item in arr {
        if let Some(nested) = item.get("accounts").and_then(|a| a.as_array()) {
            flatten_idl_accounts(nested, out);
            continue;
        }
        let name = item["name"].as_str().unwrap_or("").to_string();
        let is_signer = item["isSigner"]
            .as_bool()
            .or_else(|| item["signer"].as_bool())
            .unwrap_or(false);
        let is_writable = item["isMut"]
            .as_bool()
            .or_else(|| item["writable"].as_bool())
            .unwrap_or(false);
        let has_pinned_address = item.get("address").and_then(|v| v.as_str()).is_some();
        let has_pda = item.get("pda").is_some();
        let has_relations = item
            .get("relations")
            .and_then(|r| r.as_array())
            .is_some_and(|a| !a.is_empty());
        out.push(FlatIdlAccount {
            name,
            is_signer,
            is_writable,
            has_pinned_address,
            has_pda,
            has_relations,
        });
    }
}

/// Evaluates an inflated on-chain Anchor IDL JSON for `SOL-004`, `SOL-006`, `SOL-007`, `SOL-014`, and `SOL-016`.
pub fn analyze_anchor_idl(
    c: &ScopedContract,
    program_id: &str,
    idl_address: &str,
    idl_authority: &str,
    idl: &Value,
) -> Vec<InvariantFinding> {
    let mut findings = Vec::new();
    let Some(instructions) = idl.get("instructions").and_then(|v| v.as_array()) else {
        return findings;
    };

    // Determine whether this IDL carries Anchor 0.30+ rich `pda` / `relations` metadata
    let mut idl_has_rich_constraints = false;
    for ix in instructions {
        if let Some(accts) = ix.get("accounts").and_then(|v| v.as_array()) {
            let mut flat = Vec::new();
            flatten_idl_accounts(accts, &mut flat);
            if flat.iter().any(|a| a.has_pda || a.has_relations || a.has_pinned_address) {
                idl_has_rich_constraints = true;
                break;
            }
        }
    }

    let mut unguarded_priv_ixs = Vec::new();
    let mut unpinned_cpi_ixs = Vec::new();
    let mut unverified_root_ixs = Vec::new();
    let mut unpinned_clmm_ixs = Vec::new();
    let mut manual_bump_ixs = Vec::new();

    const PRIV_PREFIXES: &[&str] = &[
        "set_admin",
        "update_admin",
        "set_authority",
        "transfer_authority",
        "update_authority",
        "set_oracle",
        "update_oracle",
        "withdraw_fee",
        "collect_protocol_fee",
        "emergency_withdraw",
        "sweep_funds",
        "migrate_vault",
        "set_fee_rate",
    ];
    const STANDARD_PROGRAMS: &[&str] = &[
        "system_program",
        "systemprogram",
        "token_program",
        "tokenprogram",
        "token_2022_program",
        "associated_token_program",
        "associatedtokenprogram",
        "event_authority",
        "program",
        "rent",
    ];

    for ix in instructions {
        let raw_name = ix["name"].as_str().unwrap_or("");
        if raw_name.is_empty() {
            continue;
        }
        let norm_name = camel_to_snake(raw_name);
        let Some(accts_val) = ix.get("accounts").and_then(|v| v.as_array()) else {
            continue;
        };
        let mut flat = Vec::new();
        flatten_idl_accounts(accts_val, &mut flat);
        if flat.is_empty() {
            continue;
        }

        // SOL-004: Privileged admin/oracle/fee setter with ZERO signer accounts
        // One-shot `initialize*` instructions are excluded on purpose: they are guarded by the
        // account already being initialized, so a missing signer there is a very weak signal.
        let is_priv = PRIV_PREFIXES.iter().any(|p| norm_name.starts_with(p));
        let signer_count = flat.iter().filter(|a| a.is_signer).count();
        if is_priv && signer_count == 0 {
            unguarded_priv_ixs.push(raw_name.to_string());
        }

        // SOL-006: Custom external CPI program account without pinned `address` in rich Anchor 0.30+ IDL
        if idl_has_rich_constraints {
            for a in &flat {
                let an = camel_to_snake(&a.name);
                if an.ends_with("_program")
                    && !STANDARD_PROGRAMS.contains(&an.as_str())
                    && !a.has_pinned_address
                    && !a.has_relations
                    && !a.is_signer
                {
                    unpinned_cpi_ixs.push(format!("{}:{}", raw_name, a.name));
                }
            }
        }

        // SOL-007: Cashio-class unverified collateral root in mint/borrow/withdraw (rich IDL only)
        if idl_has_rich_constraints
            && matches!(
                norm_name.as_str(),
                "mint" | "borrow" | "withdraw" | "redeem" | "flash_loan"
            )
        {
            let has_vault_or_collateral = flat.iter().any(|a| {
                let n = camel_to_snake(&a.name);
                n.contains("collateral") || n.contains("reserve") || n.contains("bank")
            });
            let any_constraint = flat.iter().any(|a| a.has_pda || a.has_relations);
            if has_vault_or_collateral && flat.len() >= 4 && !any_constraint {
                unverified_root_ixs.push(raw_name.to_string());
            }
        }

        // SOL-014: CLMM / concentrated liquidity unpinned TickArray / BinArray account
        if idl_has_rich_constraints
            && (norm_name.contains("swap") || norm_name.contains("liquidity"))
        {
            for a in &flat {
                let n = camel_to_snake(&a.name);
                if (n.contains("tick_array") || n.contains("bin_array"))
                    && a.is_writable
                    && !a.has_pda
                    && !a.has_relations
                {
                    unpinned_clmm_ixs.push(format!("{}:{}", raw_name, a.name));
                }
            }
        }

        // SOL-016 (IDL signal): `init`/`create` instruction accepting caller-supplied `bump` u8 arg without PDA constraint
        if (norm_name.starts_with("init") || norm_name.starts_with("create"))
            && ix
                .get("args")
                .and_then(|v| v.as_array())
                .is_some_and(|args| {
                    args.iter().any(|arg| {
                        let an = camel_to_snake(arg["name"].as_str().unwrap_or(""));
                        let ty = arg["type"].as_str().unwrap_or("");
                        (an == "bump" || an.ends_with("_bump")) && ty == "u8"
                    })
                })
            && (!idl_has_rich_constraints || !flat.iter().any(|a| a.has_pda))
        {
            manual_bump_ixs.push(raw_name.to_string());
        }
    }

    if !unguarded_priv_ixs.is_empty() {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::High,
            "SOL-004",
            format!(
                "Anchor IDL for {} exposes privileged instruction(s) with 0 required signers: {}",
                short_sol_pk(program_id),
                unguarded_priv_ixs.join(", ")
            ),
            format!(
                "On-chain Anchor IDL {} (authority {}) declares privileged instruction(s) [{}] where zero accounts require isSigner=true.",
                idl_address, idl_authority, unguarded_priv_ixs.join(", ")
            ),
            json!({
                "program_id": program_id,
                "idl_account": idl_address,
                "idl_authority": idl_authority,
                "unguarded_instructions": unguarded_priv_ixs,
            }),
        ));
    }

    if !unpinned_cpi_ixs.is_empty() {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::Medium,
            "SOL-006",
            format!(
                "Anchor IDL for {} accepts unpinned external CPI program account(s)",
                short_sol_pk(program_id)
            ),
            format!(
                "Anchor 0.30+ IDL {} contains custom *_program account input(s) [{}] without a pinned `address` or `relations` constraint. Verify runtime key check before CPI.",
                idl_address,
                unpinned_cpi_ixs.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
            ),
            json!({
                "program_id": program_id,
                "idl_account": idl_address,
                "unpinned_cpi_accounts": unpinned_cpi_ixs,
            }),
        ));
    }

    if !unverified_root_ixs.is_empty() {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::High,
            "SOL-007",
            format!(
                "Cashio-class unpinned collateral/reserve root in {} IDL: {}",
                short_sol_pk(program_id),
                unverified_root_ixs.join(", ")
            ),
            format!(
                "Rich Anchor IDL {} declares value-extraction instruction(s) [{}] accepting collateral/reserve/bank accounts with zero PDA seed or `has_one` relation constraints.",
                idl_address,
                unverified_root_ixs.join(", ")
            ),
            json!({
                "program_id": program_id,
                "idl_account": idl_address,
                "instructions": unverified_root_ixs,
            }),
        ));
    }

    if !unpinned_clmm_ixs.is_empty() {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::Medium,
            "SOL-014",
            format!(
                "CLMM instruction(s) in {} accept writable TickArray/BinArray without PDA seed pin",
                short_sol_pk(program_id)
            ),
            format!(
                "Anchor IDL {} passes writable tick/bin array accounts [{}] without declarative PDA seeds or pool relations (Crema-class fake TickArray surface if unchecked in handler).",
                idl_address,
                unpinned_clmm_ixs.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
            ),
            json!({
                "program_id": program_id,
                "idl_account": idl_address,
                "unpinned_arrays": unpinned_clmm_ixs,
            }),
        ));
    }

    if !manual_bump_ixs.is_empty() {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::Medium,
            "SOL-016",
            format!(
                "Anchor IDL for {} accepts caller-supplied u8 PDA bump on init/create: {}",
                short_sol_pk(program_id),
                manual_bump_ixs.join(", ")
            ),
            format!(
                "Instruction(s) [{}] in IDL {} accept an explicit `bump: u8` argument during initialization; verify canonical `find_program_address` bump enforcement to prevent shadow PDAs.",
                manual_bump_ixs.join(", "),
                idl_address
            ),
            json!({
                "program_id": program_id,
                "idl_account": idl_address,
                "manual_bump_instructions": manual_bump_ixs,
            }),
        ));
    }

    findings
}

/// Scans trimmed SBF/ELF64 binary bytes (`ProgramData[45..]`) for `SOL-005`, `SOL-013`, and `SOL-016`.
pub fn analyze_sbpf_elf_binary(
    c: &ScopedContract,
    program_id: &str,
    programdata_addr: &str,
    elf: &[u8],
) -> Vec<InvariantFinding> {
    let mut findings = Vec::new();
    if elf.len() < 64 {
        return findings;
    }

    // SOL-005: Legacy Wormhole-class `load_instruction_at` marker without `load_instruction_at_checked` / pinned sysvar bytes
    let has_legacy_sysvar_ix = contains_subslice(elf, b"load_instruction_at")
        && !contains_subslice(elf, b"load_instruction_at_checked")
        && !contains_subslice(elf, &SYSVAR_INSTRUCTIONS_BYTES);
    if has_legacy_sysvar_ix {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::High,
            "SOL-005",
            format!(
                "SBF ELF for {} references unchecked `load_instruction_at` without Sysvar1nstructions pin",
                short_sol_pk(program_id)
            ),
            format!(
                "Program {} (ProgramData {}) contains `load_instruction_at` string markers without `load_instruction_at_checked` or pinned Sysvar1nstructions pubkey bytes (Wormhole-class fake sysvar spoofing surface).",
                program_id, programdata_addr
            ),
            json!({
                "program_id": program_id,
                "programdata": programdata_addr,
                "elf_bytes": elf.len(),
            }),
        ));
    }

    // SOL-013: `init_if_needed` combined with manual close / lamport zeroing markers
    let has_init_if_needed = contains_subslice(elf, b"ConstraintInitIfNeeded")
        || contains_subslice(elf, b"init_if_needed");
    let has_close_marker = contains_subslice(elf, b"Instruction: Close")
        || contains_subslice(elf, b"close_account");
    if has_init_if_needed && has_close_marker {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::Medium,
            "SOL-013",
            format!(
                "SBF ELF for {} combines `init_if_needed` with account-close flows",
                short_sol_pk(program_id)
            ),
            format!(
                "Program {} embeds both `init_if_needed` constraint markers and account-close handlers in ELF `.rodata`, exposing same-transaction account resurrection / re-initialization edge cases.",
                program_id
            ),
            json!({
                "program_id": program_id,
                "programdata": programdata_addr,
            }),
        ));
    }

    // SOL-016: Imports `sol_create_program_address` syscall without `sol_try_find_program_address`
    let has_create_pda = contains_subslice(elf, b"sol_create_program_address");
    let has_find_pda = contains_subslice(elf, b"sol_try_find_program_address");
    if has_create_pda && !has_find_pda {
        findings.push(make_sol_finding(
            c,
            program_id,
            FindingSeverity::Medium,
            "SOL-016",
            format!(
                "SBF ELF for {} imports `sol_create_program_address` without `sol_try_find_program_address`",
                short_sol_pk(program_id)
            ),
            format!(
                "Program {} links `sol_create_program_address` but never imports `sol_try_find_program_address`, indicating reliance on caller-supplied PDA bumps without on-chain canonical bump derivation.",
                program_id
            ),
            json!({
                "program_id": program_id,
                "programdata": programdata_addr,
            }),
        ));
    }

    findings
}

/// Parses Pyth `PriceUpdateV2` (`rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ`) for `SOL-008`.
pub fn inspect_pyth_price_update_v2(
    c: &ScopedContract,
    oracle_address: &str,
    data: &[u8],
    now_unix: i64,
) -> Option<InvariantFinding> {
    if data.len() < 103 || data[0..8] != PYTH_PRICE_UPDATE_V2_DISC {
        return None;
    }
    let (partial_sigs, msg_offset) = match data[40] {
        0 => (Some(data[41]), 42usize),
        1 => (None, 41usize),
        _ => return None,
    };
    if msg_offset + 60 > data.len() {
        return None;
    }
    let price = i64::from_le_bytes(data[msg_offset + 32..msg_offset + 40].try_into().ok()?);
    let conf = u64::from_le_bytes(data[msg_offset + 40..msg_offset + 48].try_into().ok()?);
    let expo = i32::from_le_bytes(data[msg_offset + 48..msg_offset + 52].try_into().ok()?);
    let publish_time = i64::from_le_bytes(data[msg_offset + 52..msg_offset + 60].try_into().ok()?);

    let age_secs = now_unix.saturating_sub(publish_time);
    let wide_conf = price > 0 && conf.saturating_mul(50) > (price as u64); // > 2%

    if let Some(n_sigs) = partial_sigs {
        if n_sigs < 5 {
            return Some(make_sol_finding(
                c,
                oracle_address,
                FindingSeverity::High,
                "SOL-008",
                format!(
                    "Pyth PriceUpdateV2 {} uses Partial verification ({} guardian sigs)",
                    short_sol_pk(oracle_address),
                    n_sigs
                ),
                format!(
                    "Pyth pull-oracle account {} has VerificationLevel::Partial(num_signatures={}) instead of Full guardian quorum.",
                    oracle_address, n_sigs
                ),
                json!({
                    "oracle": oracle_address,
                    "verification": "Partial",
                    "num_signatures": n_sigs,
                    "price": price,
                    "conf": conf,
                    "expo": expo,
                }),
            ));
        }
    }

    if price <= 0 || wide_conf || age_secs > 3600 {
        let sev = if price <= 0 {
            FindingSeverity::Critical
        } else if wide_conf {
            FindingSeverity::High
        } else {
            FindingSeverity::Medium
        };
        return Some(make_sol_finding(
            c,
            oracle_address,
            sev,
            "SOL-008",
            format!(
                "Pyth PriceUpdateV2 {} degraded feed (price={}, conf={}, age={}s)",
                short_sol_pk(oracle_address),
                price,
                conf,
                age_secs
            ),
            format!(
                "Pyth PriceUpdateV2 {} exhibits degraded quality: price={} (10^{}), confidence={}, publish_age={}s.",
                oracle_address, price, expo, conf, age_secs
            ),
            json!({
                "oracle": oracle_address,
                "price": price,
                "conf": conf,
                "expo": expo,
                "age_secs": age_secs,
            }),
        ));
    }

    None
}

/// Parses Switchboard V2 `AggregatorAccountData` for single-oracle quorum (`SOL-009`).
pub fn inspect_switchboard_v2_aggregator(
    c: &ScopedContract,
    feed_address: &str,
    data: &[u8],
) -> Option<InvariantFinding> {
    if data.len() < 184 || data[0..8] != SWITCHBOARD_V2_AGGREGATOR_DISC {
        return None;
    }
    let batch_size = u32::from_le_bytes(data[168..172].try_into().ok()?);
    let min_oracle_results = u32::from_le_bytes(data[172..176].try_into().ok()?);
    let min_job_results = u32::from_le_bytes(data[176..180].try_into().ok()?);

    if min_oracle_results <= 1 {
        return Some(make_sol_finding(
            c,
            feed_address,
            FindingSeverity::High,
            "SOL-009",
            format!(
                "Switchboard V2 feed {} allows single-oracle quorum (min_oracle_results={})",
                short_sol_pk(feed_address),
                min_oracle_results
            ),
            format!(
                "Switchboard V2 aggregator {} requires min_oracle_results={} (batch_size={}, min_job_results={}), allowing a single oracle node to dictate settlement price.",
                feed_address, min_oracle_results, batch_size, min_job_results
            ),
            json!({
                "aggregator": feed_address,
                "min_oracle_results": min_oracle_results,
                "min_job_results": min_job_results,
                "batch_size": batch_size,
            }),
        ));
    }
    None
}

/// Parses a Token-2022 Mint account (`len == 82` or `data[165] == 1`) and walks TLV extensions (`SOL-010`).
pub fn parse_token2022_mint(data: &[u8]) -> Option<Token2022MintReport> {
    if data.len() < 82 || data[45] != 1 {
        return None;
    }
    if data.len() > 82 && (data.len() < 166 || data[165] != 1) {
        return None;
    }

    let mint_authority = parse_coption_pubkey(&data[0..36]);
    let freeze_authority = parse_coption_pubkey(&data[46..82]);
    let mut permanent_delegate = None;
    let mut transfer_hook_program = None;
    let mut transfer_fee_bps = 0u16;
    let mut transfer_fee_authority = None;

    if data.len() > 166 {
        let mut pos = 166usize;
        while pos + 4 <= data.len() {
            let ext_type = u16::from_le_bytes([data[pos], data[pos + 1]]);
            let ext_len = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if ext_type == 0 && ext_len == 0 {
                break;
            }
            if pos + ext_len > data.len() {
                break;
            }
            let payload = &data[pos..pos + ext_len];
            match ext_type {
                // ExtensionType::TransferFeeConfig = 1 (108 bytes)
                // Layout: config_auth OptionalNonZeroPubkey (32B), withdraw_auth (32B),
                // withheld_amount u64 (8B), older_fee (epoch u64 + max u64 + bps u16 = 18B),
                // newer_fee (epoch u64 + max u64 + bps u16 = 18B) -> total 108B!
                1 if payload.len() >= 108 => {
                    transfer_fee_authority = parse_optional_nonzero_pubkey(&payload[0..32]);
                    let older_bps = u16::from_le_bytes([payload[88], payload[89]]);
                    let newer_bps = u16::from_le_bytes([payload[106], payload[107]]);
                    transfer_fee_bps = older_bps.max(newer_bps);
                }
                // ExtensionType::PermanentDelegate = 12 (OptionalNonZeroPubkey: 32B)
                12 if payload.len() >= 32 => {
                    permanent_delegate = parse_optional_nonzero_pubkey(&payload[0..32]);
                }
                // ExtensionType::TransferHook = 14 (authority 32B + program_id 32B = 64B)
                14 if payload.len() >= 64 => {
                    transfer_hook_program = parse_optional_nonzero_pubkey(&payload[32..64]);
                }
                _ => {}
            }
            pos += ext_len;
        }
    }

    Some(Token2022MintReport {
        mint_authority,
        freeze_authority,
        permanent_delegate,
        transfer_hook_program,
        transfer_fee_bps,
        transfer_fee_authority,
    })
}

pub fn evaluate_token2022_mint_findings(
    c: &ScopedContract,
    mint_address: &str,
    rep: &Token2022MintReport,
) -> Vec<InvariantFinding> {
    let mut out = Vec::new();
    let mut hazards = Vec::new();
    let mut max_sev = FindingSeverity::Medium;

    if let Some(ref pd) = rep.permanent_delegate {
        hazards.push(format!("PermanentDelegate={}", pd));
        max_sev = FindingSeverity::Critical;
    }
    if let Some(ref hook) = rep.transfer_hook_program {
        hazards.push(format!("TransferHook={}", hook));
        if max_sev < FindingSeverity::High {
            max_sev = FindingSeverity::High;
        }
    }
    if rep.transfer_fee_authority.is_some() || rep.transfer_fee_bps >= 5000 {
        hazards.push(format!(
            "TransferFeeConfig(bps={}, mutable_auth={})",
            rep.transfer_fee_bps,
            rep.transfer_fee_authority.as_deref().unwrap_or("none")
        ));
        if max_sev < FindingSeverity::High {
            max_sev = FindingSeverity::High;
        }
    }

    if !hazards.is_empty() {
        out.push(make_sol_finding(
            c,
            mint_address,
            max_sev,
            "SOL-010",
            format!(
                "Token-2022 mint {} enables high-risk TLV extension(s): {}",
                short_sol_pk(mint_address),
                hazards.len()
            ),
            format!(
                "Token-2022 mint {} carries dangerous extension(s) [{}], enabling unilateral balance seizure, arbitrary hook CPI execution, or mutable transfer-fee extraction.",
                mint_address,
                hazards.join(", ")
            ),
            json!({
                "mint": mint_address,
                "permanent_delegate": rep.permanent_delegate,
                "transfer_hook_program": rep.transfer_hook_program,
                "transfer_fee_bps": rep.transfer_fee_bps,
                "transfer_fee_authority": rep.transfer_fee_authority,
                "mint_authority": rep.mint_authority,
                "freeze_authority": rep.freeze_authority,
            }),
        ));
    }

    out
}

/// Parses an SPL Token or Token-2022 Token Account (`len == 165` or `data[165] == 2`) for `SOL-011` and `SOL-012`.
pub fn parse_spl_token_account(is_token_2022: bool, data: &[u8]) -> Option<SplTokenAccountReport> {
    if data.len() < 165 {
        return None;
    }
    if data.len() > 165 && (!is_token_2022 || data[165] != 2) {
        return None;
    }
    if data[108] == 0 {
        return None; // Uninitialized
    }

    let mint = bs58::encode(&data[0..32]).into_string();
    let owner = bs58::encode(&data[32..64]).into_string();
    let amount = u64::from_le_bytes(data[64..72].try_into().ok()?);
    let delegate = parse_coption_pubkey(&data[72..108]);
    let delegated_amount = u64::from_le_bytes(data[121..129].try_into().ok()?);
    let close_authority = parse_coption_pubkey(&data[129..165]);
    let mut withheld_fee_amount = 0u64;

    if is_token_2022 && data.len() > 166 {
        let mut pos = 166usize;
        while pos + 4 <= data.len() {
            let ext_type = u16::from_le_bytes([data[pos], data[pos + 1]]);
            let ext_len = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if ext_type == 0 && ext_len == 0 {
                break;
            }
            if pos + ext_len > data.len() {
                break;
            }
            // ExtensionType::TransferFeeAmount = 2 (8B u64 withheld_amount)
            if ext_type == 2 && ext_len >= 8 {
                withheld_fee_amount =
                    u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap_or([0; 8]));
            }
            pos += ext_len;
        }
    }

    Some(SplTokenAccountReport {
        mint,
        owner,
        amount,
        delegate,
        delegated_amount,
        close_authority,
        withheld_fee_amount,
    })
}

pub fn evaluate_spl_vault_findings(
    c: &ScopedContract,
    vault_address: &str,
    rep: &SplTokenAccountReport,
    mint_fee_bps: Option<u16>,
) -> Vec<InvariantFinding> {
    let mut out = Vec::new();

    // SOL-011: Token-2022 TransferFee active on protocol vault
    let fee_bps = mint_fee_bps.unwrap_or(0);
    if rep.withheld_fee_amount > 0 || fee_bps > 0 {
        out.push(make_sol_finding(
            c,
            vault_address,
            FindingSeverity::Medium,
            "SOL-011",
            format!(
                "Token-2022 vault {} holds fee-bearing asset (bps={}, withheld={})",
                short_sol_pk(vault_address),
                fee_bps,
                rep.withheld_fee_amount
            ),
            format!(
                "Protocol Token-2022 vault {} (mint {}) has active transfer fee (bps={}, withheld={}). Crediting raw instruction `amount` instead of pre/post vault delta causes accounting insolvency.",
                vault_address, rep.mint, fee_bps, rep.withheld_fee_amount
            ),
            json!({
                "vault": vault_address,
                "mint": rep.mint,
                "vault_balance": rep.amount,
                "transfer_fee_bps": fee_bps,
                "withheld_fee_amount": rep.withheld_fee_amount,
            }),
        ));
    }

    // SOL-012: Lingering external delegate or close_authority on protocol vault
    if let Some(ref del) = rep.delegate {
        if rep.delegated_amount > 0 && del != &rep.owner {
            out.push(make_sol_finding(
                c,
                vault_address,
                FindingSeverity::Critical,
                "SOL-012",
                format!(
                    "SPL vault {} grants active delegate {} allowance ({})",
                    short_sol_pk(vault_address),
                    short_sol_pk(del),
                    rep.delegated_amount
                ),
                format!(
                    "SPL token vault {} (owner {}, balance {}) has active external delegate {} approved for {} raw units.",
                    vault_address, rep.owner, rep.amount, del, rep.delegated_amount
                ),
                json!({
                    "vault": vault_address,
                    "mint": rep.mint,
                    "owner": rep.owner,
                    "delegate": del,
                    "delegated_amount": rep.delegated_amount,
                    "balance": rep.amount,
                }),
            ));
        }
    }

    if let Some(ref close_auth) = rep.close_authority {
        if close_auth != &rep.owner {
            out.push(make_sol_finding(
                c,
                vault_address,
                FindingSeverity::Medium,
                "SOL-012",
                format!(
                    "SPL vault {} assigns external close_authority {}",
                    short_sol_pk(vault_address),
                    short_sol_pk(close_auth)
                ),
                format!(
                    "SPL token vault {} (owner {}) grants external close_authority {} permission to close the vault if emptied, breaking ATA/vault invariants.",
                    vault_address, rep.owner, close_auth
                ),
                json!({
                    "vault": vault_address,
                    "owner": rep.owner,
                    "close_authority": close_auth,
                }),
            ));
        }
    }

    out
}

/// Parses Solana `AddressLookupTab1e1111111111111111111111111` 56-byte `LookupTableMeta` header (`SOL-015`).
pub fn parse_address_lookup_table(data: &[u8]) -> Option<AltMetaReport> {
    if data.len() < 56 {
        return None;
    }
    let type_index = u32::from_le_bytes(data[0..4].try_into().ok()?);
    if type_index != 1 {
        return None;
    }
    let deactivation_slot = u64::from_le_bytes(data[4..12].try_into().ok()?);
    let authority = match data[21] {
        0 => None,
        1 => Some(bs58::encode(&data[22..54]).into_string()),
        _ => return None,
    };
    let entry_count = (data.len() - 56) / 32;
    Some(AltMetaReport {
        deactivation_slot,
        authority,
        entry_count,
    })
}

fn parse_coption_pubkey(slice36: &[u8]) -> Option<String> {
    if slice36.len() < 36 {
        return None;
    }
    let tag = u32::from_le_bytes([slice36[0], slice36[1], slice36[2], slice36[3]]);
    if tag == 1 {
        Some(bs58::encode(&slice36[4..36]).into_string())
    } else {
        None
    }
}

fn parse_optional_nonzero_pubkey(slice32: &[u8]) -> Option<String> {
    if slice32.len() < 32 || slice32.iter().all(|&b| b == 0) {
        None
    } else {
        Some(bs58::encode(&slice32[0..32]).into_string())
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn dummy_sol_contract() -> ScopedContract {
        ScopedContract {
            chain: Chain::Solana,
            address: "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD".to_string(),
            program_slug: "kamino".to_string(),
            project_name: "Kamino".to_string(),
            max_bounty_usd: 500_000,
            pay_to_submit: false,
            submission_fee_usd: 0,
            description: "Kamino Lending".to_string(),
            source_url: String::new(),
            proxy_impl: None,
            parent_factory: None,
        }
    }

    #[test]
    fn derives_deterministic_anchor_idl_pda_and_inflates_zlib_idl() {
        let pid = "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD";
        let idl_addr = derive_anchor_idl_address(pid).unwrap();
        assert!(idl_addr.len() >= 32 && idl_addr.len() <= 44);
        assert_eq!(idl_addr, derive_anchor_idl_address(pid).unwrap());

        let idl_json = json!({
            "version": "0.1.0",
            "name": "vuln_vault",
            "instructions": [
                {
                    "name": "setOracle",
                    "accounts": [
                        { "name": "config", "writable": true, "signer": false, "pda": { "seeds": [] } },
                        { "name": "newOracle", "writable": false, "signer": false }
                    ],
                    "args": []
                },
                {
                    "name": "borrow",
                    "accounts": [
                        { "name": "user", "writable": true, "signer": true },
                        { "name": "collateralMint", "writable": false, "signer": false },
                        { "name": "reserveVault", "writable": true, "signer": false },
                        { "name": "routerProgram", "writable": false, "signer": false }
                    ],
                    "args": []
                }
            ]
        });
        let raw_json = serde_json::to_vec(&idl_json).unwrap();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw_json).unwrap();
        let compressed = enc.finish().unwrap();

        let mut acct = vec![24, 70, 98, 191, 58, 144, 123, 158]; // 8B disc
        acct.extend_from_slice(&[5u8; 32]); // authority
        acct.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        acct.extend_from_slice(&compressed);

        let (auth, parsed) = parse_anchor_idl_account(&acct).unwrap();
        assert_eq!(auth, bs58::encode([5u8; 32]).into_string());

        let c = dummy_sol_contract();
        let findings = analyze_anchor_idl(&c, pid, &idl_addr, &auth, &parsed);
        let codes: Vec<&str> = findings.iter().map(|f| f.check_code.as_str()).collect();
        assert!(codes.contains(&"SOL-004"), "missing SOL-004 in {:?}", codes);
        assert!(codes.contains(&"SOL-006"), "missing SOL-006 in {:?}", codes);
        assert!(codes.contains(&"SOL-007"), "missing SOL-007 in {:?}", codes);
    }

    #[test]
    fn detects_token2022_permanent_delegate_and_transfer_hook_extensions() {
        let mut buf = vec![0u8; 166];
        buf[45] = 1; // is_initialized = true
        buf[165] = 1; // AccountType::Mint

        // Extension 12: PermanentDelegate (len 32)
        buf.extend_from_slice(&12u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&[0xAA; 32]);

        // Extension 14: TransferHook (len 64: auth 32B + program_id 32B)
        buf.extend_from_slice(&14u16.to_le_bytes());
        buf.extend_from_slice(&64u16.to_le_bytes());
        buf.extend_from_slice(&[0x11; 32]);
        buf.extend_from_slice(&[0xBB; 32]);

        let rep = parse_token2022_mint(&buf).unwrap();
        assert!(rep.permanent_delegate.is_some());
        assert!(rep.transfer_hook_program.is_some());

        let findings = evaluate_token2022_mint_findings(&dummy_sol_contract(), "Mint111111111111", &rep);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].check_code, "SOL-010");
        assert_eq!(findings[0].severity, FindingSeverity::Critical);
    }

    #[test]
    fn detects_spl_vault_lingering_delegate_and_alt_authority() {
        let mut vault = vec![0u8; 165];
        vault[0..32].copy_from_slice(&[1u8; 32]); // mint
        vault[32..64].copy_from_slice(&[2u8; 32]); // owner PDA
        vault[64..72].copy_from_slice(&1_000_000_000u64.to_le_bytes()); // amount
        vault[72..76].copy_from_slice(&1u32.to_le_bytes()); // delegate = Some
        vault[76..108].copy_from_slice(&[9u8; 32]); // external attacker delegate
        vault[108] = 1; // Initialized
        vault[121..129].copy_from_slice(&500_000_000u64.to_le_bytes()); // delegated_amount

        let rep = parse_spl_token_account(false, &vault).unwrap();
        let findings = evaluate_spl_vault_findings(&dummy_sol_contract(), "Vault11111111111", &rep, Some(250));
        let codes: Vec<&str> = findings.iter().map(|f| f.check_code.as_str()).collect();
        assert!(codes.contains(&"SOL-011"));
        assert!(codes.contains(&"SOL-012"));

        // Address Lookup Table (56B header + 2 * 32B entries)
        let mut alt = vec![0u8; 120];
        alt[0..4].copy_from_slice(&1u32.to_le_bytes());
        alt[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
        alt[21] = 1; // Some(authority)
        alt[22..54].copy_from_slice(&[7u8; 32]);
        let alt_rep = parse_address_lookup_table(&alt).unwrap();
        assert_eq!(alt_rep.deactivation_slot, u64::MAX);
        assert!(alt_rep.authority.is_some());
        assert_eq!(alt_rep.entry_count, 2);
    }

    #[test]
    fn ignores_one_shot_initialize_without_signer() {
        let idl = json!({
            "instructions": [{
                "name": "initialize",
                "accounts": [
                    { "name": "state", "isMut": true, "isSigner": false },
                    { "name": "systemProgram", "isMut": false, "isSigner": false }
                ],
                "args": []
            }]
        });
        let c = dummy_sol_contract();
        let out = analyze_anchor_idl(&c, "Prog1111", "Idl1111", "Auth1111", &idl);
        assert!(out.iter().all(|f| f.check_code != "SOL-004"));
    }

    #[test]
    fn separates_wallets_from_pdas_by_curve_membership() {
        let prog = bs58::decode("KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD")
            .into_vec()
            .unwrap();
        let mut prog_bytes = [0u8; 32];
        prog_bytes.copy_from_slice(&prog);
        let (pda, _) = find_program_address(&[b"vault"], &prog_bytes).unwrap();
        assert!(!is_on_curve(&bs58::encode(pda).into_string()));
        assert!(is_on_curve("5tzFkiKscXHK5ZXCGbXZxdw7gTjjD1mBwuoFbhUvuAi9"));
        assert!(!is_on_curve("not-a-key"));
    }

    #[test]
    fn detects_squads_v4_1_of_n_and_sbpf_elf_hazards() {
        let mut sq = vec![0u8; 104];
        sq[0..8].copy_from_slice(&SQUADS_V4_MULTISIG_DISC);
        sq[72..74].copy_from_slice(&1u16.to_le_bytes()); // 1-of-3!
        sq[74..78].copy_from_slice(&0u32.to_le_bytes()); // 0s timelock
        sq[94] = 0; // rent_collector = None
        sq[95] = 254; // bump
        sq[96..100].copy_from_slice(&3u32.to_le_bytes()); // 3 members
        let info = parse_squads_multisig(SQUADS_V4_PROGRAM, &sq).unwrap();
        assert_eq!(info.threshold, 1);
        assert_eq!(info.member_count, 3);
        let f = evaluate_squads_multisig_finding(&dummy_sol_contract(), "Prog1111", "Sqds1111", &info).unwrap();
        assert_eq!(f.check_code, "SOL-002");

        let mut elf = vec![0u8; 128];
        elf.extend_from_slice(b"\x00load_instruction_at\x00sol_create_program_address\x00ConstraintInitIfNeeded\x00Instruction: CloseVault\x00");
        let elf_findings = analyze_sbpf_elf_binary(&dummy_sol_contract(), "Prog1111", "PData1111", &elf);
        let codes: Vec<&str> = elf_findings.iter().map(|x| x.check_code.as_str()).collect();
        assert!(codes.contains(&"SOL-005"));
        assert!(codes.contains(&"SOL-013"));
        assert!(codes.contains(&"SOL-016"));
    }
}
