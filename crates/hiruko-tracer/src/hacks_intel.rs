//! Historical & live DeFi hack intelligence (`DefiLlama Hacks API` -> SQLite `protocol_hacks`),
//! exact last-hack date tracking, and operator timezone + OpSec leak fingerprinting.

use crate::labels::lookup_entity;
use anyhow::Result;
use chrono::{DateTime, Timelike, Utc};
use hiruko_common::{EntityCategory, ForensicTraceReport, ProtocolHack};
use hiruko_storage::Storage;
use reqwest::Client;
use serde_json::Value;

const DEFILLAMA_HACKS_URL: &str = "https://api.llama.fi/hacks";
const DEFIHACKLABS_README_URL: &str =
    "https://raw.githubusercontent.com/SunWeb3Sec/DeFiHackLabs/main/README.md";
const DEFIHACKLABS_RAW_BASE: &str =
    "https://raw.githubusercontent.com/SunWeb3Sec/DeFiHackLabs/main/";

/// Downloads and normalizes all verified DeFi & bridge hacks from DefiLlama into SQLite `protocol_hacks`,
/// then enriches recent incidents with verified attacker/victim addresses and tx hashes from DeFiHackLabs.
/// Returns the total number of indexed hack records.
pub async fn sync_defillama_hacks(http: &Client, storage: &Storage) -> Result<usize> {
    let resp = http
        .get(DEFILLAMA_HACKS_URL)
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("DefiLlama hacks endpoint returned HTTP {}", resp.status());
    }
    let raw: Value = resp.json().await?;
    let mut hacks = parse_defillama_hacks_payload(&raw);

    // Enrich recent hacks with verified Attacker / Vulnerable Contract / Tx addresses from DeFiHackLabs
    if let Ok(dhl_entries) = fetch_recent_defihacklabs_entries(http, 20).await {
        merge_defihacklabs_entries(&mut hacks, dhl_entries);
    }

    if !hacks.is_empty() {
        storage.upsert_protocol_hacks(&hacks).await?;
    }
    Ok(hacks.len())
}

#[derive(Debug, Clone)]
struct DhlEntry {
    date_iso: String,
    hack_date_utc: i64,
    project_name: String,
    canonical_key: String,
    poc_path: String,
    attacker_address: String,
    victim_address: String,
    attack_tx: String,
    chain: String,
}

async fn fetch_recent_defihacklabs_entries(http: &Client, limit: usize) -> Result<Vec<DhlEntry>> {
    let readme = http
        .get(DEFIHACKLABS_README_URL)
        .timeout(std::time::Duration::from_secs(12))
        .send()
        .await?
        .text()
        .await?;

    let mut candidates: Vec<(String, i64, String, String)> = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();
    let lines: Vec<&str> = readme.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let Some(rest) = line.strip_prefix("### ") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(date_raw) = parts.next() else { continue };
        let Some(proj_raw) = parts.next() else { continue };
        if date_raw.len() != 8 || !date_raw.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let date_iso = format!("{}-{}-{}", &date_raw[0..4], &date_raw[4..6], &date_raw[6..8]);
        let ts = chrono::NaiveDate::parse_from_str(&date_iso, "%Y-%m-%d")
            .ok()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| dt.and_utc().timestamp())
            .unwrap_or(0);
        if ts <= 0 {
            continue;
        }
        // Look ahead up to 12 lines for `src/test/...sol`
        let mut poc_path = None;
        for ahead in lines.iter().skip(idx + 1).take(12) {
            if let Some(pos) = ahead.find("src/test/") {
                let tail = &ahead[pos..];
                if let Some(end) = tail.find(".sol") {
                    poc_path = Some(tail[..end + 4].to_string());
                    break;
                }
            }
        }
        if let Some(path) = poc_path {
            if seen_paths.insert(path.clone()) {
                candidates.push((date_iso, ts, proj_raw.trim_matches(|c| c == '-' || c == ',').to_string(), path));
                if candidates.len() >= limit {
                    break;
                }
            }
        }
    }

    let mut out = Vec::new();
    for (date_iso, ts, project_name, poc_path) in candidates {
        let url = format!("{DEFIHACKLABS_RAW_BASE}{poc_path}");
        let Ok(resp) = http
            .get(&url)
            .timeout(std::time::Duration::from_secs(6))
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(body) = resp.text().await else { continue };
        let (attacker, victim, tx_hash, chain) = parse_defihacklabs_poc_header(&body);
        if attacker.is_empty() && victim.is_empty() {
            continue;
        }
        out.push(DhlEntry {
            date_iso,
            hack_date_utc: ts,
            canonical_key: canonicalize_hack_project(&project_name),
            project_name,
            poc_path,
            attacker_address: attacker,
            victim_address: victim,
            attack_tx: tx_hash,
            chain,
        });
    }
    Ok(out)
}

pub fn parse_defihacklabs_poc_header(source: &str) -> (String, String, String, String) {
    let mut attacker = String::new();
    let mut victim = String::new();
    let mut tx_hash = String::new();
    let mut chain = String::new();

    for line in source.lines().take(40) {
        let lc = line.to_ascii_lowercase();
        if attacker.is_empty() && (lc.contains("attacker eoa") || lc.contains("attacker :") || lc.contains("attacker:")) {
            if let Some(addr) = extract_first_evm_addr(line) {
                attacker = addr;
            }
        } else if victim.is_empty()
            && (lc.contains("vulnerable") || lc.contains("victim") || lc.contains("target contract"))
        {
            if let Some(addr) = extract_first_evm_addr(line) {
                victim = addr;
            }
        } else if tx_hash.is_empty() && (lc.contains("attack tx") || lc.contains("first attack tx")) {
            if let Some(tx) = extract_first_tx_hash(line) {
                tx_hash = tx;
            }
        } else if chain.is_empty() && lc.contains("// chain") {
            if let Some((_, rhs)) = line.split_once(':') {
                let first = rhs.split(',').next().unwrap_or("").trim();
                if !first.is_empty() && first.len() <= 32 {
                    chain = first.to_string();
                }
            }
        }
    }
    (attacker, victim, tx_hash, chain)
}

fn merge_defihacklabs_entries(hacks: &mut Vec<ProtocolHack>, dhl_entries: Vec<DhlEntry>) {
    for dhl in dhl_entries {
        if let Some(existing) = hacks.iter_mut().find(|h| {
            h.canonical_key == dhl.canonical_key
                && (h.hack_date_utc - dhl.hack_date_utc).abs() <= 5 * 86_400
        }) {
            if existing.attacker_address.is_empty() {
                existing.attacker_address = dhl.attacker_address;
            }
            if existing.victim_address.is_empty() {
                existing.victim_address = dhl.victim_address;
            }
            if existing.attack_tx.is_empty() {
                existing.attack_tx = dhl.attack_tx;
            }
            if existing.source_url.is_empty() {
                existing.source_url = format!(
                    "https://github.com/SunWeb3Sec/DeFiHackLabs/blob/main/{}",
                    dhl.poc_path
                );
            }
        } else {
            hacks.push(ProtocolHack {
                id: format!("dhl:{}:{}", dhl.canonical_key, dhl.date_iso),
                project_name: dhl.project_name,
                canonical_key: dhl.canonical_key,
                hack_date_utc: dhl.hack_date_utc,
                date_iso: dhl.date_iso,
                amount_usd: 0,
                chains: dhl.chain,
                classification: "DeFiHackLabs PoC".to_string(),
                technique: String::new(),
                target_type: "DeFi Protocol".to_string(),
                bridge_hack: false,
                source_url: format!(
                    "https://github.com/SunWeb3Sec/DeFiHackLabs/blob/main/{}",
                    dhl.poc_path
                ),
                attacker_address: dhl.attacker_address,
                victim_address: dhl.victim_address,
                attack_tx: dhl.attack_tx,
            });
        }
    }
    hacks.sort_by(|a, b| {
        b.hack_date_utc
            .cmp(&a.hack_date_utc)
            .then_with(|| b.amount_usd.cmp(&a.amount_usd))
    });
}

fn extract_first_evm_addr(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 42 <= bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let cand = &text[i..i + 42];
            let next_is_hex = bytes
                .get(i + 42)
                .is_some_and(|b| b.is_ascii_hexdigit());
            if !next_is_hex && cand[2..].chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(cand.to_ascii_lowercase());
            }
        }
        i += 1;
    }
    None
}

fn extract_first_tx_hash(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 66 <= bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let cand = &text[i..i + 66];
            if cand[2..].chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(cand.to_ascii_lowercase());
            }
        }
        i += 1;
    }
    None
}

pub fn parse_defillama_hacks_payload(raw: &Value) -> Vec<ProtocolHack> {
    let Some(arr) = raw.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item["name"].as_str().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        let ts = item["date"]
            .as_i64()
            .or_else(|| item["date"].as_f64().map(|f| f as i64))
            .unwrap_or(0);
        if ts <= 0 {
            continue;
        }
        let date_iso = DateTime::from_timestamp(ts, 0)
            .map(|dt| dt.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "1970-01-01".to_string());

        let amount_usd = item["amount"]
            .as_f64()
            .map(|v| v.round() as i64)
            .or_else(|| item["amount"].as_i64())
            .unwrap_or(0)
            .max(0);

        let chains = if let Some(c_arr) = item["chain"].as_array() {
            c_arr
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            item["chain"].as_str().unwrap_or("").to_string()
        };

        let classification = item["classification"].as_str().unwrap_or("").trim().to_string();
        let technique = item["technique"].as_str().unwrap_or("").trim().to_string();
        let target_type = item["targetType"].as_str().unwrap_or("").trim().to_string();
        let bridge_hack = item["bridgeHack"].as_bool().unwrap_or(false);
        let source_url = item["source"]
            .as_str()
            .or_else(|| item["link"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let desc = item["description"].as_str().unwrap_or("");
        let attacker_address = extract_first_evm_addr(desc).unwrap_or_default();

        let canonical_key = canonicalize_hack_project(name);
        let id = format!("{}:{}:{}", canonical_key, date_iso, amount_usd);

        out.push(ProtocolHack {
            id,
            project_name: name.to_string(),
            canonical_key,
            hack_date_utc: ts,
            date_iso,
            amount_usd,
            chains,
            classification,
            technique,
            target_type,
            bridge_hack,
            source_url,
            attacker_address,
            victim_address: String::new(),
            attack_tx: String::new(),
        });
    }
    out.sort_by(|a, b| {
        b.hack_date_utc
            .cmp(&a.hack_date_utc)
            .then_with(|| b.amount_usd.cmp(&a.amount_usd))
    });
    out
}

pub fn canonicalize_hack_project(name: &str) -> String {
    let mut s = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch.to_ascii_lowercase());
        }
    }
    for suffix in ["finance", "protocol", "network", "exchange", "labs", "dao", "dex", "v2", "v3"] {
        if s.len() > suffix.len() + 2 && s.ends_with(suffix) {
            s.truncate(s.len() - suffix.len());
            break;
        }
    }
    s
}

/// Formats a report of the latest verified DeFi hacks with exact `YYYY-MM-DD` date and days-ago age.
pub fn format_latest_hacks_report(hacks: &[ProtocolHack], now_ts: i64) -> String {
    if hacks.is_empty() {
        return "No DeFi hacks indexed yet. Run `hiruko hacks --sync` first.".to_string();
    }
    let latest = &hacks[0];
    let days_since = ((now_ts.saturating_sub(latest.hack_date_utc)) / 86_400).max(0);
    let age_badge = if days_since == 0 {
        "today".to_string()
    } else if days_since == 1 {
        "1 day ago".to_string()
    } else {
        format!("{days_since} days ago")
    };

    let cutoff_30d = now_ts - 30 * 86_400;
    let (cnt_30d, usd_30d) = hacks
        .iter()
        .filter(|h| h.hack_date_utc >= cutoff_30d)
        .fold((0usize, 0i64), |(c, u), h| (c + 1, u.saturating_add(h.amount_usd)));

    let latest_loss = if latest.amount_usd > 0 {
        format!("${}", fmt_usd_commas(latest.amount_usd))
    } else {
        "Undisclosed".to_string()
    };

    let mut out = format!(
        "DeFi Hack Intelligence Feed\nLatest Verified Exploit: {} on {} ({}) - {}\nTrailing 30d Window (in sample): {} incident(s), ${} lost\n\nRecent Exploits:\n",
        latest.project_name,
        latest.date_iso,
        age_badge,
        latest_loss,
        cnt_30d,
        fmt_usd_commas(usd_30d)
    );

    for h in hacks {
        let d_ago = ((now_ts.saturating_sub(h.hack_date_utc)) / 86_400).max(0);
        let vec_str = match (h.classification.is_empty(), h.technique.is_empty()) {
            (false, false) => format!("{} / {}", h.classification, h.technique),
            (false, true) => h.classification.clone(),
            (true, false) => h.technique.clone(),
            (true, true) => "Unclassified".to_string(),
        };
        let ch_str = if h.chains.is_empty() {
            "Multi-Chain"
        } else {
            h.chains.as_str()
        };
        let br_tag = if h.bridge_hack { " [BRIDGE]" } else { "" };
        let loss_str = if h.amount_usd > 0 {
            format!("${}", fmt_usd_commas(h.amount_usd))
        } else {
            "Undisclosed".to_string()
        };
        out.push_str(&format!(
            "  - [{} | {:>3}d ago] {} ({}){}: {} | {}\n",
            h.date_iso,
            d_ago,
            h.project_name,
            ch_str,
            br_tag,
            loss_str,
            vec_str
        ));
        if !h.attacker_address.is_empty() || !h.victim_address.is_empty() {
            let atk = if h.attacker_address.is_empty() {
                "n/a"
            } else {
                h.attacker_address.as_str()
            };
            let vic = if h.victim_address.is_empty() {
                "n/a"
            } else {
                h.victim_address.as_str()
            };
            out.push_str(&format!("      Attacker: {} | Victim: {}\n", atk, vic));
        }
        if !h.attack_tx.is_empty() {
            out.push_str(&format!("      Tx: {}\n", h.attack_tx));
        }
        if !h.source_url.is_empty() {
            out.push_str(&format!("      Ref: {}\n", h.source_url));
        }
    }
    out
}

/// Formats historical exploit dossier for a specific protocol, highlighting the exact date of its last hack.
pub fn format_project_hack_history(query: &str, hacks: &[ProtocolHack], now_ts: i64) -> String {
    if hacks.is_empty() {
        return format!("No recorded historical exploits matched '{}'.", query);
    }
    let latest = &hacks[0];
    let days_ago = ((now_ts.saturating_sub(latest.hack_date_utc)) / 86_400).max(0);
    let total_lost: i64 = hacks.iter().map(|h| h.amount_usd).fold(0, i64::saturating_add);

    let mut out = format!(
        "Protocol Exploit History: '{}'\nIncidents Found: {} (cumulative loss: ${})\nLast Hack Date: {} ({} days ago) - {} (${})\n\nChronological Dossier:\n",
        query,
        hacks.len(),
        fmt_usd_commas(total_lost),
        latest.date_iso,
        days_ago,
        latest.project_name,
        fmt_usd_commas(latest.amount_usd)
    );
    for h in hacks {
        let vector = if !h.technique.is_empty() {
            &h.technique
        } else if !h.classification.is_empty() {
            &h.classification
        } else {
            "Unspecified vector"
        };
        let loss_str = if h.amount_usd > 0 {
            format!("${}", fmt_usd_commas(h.amount_usd))
        } else {
            "Undisclosed".to_string()
        };
        out.push_str(&format!(
            "  * {} | {} | {} | {} | {}\n",
            h.date_iso,
            h.project_name,
            loss_str,
            if h.chains.is_empty() { "Multi" } else { &h.chains },
            vector
        ));
        if !h.attacker_address.is_empty() || !h.victim_address.is_empty() {
            let atk = if h.attacker_address.is_empty() {
                "n/a"
            } else {
                h.attacker_address.as_str()
            };
            let vic = if h.victim_address.is_empty() {
                "n/a"
            } else {
                h.victim_address.as_str()
            };
            out.push_str(&format!("    Attacker: {} | Victim: {}\n", atk, vic));
        }
        if !h.attack_tx.is_empty() {
            out.push_str(&format!("    Tx: {}\n", h.attack_tx));
        }
        if !h.source_url.is_empty() {
            out.push_str(&format!("    Post-mortem: {}\n", h.source_url));
        }
    }
    out
}

/// Computes a 24-hour UTC activity histogram, estimates human operator timezone from the 7-hour sleep trough,
/// and surfaces concrete OpSec mistakes (`opsec_leaks`).
pub fn compute_timezone_and_opsec(rep: &mut ForensicTraceReport, extra_timestamps: &[u64]) {
    let mut bins = vec![0u32; 24];
    let mut total_samples = 0u32;

    let mut record_ts = |ts: u64| {
        if ts > 1_400_000_000 {
            if let Some(dt) = DateTime::from_timestamp(ts as i64, 0) {
                let h = dt.hour() as usize;
                if h < 24 {
                    bins[h] += 1;
                    total_samples += 1;
                }
            }
        }
    };

    // Count strictly outgoing operator timestamps (exclude incoming backward_hops spam!)
    let mut seen_ts = std::collections::HashSet::new();
    for &ts in extra_timestamps {
        if seen_ts.insert(ts) {
            record_ts(ts);
        }
    }
    let subj_lc = rep.subject_address.to_ascii_lowercase();
    for e in &rep.forward_hops {
        if e.from.to_ascii_lowercase() == subj_lc && seen_ts.insert(e.timestamp) {
            record_ts(e.timestamp);
        }
    }

    rep.utc_hour_histogram = bins.clone();

    // Estimate timezone only for EOAs (not smart contracts) when at least 6 outgoing timestamped txs exist
    if !rep.is_contract && total_samples >= 6 {
        let mut best_sleep_start = 0usize;
        let mut min_sleep_txs = u32::MAX;
        for start in 0..24usize {
            let window_sum: u32 = (0..7).map(|off| bins[(start + off) % 24]).sum();
            if window_sum < min_sleep_txs {
                min_sleep_txs = window_sum;
                best_sleep_start = start;
            }
        }
        // Only infer human sleep schedule if the 7h trough holds <= 12% of all txs
        if min_sleep_txs * 100 <= total_samples * 12 {
            // Assume sleep window starts around ~00:00-01:00 local time -> local_offset = (24 - best_sleep_start) or signed -11..+12
            let raw_offset = (24 + 1 - best_sleep_start as i32) % 24;
            let signed_offset = if raw_offset > 12 {
                raw_offset - 24
            } else {
                raw_offset
            };
            let region = match signed_offset {
                7..=10 => "East Asia / APAC",
                4..=6 => "Central / South Asia",
                1..=3 => "Europe / UTC+1..+3",
                -1..=0 => "UK / UTC",
                -6..=-3 => "Americas (ET/CT/BRT)",
                -9..=-7 => "Americas (PT/MT)",
                _ => "Pacific / Offset",
            };
            let sign = if signed_offset >= 0 { "+" } else { "" };
            let conf_tag = if total_samples < 15 {
                "low confidence, "
            } else {
                ""
            };
            rep.estimated_operator_tz = Some(format!(
                "UTC{}{} ({}) [{}7h quiet trough {:02}:00-{:02}:00 UTC, n={}]",
                sign,
                signed_offset,
                region,
                conf_tag,
                best_sleep_start,
                (best_sleep_start + 7) % 24,
                total_samples
            ));
        }
    }

    // Extract concrete OpSec leaks
    let mut leaks = Vec::new();
    if let Some(ref ens) = rep.ens_name {
        leaks.push(format!("ENS_NAME_ATTACHED: {}", ens));
    }
    for e in &rep.backward_hops {
        if let Some(tag) = lookup_entity(&e.from) {
            if tag.category == EntityCategory::Exchange {
                push_leak(
                    &mut leaks,
                    format!(
                        "KYC_CEX_PRE_HACK_GAS: {} funded {} at Hop {}",
                        tag.label,
                        short_addr(&e.to),
                        e.hop
                    ),
                );
            }
        }
        if let Some(ref lbl) = e.from_label {
            if lbl.starts_with("ENS:") {
                push_leak(
                    &mut leaks,
                    format!("FUNDER_ENS_EXPOSED: {} at Hop {}", lbl, e.hop),
                );
            }
        }
    }
    for e in &rep.forward_hops {
        if let Some(tag) = lookup_entity(&e.to) {
            if tag.category == EntityCategory::Exchange {
                push_leak(
                    &mut leaks,
                    format!(
                        "KYC_CEX_DIRECT_CASHOUT: {} received {} at Hop {}",
                        tag.label, e.amount_display, e.hop
                    ),
                );
            }
        }
    }
    if !rep.sibling_wallets.is_empty() {
        push_leak(
            &mut leaks,
            format!(
                "SHARED_FUNDER_CLUSTER: {} sibling EOA(s) funded by same personal dispatcher",
                rep.sibling_wallets.len()
            ),
        );
    }
    let is_any_contract = rep.is_contract
        || rep.cross_chain_presence.iter().any(|fp| fp.is_contract);
    let active_chains: Vec<&str> = rep
        .cross_chain_presence
        .iter()
        .filter(|fp| fp.tx_count > 0 || fp.is_contract)
        .map(|fp| fp.chain.short_label())
        .collect();
    if !is_any_contract && active_chains.len() >= 2 {
        push_leak(
            &mut leaks,
            format!(
                "CROSS_CHAIN_EOA_REUSE: operator reused address across {}",
                active_chains.join(", ")
            ),
        );
    }
    rep.opsec_leaks = leaks;
}

pub fn render_utc_sparkline(bins: &[u32]) -> Option<String> {
    if bins.len() != 24 {
        return None;
    }
    let max_v = *bins.iter().max()?;
    if max_v == 0 {
        return None;
    }
    const BARS: [char; 6] = ['.', '_', '▂', '▄', '▆', '█'];
    let mut s = String::with_capacity(32);
    for &v in bins {
        let idx = if v == 0 {
            0
        } else {
            (((v as usize) * 5) / (max_v as usize)).clamp(1, 5)
        };
        s.push(BARS[idx]);
    }
    Some(s)
}

fn push_leak(leaks: &mut Vec<String>, item: String) {
    if !leaks.contains(&item) {
        leaks.push(item);
    }
}

fn short_addr(s: &str) -> String {
    if s.len() > 12 {
        format!("{}..{}", &s[..6], &s[s.len() - 4..])
    } else {
        s.to_string()
    }
}

pub fn fmt_usd_commas(v: i64) -> String {
    let s = v.abs().to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    let formatted: String = out.chars().rev().collect();
    if v < 0 {
        format!("-{formatted}")
    } else {
        formatted
    }
}

/// Convenience helper returning current Unix timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiruko_common::{Chain, CrossChainFootprint, TraceEdge};
    use serde_json::json;

    #[test]
    fn parses_defillama_hacks_and_formats_exact_last_hack_dates() {
        let sample = json!([
            {
                "name": "Euler Finance",
                "date": 1678665600,
                "amount": 197000000.0,
                "chain": ["Ethereum"],
                "classification": "Protocol Logic",
                "technique": "DonateToReserves Flashloan",
                "targetType": "DeFi Protocol",
                "bridgeHack": false,
                "link": "https://rekt.news/euler-rekt/"
            },
            {
                "name": "Radiant Capital",
                "date": 1729036800,
                "amount": 53000000,
                "chain": ["Arbitrum", "BSC"],
                "classification": "Access Control",
                "technique": "Multisig Hardware Signing Compromise",
                "bridgeHack": false,
                "link": "https://rekt.news/radiant-capital-rekt2/"
            }
        ]);
        let parsed = parse_defillama_hacks_payload(&sample);
        assert_eq!(parsed.len(), 2);
        // Sorted newest first
        assert_eq!(parsed[0].project_name, "Radiant Capital");
        assert_eq!(parsed[0].date_iso, "2024-10-16");
        assert_eq!(parsed[0].amount_usd, 53_000_000);

        let report = format_latest_hacks_report(&parsed, 1729036800 + 3 * 86_400);
        assert!(report.contains("2024-10-16"));
        assert!(report.contains("3 days ago"));
        assert!(report.contains("53,000,000"));
    }

    #[test]
    fn infers_operator_timezone_and_opsec_leaks() {
        let mut rep = ForensicTraceReport {
            subject_address: "0xdead00000000000000000000000000000000beef".to_string(),
            primary_chain: Some(Chain::Ethereum),
            ens_name: Some("exploiter-dev.eth".to_string()),
            backward_hops: vec![TraceEdge {
                direction: "backward_funding".to_string(),
                hop: 1,
                chain: Chain::Ethereum,
                from: "0x28c6c06298d514db089934071355e5743bf21d60".to_string(), // Binance 14
                to: "0xdead00000000000000000000000000000000beef".to_string(),
                from_label: Some("Binance 14".to_string()),
                to_label: None,
                asset: "ETH".to_string(),
                amount_display: "0.2500 ETH".to_string(),
                tx_hash: "0x1".to_string(),
                timestamp: 1_700_012_400,
                note: String::new(),
            }],
            cross_chain_presence: vec![
                CrossChainFootprint {
                    chain: Chain::Ethereum,
                    native_balance: "1.0 ETH".to_string(),
                    tx_count: 14,
                    is_contract: false,
                },
                CrossChainFootprint {
                    chain: Chain::Arbitrum,
                    native_balance: "0.2 ETH".to_string(),
                    tx_count: 5,
                    is_contract: false,
                },
            ],
            ..Default::default()
        };

        // Activity clustered between 02:00 UTC and 14:00 UTC, zero txs 16:00-23:00 UTC (East Asia waking hours)
        let base_midnight_utc = 1_704_067_200u64; // 2024-01-01 00:00:00 UTC
        let samples = vec![
            base_midnight_utc + 2 * 3600,
            base_midnight_utc + 3 * 3600,
            base_midnight_utc + 5 * 3600,
            base_midnight_utc + 6 * 3600,
            base_midnight_utc + 8 * 3600,
            base_midnight_utc + 10 * 3600,
            base_midnight_utc + 12 * 3600,
            base_midnight_utc + 13 * 3600,
        ];
        compute_timezone_and_opsec(&mut rep, &samples);
        assert!(rep.estimated_operator_tz.is_some());
        assert!(rep.opsec_leaks.iter().any(|l| l.contains("ENS_NAME_ATTACHED")));
        assert!(rep.opsec_leaks.iter().any(|l| l.contains("KYC_CEX_PRE_HACK_GAS")));
        assert!(rep.opsec_leaks.iter().any(|l| l.contains("CROSS_CHAIN_EOA_REUSE")));
    }

    #[test]
    fn suppresses_eoa_reuse_and_timezone_for_create2_contracts() {
        let mut rep = ForensicTraceReport {
            subject_address: "0x0729e2a4716d9f7dd17858d5d504426d228697f7".to_string(),
            primary_chain: Some(Chain::Ethereum),
            is_contract: true,
            cross_chain_presence: vec![
                CrossChainFootprint {
                    chain: Chain::Ethereum,
                    native_balance: "0.0000 ETH".to_string(),
                    tx_count: 1,
                    is_contract: true,
                },
                CrossChainFootprint {
                    chain: Chain::Base,
                    native_balance: "0.0000 ETH".to_string(),
                    tx_count: 1,
                    is_contract: true,
                },
            ],
            ..Default::default()
        };
        let base_midnight_utc = 1_704_067_200u64;
        let samples: Vec<u64> = (0..10).map(|h| base_midnight_utc + h * 3600).collect();
        compute_timezone_and_opsec(&mut rep, &samples);
        assert!(rep.estimated_operator_tz.is_none());
        assert!(!rep.opsec_leaks.iter().any(|l| l.contains("CROSS_CHAIN_EOA_REUSE")));
    }
}
