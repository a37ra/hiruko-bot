//! Phase 3: Exploit Anomaly Detector, Historical Hack Intelligence & Forensic Fund-Flow Tracer.

pub mod drain_watcher;
pub mod evm_tracer;
pub mod hacks_intel;
pub mod labels;
pub mod solana_tracer;

use anyhow::Result;
use hiruko_common::{Chain, ForensicTraceReport};
use reqwest::Client;
use std::time::Duration;

pub use drain_watcher::{spawn_evm_drain_watcher, SharedScopeMap};
pub use hacks_intel::{
    format_latest_hacks_report, format_project_hack_history, now_unix_secs, sync_defillama_hacks,
};
pub use solana_tracer::spawn_solana_drain_watcher;

pub fn build_tracer_http() -> Result<Client> {
    Ok(Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) HirukoTracer/2.0")
        .timeout(Duration::from_secs(14))
        .build()?)
}

pub async fn trace_address(
    http: &Client,
    chain: Chain,
    address: &str,
) -> Result<ForensicTraceReport> {
    match chain {
        Chain::Solana => solana_tracer::trace_solana_address(http, address).await,
        _ => evm_tracer::trace_evm_address(http, chain, address).await,
    }
}

/// Formats a concise forensic trace dossier suitable for CLI and Telegram.
pub fn format_trace_dossier(rep: &ForensicTraceReport) -> String {
    let ch_str = rep
        .primary_chain
        .map(|c| c.as_str())
        .unwrap_or("unknown");
    let mut out = format!(
        "Forensic Trace Dossier [{}]\nSubject: {}{}\nType: {}\n",
        ch_str,
        rep.subject_address,
        rep.subject_label
            .as_ref()
            .map(|l| format!(" ({l})"))
            .or_else(|| rep.ens_name.as_ref().map(|e| format!(" ({e})")))
            .unwrap_or_default(),
        if rep.is_contract { "Contract" } else { "EOA / Wallet" }
    );

    if let Some(ref dep) = rep.contract_deployer {
        out.push_str(&format!("Deployer EOA: {}\n", dep));
    }
    if let Some(ref gf) = rep.origin_gas_funder {
        out.push_str(&format!(
            "Origin Gas Funder: {}{}\n",
            gf,
            rep.origin_entity_label
                .as_ref()
                .map(|l| format!(" [{}]", l))
                .unwrap_or_default()
        ));
    }
    if let Some(ref tz) = rep.estimated_operator_tz {
        out.push_str(&format!("Operator Timezone Est.: {}\n", tz));
    }
    if let Some(spark) = hacks_intel::render_utc_sparkline(&rep.utc_hour_histogram) {
        out.push_str(&format!("24h UTC Activity (00..23): [{}]\n", spark));
    }

    if !rep.opsec_leaks.is_empty() {
        out.push_str("\nOpSec Mistakes / Identity Leaks:\n");
        for leak in &rep.opsec_leaks {
            out.push_str(&format!("  ! {}\n", leak));
        }
    }

    if !rep.detected_patterns.is_empty() {
        out.push_str("\nDetected TTP / Attribution Signals:\n");
        for p in &rep.detected_patterns {
            out.push_str(&format!("  * {}\n", p));
        }
    }

    if !rep.backward_hops.is_empty() {
        out.push_str("\nBackward Pre-Hack Funding Trail:\n");
        for e in &rep.backward_hops {
            let f_tag = e
                .from_label
                .as_ref()
                .map(|l| format!(" [{}]", l))
                .unwrap_or_default();
            out.push_str(&format!(
                "  [Hop {}] {}{} -> {} ({} - {})\n",
                e.hop,
                short_id(&e.from),
                f_tag,
                short_id(&e.to),
                e.amount_display,
                e.note
            ));
        }
    }

    if !rep.sibling_wallets.is_empty() {
        out.push_str("\nSibling Cluster (co-funded by same dispatcher EOA):\n");
        for s in &rep.sibling_wallets {
            out.push_str(&format!("  - {}\n", s));
        }
    }

    if !rep.forward_hops.is_empty() {
        out.push_str("\nForward Outflows / Peel-Chain / Exits:\n");
        for e in rep.forward_hops.iter().take(10) {
            let t_tag = e
                .to_label
                .as_ref()
                .map(|l| format!(" [{}]", l))
                .unwrap_or_default();
            out.push_str(&format!(
                "  [Hop {}] {} -> {}{} ({})\n",
                e.hop,
                short_id(&e.from),
                short_id(&e.to),
                t_tag,
                e.amount_display
            ));
        }
    }

    let active_fp: Vec<&hiruko_common::CrossChainFootprint> = rep
        .cross_chain_presence
        .iter()
        .filter(|f| f.tx_count > 0 || !f.native_balance.starts_with("0.0000") || f.is_contract)
        .collect();
    if !active_fp.is_empty() {
        out.push_str("\nCross-Chain Footprint:\n");
        for f in active_fp {
            out.push_str(&format!(
                "  - {:9}: bal={}, txs={}, contract={}\n",
                f.chain.as_str(),
                f.native_balance,
                f.tx_count,
                f.is_contract
            ));
        }
    }

    out
}

fn short_id(s: &str) -> String {
    if s.len() > 14 {
        format!("{}..{}", &s[..6], &s[s.len() - 4..])
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiruko_common::EntityCategory;

    #[test]
    fn attributes_known_mixers_instant_swaps_and_bridges() {
        let ff = labels::lookup_entity("0x4E5B2E1DC63F6B91CB6CD759936495434C7E972F").unwrap();
        assert_eq!(ff.label, "FixedFloat");
        assert_eq!(ff.category, EntityCategory::InstantSwap);
        assert!(labels::is_terminal_attribution(ff.category));

        let exch = labels::lookup_entity("0x2f79d7b818a74667f7c9f239d12c71f95f97d0b2").unwrap();
        assert_eq!(exch.label, "eXch Instant Swap");

        let tornado = labels::lookup_entity("0xd90e2f925da726b50c4ed8d0fb90ad053324f31b").unwrap();
        assert_eq!(tornado.category, EntityCategory::MixerPrivacy);

        let uni = labels::lookup_entity("0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad").unwrap();
        assert_eq!(uni.category, EntityCategory::DefiRouter);
        assert!(!labels::is_terminal_attribution(uni.category));
    }
}
