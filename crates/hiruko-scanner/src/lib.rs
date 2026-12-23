//! Phase 2: Live On-Chain State, Proxy, Vault, AMM, Oracle & Authority Invariant Scanner.

pub mod bytecode;
pub mod evm_checks;
pub mod evm_edge_checks;
pub mod oracle_vault_checks;
pub mod rpc;
pub mod solana_checks;
pub mod solana_edge_checks;

use anyhow::Result;
use evm_checks::scan_evm_contract;
use futures_util::stream::{self, StreamExt};
use hiruko_common::{Chain, FindingSeverity, InvariantFinding, RadarAlert, ScopedContract};
use hiruko_storage::Storage;
use reqwest::Client;
use solana_checks::scan_solana_contract;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::{info, warn};

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub chain_filter: Option<Chain>,
    pub project_filter: Option<String>,
    pub limit: Option<usize>,
    pub concurrency: usize,
    pub only_unscanned: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub contracts_scanned: usize,
    pub total_findings_observed: usize,
    pub new_or_escalated_alerts: Vec<RadarAlert>,
    pub by_severity: HashMap<FindingSeverity, usize>,
}

pub fn build_scanner_http() -> Result<Client> {
    Ok(Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) HirukoScanner/2.0")
        .timeout(Duration::from_secs(18))
        .pool_max_idle_per_host(16)
        .build()?)
}

/// Runs an ad-hoc single-address read-only audit across all 41 Hiruko detectors (EVM or Solana)
/// without requiring SQLite scope indexing.
pub async fn audit_single_address(
    http: &Client,
    chain: Chain,
    address: &str,
) -> Result<Vec<InvariantFinding>> {
    let norm_addr = if chain == Chain::Solana {
        address.trim().to_string()
    } else {
        address.trim().to_ascii_lowercase()
    };
    let adhoc = ScopedContract {
        chain,
        address: norm_addr,
        program_slug: "adhoc".to_string(),
        project_name: "Ad-Hoc Target".to_string(),
        max_bounty_usd: 250_000,
        pay_to_submit: false,
        submission_fee_usd: 0,
        description: "Ad-hoc CLI / Telegram Audit".to_string(),
        source_url: String::new(),
        proxy_impl: None,
        parent_factory: None,
    };
    match chain {
        Chain::Solana => Ok(scan_solana_contract(http, &adhoc).await?.findings),
        _ => scan_evm_contract(http, &adhoc).await,
    }
}

/// Converts Hiruko invariant findings into a standard SARIF v2.1.0 JSON document for GitHub Security / CI.
pub fn findings_to_sarif(findings: &[InvariantFinding]) -> serde_json::Value {
    let mut rule_ids = std::collections::BTreeSet::new();
    for f in findings {
        rule_ids.insert(f.check_code.clone());
    }
    let rules: Vec<serde_json::Value> = rule_ids
        .into_iter()
        .map(|id| {
            serde_json::json!({
                "id": id,
                "name": id,
                "shortDescription": { "text": format!("Hiruko read-only security detector {id}") }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                FindingSeverity::Critical | FindingSeverity::High => "error",
                FindingSeverity::Medium => "warning",
                FindingSeverity::Info => "note",
            };
            serde_json::json!({
                "ruleId": f.check_code,
                "level": level,
                "message": { "text": format!("{} - {}", f.title, f.summary) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": format!("{}:{}", f.chain.as_str(), f.target_address)
                        }
                    }
                }],
                "properties": {
                    "chain": f.chain.as_str(),
                    "severity": f.severity.as_str(),
                    "target": f.target_address,
                    "explorer": f.chain.explorer_address_url(&f.target_address),
                    "evidence": serde_json::from_str::<serde_json::Value>(&f.evidence_json)
                        .unwrap_or_else(|_| serde_json::Value::String(f.evidence_json.clone()))
                }
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Hiruko",
                    "version": "2.0.0",
                    "informationUri": "https://github.com/a37ra/hiruko-bot",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

/// Scans a single contract and persists any discovered findings into SQLite.
/// Returns alerts ONLY for newly discovered or severity-escalated findings.
pub async fn scan_and_persist_one(
    http: &Client,
    storage: &Storage,
    contract: &ScopedContract,
) -> Result<(Vec<InvariantFinding>, Vec<RadarAlert>)> {
    let discovered = match contract.chain {
        Chain::Solana => {
            let out = scan_solana_contract(http, contract).await?;
            if let Some(pd) = out.programdata_address {
                let _ = storage
                    .update_proxy_impl(Chain::Solana, &contract.address, &pd)
                    .await;
            }
            out.findings
        }
        _ => scan_evm_contract(http, contract).await?,
    };

    let mut alerts = Vec::new();
    for f in &discovered {
        if storage.upsert_finding(f).await.unwrap_or(false) {
            alerts.push(RadarAlert::InvariantTriggered(f.clone()));
        }
    }
    let _ = storage
        .mark_contract_scanned(contract.chain, &contract.address)
        .await;
    Ok((discovered, alerts))
}

/// Runs a parallel rate-controlled invariant scan across the indexed Immunefi scope.
pub async fn run_scope_invariant_scan(
    storage: &Storage,
    opts: &ScanOptions,
) -> Result<ScanSummary> {
    let http = build_scanner_http()?;
    let mut contracts = if opts.only_unscanned {
        storage.load_unscanned_contracts().await?
    } else {
        storage.load_scoped_contracts().await?
    };

    if let Some(ch) = opts.chain_filter {
        contracts.retain(|c| c.chain == ch);
    }
    if let Some(ref pf) = opts.project_filter {
        let q = pf.to_ascii_lowercase();
        contracts.retain(|c| {
            c.program_slug.to_ascii_lowercase().contains(&q)
                || c.project_name.to_ascii_lowercase().contains(&q)
        });
    }
    if let Some(lim) = opts.limit {
        contracts.truncate(lim);
    }

    let concurrency = opts.concurrency.clamp(1, 24);
    info!(
        targets = contracts.len(),
        concurrency,
        chain = ?opts.chain_filter,
        project = ?opts.project_filter,
        "Starting Phase 2 live invariant & bytecode scan"
    );

    // Per-chain semaphore prevents saturating any single public RPC endpoint
    let mut chain_sems: HashMap<Chain, Arc<Semaphore>> = HashMap::new();
    for ch in [
        Chain::Ethereum,
        Chain::Arbitrum,
        Chain::Base,
        Chain::Optimism,
        Chain::Solana,
    ] {
        let per_chain = if ch == Chain::Solana {
            3
        } else {
            (concurrency / 2).max(4)
        };
        chain_sems.insert(ch, Arc::new(Semaphore::new(per_chain)));
    }
    let chain_sems = Arc::new(chain_sems);

    let total_targets = contracts.len();
    let results: Vec<(Vec<InvariantFinding>, Vec<RadarAlert>)> = stream::iter(contracts.into_iter().enumerate())
        .map(|(idx, contract)| {
            let http = http.clone();
            let storage = storage.clone();
            let sems = chain_sems.clone();
            async move {
                let sem = sems.get(&contract.chain).cloned().unwrap();
                let _permit = sem.acquire_owned().await.ok();
                if (idx + 1) % 100 == 0 || idx + 1 == total_targets {
                    info!(progress = idx + 1, total = total_targets, "Invariant scan progress");
                }
                match scan_and_persist_one(&http, &storage, &contract).await {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(
                            chain = %contract.chain,
                            address = %contract.address,
                            error = %e,
                            "Contract scan failed"
                        );
                        (vec![], vec![])
                    }
                }
            }
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    let mut summary = ScanSummary {
        contracts_scanned: total_targets,
        ..Default::default()
    };
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_alert_ids = std::collections::HashSet::new();

    for (found, alerts) in results {
        for f in found {
            if seen_ids.insert(f.id.clone()) {
                summary.total_findings_observed += 1;
                *summary.by_severity.entry(f.severity).or_insert(0) += 1;
            }
        }
        for a in alerts {
            if let RadarAlert::InvariantTriggered(ref f) = a {
                if seen_alert_ids.insert(f.id.clone()) {
                    summary.new_or_escalated_alerts.push(a);
                }
            }
        }
    }

    info!(
        scanned = summary.contracts_scanned,
        unique_findings = summary.total_findings_observed,
        new_alerts = summary.new_or_escalated_alerts.len(),
        "Phase 2 invariant scan finished"
    );
    Ok(summary)
}
