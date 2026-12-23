mod custom_watchers;
mod evm_watcher;
mod robinhood_watcher;
mod solana_watcher;
mod source_diff;

use anyhow::{anyhow, Result};
use custom_watchers::{
    spawn_lending_radar_watcher, spawn_pump_docs_watcher, spawn_rysk_whitelist_watcher,
    spawn_spark_rewards_watcher,
};
use evm_watcher::{spawn_evm_chain_watcher, ScopeMap};
use hiruko_common::{
    format_fee_badge, private_watchers_enabled, Chain, FindingSeverity, RadarAlert, ScopedContract,
};
use hiruko_scanner::{
    audit_single_address, build_scanner_http, findings_to_sarif, run_scope_invariant_scan,
    ScanOptions,
};
use hiruko_scope::{sync_universal_scope, ScopeSyncOptions};
use hiruko_storage::Storage;
use hiruko_telegram::{format_alert, spawn_command_loop, TelegramClient};
use hiruko_tracer::{
    build_tracer_http, format_latest_hacks_report, format_project_hack_history,
    format_trace_dossier, now_unix_secs, spawn_evm_drain_watcher, spawn_solana_drain_watcher,
    sync_defillama_hacks, trace_address,
};
use reqwest::Client;
use robinhood_watcher::spawn_robinhood_bounty_watcher;
use solana_watcher::spawn_solana_upgrade_watcher;
use source_diff::compute_evm_upgrade_diff;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};

const DEFAULT_JOURNAL_FILE: &str = "FINDINGS_JOURNAL.md";

#[tokio::main]
async fn main() -> Result<()> {
    dotenvy::dotenv().ok();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,sqlx=warn")),
        )
        .with_target(false)
        .try_init();

    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("run");

    let db_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "sqlite:hiruko.db?mode=rwc".to_string());
    let min_bounty: i64 = std::env::var("HIRUKO_MIN_BOUNTY_USD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000);

    match cmd {
        "sync" => {
            let hydrate = !args.iter().any(|a| a == "--no-proxies");
            let rehydrate = args.iter().any(|a| a == "--rehydrate");
            let deep_github = args.iter().any(|a| a == "--deep-github");
            let expand_factories = args.iter().any(|a| a == "--expand-factories");
            let crawl_self_hosted = !args.iter().any(|a| a == "--no-self-hosted");
            let storage = Storage::connect(&db_url).await?;
            if rehydrate {
                storage.reset_unchecked_proxies().await?;
            }
            let opts = ScopeSyncOptions {
                min_bounty_usd: min_bounty,
                hydrate_proxies: hydrate,
                deep_github,
                expand_factories,
                crawl_self_hosted,
            };
            let summary = sync_universal_scope(&storage, &opts).await?;
            let st = storage.stats().await?;
            println!(
                "Universal 9-Source Sync Complete (Immunefi + Cantina + Spearbit + Sherlock + C4 + HackenProof + CodeHawks + Self-Hosted):\n  - Active programs   : {} ({} direct self-hosted)\n  - Unique contracts  : {} (GitHub hydrated: +{}, Factory top-TVL: +{})\n  - New proxies       : {} (total known proxies: {})",
                summary.programs_indexed,
                summary.self_hosted_programs,
                summary.contracts_indexed,
                summary.github_hydrated_contracts,
                summary.factory_expanded_contracts,
                summary.proxies_hydrated,
                st.known_proxies
            );
            for (ch, n) in &st.by_chain {
                println!("  - {:10}: {} contracts", ch, n);
            }
            println!("\nTop 10 watched programs by max bounty:");
            for (proj, slug, max_b, cnt) in storage.top_programs(10).await? {
                println!("  - {:26} (${:>10}) - {} contracts [{}]", proj, max_b, cnt, slug);
            }
            Ok(())
        }
        "bounties" => {
            let storage = Storage::connect(&db_url).await?;
            let mut source_f: Option<String> = None;
            let mut chain_f: Option<Chain> = None;
            let mut free_only = false;
            let mut search_q: Option<String> = None;
            let mut limit: i64 = 25;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--source" => {
                        source_f = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--chain" => {
                        if let Some(v) = args.get(i + 1) {
                            chain_f = Chain::from_slug(v);
                        }
                        i += 2;
                    }
                    "--free-only" | "--free" => {
                        free_only = true;
                        i += 1;
                    }
                    "--search" | "-q" => {
                        search_q = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--limit" => {
                        if let Some(v) = args.get(i + 1) {
                            limit = v.parse().unwrap_or(25);
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let rows = storage
                .search_bounty_programs(
                    source_f.as_deref(),
                    chain_f,
                    free_only,
                    search_q.as_deref(),
                    limit,
                )
                .await?;
            println!("Matched Bug Bounty Programs ({}):", rows.len());
            for (p, cnt) in rows {
                println!(
                    "  - {:24} | ${:>10} | {:10} | {:18} | {:3} contracts | {}",
                    truncate_str(&p.project, 24),
                    p.max_bounty_usd,
                    format_fee_badge(p.pay_to_submit, p.submission_fee_usd),
                    truncate_str(&p.sources, 18),
                    cnt,
                    p.effective_url()
                );
            }
            Ok(())
        }
        "scan" => {
            let opts = parse_scan_args(&args[2..])?;
            let storage = Storage::connect(&db_url).await?;
            let summary = run_scope_invariant_scan(&storage, &opts).await?;
            let journal_cnt = storage
                .export_markdown_journal(Path::new(DEFAULT_JOURNAL_FILE))
                .await
                .unwrap_or(0);
            println!(
                "\nPhase 2 Invariant Scan Complete:\n  - Scanned contracts : {}\n  - Unique findings   : {} (CRITICAL={}, HIGH={}, MEDIUM={}, INFO={})\n  - New/escalated     : {}\n  - Journal updated   : {} ({} entries, gitignored)",
                summary.contracts_scanned,
                summary.total_findings_observed,
                summary.by_severity.get(&FindingSeverity::Critical).copied().unwrap_or(0),
                summary.by_severity.get(&FindingSeverity::High).copied().unwrap_or(0),
                summary.by_severity.get(&FindingSeverity::Medium).copied().unwrap_or(0),
                summary.by_severity.get(&FindingSeverity::Info).copied().unwrap_or(0),
                summary.new_or_escalated_alerts.len(),
                DEFAULT_JOURNAL_FILE,
                journal_cnt
            );
            print_findings_table(&storage, 2, 20).await?;
            Ok(())
        }
        "findings" => {
            let show_all = args.iter().any(|a| a == "--all");
            let min_rank = if show_all { 1 } else { 2 };
            let storage = Storage::connect(&db_url).await?;
            print_findings_table(&storage, min_rank, 40).await?;
            Ok(())
        }
        "journal" => {
            let storage = Storage::connect(&db_url).await?;
            let n = storage
                .export_markdown_journal(Path::new(DEFAULT_JOURNAL_FILE))
                .await?;
            println!("Exported {} findings to {} (gitignored).", n, DEFAULT_JOURNAL_FILE);
            Ok(())
        }
        "audit" => {
            if args.len() < 4 {
                return Err(anyhow!(
                    "Usage: hiruko audit <ethereum|arbitrum|base|optimism|solana> <address> [--json | --sarif]"
                ));
            }
            let chain = Chain::from_slug(&args[2])
                .ok_or_else(|| anyhow!("Unsupported chain: {}", args[2]))?;
            let target_addr = &args[3];
            let as_sarif = args.iter().any(|a| a == "--sarif");
            let as_json = args.iter().any(|a| a == "--json");
            let http = build_scanner_http()?;
            let findings = audit_single_address(&http, chain, target_addr).await?;
            if as_sarif {
                println!("{}", serde_json::to_string_pretty(&findings_to_sarif(&findings))?);
            } else if as_json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
            } else {
                println!(
                    "Hiruko v2.0 Live Audit [{}] {} -> {} finding(s):",
                    chain.short_label(),
                    target_addr,
                    findings.len()
                );
                for f in &findings {
                    println!(
                        "  [{:8} | {:7}] {}\n    -> {}\n    -> {}",
                        f.severity.as_str(),
                        f.check_code,
                        f.title,
                        f.summary,
                        f.chain.explorer_address_url(&f.target_address)
                    );
                }
            }
            Ok(())
        }
        "hacks" => {
            let storage = Storage::connect(&db_url).await?;
            let force_sync = args.iter().any(|a| a == "--sync");
            let mut project_q: Option<String> = None;
            let mut limit: i64 = 15;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--project" | "-p" => {
                        project_q = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--limit" => {
                        if let Some(v) = args.get(i + 1) {
                            limit = v.parse().unwrap_or(15);
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let st = storage.stats().await?;
            if force_sync || st.indexed_hacks == 0 {
                let http = build_tracer_http()?;
                let n = sync_defillama_hacks(&http, &storage).await?;
                println!("Synced {} historical DeFi hack records from DefiLlama.\n", n);
            }
            let now = now_unix_secs();
            if let Some(ref q) = project_q {
                let rows = storage.hacks_for_project(q, limit).await?;
                println!("{}", format_project_hack_history(q, &rows, now));
            } else {
                let rows = storage.latest_hacks(limit).await?;
                println!("{}", format_latest_hacks_report(&rows, now));
            }
            Ok(())
        }
        "trace" => {
            if args.len() < 4 {
                return Err(anyhow!(
                    "Usage: hiruko trace <ethereum|arbitrum|base|optimism|solana> <address> [--json]"
                ));
            }
            let chain = Chain::from_slug(&args[2])
                .ok_or_else(|| anyhow!("Unsupported chain: {}", args[2]))?;
            let target_addr = &args[3];
            let as_json = args.iter().any(|a| a == "--json");
            let http = build_tracer_http()?;
            let rep = trace_address(&http, chain, target_addr).await?;
            let storage = Storage::connect(&db_url).await?;
            storage.save_trace_report(chain, &rep).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("{}", format_trace_dossier(&rep));
            }
            Ok(())
        }
        "diff" => {
            if args.len() < 5 {
                return Err(anyhow!(
                    "Usage: hiruko diff <ethereum|arbitrum|base|optimism> <old_impl> <new_impl>"
                ));
            }
            let chain = Chain::from_slug(&args[2])
                .ok_or_else(|| anyhow!("Unsupported EVM chain: {}", args[2]))?;
            let old_impl = args[3].to_ascii_lowercase();
            let new_impl = args[4].to_ascii_lowercase();
            let http = Client::builder()
                .user_agent("Mozilla/5.0 HirukoRadar/0.3")
                .timeout(Duration::from_secs(20))
                .build()?;
            let rep = compute_evm_upgrade_diff(&http, chain, Some(&old_impl), &new_impl).await;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            Ok(())
        }
        "run" => run_daemon(db_url, min_bounty).await,
        _ => {
            println!("Hiruko v2.0 - DeFi Bug-Bounty Radar, 41-Check Edge-Case Scanner & Fund-Flow Tracer\n\nCommands:\n  hiruko sync [--deep-github] [--expand-factories] [--no-proxies] [--rehydrate]\n                                            Sync 9 bug-bounty sources + GitHub/Factory mainnet hydration\n  hiruko bounties [--source <s>] [--chain <c>] [--free-only] [--search <q>]\n                                            Search & filter multi-platform + self-hosted bug bounties\n  hiruko audit <chain> <address> [--json|--sarif]\n                                            Run ad-hoc 41-check read-only security audit (CI/SARIF ready)\n  hiruko scan [--chain <c>] [--project <p>] [--limit <n>] [--concurrency <k>]\n                                            Run Phase 2 live invariant scanner & update FINDINGS_JOURNAL.md\n  hiruko findings [--all]                   Display top persisted invariant findings\n  hiruko journal                            Export findings & drain incidents to FINDINGS_JOURNAL.md\n  hiruko hacks [--sync] [--project <q>]     Show latest DeFi hacks with exact dates & protocol history\n  hiruko trace <chain> <address> [--json]   Run Phase 3 forensic gas-funder, OpSec & TZ trace\n  hiruko diff <chain> <old_impl> <new_impl> Compare source & bytecode selectors of two contracts\n  hiruko run                                Start all watchers (Upgrades + Drains + Scanner + Telegram)");
            Ok(())
        }
    }
}

fn parse_scan_args(args: &[String]) -> Result<ScanOptions> {
    let mut opts = ScanOptions {
        concurrency: 12,
        ..Default::default()
    };
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--chain" => {
                let val = args.get(i + 1).ok_or_else(|| anyhow!("--chain requires a value"))?;
                opts.chain_filter = Some(
                    Chain::from_slug(val).ok_or_else(|| anyhow!("Unknown chain: {val}"))?,
                );
                i += 2;
            }
            "--project" => {
                let val = args.get(i + 1).ok_or_else(|| anyhow!("--project requires a value"))?;
                opts.project_filter = Some(val.clone());
                i += 2;
            }
            "--limit" => {
                let val = args.get(i + 1).ok_or_else(|| anyhow!("--limit requires a number"))?;
                opts.limit = Some(val.parse()?);
                i += 2;
            }
            "--concurrency" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--concurrency requires a number"))?;
                opts.concurrency = val.parse()?;
                i += 2;
            }
            "--unscanned" => {
                opts.only_unscanned = true;
                i += 1;
            }
            other => return Err(anyhow!("Unknown scan flag: {other}")),
        }
    }
    Ok(opts)
}

async fn print_findings_table(storage: &Storage, min_rank: i64, limit: i64) -> Result<()> {
    let rows = storage.top_findings(min_rank, limit).await?;
    if rows.is_empty() {
        println!("\nNo findings at or above requested severity.");
        return Ok(());
    }
    println!("\nTop Persisted Invariant Findings (showing up to {}):", rows.len());
    for f in rows {
        println!(
            "  [{:8}] {:18} | {:8} | ${:>9} | {} | {}\n             -> {}",
            f.severity.as_str(),
            truncate_str(&f.project_name, 18),
            f.chain.as_str(),
            f.max_bounty_usd,
            f.check_code,
            f.target_address,
            f.title
        );
    }
    Ok(())
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let collected: Vec<char> = s.chars().collect();
    if collected.len() <= max_chars {
        s.to_string()
    } else {
        collected[..max_chars].iter().collect()
    }
}

async fn run_daemon(db_url: String, min_bounty: i64) -> Result<()> {
    let storage = Storage::connect(&db_url).await?;
    let tg = TelegramClient::from_env();
    if tg.is_none() {
        warn!("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set - alerts will log to stdout only");
    }

    let (alert_tx, mut alert_rx) = mpsc::channel::<RadarAlert>(256);
    let tg_alerts = tg.clone();
    tokio::spawn(async move {
        while let Some(alert) = alert_rx.recv().await {
            let msg = format_alert(&alert);
            info!("ALERT:\n{}", msg);
            if let Some(ref client) = tg_alerts {
                if let Err(e) = client.send_text(&msg).await {
                    warn!(error = %e, "Failed to send Telegram alert");
                }
            }
        }
    });

    if let Some(client_cmd) = tg {
        spawn_command_loop(client_cmd, storage.clone());
    }

    // Initial Phase 0 universal 9-source sync + DefiLlama hacks intelligence bootstrap
    let boot_opts = ScopeSyncOptions {
        min_bounty_usd: min_bounty,
        hydrate_proxies: true,
        deep_github: false,
        expand_factories: false,
        crawl_self_hosted: true,
    };
    let summary = sync_universal_scope(&storage, &boot_opts).await?;
    for a in summary.alerts {
        let _ = alert_tx.send(a).await;
    }
    if let Ok(http) = build_tracer_http() {
        let _ = sync_defillama_hacks(&http, &storage).await;
    }

    let initial_map = build_scope_map(&storage).await?;
    info!(watched_contracts = initial_map.len(), "Loaded multi-platform scoped contracts into RAM");
    let scope: ScopeMap = Arc::new(RwLock::new(initial_map));

    // Periodic 6-hour universal scope + hacks intelligence refresh
    {
        let storage_sync = storage.clone();
        let scope_sync = scope.clone();
        let tx_sync = alert_tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
            interval.tick().await;
            loop {
                interval.tick().await;
                let opts = ScopeSyncOptions {
                    min_bounty_usd: min_bounty,
                    hydrate_proxies: true,
                    deep_github: false,
                    expand_factories: false,
                    crawl_self_hosted: true,
                };
                match sync_universal_scope(&storage_sync, &opts).await {
                    Ok(sum) => {
                        if let Ok(fresh) = build_scope_map(&storage_sync).await {
                            *scope_sync.write().await = fresh;
                        }
                        for a in sum.alerts {
                            let _ = tx_sync.send(a).await;
                        }
                    }
                    Err(e) => warn!(error = %e, "Periodic universal scope sync failed"),
                }
                if let Ok(http) = build_tracer_http() {
                    let _ = sync_defillama_hacks(&http, &storage_sync).await;
                }
            }
        });
    }

    // Periodic 4-hour Phase 2 invariant sweep + automatic local journal update
    {
        let storage_scan = storage.clone();
        let tx_scan = alert_tx.clone();
        let scan_secs: u64 = std::env::var("HIRUKO_SCAN_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4 * 3600);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(scan_secs));
            // Skip immediate t=0 full rescan when DB already has a baseline
            interval.tick().await;
            loop {
                interval.tick().await;
                let opts = ScanOptions {
                    concurrency: 4,
                    ..Default::default()
                };
                match run_scope_invariant_scan(&storage_scan, &opts).await {
                    Ok(sum) => {
                        let _ = storage_scan
                            .export_markdown_journal(Path::new(DEFAULT_JOURNAL_FILE))
                            .await;
                        for a in sum.new_or_escalated_alerts {
                            let should_push = match &a {
                                RadarAlert::InvariantTriggered(f) => f.severity.rank() >= 3,
                                _ => true,
                            };
                            if should_push {
                                let _ = tx_scan.send(a).await;
                            }
                        }
                    }
                    Err(e) => warn!(error = %e, "Periodic invariant scan failed"),
                }
            }
        });
    }

    // Phase 1 real-time upgrade watchers + Phase 3 real-time anomalous outflow / drain watchers
    for &chain in Chain::evm_chains() {
        spawn_evm_chain_watcher(chain, scope.clone(), storage.clone(), alert_tx.clone());
        spawn_evm_drain_watcher(chain, scope.clone(), storage.clone(), alert_tx.clone());
    }
    spawn_solana_upgrade_watcher(scope.clone(), storage.clone(), alert_tx.clone());
    spawn_solana_drain_watcher(scope.clone(), storage.clone(), alert_tx.clone());

    if private_watchers_enabled() {
        spawn_robinhood_bounty_watcher(storage.clone(), alert_tx.clone());
        spawn_pump_docs_watcher(storage.clone(), alert_tx.clone());
        spawn_rysk_whitelist_watcher(storage.clone(), alert_tx.clone());
        spawn_spark_rewards_watcher(storage.clone(), alert_tx.clone());
        spawn_lending_radar_watcher(storage.clone(), alert_tx.clone());
        info!("Private custom watchers enabled via HIRUKO_ENABLE_PRIVATE_WATCHERS=true");
    }

    info!("Hiruko security radar active across Ethereum, Arbitrum, Base, Optimism, and Solana. Press Ctrl+C to stop.");
    tokio::signal::ctrl_c().await?;
    info!("Shutting down Hiruko");
    Ok(())
}

async fn build_scope_map(storage: &Storage) -> Result<HashMap<(Chain, String), ScopedContract>> {
    let list = storage.load_scoped_contracts().await?;
    let mut map = HashMap::with_capacity(list.len());
    for c in list {
        map.insert((c.chain, c.address.clone()), c);
    }
    Ok(map)
}
