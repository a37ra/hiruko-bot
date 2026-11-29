mod evm_watcher;
mod solana_watcher;
mod source_diff;

use anyhow::{anyhow, Result};
use evm_watcher::{spawn_evm_chain_watcher, ScopeMap};
use hiruko_common::{Chain, RadarAlert, ScopedContract};
use hiruko_scope::sync_immunefi_scope;
use hiruko_storage::Storage;
use hiruko_telegram::{format_alert, spawn_command_loop, TelegramClient};
use reqwest::Client;
use solana_watcher::spawn_solana_upgrade_watcher;
use source_diff::compute_evm_upgrade_diff;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};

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
        .unwrap_or(10_000);

    match cmd {
        "sync" => {
            let hydrate = !args.iter().any(|a| a == "--no-proxies");
            let storage = Storage::connect(&db_url).await?;
            let summary = sync_immunefi_scope(&storage, min_bounty, hydrate).await?;
            let st = storage.stats().await?;
            println!(
                "Sync complete: {} active programs, {} contracts indexed, {} new EIP-1967 proxies identified (total known proxies: {})",
                summary.programs_indexed,
                summary.contracts_indexed,
                summary.proxies_hydrated,
                st.known_proxies
            );
            for (ch, n) in &st.by_chain {
                println!("  - {:10}: {} contracts", ch, n);
            }
            println!("\nTop 8 watched programs by max bounty:");
            for (proj, slug, max_b, cnt) in storage.top_programs(8).await? {
                println!("  - {:24} (${:>9}) - {} contracts [{}]", proj, max_b, cnt, slug);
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
                .user_agent("Mozilla/5.0 HirukoRadar/0.1")
                .timeout(Duration::from_secs(20))
                .build()?;
            let rep = compute_evm_upgrade_diff(&http, chain, Some(&old_impl), &new_impl).await;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            Ok(())
        }
        "run" => run_daemon(db_url, min_bounty).await,
        _ => {
            println!("Hiruko - DeFi Bug-Bounty Radar\n\nCommands:\n  hiruko sync [--no-proxies]               Sync Immunefi catalog & EIP-1967 proxy slots\n  hiruko diff <chain> <old_impl> <new_impl> Compare source & bytecode selectors of two contracts\n  hiruko run                               Start real-time EVM + Solana upgrade watchers & Telegram bot");
            Ok(())
        }
    }
}

async fn run_daemon(db_url: String, min_bounty: i64) -> Result<()> {
    let storage = Storage::connect(&db_url).await?;
    let tg = TelegramClient::from_env();
    if tg.is_none() {
        warn!("TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set - alerts will log to stdout only");
    }

    let (alert_tx, mut alert_rx) = mpsc::channel::<RadarAlert>(128);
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

    // Initial Phase 0 sync on boot
    let summary = sync_immunefi_scope(&storage, min_bounty, true).await?;
    for a in summary.alerts {
        let _ = alert_tx.send(a).await;
    }

    let initial_map = build_scope_map(&storage).await?;
    info!(watched_contracts = initial_map.len(), "Loaded in-scope contracts into RAM");
    let scope: ScopeMap = Arc::new(RwLock::new(initial_map));

    // Periodic 6-hour Immunefi scope refresh
    {
        let storage_sync = storage.clone();
        let scope_sync = scope.clone();
        let tx_sync = alert_tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
            interval.tick().await; // skip immediate tick
            loop {
                interval.tick().await;
                match sync_immunefi_scope(&storage_sync, min_bounty, true).await {
                    Ok(sum) => {
                        if let Ok(fresh) = build_scope_map(&storage_sync).await {
                            *scope_sync.write().await = fresh;
                        }
                        for a in sum.alerts {
                            let _ = tx_sync.send(a).await;
                        }
                    }
                    Err(e) => warn!(error = %e, "Periodic Immunefi sync failed"),
                }
            }
        });
    }

    // Phase 1 real-time watchers: 4 EVM networks + Solana BPF Upgradeable Loader
    for &chain in Chain::evm_chains() {
        spawn_evm_chain_watcher(chain, scope.clone(), storage.clone(), alert_tx.clone());
    }
    spawn_solana_upgrade_watcher(scope.clone(), storage.clone(), alert_tx.clone());

    info!("Hiruko radar active (watching Ethereum, Arbitrum, Base, Optimism, Solana). Press Ctrl+C to stop.");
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
