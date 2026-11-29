//! Resilient WebSocket session loop ported from Tachyon.
//! Handles normal public-RPC session rotations with sub-second jittered reconnects
//! and exponential backoff when rate-limited.

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use std::future::Future;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_tungstenite::tungstenite::protocol::Message;
use tracing::{info, warn};

pub fn jitter_ms(max: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0)
        % max.max(1)
}

/// Connects to `ws_url`, sends `subscribe_payloads`, and feeds incoming text frames to `on_message`.
/// Automatically reconnects forever with jittered backoff.
pub async fn run_resilient_ws_loop<F, Fut>(
    label: String,
    ws_url: String,
    subscribe_payloads: Vec<String>,
    mut on_message: F,
) where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = ()>,
{
    let mut fails = 0u32;
    loop {
        let started = Instant::now();
        let res = run_single_ws_session(&label, &ws_url, &subscribe_payloads, &mut on_message).await;
        if let Err(e) = res {
            if started.elapsed() >= Duration::from_secs(12) {
                fails = 0;
                info!(stream = %label, error = %e, "WS session rotated, reconnecting");
                tokio::time::sleep(Duration::from_millis(350 + jitter_ms(650))).await;
            } else {
                fails = fails.saturating_add(1);
                let base = (2u64 << fails.min(3)).min(15);
                warn!(stream = %label, attempt = fails, backoff_s = base, error = %e, "WS connect/session failed");
                tokio::time::sleep(Duration::from_millis(base * 1000 + jitter_ms(1200))).await;
            }
        }
    }
}

async fn run_single_ws_session<F, Fut>(
    label: &str,
    ws_url: &str,
    subscribe_payloads: &[String],
    on_message: &mut F,
) -> Result<()>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = ()>,
{
    let (ws, _) = tokio_tungstenite::connect_async(ws_url).await?;
    let (mut write, mut read) = ws.split();

    for payload in subscribe_payloads {
        write.send(Message::Text(payload.clone())).await?;
    }
    info!(stream = %label, url = %ws_url, subs = subscribe_payloads.len(), "WS subscribed");

    let mut last_msg = Instant::now();
    let mut ping = tokio::time::interval(Duration::from_secs(25));

    loop {
        tokio::select! {
            _ = ping.tick() => {
                if last_msg.elapsed() > Duration::from_secs(120) {
                    anyhow::bail!("WS silent for >120s");
                }
                write.send(Message::Ping(vec![])).await?;
            }
            msg = read.next() => {
                last_msg = Instant::now();
                match msg {
                    Some(Ok(Message::Text(txt))) => on_message(txt).await,
                    Some(Ok(Message::Ping(p))) => {
                        let _ = write.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        anyhow::bail!("WS closed by peer");
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.into()),
                }
            }
        }
    }
}
