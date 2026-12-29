use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::RealmRuntime;
use super::punch_socket::AttemptGuard;
use super::sse::PunchEvent;
use crate::hysteria2::realm::punch;

pub(super) async fn handle_punch(
    runtime: &RealmRuntime,
    event: PunchEvent,
    stop: CancellationToken,
) {
    let discovered = tokio::select! {
        () = stop.cancelled() => return,
        res = runtime.discover_addresses(true) => res,
    };
    if let Ok(fresh) = discovered {
        let sid = runtime.session_tx.borrow().clone();
        if !sid.is_empty() && !fresh.is_empty() {
            tokio::select! {
                () = stop.cancelled() => return,
                _ = runtime.control.post_connects(&sid, &event.nonce_hex, &fresh) => {}
            }
        }
    }
    if stop.is_cancelled() {
        return;
    }
    let targets = punch::candidates(&event.addresses);
    if targets.is_empty() {
        return;
    }
    let Some((id, mut rx)) = runtime.shared.add_attempt(event.metadata) else {
        return;
    };
    let _guard = AttemptGuard {
        shared: &runtime.shared,
        id,
    };
    let deadline = tokio::time::Instant::now() + punch::TIMEOUT;
    let mut ticker = interval(punch::INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep_until(deadline) => return,
            _ = ticker.tick() => {
                for to in &targets {
                    let pkt = punch::encode(punch::Kind::Hello, &event.metadata);
                    let _ = runtime.shared.send_raw(*to, &pkt).await;
                }
            }
            got = rx.recv() => match got {
                Some((from, kind)) => {
                    if kind == punch::Kind::Hello {
                        let ack = punch::encode(punch::Kind::Ack, &event.metadata);
                        let _ = runtime.shared.send_raw(from, &ack).await;
                    }
                    debug!("hysteria2 realm punch succeeded with {from}");
                    return;
                }
                None => return,
            }
        }
    }
}
