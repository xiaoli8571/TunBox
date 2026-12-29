use std::net::SocketAddr;
use std::sync::Arc;

use http_body_util::BodyExt;
use hyper::body::Incoming;
use serde_json::Value;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use super::{
    CONTROL_TIMEOUT, MAX_PUNCH_ADDRESSES, MAX_SSE_BUFFER, RealmRuntime, SSE_BACKOFF_MAX,
    SSE_BACKOFF_MIN,
};
use crate::hysteria2::realm::control::decode_hex;
use crate::hysteria2::realm::punch;

pub(super) struct PunchEvent {
    pub(super) addresses: Vec<SocketAddr>,
    pub(super) metadata: punch::Metadata,
    pub(super) nonce_hex: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct SseOverflow;

#[derive(Default)]
pub(super) struct SseParser {
    buf: Vec<u8>,
    event_kind: String,
    data_buf: String,
}

impl SseParser {
    /// Feeds raw bytes from an SSE stream and returns any complete `punch` events.
    /// Enforces the 64 KiB cap per line and on the remaining unterminated half-line
    /// after splitting complete lines (matching Go's `bufio.Scanner` 64 KiB token limit).
    pub(super) fn push(&mut self, chunk: &[u8]) -> Result<Vec<PunchEvent>, SseOverflow> {
        let limit = MAX_SSE_BUFFER;
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            if pos > limit {
                return Err(SseOverflow);
            }
            let raw = self.buf.drain(..=pos).collect::<Vec<_>>();
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                if self.event_kind == "punch"
                    && !self.data_buf.is_empty()
                    && let Some(event) = parse_punch_event(&self.data_buf)
                {
                    events.push(event);
                }
                self.event_kind.clear();
                self.data_buf.clear();
            } else if let Some(kind) = line.strip_prefix("event:") {
                self.event_kind = kind.trim().to_owned();
            } else if let Some(data) = line.strip_prefix("data:") {
                if !self.data_buf.is_empty() {
                    self.data_buf.push('\n');
                }
                self.data_buf.push_str(data.trim());
                if self.data_buf.len() > limit {
                    return Err(SseOverflow);
                }
            }
        }
        if self.buf.len() > limit {
            return Err(SseOverflow);
        }
        Ok(events)
    }
}

pub(super) fn parse_punch_event(data: &str) -> Option<PunchEvent> {
    let val = serde_json::from_str::<Value>(data).ok()?;
    let addresses: Vec<SocketAddr> = val
        .get("addresses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str()?.parse().ok())
        .take(MAX_PUNCH_ADDRESSES)
        .collect();
    let nonce_hex = val.get("nonce").and_then(Value::as_str)?;
    let obfs_hex = val.get("obfs").and_then(Value::as_str)?;
    let nonce = decode_hex::<16>(nonce_hex, "nonce").ok()?;
    let key = decode_hex::<32>(obfs_hex, "obfs").ok()?;
    Some(PunchEvent {
        addresses,
        metadata: punch::Metadata { nonce, key },
        nonce_hex: nonce_hex.to_owned(),
    })
}

pub(super) async fn run_sse_loop(
    runtime: Arc<RealmRuntime>,
    mut session_rx: watch::Receiver<String>,
    stop: CancellationToken,
) {
    let mut backoff = SSE_BACKOFF_MIN;
    loop {
        let sid = session_rx.borrow_and_update().clone();
        if sid.is_empty() {
            tokio::select! {
                () = stop.cancelled() => return,
                res = session_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                    continue;
                }
            }
        }
        let opened = tokio::select! {
            () = stop.cancelled() => return,
            res = timeout(CONTROL_TIMEOUT, runtime.control.open_sse(&sid)) => res,
        };
        match opened {
            Ok(Ok(body)) => {
                backoff = SSE_BACKOFF_MIN;
                consume_sse(&runtime, body, &stop).await;
                if stop.is_cancelled() {
                    return;
                }
            }
            Ok(Err(err)) => debug!("hysteria2 realm SSE open failed: {err}"),
            Err(_) => debug!("hysteria2 realm SSE open timed out"),
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(backoff) => {
                backoff = (backoff * 2).min(SSE_BACKOFF_MAX);
            }
        }
    }
}

async fn consume_sse(runtime: &Arc<RealmRuntime>, mut body: Incoming, stop: &CancellationToken) {
    let mut parser = SseParser::default();
    loop {
        let next = tokio::select! {
            () = stop.cancelled() => return,
            frame = body.frame() => frame,
        };
        let Some(Ok(frame)) = next else {
            return;
        };
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        let Ok(events) = parser.push(&chunk) else {
            return;
        };
        for event in events {
            let rt = runtime.clone();
            let stop_child = stop.clone();
            runtime.cx.tasks.spawn(async move {
                super::punch::handle_punch(&rt, event, stop_child).await;
            });
        }
    }
}
