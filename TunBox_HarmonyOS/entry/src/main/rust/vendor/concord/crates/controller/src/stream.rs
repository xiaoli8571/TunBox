//! The pushed routes: newline-separated JSON over a chunked response, or one JSON
//! text message per value over a WebSocket, as mihomo writes both.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use concord_api::{Control, ControlService, Delivery, EventStream};
use concord_common::{ConnRecord, Tasks};
use concord_proto::types::{
    CoreStatsParams, LogLevel, LogWatchParams, Traffic, TrafficWatchParams,
};
use futures_util::stream::{self, BoxStream};
use futures_util::{SinkExt, StreamExt};
use http::header::{self, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::json;
use tokio::time::{Instant, MissedTickBehavior, interval_at};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Message, Role, WebSocketConfig};

use crate::http::{Body, is_websocket};
use crate::shapes;

pub type Frames = BoxStream<'static, String>;

/// mihomo's tickers for `/traffic`, `/memory` and the default `/connections` interval.
const TICK: Duration = Duration::from_secs(1);

/// A shorter `/connections` interval is raised to this; each frame is the whole table.
const MIN_CONNECTIONS_INTERVAL: Duration = Duration::from_millis(100);

/// A dashboard's messages are read only to see it close, and a frame's buffer is reserved from
/// the length its header declares.
const WS_READ_LIMIT: usize = 4096;

fn encode_json(value: &impl Serialize) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// Answers with `frames` as a WebSocket when the request asks for one, otherwise
/// as a chunked JSON stream.
pub fn respond(request: Request<Incoming>, frames: Frames, sessions: &Tasks) -> Response<Body> {
    if !is_websocket(request.headers()) {
        let lines = frames.map(|mut text| {
            text.push('\n');
            Ok::<_, Infallible>(Frame::data(Bytes::from(text.into_bytes())))
        });
        let mut response = Response::new(StreamBody::new(lines).boxed_unsync());
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        return response;
    }
    let accept = match handshake(request.headers()) {
        Ok(accept) => accept,
        Err(fault) => return refusal(fault),
    };
    sessions.spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(request).await else {
            return;
        };
        let config = WebSocketConfig::default()
            .read_buffer_size(WS_READ_LIMIT)
            .max_message_size(Some(WS_READ_LIMIT))
            .max_frame_size(Some(WS_READ_LIMIT));
        let socket =
            WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(config))
                .await;
        pump(socket, frames).await;
    });
    let mut response = crate::http::empty(StatusCode::SWITCHING_PROTOCOLS);
    let headers = response.headers_mut();
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(value) = HeaderValue::from_str(&accept) {
        headers.insert(header::SEC_WEBSOCKET_ACCEPT, value);
    }
    response
}

/// `common.go:55-103`, past the `Upgrade` header `is_websocket` read: the accept key, or the
/// refusal's status and the header at fault.
fn handshake(headers: &HeaderMap) -> Result<String, (StatusCode, &'static str)> {
    let text = |name| {
        headers
            .get(name)
            .and_then(|value: &HeaderValue| value.to_str().ok())
    };
    let upgrades = text(header::CONNECTION)
        .is_some_and(|value| value.to_ascii_lowercase().contains("upgrade"));
    if !upgrades {
        return Err((StatusCode::BAD_REQUEST, "Connection"));
    }
    let Some(key) = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .filter(|key| key.len() == 24)
    else {
        return Err((StatusCode::BAD_REQUEST, "Sec-WebSocket-Key"));
    };
    let version = headers.get(header::SEC_WEBSOCKET_VERSION);
    match version.map(HeaderValue::as_bytes) {
        Some(b"13") => Ok(derive_accept_key(key.as_bytes())),
        None | Some(b"") => Err((StatusCode::BAD_REQUEST, "Sec-WebSocket-Version")),
        Some(_) => Err((StatusCode::UPGRADE_REQUIRED, "Sec-WebSocket-Version")),
    }
}

fn refusal((status, header): (StatusCode, &str)) -> Response<Body> {
    let mut response = crate::http::error(status, &format!("handshake error: bad {header} header"));
    if status == StatusCode::UPGRADE_REQUIRED {
        let version = HeaderValue::from_static("13");
        response
            .headers_mut()
            .insert(header::SEC_WEBSOCKET_VERSION, version);
    }
    response
}

/// Ends when the frames end, the client closes, or a write fails.
async fn pump<S>(socket: WebSocketStream<S>, mut frames: Frames)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut sink, mut incoming) = socket.split();
    loop {
        tokio::select! {
            frame = frames.next() => {
                let Some(frame) = frame else { break };
                if sink.send(Message::Text(frame.into())).await.is_err() {
                    return;
                }
            }
            message = incoming.next() => match message {
                Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
        }
    }
    let _ = sink.close().await;
}

fn events<E: Send + 'static>(stream: EventStream<E>) -> BoxStream<'static, E> {
    stream
        .take_while(|delivery| std::future::ready(matches!(delivery, Delivery::Event { .. })))
        .filter_map(|delivery| async move {
            match delivery {
                Delivery::Event { data, .. } => Some(data),
                Delivery::Resync => None,
            }
        })
        .boxed()
}

fn traffic_frame(traffic: &Traffic) -> String {
    encode_json(&json!({
        "up": traffic.up,
        "down": traffic.down,
        "upTotal": traffic.total_up,
        "downTotal": traffic.total_down,
    }))
}

pub async fn traffic(control: &Arc<Control>) -> Frames {
    let params = TrafficWatchParams {
        interval_ms: Some(1000),
        ..Default::default()
    };
    match control.traffic_watch(params).await {
        Ok(subscription) => events(subscription.events)
            .map(|traffic| traffic_frame(&traffic))
            .boxed(),
        Err(_) => stream::empty().boxed(),
    }
}

/// The first value is zero so a chart starts there (`server.go:440-446`).
pub fn memory(control: Arc<Control>) -> Frames {
    let mut ticker = interval_at(Instant::now() + TICK, TICK);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    stream::unfold(
        (control, ticker, true),
        |(control, mut ticker, first)| async move {
            ticker.tick().await;
            let inuse = if first {
                0
            } else {
                control
                    .core_stats(CoreStatsParams::default())
                    .await
                    .map_or(0, |stats| stats.rss)
            };
            Some((
                encode_json(&json!({ "inuse": inuse, "oslimit": 0 })),
                (control, ticker, false),
            ))
        },
    )
    .boxed()
}

pub async fn logs(control: &Arc<Control>, level: LogLevel, structured: bool) -> Frames {
    let params = LogWatchParams {
        level: Some(level),
        ignore_log_level: true,
        ..Default::default()
    };
    match control.log_watch(params).await {
        Ok(subscription) => events(subscription.events)
            .filter(move |entry| {
                std::future::ready(level != LogLevel::Silent && entry.level >= level)
            })
            .map(move |entry| {
                encode_json(&shapes::log(
                    entry.level,
                    entry.time,
                    &entry.text,
                    structured,
                ))
            })
            .boxed(),
        Err(_) => stream::empty().boxed(),
    }
}

pub async fn connection_snapshot(control: &Arc<Control>) -> shapes::Snapshot {
    let mut connections = control.connection_records();
    sort_connections(&mut connections);
    let (upload_total, download_total, memory) = snapshot_totals(control).await;
    shapes::Snapshot {
        download_total,
        upload_total,
        connections,
        memory,
    }
}

fn sort_connections(list: &mut [Arc<ConnRecord>]) {
    list.sort_unstable_by_key(|record| record.seq);
}

async fn snapshot_totals(control: &Arc<Control>) -> (i64, i64, u64) {
    let (upload, download) = control.traffic_totals();
    let memory = control
        .core_stats(CoreStatsParams::default())
        .await
        .map_or(0, |stats| stats.rss);
    (upload, download, memory)
}

/// A snapshot now, then one every `period` (`connections.go:60-70`). Each is taken when its
/// turn comes, so a slow session holds no copy of the table between frames.
pub fn connections(control: Arc<Control>, period: Duration) -> Frames {
    let mut ticker = interval_at(Instant::now(), period.max(MIN_CONNECTIONS_INTERVAL));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    stream::unfold((control, ticker), |(control, mut ticker)| async move {
        ticker.tick().await;
        let frame = encode_json(&connection_snapshot(&control).await);
        Some((frame, (control, ticker)))
    })
    .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shapes::tests::record;

    #[test]
    fn direct_snapshot_sorts_connection_ids_numerically() {
        let mut list = [10, 2, 100, 1].map(record).to_vec();
        sort_connections(&mut list);
        let snap = shapes::Snapshot {
            connections: list,
            upload_total: 100,
            download_total: 200,
            memory: 4096,
        };
        let direct_bytes = serde_json::to_string(&snap).unwrap();

        let value: serde_json::Value = serde_json::from_str(&direct_bytes).unwrap();
        let ids: Vec<&str> = value["connections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["1", "2", "10", "100"]);
        assert_eq!(value["uploadTotal"], 100);
        assert_eq!(value["downloadTotal"], 200);
        assert_eq!(value["memory"], 4096);

        let empty = shapes::Snapshot {
            connections: Vec::new(),
            upload_total: 0,
            download_total: 0,
            memory: 0,
        };
        assert_eq!(
            serde_json::to_value(empty).unwrap()["connections"],
            json!([])
        );
    }
}
