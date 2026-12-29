use std::borrow::Cow;

use concord_proto::ApiError;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

/// Any message from the peer. `result` and `error` are accepted and ignored, so a
/// response to something the server never asked is not a parse failure.
#[derive(Deserialize)]
pub struct Envelope {
    /// In the form [`id_key`] gives it.
    #[serde(default, deserialize_with = "id")]
    pub id: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub params: Option<Box<RawValue>>,
}

fn id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let raw = Option::<Box<RawValue>>::deserialize(deserializer)?;
    Ok(raw.map(|raw| id_key(raw.get())))
}

/// The one form a request id is held, compared and answered under: a string as serde writes
/// its decoded text, anything else as it was written.
pub fn id_key(json: &str) -> String {
    let json = json.trim();
    let text = serde_json::from_str::<String>(json).and_then(|text| serde_json::to_string(&text));
    text.unwrap_or_else(|_| json.to_string())
}

const HEAD: &[u8] = br#"{"jsonrpc":"2.0","id":"#;
const RESULT: &[u8] = br#","result":"#;
const ERROR: &[u8] = br#","error":"#;

/// Assembled by hand because `body` is already JSON, and decoding a megabyte
/// payload only to wrap it would double the cost.
fn frame(id: &str, key: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame_len(id, key, body));
    for part in [HEAD, id.as_bytes(), key, body, b"}"] {
        out.extend_from_slice(part);
    }
    out
}

fn frame_len(id: &str, key: &[u8], body: &[u8]) -> usize {
    HEAD.len() + id.len() + key.len() + body.len() + 1
}

fn error_body(error: &ApiError) -> Vec<u8> {
    serde_json::to_vec(&error.to_object()).unwrap_or_else(|_| {
        br#"{"code":-32603,"message":"encode error","data":{"kind":"internal"}}"#.to_vec()
    })
}

pub fn error_response(id: Option<&str>, error: &ApiError) -> Vec<u8> {
    frame(id.unwrap_or("null"), ERROR, &error_body(error))
}

pub fn result_room(id: &str, max: u64) -> usize {
    usize::try_from(max)
        .unwrap_or(usize::MAX)
        .saturating_sub(frame_len(id, RESULT, b""))
}

/// The reply to `id`, built only when it fits in `max` bytes.
pub fn reply_within(id: &str, outcome: Result<&[u8], &ApiError>, max: u64) -> Option<Vec<u8>> {
    let (key, body) = match outcome {
        Ok(result) => (RESULT, Cow::Borrowed(result)),
        Err(error) => (ERROR, Cow::Owned(error_body(error))),
    };
    (frame_len(id, key, &body) as u64 <= max).then(|| frame(id, key, &body))
}

pub fn notification(method: &str, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(params.len() + method.len() + 48);
    out.extend_from_slice(br#"{"jsonrpc":"2.0","method":""#);
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(br#"","params":"#);
    out.extend_from_slice(params);
    out.push(b'}');
    out
}

/// `{"sub":3,"seq":7,"data":[…],"dropped":2}` from already encoded events.
pub fn event_params(sub: u64, seq: u64, events: &[Vec<u8>], dropped: u64) -> Vec<u8> {
    let size: usize = events.iter().map(|event| event.len() + 1).sum();
    let mut out = Vec::with_capacity(size + 64);
    out.extend_from_slice(format!("{{\"sub\":{sub},\"seq\":{seq},\"data\":[").as_bytes());
    for (index, event) in events.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(event);
    }
    out.push(b']');
    if dropped > 0 {
        out.extend_from_slice(format!(",\"dropped\":{dropped}").as_bytes());
    }
    out.push(b'}');
    out
}

pub fn resync_params(sub: u64, seq: u64) -> Vec<u8> {
    format!("{{\"sub\":{sub},\"seq\":{seq},\"resync\":true}}").into_bytes()
}
