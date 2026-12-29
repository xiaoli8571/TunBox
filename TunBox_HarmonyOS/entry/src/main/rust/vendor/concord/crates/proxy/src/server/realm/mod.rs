mod state;
#[cfg(test)]
mod tests;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_config::listener::Hysteria2RealmServer;
use concord_tls::server::TlsServer;
use futures_util::StreamExt;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use self::state::{
    NONCE_HEX_LEN, OBFS_HEX_LEN, REAPER_INTERVAL, RealmState, SESSION_TTL, SessionEvent,
    extract_client_ip, validate_addresses, validate_hex,
};
use super::certs::CertificateWatches;
use super::{ServerEnv, ServerError, TlsSetup};

const MAX_BODY: usize = 4 << 10;
const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type RespBody = BoxBody<Bytes, Infallible>;
type Resp = Response<RespBody>;

struct RealmCore {
    state: Arc<RealmState>,
    stop: CancellationToken,
}

impl Drop for RealmCore {
    fn drop(&mut self) {
        self.stop.cancel();
        self.state.close_all();
    }
}

/// Carries a realm listener's live state across profile reloads when its state-owning
/// configuration is unchanged, while letting the state shut down as soon as the last
/// active `Realm` service drops.
#[derive(Clone, Default)]
pub(super) struct Kept(Weak<RealmCore>);

impl Kept {
    /// Ends this slot's sessions unless `next` serves the same core.
    pub(super) fn retire_unless(&self, next: Option<&Kept>) {
        let Some(core) = self.0.upgrade() else {
            return;
        };
        if next.is_none_or(|next| !Weak::ptr_eq(&next.0, &self.0)) {
            core.stop.cancel();
            core.state.close_all();
        }
    }
}

pub(super) struct Realm {
    core: Arc<RealmCore>,
    tls: Option<(TlsServer, CertificateWatches)>,
}

impl Realm {
    pub(super) fn new(
        config: &Hysteria2RealmServer,
        kept: &mut Kept,
        env: &ServerEnv<'_>,
    ) -> Result<Arc<Self>, ServerError> {
        let tls = match &config.tls {
            Some(tls) => {
                let setup = TlsSetup::new_tcp(tls, env)?;
                // mihomo `listener/hysteria2_realm/server.go:59` never sets `NextProtos`,
                // so the realm server negotiates HTTP/1.1 without advertising ALPN.
                let server = TlsServer::new(&setup.options(Vec::new()))?;
                Some((server, setup.watches))
            }
            None => None,
        };
        // The state outlives a change of TLS alone, which each service reads for itself.
        let settings = Hysteria2RealmServer {
            tls: None,
            ..config.clone()
        };
        let core = if let Some(core) = kept.0.upgrade().filter(|c| c.state.settings == settings) {
            core
        } else {
            let state = Arc::new(RealmState::new(settings).map_err(|err| {
                ServerError::Invalid(format!(
                    "invalid realm name pattern {:?}: {err}",
                    config.realm_name_pattern
                ))
            })?);
            let stop = CancellationToken::new();
            let reaper_state = state.clone();
            let reaper_stop = stop.clone();
            env.tasks.spawn(async move {
                let mut ticker = tokio::time::interval(REAPER_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        () = reaper_stop.cancelled() => return,
                        _ = ticker.tick() => reaper_state.reap_expired(Instant::now()),
                    }
                }
            });
            let core = Arc::new(RealmCore { state, stop });
            kept.0 = Arc::downgrade(&core);
            core
        };
        Ok(Arc::new(Realm { core, tls }))
    }
}

impl StreamService for Realm {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let state = self.core.state.clone();
            let stop = self.core.stop.clone();
            match &self.tls {
                Some((tls, _)) => {
                    let Ok(tls_stream) = tls.accept(stream).await else {
                        return;
                    };
                    cx.tasks
                        .spawn(serve_conn(tls_stream, peer.src, state, stop));
                }
                None => {
                    cx.tasks.spawn(serve_conn(stream, peer.src, state, stop));
                }
            }
        })
    }
}

async fn serve_conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    remote: SocketAddr,
    state: Arc<RealmState>,
    stop: CancellationToken,
) {
    let service = service_fn(move |req: Request<Incoming>| {
        let state = state.clone();
        async move {
            let resp = dispatch(req, remote, &state).await;
            Ok::<Resp, Infallible>(resp.unwrap_or_else(|err| err.response()))
        }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(READ_HEADER_TIMEOUT)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(io), service);
    // A retired core's table is cleared, so no request still under way may reach it.
    tokio::select! {
        biased;
        () = stop.cancelled() => {}
        _ = conn => {}
    }
}

fn bytes_resp(status: StatusCode, body: impl Into<Bytes>) -> Resp {
    let mut resp = Response::new(Full::new(body.into()).boxed());
    *resp.status_mut() = status;
    resp
}

fn json_resp(status: StatusCode, value: Value) -> Resp {
    let mut body = serde_json::to_vec(&value).unwrap_or_default();
    body.push(b'\n');
    let mut resp = bytes_resp(status, body);
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

#[derive(Debug, PartialEq, Eq)]
enum RealmError {
    BadRequest(String),
    InvalidJson,
    InvalidRealmToken,
    InvalidSessionToken,
    UnknownPath,
    MethodNotAllowed,
    RealmTaken,
    RealmLimit,
    IpLimit,
    RealmNotFound,
    AttemptNotFound,
    RateLimited(&'static str),
}

impl RealmError {
    fn response(&self) -> Resp {
        use StatusCode as S;
        let (status, code, message) = match self {
            Self::BadRequest(message) => (S::BAD_REQUEST, "bad_request", message.as_str()),
            Self::InvalidJson => (S::BAD_REQUEST, "bad_request", "invalid json"),
            Self::InvalidRealmToken => (S::UNAUTHORIZED, "invalid_token", "invalid realm token"),
            Self::InvalidSessionToken => {
                (S::UNAUTHORIZED, "invalid_token", "invalid session token")
            }
            Self::UnknownPath => (S::NOT_FOUND, "not_found", "unknown path"),
            Self::MethodNotAllowed => (S::METHOD_NOT_ALLOWED, "bad_request", "method not allowed"),
            Self::RealmTaken => (S::CONFLICT, "realm_taken", "realm already registered"),
            Self::RealmLimit => (
                S::TOO_MANY_REQUESTS,
                "realm_limit_reached",
                "global realm limit reached",
            ),
            Self::IpLimit => (
                S::TOO_MANY_REQUESTS,
                "ip_limit_reached",
                "per-ip realm limit reached",
            ),
            Self::RealmNotFound => (S::NOT_FOUND, "realm_not_found", "realm not registered"),
            Self::AttemptNotFound => (
                S::NOT_FOUND,
                "attempt_not_found",
                "no pending attempt for nonce",
            ),
            Self::RateLimited(message) => (S::SERVICE_UNAVAILABLE, "rate_limited", *message),
        };
        json_resp(status, json!({ "error": code, "message": message }))
    }
}

fn bearer(req: &Request<Incoming>) -> &str {
    req.headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
}

fn decode_seg(seg: &str) -> Option<String> {
    percent_decode_str(seg).decode_utf8().ok().map(Into::into)
}

/// What mihomo decodes of each route's body; a field absent or `null` is empty (`api.go`).
#[derive(Deserialize)]
struct AddressBody {
    addresses: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct ConnectBody {
    addresses: Option<Vec<String>>,
    nonce: Option<String>,
    obfs: Option<String>,
}

/// `None` is an empty body.
async fn read_body<T: DeserializeOwned>(body: Incoming) -> Result<Option<T>, RealmError> {
    let bytes = Limited::new(body, MAX_BODY)
        .collect()
        .await
        .map_err(|_| RealmError::InvalidJson)?
        .to_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    // An object before its fields: serde would take an array as the fields in order, and
    // would refuse a repeated key, where mihomo keeps the last.
    let object: Option<Map<String, Value>> =
        serde_json::from_slice(&bytes).map_err(|_| RealmError::InvalidJson)?;
    serde_json::from_value(Value::Object(object.unwrap_or_default()))
        .map(Some)
        .map_err(|_| RealmError::InvalidJson)
}

async fn required_body<T: DeserializeOwned>(body: Incoming) -> Result<T, RealmError> {
    read_body(body).await?.ok_or(RealmError::InvalidJson)
}

fn required_addresses(addresses: Option<Vec<String>>) -> Result<Vec<String>, RealmError> {
    let addresses = addresses.unwrap_or_default();
    validate_addresses(&addresses)?;
    Ok(addresses)
}

async fn dispatch(
    req: Request<Incoming>,
    remote: SocketAddr,
    state: &Arc<RealmState>,
) -> Result<Resp, RealmError> {
    let path = req.uri().path().to_owned();
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (req.method().clone(), segs.as_slice()) {
        (Method::POST, ["v1", id]) => handle_register(req, id, remote, state).await,
        (Method::DELETE, ["v1", id]) => handle_deregister(&req, id, state),
        (Method::GET, ["v1", id, "events"]) => handle_events(&req, id, state),
        (Method::POST, ["v1", id, "heartbeat"]) => handle_heartbeat(req, id, state).await,
        (Method::POST, ["v1", id, "connect"]) => handle_connect(req, id, state).await,
        (Method::POST, ["v1", id, "connects", nonce]) => {
            handle_connect_response(req, id, nonce, state).await
        }
        (_, ["v1", _] | ["v1", _, "events" | "heartbeat" | "connect"])
        | (_, ["v1", _, "connects", _]) => Err(RealmError::MethodNotAllowed),
        _ => Err(RealmError::UnknownPath),
    }
}

fn parse_realm_id(raw_id: &str, state: &RealmState) -> Result<String, RealmError> {
    decode_seg(raw_id)
        .filter(|id| state.valid_realm_id(id))
        .ok_or_else(|| RealmError::BadRequest("invalid realm name".to_owned()))
}

async fn handle_register(
    req: Request<Incoming>,
    raw_id: &str,
    remote: SocketAddr,
    state: &RealmState,
) -> Result<Resp, RealmError> {
    let id = parse_realm_id(raw_id, state)?;
    if !state.check_realm_token(bearer(&req)) {
        return Err(RealmError::InvalidRealmToken);
    }
    let proxy_header = state.settings.trusted_proxy_header.as_str();
    let header_val = (!proxy_header.is_empty())
        .then(|| {
            req.headers()
                .get(proxy_header)
                .and_then(|v| v.to_str().ok())
        })
        .flatten();
    let ip = extract_client_ip(header_val, remote);
    let body: AddressBody = required_body(req.into_body()).await?;
    let addrs = required_addresses(body.addresses)?;
    let session_id = state.register(id, addrs, ip, Instant::now())?;
    Ok(json_resp(
        StatusCode::OK,
        json!({ "session_id": session_id, "ttl": SESSION_TTL.as_secs() }),
    ))
}

fn handle_deregister(
    req: &Request<Incoming>,
    raw_id: &str,
    state: &RealmState,
) -> Result<Resp, RealmError> {
    let id = parse_realm_id(raw_id, state)?;
    state.deregister(&id, bearer(req), Instant::now())?;
    Ok(bytes_resp(StatusCode::NO_CONTENT, Bytes::new()))
}

async fn handle_heartbeat(
    req: Request<Incoming>,
    raw_id: &str,
    state: &RealmState,
) -> Result<Resp, RealmError> {
    let id = parse_realm_id(raw_id, state)?;
    let session_id = bearer(&req).to_owned();
    state.authorize(&id, &session_id, Instant::now())?;
    let addresses = read_body::<AddressBody>(req.into_body())
        .await?
        .and_then(|body| body.addresses);
    if let Some(addresses) = &addresses {
        validate_addresses(addresses)?;
    }
    state.heartbeat(&id, &session_id, addresses, Instant::now())?;
    Ok(json_resp(
        StatusCode::OK,
        json!({ "ttl": SESSION_TTL.as_secs() }),
    ))
}

fn sse_frame(event: SessionEvent) -> Result<Frame<Bytes>, Infallible> {
    let data = serde_json::to_string(&event.data).unwrap_or_default();
    let chunk = format!("event: {}\ndata: {data}\n\n", event.kind);
    Ok(Frame::data(Bytes::from(chunk)))
}

fn handle_events(
    req: &Request<Incoming>,
    raw_id: &str,
    state: &Arc<RealmState>,
) -> Result<Resp, RealmError> {
    let id = parse_realm_id(raw_id, state)?;
    let events = state.subscribe(&id, bearer(req), Instant::now())?;
    let body = StreamBody::new(StreamExt::map(events, sse_frame));
    let mut resp = Response::new(BodyExt::boxed(body));
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if req.version() == Version::HTTP_11 {
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    }
    Ok(resp)
}

async fn handle_connect(
    req: Request<Incoming>,
    raw_id: &str,
    state: &Arc<RealmState>,
) -> Result<Resp, RealmError> {
    let id = parse_realm_id(raw_id, state)?;
    if !state.check_realm_token(bearer(&req)) {
        return Err(RealmError::InvalidRealmToken);
    }
    let body: ConnectBody = required_body(req.into_body()).await?;
    let client_addrs = required_addresses(body.addresses)?;
    let nonce = body.nonce.unwrap_or_default();
    validate_hex("nonce", &nonce, NONCE_HEX_LEN)?;
    let obfs = body.obfs.unwrap_or_default();
    validate_hex("obfs", &obfs, OBFS_HEX_LEN)?;
    let mut attempt = state.start_connect(&id, client_addrs, &nonce, &obfs, Instant::now())?;
    let fresh = tokio::select! {
        res = &mut attempt.reply => Some(res.map_err(|_| RealmError::RealmNotFound)?),
        () = tokio::time::sleep(CONNECT_TIMEOUT) => None,
    };
    let server_addrs = fresh.as_ref().unwrap_or(&attempt.addresses);
    Ok(json_resp(
        StatusCode::OK,
        json!({ "addresses": server_addrs, "nonce": nonce, "obfs": obfs }),
    ))
}

async fn handle_connect_response(
    req: Request<Incoming>,
    raw_id: &str,
    raw_nonce: &str,
    state: &RealmState,
) -> Result<Resp, RealmError> {
    let id = parse_realm_id(raw_id, state)?;
    let nonce = decode_seg(raw_nonce).unwrap_or_default();
    validate_hex("nonce", &nonce, NONCE_HEX_LEN)?;
    let session_id = bearer(&req).to_owned();
    state.authorize(&id, &session_id, Instant::now())?;
    let body: AddressBody = required_body(req.into_body()).await?;
    let addrs = required_addresses(body.addresses)?;
    state.deliver_pending(&id, &session_id, &nonce, addrs)?;
    Ok(bytes_resp(StatusCode::NO_CONTENT, Bytes::new()))
}
