use std::io;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use concord_common::redirect::{MAX_REDIRECTS, is_redirect_status, strip_cross_origin};
use concord_common::{Address, BoxStream};
use concord_download::http::Target;
use concord_tls::{TlsConnector, TlsOptions};
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyDataStream, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use url::{Position, Url};

use super::ctx::{Ctx, ProbeError};
use super::{DEFAULT_PROBE_TIMEOUT, Dialed, Prober};

const SCAN_OVERLAP: usize = 256;
const BODY_HEADERS: [&str; 5] = [
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "transfer-encoding",
];

#[derive(Clone)]
pub struct ProbeRequest {
    pub method: Method,
    pub url: String,
    pub proxy: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Duration,
    pub max_body: usize,
    /// A followed redirect loses the Location that Netflix names its region in.
    pub no_redirect: bool,
    /// Sees the latest frame of the body and 256 bytes before it.
    pub until: Option<Until>,
}

pub type Until = Arc<dyn Fn(&str) -> bool + Send + Sync>;

impl ProbeRequest {
    pub fn get(url: &str) -> Self {
        Self {
            method: Method::GET,
            url: url.to_string(),
            proxy: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: Duration::ZERO,
            max_body: 0,
            no_redirect: false,
            until: None,
        }
    }
}

#[derive(Default)]
pub struct ProbeResult {
    pub status: u16,
    pub delay: i64,
    pub body: String,
    pub url: String,
    pub chains: Vec<String>,
    pub route: Option<String>,
    pub error: Option<ProbeError>,
    pub message: String,
    pub core_epoch: u64,
    pub route_version: u64,
    pub headers: HeaderMap,
    pub(super) lower_body: OnceLock<String>,
}

impl ProbeResult {
    pub fn body_contains(&self, needles: &[&str]) -> bool {
        let lower = self.lower_body.get_or_init(|| self.body.to_lowercase());
        needles.iter().any(|needle| lower.contains(needle))
    }

    #[cfg(test)]
    pub fn answer(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.to_string(),
            ..Self::default()
        }
    }

    fn failed(mut self, kind: ProbeError, message: String) -> Self {
        self.error = Some(kind);
        self.message = message;
        self
    }
}

struct Fail {
    kind: ProbeError,
    message: String,
}

impl Fail {
    fn failed(err: impl std::fmt::Display) -> Self {
        Self {
            kind: ProbeError::Failed,
            message: err.to_string(),
        }
    }
}

impl From<io::Error> for Fail {
    fn from(err: io::Error) -> Self {
        let kind = if err.kind() == io::ErrorKind::TimedOut {
            ProbeError::Timeout
        } else {
            ProbeError::Failed
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

pub(super) async fn acquire(slots: &Arc<Semaphore>, ctx: &Ctx) -> Option<OwnedSemaphorePermit> {
    if ctx.err().is_some() {
        return None;
    }
    tokio::select! {
        permit = slots.clone().acquire_owned() => permit.ok(),
        _ = ctx.done() => None,
    }
}

struct HopTarget {
    url: Url,
    target: Target,
}

impl HopTarget {
    fn from_url(url: Url) -> Result<Self, Fail> {
        let target = Target::from_url(&url).map_err(Fail::failed)?;
        Ok(HopTarget { url, target })
    }

    fn parse(raw: &str) -> Result<Self, Fail> {
        Self::from_url(Url::parse(raw).map_err(Fail::failed)?)
    }
}

struct Head {
    status: StatusCode,
    headers: HeaderMap,
    url: Url,
    body: Incoming,
    chains: Vec<String>,
    route: Option<String>,
    _sender: http1::SendRequest<Full<Bytes>>,
}

impl Prober {
    /// `None` when the request never got a slot before its deadline.
    pub(super) async fn run_probe(&self, parent: &Ctx, req: ProbeRequest) -> Option<ProbeResult> {
        let stamp = self.env.stamp();
        let result = ProbeResult {
            url: req.url.clone(),
            core_epoch: stamp.epoch,
            route_version: stamp.version,
            ..ProbeResult::default()
        };
        if !req.proxy.is_empty() && !self.env.knows(&req.proxy) {
            let message = format!("proxy {:?} is not part of the applied config", req.proxy);
            return Some(result.failed(ProbeError::Failed, message));
        }

        let timeout = if req.timeout.is_zero() {
            DEFAULT_PROBE_TIMEOUT
        } else {
            req.timeout
        };
        let _slot = acquire(&self.slots, &parent.child(timeout)).await?;

        let ctx = parent.child(timeout);
        let fetched = self.fetch(&ctx, &req).await;
        ctx.cancel();
        Some(match fetched {
            Ok(fetched) => ProbeResult {
                status: fetched.status,
                delay: fetched.delay,
                body: fetched.body,
                url: fetched.url,
                chains: fetched.chains,
                route: fetched.route,
                headers: fetched.headers,
                ..result
            },
            Err(fail) => result.failed(fail.kind, fail.message),
        })
    }

    async fn fetch(&self, ctx: &Ctx, req: &ProbeRequest) -> Result<Fetched, Fail> {
        let start = Instant::now();
        let head = tokio::select! {
            stop = ctx.done() => {
                return Err(Fail { kind: stop.kind(), message: stop.message().to_string() });
            }
            head = self.exchange(ctx, req) => head?,
        };
        let delay = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);

        let mut body = Vec::new();
        if req.max_body > 0 {
            let mut chunks = pin!(BodyDataStream::new(head.body));
            tokio::select! {
                () = read_body(&mut chunks, &mut body, req.max_body, req.until.as_deref()) => {}
                _ = ctx.done() => {}
            }
        }
        let url = if head.url.as_str() == req.url {
            req.url.clone()
        } else {
            head.url.to_string()
        };
        Ok(Fetched {
            status: head.status.as_u16(),
            delay,
            body: String::from_utf8_lossy(&body).into_owned(),
            url,
            chains: head.chains,
            route: head.route,
            headers: head.headers,
        })
    }

    async fn exchange(&self, ctx: &Ctx, req: &ProbeRequest) -> Result<Head, Fail> {
        let mut hop = HopTarget::parse(&req.url)?;
        let mut headers = req.headers.clone();
        let mut method = req.method.clone();
        let mut body = Bytes::from(req.body.clone());
        let mut hops = 0;
        loop {
            let (sender, response, chains, route) = self
                .round_trip(ctx, &req.proxy, &hop, &method, &headers, &body)
                .await?;
            let (parts, incoming) = response.into_parts();
            let next = if req.no_redirect {
                None
            } else {
                redirect_target(&hop.url, parts.status, &parts.headers)
            };
            let Some(next) = next else {
                return Ok(Head {
                    status: parts.status,
                    headers: parts.headers,
                    url: hop.url,
                    body: incoming,
                    chains,
                    route: route.filter(|_| hops == 0),
                    _sender: sender,
                });
            };
            hops += 1;
            if hops == MAX_REDIRECTS {
                return Err(Fail::failed(format!(
                    "stopped after {MAX_REDIRECTS} redirects"
                )));
            }
            let keeps_body = matches!(parts.status.as_u16(), 307 | 308);
            if !keeps_body && method != Method::GET && method != Method::HEAD {
                method = Method::GET;
            }
            if !keeps_body {
                body = Bytes::new();
                headers.retain(|(name, _)| {
                    !BODY_HEADERS.contains(&name.to_ascii_lowercase().as_str())
                });
            }
            let next = HopTarget::from_url(next)?;
            strip_cross_origin(&mut headers, &hop.target.origin(), &next.target.origin());
            hop = next;
        }
    }

    /// The chains are those of the connection this hop was sent on.
    async fn round_trip(
        &self,
        ctx: &Ctx,
        proxy: &str,
        hop: &HopTarget,
        method: &Method,
        headers: &[(String, String)],
        body: &Bytes,
    ) -> Result<
        (
            http1::SendRequest<Full<Bytes>>,
            Response<Incoming>,
            Vec<String>,
            Option<String>,
        ),
        Fail,
    > {
        let Dialed {
            stream,
            chains,
            route,
        } = self.dial(proxy, &hop.target.address()).await?;
        let io: BoxStream = if hop.target.tls {
            let connector = TlsConnector::new(
                TlsOptions {
                    alpn: vec!["http/1.1".to_string()],
                    ..TlsOptions::default()
                },
                self.env.trust(),
            )
            .map_err(Fail::failed)?;
            Box::new(connector.connect(stream, &hop.target.host).await?)
        } else {
            stream
        };

        let (mut sender, connection) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(Fail::failed)?;
        let bound = ctx.clone();
        self.env.tasks().spawn(async move {
            tokio::select! {
                _ = connection => {}
                _ = bound.done() => {}
            }
        });

        let uri = if hop.target.path.is_empty() {
            "/"
        } else {
            &hop.target.path
        };
        let mut request = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(
                header::HOST,
                &hop.url[Position::BeforeHost..Position::AfterPort],
            )
            .header(header::ACCEPT_ENCODING, "identity")
            .body(Full::new(body.clone()))
            .map_err(Fail::failed)?;
        for (name, value) in headers {
            request.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes()).map_err(Fail::failed)?,
                HeaderValue::from_str(value).map_err(Fail::failed)?,
            );
        }
        let response = sender.send_request(request).await.map_err(Fail::failed)?;
        Ok((sender, response, chains, route))
    }

    async fn dial(&self, proxy: &str, address: &Address) -> Result<Dialed, Fail> {
        let pinned = (!proxy.is_empty()).then_some(proxy);
        if pinned.is_none() {
            self.env.resumed().await;
        }
        Ok(self.env.dial(address, pinned).await?)
    }
}

struct Fetched {
    status: u16,
    delay: i64,
    body: String,
    url: String,
    chains: Vec<String>,
    route: Option<String>,
    headers: HeaderMap,
}

fn redirect_target(from: &Url, status: StatusCode, headers: &HeaderMap) -> Option<Url> {
    if !is_redirect_status(status.as_u16()) {
        return None;
    }
    let location = headers.get(header::LOCATION)?.to_str().ok()?;
    if location.is_empty() {
        return None;
    }
    from.join(location).ok()
}

pub(super) async fn read_body<S, E>(
    chunks: &mut S,
    buf: &mut Vec<u8>,
    max: usize,
    until: Option<&(dyn Fn(&str) -> bool + Send + Sync)>,
) where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
{
    while buf.len() < max {
        let Some(Ok(chunk)) = chunks.next().await else {
            return;
        };
        let room = max - buf.len();
        let piece = chunk.get(..room.min(chunk.len())).unwrap_or_default();
        let from = buf.len().saturating_sub(SCAN_OVERLAP);
        buf.extend_from_slice(piece);
        if let Some(until) = until
            && until(&String::from_utf8_lossy(
                buf.get(from..).unwrap_or_default(),
            ))
        {
            return;
        }
    }
}
