use std::collections::HashMap;
use std::future::{Future, pending};
use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use base64::Engine as _;
use bytes::BytesMut;
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, InboundKind};
use tokio::io::{
    AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf, copy_bidirectional,
};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until, timeout};

use super::body::{CopyError, MessageFraming, copy_body, response_framing};
use super::head::{
    Headers, MAX_RESPONSE_HEAD, ResponseHead, fill, read_response_head_bounded, strip_hop_by_hop,
    strip_proxy_headers,
};
use super::target::{Authority, Target, parse_absolute, parse_authority};
use super::{ConnHeader, Next, Request, Reuse, Session, status_text, write_bounded_until};
use crate::ctx::{Client, HANDSHAKE_TIMEOUT, ListenCtx, Peer, dst_address};

const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_IDLE: usize = 100;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

type PoolKey = (Address, bool);

struct DialTarget {
    dst: Address,
    tls_name: Option<String>,
}

impl DialTarget {
    fn from_authority(authority: &Authority, tls: bool) -> Self {
        Self {
            dst: dst_address(&authority.host, authority.dial_port(tls)),
            tls_name: tls.then(|| authority.host.clone()),
        }
    }

    fn key(&self) -> PoolKey {
        (self.dst.clone(), self.tls_name.is_some())
    }
}

/// Applies mihomo's authority selection (`listener/http/proxy.go:79-82`, `utils.go:45-62`) and
/// Go's duplicate-Host rejection (`metacubex/http/request.go:1133`): reject multiple `Host`
/// headers, override URL authority with a non-empty `Host`, then strip literal `:80` while
/// preserving non-literal ports like `:080`.
fn resolve_http_authority(url: Option<Authority>, headers: &Headers) -> Option<Authority> {
    let mut hosts = headers.get_all("Host");
    let host = std::str::from_utf8(hosts.next().unwrap_or_default())
        .ok()?
        .trim();
    if hosts.next().is_some() {
        return None;
    }
    let mut authority = if host.is_empty() {
        url?
    } else {
        parse_authority(host)?
    };
    authority.strip_extra_80();
    Some(authority)
}

#[derive(Clone, Copy)]
enum ProxyMode {
    Forward,
    Upgrade,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Upload {
    Complete,
    Aborted,
}

struct Outbound {
    dial: DialTarget,
    headers: Headers,
    wire: Vec<u8>,
}

impl Outbound {
    /// `Err` is the status that refuses a forwarded request; an Upgrade is closed without one.
    fn new(
        method: &str,
        target: &str,
        headers: Headers,
        framing: &MessageFraming,
        mode: ProxyMode,
    ) -> Result<Self, u16> {
        let url = parse_absolute(target);
        let (url_authority, path, tls) = match &url {
            Some(url) => {
                if !matches!(
                    (mode, url.scheme.as_str()),
                    (_, "http" | "https") | (ProxyMode::Upgrade, "ws" | "wss")
                ) {
                    return Err(502);
                }
                (Some(url.authority.clone()), url.path.as_str(), url.is_tls())
            }
            None => match mode {
                ProxyMode::Forward => return Err(400),
                ProxyMode::Upgrade => (None, target, false),
            },
        };
        let authority = resolve_http_authority(url_authority, &headers).ok_or(400u16)?;
        let mut headers = clean_request_headers(headers, mode);
        if let (ProxyMode::Forward, Some(url)) = (mode, &url) {
            headers = with_url_credentials(headers, url);
        }
        let wire = request_bytes(method, path, &authority.host_header(), &headers, framing);
        Ok(Self {
            dial: DialTarget::from_authority(&authority, tls),
            headers,
            wire,
        })
    }
}

pub(super) struct Upstream {
    rd: ReadHalf<BoxStream>,
    wr: WriteHalf<BoxStream>,
    buf: BytesMut,
    last_used: Instant,
}

impl Upstream {
    fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_used) >= IDLE_TIMEOUT
    }

    fn is_stale(&mut self, now: Instant) -> bool {
        if self.is_expired(now) || !self.buf.is_empty() {
            return true;
        }
        let mut cx = Context::from_waker(Waker::noop());
        let mut probe = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut probe);
        !matches!(
            Pin::new(&mut self.rd).poll_read(&mut cx, &mut read_buf),
            Poll::Pending
        )
    }
}

fn prune_expired(idle: &mut HashMap<PoolKey, Upstream>, now: Instant) {
    idle.retain(|_, u| !u.is_expired(now));
}

/// Idle origin connections for one client session; `reap_loop` enforces `IDLE_TIMEOUT` across
/// every wait in the session (including Upgrades and blocked writes).
pub(super) struct Upstreams {
    ctx: Arc<ListenCtx>,
    peer: Peer,
    idle: Mutex<HashMap<PoolKey, Upstream>>,
    changed: Notify,
}

impl Upstreams {
    pub(super) fn new(ctx: Arc<ListenCtx>, peer: Peer) -> Self {
        Self {
            ctx,
            peer,
            idle: Mutex::new(HashMap::new()),
            changed: Notify::new(),
        }
    }

    pub(super) fn clear(&self) {
        let dropped = std::mem::take(&mut *lock(&self.idle));
        drop(dropped);
        self.changed.notify_one();
    }

    pub(super) async fn reap_loop(&self) {
        loop {
            let next = {
                let mut idle = lock(&self.idle);
                prune_expired(&mut idle, Instant::now());
                idle.values().map(|u| u.last_used + IDLE_TIMEOUT).min()
            };
            match next {
                Some(wake) => tokio::select! {
                    () = sleep_until(wake) => {}
                    () = self.changed.notified() => {}
                },
                None => self.changed.notified().await,
            }
        }
    }

    fn take(&self, key: &PoolKey) -> Option<Upstream> {
        let mut upstream = lock(&self.idle).remove(key)?;
        (!upstream.is_stale(Instant::now())).then_some(upstream)
    }

    fn put(&self, key: PoolKey, mut upstream: Upstream) {
        let now = Instant::now();
        {
            let mut idle = lock(&self.idle);
            upstream.last_used = now;
            if idle.len() >= MAX_IDLE {
                prune_expired(&mut idle, now);
                if idle.len() >= MAX_IDLE
                    && let Some(k) = idle
                        .iter()
                        .min_by_key(|(_, u)| u.last_used)
                        .map(|(k, _)| k.clone())
                {
                    idle.remove(&k);
                }
            }
            idle.insert(key, upstream);
        }
        self.changed.notify_one();
    }

    async fn dial(&self, target: &DialTarget, client: &Client) -> io::Result<Upstream> {
        let tls = match &target.tls_name {
            None => None,
            Some(name) => {
                let dialer = self.ctx.tls().cloned().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Unsupported, "TLS dialer unavailable")
                })?;
                Some((dialer, name.clone()))
            }
        };
        let (left, right) = tokio::io::duplex(concord_common::stream_buffer::COPY_BUFFER_SIZE);
        let meta = self.ctx.tcp_meta(
            InboundKind::Http,
            &self.peer,
            target.dst.clone(),
            client.clone(),
        );
        self.ctx.hand_off(meta, Box::new(right));
        let stream: BoxStream = match tls {
            Some((dialer, name)) => {
                timeout(TLS_HANDSHAKE_TIMEOUT, dialer.connect(Box::new(left), name))
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??
            }
            None => Box::new(left),
        };
        let (rd, wr) = tokio::io::split(stream);
        Ok(Upstream {
            rd,
            wr,
            buf: BytesMut::new(),
            last_used: Instant::now(),
        })
    }
}

enum Failure {
    NothingWritten,
    NoResponse,
    /// Answered with 502.
    BadGateway,
    Broken,
}

struct Outcome {
    upstream_reusable: bool,
    next: Next,
}

fn is_replayable(method: &str, outbound_headers: &Headers, has_body: bool) -> bool {
    !has_body
        && (matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
            || outbound_headers.get("Idempotency-Key").is_some()
            || outbound_headers.get("X-Idempotency-Key").is_some())
}

async fn write_request_head<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &[u8],
) -> Result<(), Failure> {
    let mut written = 0usize;
    while written < req.len() {
        match writer.write(req.get(written..).unwrap_or_default()).await {
            Ok(0) | Err(_) => {
                return Err(if written == 0 {
                    Failure::NothingWritten
                } else {
                    Failure::BadGateway
                });
            }
            Ok(n) => written += n,
        }
    }
    writer.flush().await.map_err(|_| Failure::BadGateway)?;
    Ok(())
}

fn strip_framing_and_mode(headers: &mut Headers, mode: ProxyMode) {
    match mode {
        ProxyMode::Forward => strip_hop_by_hop(headers),
        ProxyMode::Upgrade => {
            strip_proxy_headers(headers);
            headers.remove("Transfer-Encoding");
        }
    }
    headers.remove("Content-Length");
    headers.remove("Trailer");
}

fn clean_request_headers(mut headers: Headers, mode: ProxyMode) -> Headers {
    headers.remove("Host");
    strip_framing_and_mode(&mut headers, mode);
    headers
}

fn request_bytes(
    method: &str,
    path: &str,
    host: &str,
    headers: &Headers,
    framing: &MessageFraming,
) -> Vec<u8> {
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n").into_bytes();
    headers.write_into(&mut out);
    framing.write_wire_into(&mut out);
    out.extend_from_slice(b"\r\n");
    out
}

fn serialize_response_head(
    mut head: ResponseHead,
    mode: ProxyMode,
    framing: &MessageFraming,
    conn: ConnHeader,
) -> Vec<u8> {
    strip_framing_and_mode(&mut head.headers, mode);
    let reason = if head.reason.is_empty() {
        status_text(head.status)
    } else {
        &head.reason
    };
    let mut out = format!("HTTP/1.{} {} {reason}\r\n", head.minor, head.status).into_bytes();
    head.headers.write_into(&mut out);
    framing.write_wire_into(&mut out);
    conn.write_into(&mut out);
    out.extend_from_slice(b"\r\n");
    out
}

async fn watch_eof<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut BytesMut) {
    if buf.is_empty() && matches!(fill(reader, buf).await, Ok(0) | Err(_)) {
        return;
    }
    pending::<()>().await;
}

async fn read_final_response_head<R: AsyncRead + Unpin>(
    upstream: &mut R,
    ubuf: &mut BytesMut,
    method: &str,
    mut budget: usize,
) -> Result<(ResponseHead, MessageFraming), Failure> {
    let mut saw_bytes = !ubuf.is_empty();
    loop {
        let (head, used) = match read_response_head_bounded(upstream, ubuf, budget).await {
            Ok(Some(pair)) => pair,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(Failure::BadGateway),
            Ok(None) | Err(_) => {
                return Err(if saw_bytes || !ubuf.is_empty() {
                    Failure::BadGateway
                } else {
                    Failure::NoResponse
                });
            }
        };
        saw_bytes = true;
        budget = budget.saturating_sub(used);
        let framing = response_framing(head.minor, method, head.status, &head.headers)
            .map_err(|_| Failure::BadGateway)?;
        if (100..200).contains(&head.status) && head.status != 101 {
            continue;
        }
        return Ok((head, framing));
    }
}

async fn await_final_head<R: AsyncRead + Unpin, F>(
    response: F,
    crd: &mut R,
    cbuf: &mut BytesMut,
) -> Result<(ResponseHead, MessageFraming), Failure>
where
    F: Future<Output = Result<(ResponseHead, MessageFraming), Failure>>,
{
    tokio::select! {
        head = response => head,
        () = watch_eof(crd, cbuf) => Err(Failure::Broken),
    }
}

async fn write_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    head: ResponseHead,
    framing: MessageFraming,
    upstream: (&mut R, &mut BytesMut),
    client: &mut W,
    keep_alive: bool,
    upload: Upload,
) -> Result<Outcome, Failure> {
    let (urd, ubuf) = upstream;
    let upstream_close = head.status == 101
        || head.headers.has_token("Connection", "close")
        || (head.minor == 0 && !head.headers.has_token("Connection", "keep-alive"));
    let next = if upload == Upload::Aborted {
        Next::Linger
    } else if framing.is_eof() || !keep_alive || (upstream_close && !framing.is_positive_length()) {
        Next::Close
    } else {
        Next::Continue
    };
    let upstream_reusable = upload == Upload::Complete && !upstream_close && !framing.is_eof();
    let conn = if next == Next::Continue {
        ConnHeader::KeepAlive
    } else {
        ConnHeader::Close
    };
    let out = serialize_response_head(head, ProxyMode::Forward, &framing, conn);
    client.write_all(&out).await.map_err(|_| Failure::Broken)?;
    copy_body(framing, urd, ubuf, client)
        .await
        .map_err(|_| Failure::Broken)?;
    client.flush().await.map_err(|_| Failure::Broken)?;
    Ok(Outcome {
        upstream_reusable,
        next,
    })
}

async fn exchange<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: (&mut R, &mut BytesMut, &mut W),
    upstream: &mut Upstream,
    request: &[u8],
    req_framing: MessageFraming,
    method: &str,
    keep_alive: bool,
) -> Result<Outcome, Failure> {
    let (crd, cbuf, cwr) = client;
    let Upstream {
        rd: urd,
        wr: uwr,
        buf: ubuf,
        ..
    } = upstream;
    write_request_head(uwr, request).await?;
    let (head, framing, upload) = {
        let mut response = pin!(read_final_response_head(
            urd,
            ubuf,
            method,
            MAX_RESPONSE_HEAD
        ));
        let early = if req_framing.has_body() {
            let upload_res = {
                let mut upload = pin!(async {
                    copy_body(req_framing, crd, cbuf, uwr).await?;
                    uwr.flush().await.map_err(CopyError::Sink)
                });
                tokio::select! {
                    biased;
                    res = response.as_mut() => Err(res?),
                    sent = upload.as_mut() => Ok(sent),
                }
            };
            match upload_res {
                Err(early_head) => Some(early_head),
                Ok(Ok(())) => None,
                Ok(Err(CopyError::Sink(_))) => {
                    Some(await_final_head(response.as_mut(), crd, cbuf).await?)
                }
                Ok(Err(CopyError::Source(_))) => return Err(Failure::BadGateway),
            }
        } else {
            None
        };
        match early {
            Some((head, framing)) => (head, framing, Upload::Aborted),
            None => {
                let (head, framing) = await_final_head(response.as_mut(), crd, cbuf).await?;
                (head, framing, Upload::Complete)
            }
        }
    };
    let writing = write_response(head, framing, (urd, ubuf), cwr, keep_alive, upload);
    if upload == Upload::Complete {
        tokio::select! {
            done = writing => done,
            () = watch_eof(crd, cbuf) => Err(Failure::Broken),
        }
    } else {
        writing.await
    }
}

fn with_url_credentials(mut headers: Headers, target: &Target) -> Headers {
    if let Some(userinfo) = &target.userinfo
        && headers.get("Authorization").is_none()
    {
        let encoded = base64::engine::general_purpose::STANDARD.encode(userinfo);
        headers.push("Authorization", format!("Basic {encoded}").as_bytes());
    }
    headers
}

impl<S: AsyncRead + AsyncWrite + Unpin> Session<'_, S> {
    pub(super) async fn forward(&mut self, request: Request) -> io::Result<Next> {
        let Request {
            head,
            framing,
            reuse:
                Reuse {
                    keep_alive,
                    after_error: error_next,
                },
        } = request;
        let outbound = match Outbound::new(
            &head.method,
            &head.target,
            head.headers,
            &framing,
            ProxyMode::Forward,
        ) {
            Ok(outbound) => outbound,
            Err(status) => return self.reply_error(head.minor, status, error_next).await,
        };
        let has_body = framing.has_body();
        let replayable = is_replayable(&head.method, &outbound.headers, has_body);
        let key = outbound.dial.key();

        loop {
            let (mut upstream, reused) = match self.upstreams.take(&key) {
                Some(upstream) => (upstream, true),
                None => match self
                    .upstreams
                    .dial(&outbound.dial, self.auth.client())
                    .await
                {
                    Ok(upstream) => (upstream, false),
                    Err(_) => return self.reply_error(head.minor, 502, error_next).await,
                },
            };
            match exchange(
                (&mut self.rd, &mut self.rbuf, &mut self.wr),
                &mut upstream,
                &outbound.wire,
                framing.clone(),
                &head.method,
                keep_alive,
            )
            .await
            {
                Ok(outcome) => {
                    if outcome.upstream_reusable {
                        self.upstreams.put(key, upstream);
                    }
                    return Ok(outcome.next);
                }
                // A second attempt cannot be `reused`: `take` removed the pool's only entry.
                Err(Failure::NothingWritten) if reused && !has_body => {}
                Err(Failure::NoResponse) if reused && replayable => {}
                Err(Failure::Broken) => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(_) => return self.reply_error(head.minor, 502, error_next).await,
            }
        }
    }

    pub(super) async fn upgrade(self, request: Request) -> io::Result<()> {
        let Request { head, framing, .. } = request;
        let Session {
            mut rd,
            mut wr,
            mut rbuf,
            upstreams,
            auth,
        } = self;
        let outbound = Outbound::new(
            &head.method,
            &head.target,
            head.headers,
            &framing,
            ProxyMode::Upgrade,
        )
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut upstream = upstreams.dial(&outbound.dial, auth.client()).await?;
        upstream.wr.write_all(&outbound.wire).await?;
        copy_body(framing, &mut rd, &mut rbuf, &mut upstream.wr).await?;
        upstream.wr.flush().await?;

        let (response, _) =
            read_response_head_bounded(&mut upstream.rd, &mut upstream.buf, MAX_RESPONSE_HEAD)
                .await?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
        let resp_framing = response_framing(
            response.minor,
            &head.method,
            response.status,
            &response.headers,
        )?;
        let switching = response.status == 101;
        let out = serialize_response_head(
            response,
            ProxyMode::Upgrade,
            &resp_framing,
            ConnHeader::Omit,
        );
        wr.write_all(&out).await?;
        if !switching {
            copy_body(resp_framing, &mut upstream.rd, &mut upstream.buf, &mut wr).await?;
            return wr.flush().await;
        }
        if !upstream.buf.is_empty() {
            wr.write_all(&upstream.buf).await?;
        }
        wr.flush().await?;
        if !rbuf.is_empty() {
            upstream.wr.write_all(&rbuf).await?;
            upstream.wr.flush().await?;
        }
        let mut client_stream = rd.unsplit(wr);
        let mut origin_stream = upstream.rd.unsplit(upstream.wr);
        let _ = copy_bidirectional(&mut client_stream, &mut origin_stream).await;
        Ok(())
    }

    async fn reply_error(&mut self, minor: u8, status: u16, next: Next) -> io::Result<Next> {
        let reply = super::status_response(minor, status, next);
        write_bounded_until(&mut self.wr, &reply, Instant::now() + HANDSHAKE_TIMEOUT).await?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn repeated_interim_1xx_responses_exhaust_cumulative_head_budget() {
        let interim = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
        let mut wire = Vec::new();
        for _ in 0..4 {
            wire.extend_from_slice(interim);
        }
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let mut reader = &wire[..];
        let mut ubuf = BytesMut::new();
        assert!(matches!(
            read_final_response_head(&mut reader, &mut ubuf, "GET", 200).await,
            Err(Failure::BadGateway)
        ));
    }

    #[tokio::test]
    async fn eof_after_an_interim_1xx_is_a_bad_gateway_not_a_silent_origin() {
        let wire = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
        let mut reader = &wire[..];
        let mut ubuf = BytesMut::new();
        assert!(matches!(
            read_final_response_head(&mut reader, &mut ubuf, "GET", MAX_RESPONSE_HEAD).await,
            Err(Failure::BadGateway)
        ));
    }

    #[tokio::test]
    async fn malformed_framing_on_interim_1xx_is_rejected() {
        let wire = b"HTTP/1.1 103 Early Hints\r\nContent-Length: 05\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let mut reader = &wire[..];
        let mut ubuf = BytesMut::new();
        assert!(matches!(
            read_final_response_head(&mut reader, &mut ubuf, "GET", MAX_RESPONSE_HEAD).await,
            Err(Failure::BadGateway)
        ));
    }
}
