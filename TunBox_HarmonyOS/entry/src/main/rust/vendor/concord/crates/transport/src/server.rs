//! The accepting ends of the HTTP carriers a profile's listeners serve, as mihomo's
//! listeners mount them on one HTTP server: a websocket upgrade at `ws-path`, gun streams
//! at the `grpc-service-name` path over HTTP/2, either with or without TLS beneath.

use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, PeekedStream, Tasks};
use h2::server::SendResponse;
use http::HeaderValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::gun::{gun_framed, service_path};
use crate::h2io::{H2Body, Incoming};
use crate::http1::{HeadReader, RequestPath, SimpleResponse, invalid, percent_decode};
use crate::ws::WsStream;
use crate::xhttp::XhttpServer;
use crate::xhttp::server::h1::{HeadRead, serve_h1};
use crate::xhttp::server::h2::{H2Request, handle_h2_request, send_h2_simple};
use crate::xhttp::server::parse::header_first;

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SETTINGS_FRAME: u8 = 0x4;

/// Go's `firstSettingsTimeout` (`net/http/internal/http2/server.go:59`): how long the
/// client's SETTINGS may trail its preface.
pub(crate) const FIRST_SETTINGS: Duration = Duration::from_secs(2);
/// x/net/http2 rejects more settings than this, or a repeated identifier (server.go:1618).
const MAX_SETTINGS: usize = 100;
/// mihomo's `http.Server{IdleTimeout}` for these carriers (`listener/sing_vmess/server.go:96`,
/// `listener/sing_vless/server.go:86`, `listener/trojan/server.go:82`), which Go's HTTP/2
/// server runs from the last stream's close (`server.go:804-806`, `:1590-1595`).
pub const IDLE: Duration = Duration::from_secs(30);
/// Go's `defaultMaxStreams` (`server.go:61`), the SETTINGS a Go server advertises.
const MAX_STREAMS: u32 = 250;
/// The HTTP/2 server receive buffers of metacubex/http `v0.1.8`, which mihomo's gun and ws
/// servers run on, per connection and per stream (`http2/config.go:104`, `:109`): what a
/// client may send that the server has not read. The client's larger windows
/// (`h2io::STREAM_WINDOW`, `h2io::CONN_WINDOW`) would let one user park a gigabyte.
const CONN_WINDOW: u32 = 1 << 20;
const STREAM_WINDOW: u32 = 1 << 20;
/// metacubex/http `v0.1.8`'s `DefaultMaxHeaderBytes` and the 4096 bytes past it its
/// `http.Server` reads before refusing a request head (`server.go:896`, `:905-906`).
pub(crate) const MAX_REQUEST_HEAD: usize = (1 << 20) + 4096;
/// Go's `goAwayTimeout` (`server.go:1345`): how long a connection told to go away lingers.
pub(crate) const GOAWAY_GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Default)]
pub struct HttpCarriers {
    pub ws_path: Option<String>,
    pub grpc_service_name: Option<String>,
    pub xhttp: Option<Arc<XhttpServer>>,
}

impl HttpCarriers {
    pub fn is_empty(&self) -> bool {
        self.ws_path.is_none() && self.grpc_service_name.is_none() && self.xhttp.is_none()
    }

    fn serves_h2(&self) -> bool {
        self.grpc_service_name.is_some() || self.xhttp.is_some()
    }

    fn serves_h1(&self) -> bool {
        self.ws_path.is_some() || self.xhttp.is_some()
    }

    /// What TLS offers in ALPN for these carriers, as mihomo sets `NextProtos`.
    pub fn alpn(&self) -> Vec<Vec<u8>> {
        let mut alpn = Vec::new();
        if self.serves_h2() {
            alpn.push(b"h2".to_vec());
        }
        if self.serves_h1() {
            alpn.push(b"http/1.1".to_vec());
        }
        alpn
    }
}

pub(crate) enum Version<'a> {
    Http1,
    Http2 { content_type: Option<&'a [u8]> },
}

pub(crate) struct Target<'a> {
    pub version: Version<'a>,
    pub method: &'a str,
    pub path: &'a RequestPath,
}

pub(crate) enum Carrier<'a> {
    /// With the decoded path past xhttp's own.
    Xhttp(&'a Arc<XhttpServer>, Vec<u8>),
    /// The connection's stream carrier: websocket over HTTP/1, gun over HTTP/2.
    Stream,
    /// An answer no handler is needed for.
    Reply(SimpleResponse),
}

impl HttpCarriers {
    /// The one decision of what answers a request. mihomo chains the handlers as xhttp,
    /// then gun, then the websocket path
    /// (`listener/sing_vless/server.go:167-239`): xhttp takes the paths under its own
    /// (`transport/xhttp/server.go:227-244`). Gun is served over HTTP/2 only.
    pub(crate) fn route(&self, target: Target<'_>) -> Carrier<'_> {
        if let Some(xhttp) = &self.xhttp
            && let Some(rest) = xhttp.under_path(target.path.decoded())
        {
            return Carrier::Xhttp(xhttp, rest.to_vec());
        }
        if let (Version::Http2 { content_type }, Some(name)) =
            (&target.version, &self.grpc_service_name)
            // mihomo `transport/gun/server.go:31-33`.
            && target.method == "POST"
            && target.path.decoded() == service_path(name).as_bytes()
            && content_type.is_some_and(|value| value.starts_with(b"application/grpc"))
        {
            return Carrier::Stream;
        }
        let websocket = self
            .ws_path
            .as_deref()
            .is_some_and(|pattern| path_matches(pattern, target.path.raw()));
        let reply = match target.version {
            _ if !websocket => SimpleResponse::not_found(),
            Version::Http1 => return Carrier::Stream,
            // `StreamUpgradedWebsocketConn` cannot hijack an HTTP/2 stream.
            Version::Http2 { .. } => SimpleResponse::error(
                500,
                "Internal Server Error",
                b"invalid connection, maybe HTTP/2\n",
            ),
        };
        Carrier::Reply(reply)
    }
}

/// Callback invoked by the inner protocol once its own header authentication succeeds, so
/// stateful carriers (xhttp) can release per-listener pre-auth budget immediately.
#[derive(Default)]
pub struct AuthHandle(Option<Box<dyn FnOnce() + Send>>);

impl AuthHandle {
    pub fn noop() -> Self {
        AuthHandle(None)
    }

    pub(crate) fn from_fn(f: impl FnOnce() + Send + 'static) -> Self {
        AuthHandle(Some(Box::new(f)))
    }

    pub fn mark_authenticated(self) {
        if let Some(f) = self.0 {
            f();
        }
    }
}

pub type OnStream = Arc<dyn Fn(BoxStream, AuthHandle) + Send + Sync>;

/// Serves the carriers on one accepted connection. A websocket hands its one stream to
/// `on_stream` before this returns; an HTTP/2 or xhttp HTTP/1.1 connection runs on
/// `tasks` and hands on a stream for each tunnel request.
pub async fn accept(
    mut stream: BoxStream,
    carriers: &HttpCarriers,
    tasks: &Tasks,
    on_stream: OnStream,
) -> io::Result<()> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut head = vec![0u8; H2_PREFACE.len()];
    let mut have = 0;
    timeout_at(deadline, async {
        while have < head.len() {
            let n = stream
                .read(head.get_mut(have..).unwrap_or_default())
                .await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            have += n;
            if head.get(..have) != H2_PREFACE.get(..have) {
                break;
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "carrier handshake timed out"))??;
    head.truncate(have);
    if head.as_slice() == H2_PREFACE {
        if !carriers.serves_h2() {
            return Err(invalid("HTTP/2 is not served"));
        }
        let settings_deadline = deadline.min(Instant::now() + FIRST_SETTINGS);
        let stream: BoxStream = Box::new(PeekedStream::new(head, stream));
        tasks.spawn(serve_h2(
            stream,
            carriers.clone(),
            tasks.clone(),
            on_stream,
            settings_deadline,
        ));
        return Ok(());
    }
    if !carriers.serves_h1() {
        return Err(invalid("HTTP/1 is not served"));
    }
    let mut stream: BoxStream = Box::new(PeekedStream::new(head, stream));
    let mut reader = HeadReader::with_limit(MAX_REQUEST_HEAD);
    let first_head = timeout_at(deadline, reader.read_head(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/1 request head timed out"))??;
    let first = HeadRead {
        head: first_head,
        rest: reader.into_rest(),
        deadline,
    };
    let serving = serve_h1(stream, first, carriers.clone(), tasks.clone(), on_stream);
    if carriers.xhttp.is_some() {
        tasks.spawn(async move {
            let _ = serving.await;
        });
        return Ok(());
    }
    // A websocket's one stream is handed on before this returns.
    serving.await
}

/// Go's `ServeMux`: pattern and path are compared segment by segment, each unescaped on its
/// own (`pattern.go:148`, `routing_tree.go:205`), and a pattern ending in `/` takes the paths
/// under it.
fn path_matches(pattern: &str, raw_path: &[u8]) -> bool {
    let unescape = |segment: &[u8]| percent_decode(segment).unwrap_or_else(|_| segment.into());
    let (pattern, subtree) = match pattern.strip_suffix('/') {
        Some(pattern) => (pattern, true),
        None => (pattern, false),
    };
    let mut segments = raw_path.split(|&b| b == b'/');
    let head = pattern.split('/').all(|expected| {
        segments
            .next()
            .is_some_and(|segment| unescape(segment) == unescape(expected.as_bytes()))
    });
    head && segments.next().is_some() == subtree
}

pub(crate) async fn write_all_timed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> io::Result<()> {
    timeout(HANDSHAKE_TIMEOUT, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http1 write timed out"))?
}

/// mihomo's `StreamUpgradedWebsocketConn`: any request at the path is upgraded; one
/// asking for `websocket` without `Sec-WebSocket-Key` is v2ray's HTTP upgrade and carries
/// raw bytes after, and `Sec-WebSocket-Protocol` may carry the first bytes as Xray's early
/// data. The caller's deadline bounds the reply.
pub(crate) async fn upgrade_parsed(
    mut stream: BoxStream,
    headers: &[(String, Vec<u8>)],
    rest: Vec<u8>,
) -> io::Result<BoxStream> {
    let key = header_first(headers, "Sec-WebSocket-Key").unwrap_or_default();
    // `IsV2rayHttpUpdate` (mihomo `transport/vmess/websocket.go:545-551`).
    let raw = header_first(headers, "Upgrade") == Some(b"websocket") && key.is_empty();
    let mut response = String::from(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n",
    );
    if !raw {
        response.push_str(&format!("Sec-Websocket-Accept: {}\r\n", accept_key(key)));
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    let early = header_first(headers, "Sec-WebSocket-Protocol")
        .and_then(decode_early_data)
        .unwrap_or_default();
    let inner: BoxStream = if rest.is_empty() {
        stream
    } else {
        Box::new(PeekedStream::new(rest, stream))
    };
    let carried: BoxStream = if raw {
        inner
    } else {
        Box::new(WsStream::new(inner, false))
    };
    Ok(if early.is_empty() {
        carried
    } else {
        Box::new(PeekedStream::new(early, carried))
    })
}

/// `GetWebSocketSecAccept` (mihomo `common/net/websocket.go:135-142`): the key fills 24
/// bytes, padded with zeros or cut.
fn accept_key(key: &[u8]) -> String {
    let mut nonce = [0u8; 24];
    for (slot, byte) in nonce.iter_mut().zip(key) {
        *slot = *byte;
    }
    let mut context = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(&nonce);
    context.update(WS_GUID);
    STANDARD.encode(context.finish().as_ref())
}

fn decode_early_data(value: &[u8]) -> Option<Vec<u8>> {
    let url_safe: Vec<u8> = value
        .iter()
        .filter(|&&c| c != b'=')
        .map(|&c| match c {
            b'+' => b'-',
            b'/' => b'_',
            other => other,
        })
        .collect();
    URL_SAFE_NO_PAD.decode(url_safe).ok()
}

pub(crate) fn server_builder() -> h2::server::Builder {
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(u32::try_from(MAX_REQUEST_HEAD).unwrap_or(u32::MAX));
    builder
}

/// Resolves once no stream has been open for [`IDLE`].
async fn idle(open: &mut watch::Receiver<usize>) {
    loop {
        if *open.borrow_and_update() == 0 {
            if timeout(IDLE, open.changed()).await.is_err() {
                return;
            }
        } else {
            let _ = open.changed().await;
        }
    }
}

pub(crate) enum H2Deadline {
    Preface(Instant),
    Settings(Instant),
}

enum FirstFrame {
    Preface {
        left: usize,
        settings_by: Option<Instant>,
    },
    Settings {
        deadline: Pin<Box<Sleep>>,
        partial: Vec<u8>,
    },
    Done,
}

/// h2 checks standard setting values but accepts other frame types first. Also enforce
/// x/net's count, duplicate and NO_RFC7540_PRIORITIES checks before admitting a stream.
fn complete_settings(mut frame: impl Buf) -> io::Result<bool> {
    if frame.remaining() < 9 {
        return Ok(false);
    }
    let len = frame.get_uint(3) as usize;
    let kind = frame.get_u8();
    let ack = frame.get_u8() & 1 != 0;
    let stream = frame.get_u32() & 0x7fff_ffff;
    if kind != SETTINGS_FRAME || stream != 0 || (ack && len != 0) || !len.is_multiple_of(6) {
        return Err(invalid("invalid initial HTTP/2 SETTINGS header"));
    }
    let mut ids = [0; MAX_SETTINGS];
    let ids = ids
        .get_mut(..len / 6)
        .ok_or_else(|| invalid("too many HTTP/2 settings"))?;
    if frame.remaining() < len {
        return Ok(false);
    }
    for id in ids.iter_mut() {
        *id = frame.get_u16();
        let value = frame.get_u32();
        if *id == 9 && value > 1 {
            return Err(invalid("invalid SETTINGS_NO_RFC7540_PRIORITIES"));
        }
    }
    ids.sort_unstable();
    if ids.array_windows().any(|[a, b]| a == b) {
        return Err(invalid("duplicate initial HTTP/2 setting"));
    }
    Ok(true)
}

/// Bounds stalled writes on an HTTP/2 server transport: if `poll_write` or `poll_flush`
/// makes no forward progress for [`HANDSHAKE_TIMEOUT`], fail with `TimedOut` so the server
/// tears down the connection and drops any queued response frames in `h2`'s send buffer.
struct WriteTimeoutStream {
    inner: BoxStream,
    stall: Option<Pin<Box<Sleep>>>,
    first: FirstFrame,
}

impl WriteTimeoutStream {
    fn new(inner: BoxStream, settings_by: Option<Instant>) -> Self {
        Self {
            inner,
            stall: None,
            first: FirstFrame::Preface {
                left: H2_PREFACE.len(),
                settings_by,
            },
        }
    }

    fn poll_stall(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let timer = self
            .stall
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT)));
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "http2 write stalled",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn finish_write(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match poll {
            Poll::Ready(res) => {
                self.stall = None;
                Poll::Ready(res)
            }
            Poll::Pending => match self.poll_stall(cx) {
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                _ => Poll::Pending,
            },
        }
    }
}

impl AsyncRead for WriteTimeoutStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let inner = Pin::new(&mut this.inner);
        let before = buf.filled().len();
        let mut settings_start = before;
        match &mut this.first {
            FirstFrame::Done => return inner.poll_read(cx, buf),
            FirstFrame::Preface { left, settings_by } => {
                // h2 flushes the server SETTINGS before reading the client magic.
                ready!(inner.poll_read(cx, buf))?;
                settings_start += *left;
                *left = settings_start.saturating_sub(buf.filled().len());
                if *left == 0 {
                    let until = settings_by.unwrap_or_else(|| Instant::now() + FIRST_SETTINGS);
                    this.first = FirstFrame::Settings {
                        deadline: Box::pin(tokio::time::sleep_until(until)),
                        partial: Vec::new(),
                    };
                }
            }
            FirstFrame::Settings { deadline, .. } => {
                if deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                ready!(inner.poll_read(cx, buf))?;
            }
        }
        if let FirstFrame::Settings { partial, .. } = &mut this.first {
            let bytes = buf.filled().get(settings_start..).unwrap_or_default();
            match complete_settings(Buf::chain(partial.as_slice(), bytes)) {
                Ok(true) => this.first = FirstFrame::Done,
                Ok(false) => partial.extend_from_slice(bytes),
                Err(err) => {
                    buf.set_filled(before);
                    return Poll::Ready(Err(err));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WriteTimeoutStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.finish_write(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.finish_write(cx, poll)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                this.stall = None;
                Poll::Ready(res)
            }
            Poll::Pending => this.poll_stall(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) type OpenStreams = Arc<watch::Sender<usize>>;

/// One open stream of an HTTP/2 connection, given back when dropped.
pub(crate) struct Counted(OpenStreams);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n = n.saturating_sub(1));
    }
}

pub(crate) fn count_stream(count: &OpenStreams) -> Counted {
    count.send_modify(|n| *n += 1);
    Counted(Arc::clone(count))
}

/// Accepts the streams of an HTTP/2 server connection until it fails, a write stalls, or no
/// stream has been open for [`IDLE`].
pub(crate) async fn serve_h2_streams(
    builder: h2::server::Builder,
    stream: BoxStream,
    deadline: H2Deadline,
    mut on_request: impl FnMut(http::Request<h2::RecvStream>, SendResponse<Bytes>, &OpenStreams),
) {
    // Gun and XHTTP already read the magic to distinguish HTTP/2 from HTTP/1.
    let (handshake_deadline, settings_by) = match deadline {
        H2Deadline::Preface(by) => (by, None),
        H2Deadline::Settings(by) => (by, Some(by)),
    };
    let handshake = builder.handshake::<_, Bytes>(WriteTimeoutStream::new(stream, settings_by));
    let Ok(Ok(mut connection)) = timeout_at(handshake_deadline, handshake).await else {
        return;
    };
    let (count, mut open) = watch::channel(0usize);
    let count = Arc::new(count);
    loop {
        let accepted = tokio::select! {
            accepted = connection.accept() => accepted,
            () = idle(&mut open) => break,
        };
        let Some(Ok((request, respond))) = accepted else {
            return;
        };
        on_request(request, respond, &count);
    }
    connection.graceful_shutdown();
    let _ = timeout(
        GOAWAY_GRACE,
        std::future::poll_fn(|cx| connection.poll_closed(cx)),
    )
    .await;
}

async fn serve_h2(
    stream: BoxStream,
    carriers: HttpCarriers,
    tasks: Tasks,
    on_stream: OnStream,
    handshake_deadline: Instant,
) {
    let conn_cancel = CancellationToken::new();
    let _cancel_guard = conn_cancel.clone().drop_guard();
    let on_request =
        |request: http::Request<_>, mut respond: SendResponse<_>, count: &OpenStreams| {
            let request = match H2Request::new(request) {
                Ok(request) => request,
                Err((method, refusal)) => {
                    send_h2_simple(&mut respond, method == http::Method::HEAD, refusal);
                    return;
                }
            };
            match carriers.route(request.target()) {
                Carrier::Xhttp(xhttp, rest) => {
                    let counted = count_stream(count);
                    tasks.spawn(handle_h2_request(
                        request,
                        respond,
                        (xhttp.clone(), rest),
                        tasks.clone(),
                        on_stream.clone(),
                        conn_cancel.clone(),
                        counted,
                    ));
                    return;
                }
                Carrier::Reply(reply) => {
                    send_h2_simple(&mut respond, request.head_only(), reply);
                    return;
                }
                Carrier::Stream => {}
            }
            let body = request.into_body();
            let mut response = http::Response::new(());
            let headers = response.headers_mut();
            let grpc = HeaderValue::from_static("application/grpc");
            headers.insert(http::header::CONTENT_TYPE, grpc);
            headers.insert(http::header::TE, HeaderValue::from_static("trailers"));
            let Ok(send) = respond.send_response(response, false) else {
                return;
            };
            let body = H2Body::new(send, Incoming::Body(body)).holding(count_stream(count));
            on_stream(gun_framed(body), AuthHandle::noop());
        };
    serve_h2_streams(
        server_builder(),
        stream,
        H2Deadline::Settings(handshake_deadline),
        on_request,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xhttp::server::parse::parse_h1_head;
    use tokio::io::DuplexStream;

    #[test]
    fn the_accept_key_is_rfc_6455s() {
        assert_eq!(
            accept_key(b"dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    fn answer(carriers: &HttpCarriers, h2: Option<&str>, method: &str, uri: &str) -> String {
        let raw_path = uri.split_once('?').map_or(uri, |(path, _)| path);
        let path = RequestPath::parse(raw_path.as_bytes()).unwrap();
        let target = Target {
            version: match h2 {
                Some(content_type) => Version::Http2 {
                    content_type: Some(content_type.as_bytes()),
                },
                None => Version::Http1,
            },
            method,
            path: &path,
        };
        match carriers.route(target) {
            Carrier::Xhttp(..) => "xhttp".into(),
            Carrier::Stream => "stream".into(),
            Carrier::Reply(reply) => {
                format!("{} {}", reply.status, String::from_utf8_lossy(&reply.body))
            }
        }
    }

    const NOT_FOUND: &str = "404 404 page not found\n";
    const GRPC: Option<&str> = Some("application/grpc");

    fn carriers(ws: Option<&str>, gun: Option<&str>, xhttp: bool) -> HttpCarriers {
        let xhttp = xhttp.then(|| {
            XhttpServer::new(concord_common::xhttp::XhttpServerOptions {
                path: "/x".into(),
                ..Default::default()
            })
        });
        HttpCarriers {
            ws_path: ws.map(str::to_owned),
            grpc_service_name: gun.map(str::to_owned),
            xhttp,
        }
    }

    #[test]
    fn requests_fall_through_the_carriers_as_mihomos_handlers_chain() {
        let all = carriers(Some("/ws"), Some("gun"), true);
        let alone = carriers(None, None, true);
        for h2 in [None, GRPC] {
            assert_eq!(answer(&all, h2, "POST", "/x/s"), "xhttp");
            assert_eq!(answer(&all, h2, "GET", "/other"), NOT_FOUND);
            assert_eq!(answer(&alone, h2, "GET", "/other"), NOT_FOUND);
            assert_eq!(answer(&alone, h2, "GET", "//other"), NOT_FOUND);
        }
        assert_eq!(answer(&all, None, "GET", "/ws"), "stream");
        assert_eq!(answer(&all, GRPC, "POST", "/gun/Tun"), "stream");
        assert_eq!(answer(&all, None, "POST", "/gun/Tun"), NOT_FOUND);
        // No hijack over HTTP/2.
        let ws_xhttp = carriers(Some("/ws"), None, true);
        assert_eq!(
            answer(&ws_xhttp, GRPC, "GET", "/ws"),
            "500 invalid connection, maybe HTTP/2\n"
        );
        let gun_xhttp = carriers(None, Some("gun"), true);
        assert_eq!(answer(&gun_xhttp, None, "GET", "/other"), NOT_FOUND);
    }

    #[test]
    fn gun_alone_answers_everything_else_with_gos_404() {
        let gun = carriers(None, Some("gun"), false);
        assert_eq!(answer(&gun, GRPC, "GET", "/gun/Tun"), NOT_FOUND);
        assert_eq!(answer(&gun, GRPC, "POST", "//gun/Tun"), NOT_FOUND);
        assert_eq!(
            answer(&gun, Some("text/plain"), "POST", "/gun/Tun"),
            NOT_FOUND
        );
        let Carrier::Reply(reply) = gun.route(Target {
            version: Version::Http2 { content_type: None },
            method: "POST",
            path: &RequestPath::parse(b"/gun/Tun").unwrap(),
        }) else {
            panic!("not gun");
        };
        let headers: Vec<_> = reply
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        assert_eq!(
            headers,
            [
                ("Content-Type", &b"text/plain; charset=utf-8"[..]),
                ("X-Content-Type-Options", &b"nosniff"[..]),
            ]
        );
        // Paths compare as bytes: `%FF` is not U+FFFD.
        let replaced = carriers(None, Some("/g\u{FFFD}"), false);
        assert_eq!(answer(&replaced, GRPC, "POST", "/g%EF%BF%BD"), "stream");
        assert_eq!(answer(&replaced, GRPC, "POST", "/g%FF"), NOT_FOUND);
    }

    #[test]
    fn only_the_configured_path_is_served_and_nothing_redirects() {
        let ws = carriers(Some("/ws/"), None, false);
        for path in ["/ws", "//ws/x", "//a/./../ws/x"] {
            assert_eq!(answer(&ws, None, "GET", path), NOT_FOUND, "{path}");
        }
        assert_eq!(answer(&ws, None, "GET", "/ws/x?q=1"), "stream");
    }

    async fn ws_only_at(
        pattern: &str,
        request: &[u8],
    ) -> (Option<BoxStream>, String, DuplexStream) {
        let (mut client, server) = tokio::io::duplex(4096);
        let carriers = carriers(Some(pattern), None, false);
        client.write_all(request).await.unwrap();
        let tasks = Tasks::current(Default::default(), Default::default());
        let (streams, mut opened) = tokio::sync::mpsc::unbounded_channel();
        let on_stream: OnStream = Arc::new(move |stream, _| drop(streams.send(stream)));
        let _ = accept(Box::new(server), &carriers, &tasks, on_stream).await;
        let mut reply = Vec::new();
        while !reply.windows(4).any(|w| w == b"\r\n\r\n") {
            reply.push(client.read_u8().await.unwrap());
        }
        let stream = opened.try_recv().ok();
        if stream.is_none() {
            client.read_to_end(&mut reply).await.unwrap();
        }
        (stream, String::from_utf8_lossy(&reply).into_owned(), client)
    }

    async fn ws_only(request: &[u8]) -> (bool, String) {
        let (stream, reply, _client) = ws_only_at("/%61%20b", request).await;
        (stream.is_some(), reply)
    }

    #[tokio::test]
    async fn a_websocket_only_listener_matches_the_unescaped_path() {
        let (served, reply) = ws_only(b"GET /a%20b HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(served);
        assert!(
            reply.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{reply}"
        );
        let (served, reply) = ws_only(b"GET /other HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(!served);
        assert!(reply.starts_with("HTTP/1.1 404 Not Found\r\n"), "{reply}");
        let (stream, reply, _client) =
            ws_only_at("/a/b", b"GET /a%2Fb HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(stream.is_none());
        assert!(reply.starts_with("HTTP/1.1 404 Not Found\r\n"), "{reply}");
    }

    #[tokio::test]
    async fn heads_are_refused_in_gos_words() {
        let plain = "\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n";
        for (request, status, body) in [
            (
                "GET /a%20b HTTP/1.1\r\n\r\n",
                "400 Bad Request: missing required Host header",
                "400 Bad Request: missing required Host header",
            ),
            (
                "GET /a%20b HTTP/1.1\r\nHost: a b\r\n\r\n",
                "400 Bad Request: malformed Host header",
                "400 Bad Request: malformed Host header",
            ),
            (
                "GET /a%20b HTTP/1.0\r\nHost: x\r\nHost: x\r\n\r\n",
                "400 Bad Request",
                "400 Bad Request",
            ),
            (
                "GET /a%20b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n",
                "501 Not Implemented",
                "Unsupported transfer encoding",
            ),
        ] {
            let (served, reply) = ws_only(request.as_bytes()).await;
            assert!(!served, "{request}");
            assert_eq!(reply, format!("HTTP/1.1 {status}{plain}{body}"));
        }
        for request in [
            "CONNECT /a%20b HTTP/1.1\r\n\r\n",
            "GET /a%20b HTTP/1.0\r\nTransfer-Encoding: gzip\r\n\r\n",
            "GET http://y/a%20b HTTP/1.1\r\nHost: x\r\n\r\n",
        ] {
            assert!(ws_only(request.as_bytes()).await.0, "{request}");
        }
        let head = parse_h1_head(
            b"POST http://y/p HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\
              Transfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap();
        assert_eq!(head.host, b"y");
        assert_eq!(format!("{:?}", head.framing), "Chunked");
    }

    #[tokio::test]
    async fn a_websocket_only_listener_takes_header_bytes_past_ascii() {
        let (served, reply) =
            ws_only(b"GET /a%20b HTTP/1.1\r\nHost: x\r\nX-Raw: \xff\r\n\r\n").await;
        assert!(served);
        assert!(
            reply.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{reply}"
        );
    }

    #[tokio::test]
    async fn only_a_websocket_upgrade_without_a_key_carries_raw_bytes() {
        // A masked binary frame holding "hi".
        const FRAME: &[u8] = &[0x82, 0x82, 0, 0, 0, 0, b'h', b'i'];
        for (headers, accept) in [
            ("Upgrade: websocket\r\n", None),
            (
                "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
                Some("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ),
            ("", Some("X7sdFi1aZDLMcFz+yURsFmFjwvU=")),
        ] {
            let request = format!("GET /ws HTTP/1.1\r\nHost: x\r\n{headers}\r\n");
            let (stream, reply, mut client) = ws_only_at("/ws", request.as_bytes()).await;
            let sent = reply
                .lines()
                .find_map(|line| line.strip_prefix("Sec-Websocket-Accept: "));
            assert_eq!(sent, accept, "{headers}");
            client.write_all(FRAME).await.unwrap();
            let expected = if accept.is_some() { &b"hi"[..] } else { FRAME };
            let mut got = vec![0; expected.len()];
            stream.unwrap().read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected, "{headers}");
        }
    }

    #[test]
    fn paths_match_as_gos_serve_mux_does() {
        assert!(path_matches("/ws", b"/ws"));
        assert!(!path_matches("/ws", b"/ws/x"));
        assert!(path_matches("/ws/", b"/ws/x"));
        assert!(path_matches("/ws/", b"/ws/x/y"));
        assert!(path_matches("/ws/", b"/ws/"));
        assert!(!path_matches("/ws/", b"/ws"));
        assert!(path_matches("/", b"/anything"));
        assert!(path_matches("/a%20b", b"/a%20b"));
        assert!(path_matches("/%61%20b", b"/a%20b"));
        assert!(path_matches("/a/b", b"/a/b"));
        assert!(!path_matches("/a/b", b"/a%2Fb"));
    }

    fn grpc(name: &str) -> HttpCarriers {
        HttpCarriers {
            ws_path: None,
            grpc_service_name: Some(name.to_owned()),
            xhttp: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn settings_read_with_the_preface_are_checked_in_full() {
        for extra in [4, 9, 14, 15] {
            for value in [2, 1] {
                let frame = [0, 0, 6, SETTINGS_FRAME, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, value];
                let wire = [H2_PREFACE.as_slice(), &frame].concat();
                let (mut client, server) = tokio::io::duplex(64);
                let mut stream = WriteTimeoutStream::new(Box::new(server), None);
                client.write_all(&wire).await.unwrap();
                let mut got = vec![0; wire.len()];
                let (first, rest) = got.split_at_mut(H2_PREFACE.len() + extra);
                let result = async {
                    stream.read_exact(first).await?;
                    stream.read_exact(rest).await
                }
                .await;
                if value == 2 {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                } else {
                    result.unwrap();
                    assert_eq!(got, wire);
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    client.write_all(b"x").await.unwrap();
                    assert_eq!(stream.read_u8().await.unwrap(), b'x');
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn gun_and_xhttp_bound_the_whole_first_settings_frame() {
        for (carrier, delay) in [(grpc("g"), 0), (carriers(None, None, true), 14)] {
            let (mut client, server) = tokio::io::duplex(4096);
            let tasks = Tasks::current(Default::default(), Default::default());
            let on_stream: OnStream = Arc::new(|_, _| panic!("incomplete SETTINGS"));
            let start = Instant::now();
            let (accepted, ()) = tokio::join!(
                accept(Box::new(server), &carrier, &tasks, on_stream),
                async {
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    client.write_all(H2_PREFACE).await.unwrap();
                    client
                        .write_all(&[0, 0, 6, SETTINGS_FRAME, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                },
            );
            accepted.unwrap();
            let limit = start + Duration::from_secs(15.min(delay + 2));
            tokio::time::sleep_until(limit - Duration::from_millis(500)).await;
            client.write_all(&[0, 3, 0, 0, 0]).await.unwrap();
            timeout_at(
                limit + Duration::from_millis(100),
                client.read_to_end(&mut Vec::new()),
            )
            .await
            .expect("the SETTINGS body outlived its deadline")
            .unwrap();
            assert!(Instant::now() >= limit);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_only_the_preface_is_closed() {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(H2_PREFACE).await.unwrap();
        let start = Instant::now();
        let tasks = Tasks::current(Default::default(), Default::default());
        let on_stream: OnStream = Arc::new(|_, _| panic!("no stream was opened"));
        accept(Box::new(server), &grpc("g"), &tasks, on_stream)
            .await
            .unwrap();
        let mut header = [0; 9];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(header[3], SETTINGS_FRAME);
        assert!(start.elapsed() < FIRST_SETTINGS);
        client.read_to_end(&mut Vec::new()).await.unwrap();
        assert!((FIRST_SETTINGS..Duration::from_millis(2100)).contains(&start.elapsed()));
    }

    #[tokio::test]
    async fn a_head_reply_states_its_length_and_sends_no_body() {
        let request = b"HEAD /other HTTP/1.1\r\nHost: x\r\n\r\n";
        let (served, reply) = ws_only(request).await;
        assert!(!served);
        assert!(reply.contains("\r\nContent-Length: 19\r\n"), "{reply}");
        assert_eq!(reply.find("\r\n\r\n"), Some(reply.len() - 4), "{reply}");
        let (_, reply) = ws_only(b"GET /other HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(reply.ends_with("\r\n\r\n404 page not found\n"), "{reply}");
        assert!(reply.contains("\r\nContent-Length: 19\r\n"), "{reply}");

        let (client, server) = tokio::io::duplex(1 << 16);
        let tasks = Tasks::current(Default::default(), Default::default());
        let on_stream: OnStream = Arc::new(|_, _| {});
        let (mut requests, connection) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(connection);
        accept(Box::new(server), &grpc("g"), &tasks, on_stream)
            .await
            .unwrap();
        for (method, uri, status, length, sent_body) in [
            ("HEAD", "https://x/other", 404, Some("19"), ""),
            (
                "GET",
                "https://x/other",
                404,
                Some("19"),
                "404 page not found\n",
            ),
            ("HEAD", "https://x/%zz", 400, Some("12"), ""),
            ("GET", "https://x/%zz", 400, Some("12"), "bad request\n"),
        ] {
            let request = http::Request::builder()
                .method(method)
                .uri(uri)
                .body(())
                .unwrap();
            let (response, _) = requests.send_request(request, true).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), status, "{method} {uri}");
            let sent = response.headers().get("content-length");
            assert_eq!(sent.map(|v| v.to_str().unwrap()), length);
            let mut body = response.into_body();
            // HEAD ends on its headers, with no DATA frame after them.
            assert_eq!(body.is_end_stream(), method == "HEAD", "{method} {uri}");
            let mut got = Vec::new();
            while let Some(chunk) = body.data().await {
                got.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(got, sent_body.as_bytes(), "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn gun_matches_the_unescaped_path() {
        let (client, server) = tokio::io::duplex(1 << 16);
        let tasks = Tasks::current(Default::default(), Default::default());
        let on_stream: OnStream = Arc::new(|_, _| {});
        let carriers = grpc("gun");
        let (mut requests, connection) = h2::client::handshake(client).await.unwrap();
        tokio::spawn(connection);
        accept(Box::new(server), &carriers, &tasks, on_stream)
            .await
            .unwrap();
        let request = http::Request::post("https://x/%67un/Tun")
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let (response, _body) = requests.send_request(request, false).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
    }

    #[tokio::test(start_paused = true)]
    async fn an_http2_connection_closes_once_no_stream_has_been_open_for_the_idle_timeout() {
        let (client, server) = tokio::io::duplex(1 << 16);
        let (streams, mut opened) = tokio::sync::mpsc::unbounded_channel();
        let on_stream: OnStream = Arc::new(move |stream, _| drop(streams.send(stream)));
        let tasks = Tasks::current(Default::default(), Default::default());
        let (mut requests, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        accept(Box::new(server), &grpc("g"), &tasks, on_stream)
            .await
            .unwrap();
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://x{}", service_path("g")))
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let (response, _upload) = requests.send_request(request, false).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
        let stream = opened.recv().await.unwrap();

        tokio::time::sleep(IDLE * 3).await;
        assert!(!driver.is_finished());
        drop(stream);
        let quiet = tokio::time::Instant::now();
        driver.await.unwrap().unwrap();
        assert!(quiet.elapsed() >= IDLE);
        assert!(quiet.elapsed() < IDLE + GOAWAY_GRACE * 2);
    }

    #[tokio::test]
    async fn an_upgrade_head_past_gos_limit_is_refused() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let writer = tokio::spawn(async move {
            let filler = format!("X-Pad: {}\r\n", "a".repeat(1000));
            let _ = client.write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\n").await;
            for _ in 0..MAX_REQUEST_HEAD / filler.len() + 1 {
                if client.write_all(filler.as_bytes()).await.is_err() {
                    break;
                }
            }
            client
        });
        let on_stream: OnStream = Arc::new(|_, _| panic!("an oversized head was upgraded"));
        let tasks = Tasks::current(Default::default(), Default::default());
        let ws = carriers(Some("/ws"), None, false);
        let err = accept(Box::new(server), &ws, &tasks, on_stream)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(writer.await.unwrap());
    }

    #[test]
    fn early_data_decodes_either_base64_alphabet() {
        assert_eq!(decode_early_data(b"aGk"), Some(b"hi".to_vec()));
        assert_eq!(decode_early_data(b"+/8="), Some(vec![0xfb, 0xff]));
    }

    #[tokio::test(start_paused = true)]
    async fn write_timeout_stream_forwards_vectored_writes_and_times_out_when_stalled() {
        struct VectoredStallStream {
            block: bool,
            vectored_calls: usize,
        }
        impl AsyncRead for VectoredStallStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for VectoredStallStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                this.vectored_calls += 1;
                if this.block {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(bufs.iter().map(|b| b.len()).sum()))
                }
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl concord_common::Stream for VectoredStallStream {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        let mut ok_stream = WriteTimeoutStream::new(
            Box::new(VectoredStallStream {
                block: false,
                vectored_calls: 0,
            }),
            None,
        );
        assert!(ok_stream.is_write_vectored());
        let bufs = [IoSlice::new(b"head"), IoSlice::new(b"payload")];
        let written =
            std::future::poll_fn(|cx| Pin::new(&mut ok_stream).poll_write_vectored(cx, &bufs))
                .await
                .unwrap();
        assert_eq!(written, 11);

        let mut stalled = WriteTimeoutStream::new(
            Box::new(VectoredStallStream {
                block: true,
                vectored_calls: 0,
            }),
            None,
        );
        assert!(stalled.is_write_vectored());
        let start = tokio::time::Instant::now();
        let err = std::future::poll_fn(|cx| Pin::new(&mut stalled).poll_write_vectored(cx, &bufs))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= HANDSHAKE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn ws_accept_shares_a_single_handshake_deadline_across_preface_and_head() {
        let (mut client, server) = tokio::io::duplex(4096);
        let carriers = HttpCarriers {
            ws_path: Some("/ws".to_owned()),
            grpc_service_name: None,
            xhttp: None,
        };
        let on_stream: OnStream = Arc::new(|_, _| panic!("timed-out upgrade must not open stream"));
        let tasks = Tasks::current(Default::default(), Default::default());
        let start = tokio::time::Instant::now();
        let accept_task =
            tokio::spawn(
                async move { accept(Box::new(server), &carriers, &tasks, on_stream).await },
            );

        // Spend 10 s before sending the first non-H2 bytes, then stall the rest of the HTTP head.
        // With a single shared HANDSHAKE_TIMEOUT (15 s) deadline, accept must time out at 15 s
        // rather than granting a fresh 15 s window (25 s total) for the HTTP head phase.
        tokio::time::sleep(Duration::from_secs(10)).await;
        client.write_all(b"GET /ws HTTP/1.1\r\n").await.unwrap();
        let err = accept_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < HANDSHAKE_TIMEOUT + Duration::from_secs(1),
            "accept stacked separate deadlines: elapsed {:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_websocket_only_listener_bounds_a_stalled_upgrade_reply() {
        // The reply does not fit the buffer and the client never reads it.
        let (mut client, server) = tokio::io::duplex(32);
        let carriers = HttpCarriers {
            ws_path: Some("/ws".to_owned()),
            ..HttpCarriers::default()
        };
        let tasks = Tasks::current(Default::default(), Default::default());
        let on_stream: OnStream = Arc::new(|_, _| panic!("timed-out upgrade must not open stream"));
        let accepting =
            tokio::spawn(
                async move { accept(Box::new(server), &carriers, &tasks, on_stream).await },
            );
        client
            .write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let start = tokio::time::Instant::now();
        let err = accepting.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() <= HANDSHAKE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn xhttp_cohosted_first_ws_upgrade_shares_accept_deadline() {
        use tokio_util::sync::CancellationToken;
        use tokio_util::task::TaskTracker;

        let xhttp = XhttpServer::new(concord_common::xhttp::XhttpServerOptions {
            path: "/xhttp".into(),
            ..Default::default()
        });
        let carriers = HttpCarriers {
            ws_path: Some("/ws".to_owned()),
            grpc_service_name: None,
            xhttp: Some(xhttp),
        };
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let on_stream: OnStream = Arc::new(|_, _| panic!("timed-out upgrade must not open stream"));

        // Tiny 32 B duplex stalls upgrade_parsed's 101 Switching Protocols reply write.
        let (mut client, server) = tokio::io::duplex(32);
        let accept_task = tokio::spawn({
            let tasks = tasks.clone();
            async move { accept(Box::new(server), &carriers, &tasks, on_stream).await }
        });

        // Let accept() start at t=0 and arm its 15 s deadline before advancing 10 s.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let ws_head = b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let writer = tokio::spawn(async move {
            client.write_all(ws_head).await.unwrap();
            client
        });
        accept_task.await.unwrap().unwrap();
        let _client = writer.await.unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(tracker.len(), 1, "serve_h1 should be blocked writing 101");

        tokio::time::advance(Duration::from_millis(4900)).await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), 1, "first WS upgrade closed too early");

        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            tracker.is_empty(),
            "xhttp-cohosted first WS upgrade must share accept's 15 s deadline (not reset to 25 s)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn h2_handshake_shares_first_settings_and_accept_deadline() {
        for delay in [Duration::ZERO, Duration::from_secs(14)] {
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), Default::default());
            let on_stream: OnStream = Arc::new(|_, _| panic!("stalled H2 opened a stream"));
            // The server cannot flush its SETTINGS into eight bytes while the client never reads.
            let (mut client, server) = tokio::io::duplex(8);
            let start = Instant::now();
            let carrier = grpc("g");
            let (accepted, ()) = tokio::join!(
                accept(Box::new(server), &carrier, &tasks, on_stream),
                async {
                    tokio::time::sleep(delay).await;
                    client.write_all(H2_PREFACE).await.unwrap();
                },
            );
            accepted.unwrap();
            tracker.close();
            tracker.wait().await;
            let limit = HANDSHAKE_TIMEOUT.min(delay + FIRST_SETTINGS);
            assert!((limit..limit + Duration::from_millis(100)).contains(&start.elapsed()));
        }
    }

    #[test]
    fn a_dropped_stream_guard_uncounts_its_stream() {
        let count = Arc::new(watch::channel(0usize).0);
        let counted = count_stream(&count);
        assert_eq!(*count.borrow(), 1);
        drop(counted);
        assert_eq!(*count.borrow(), 0);
    }
}
