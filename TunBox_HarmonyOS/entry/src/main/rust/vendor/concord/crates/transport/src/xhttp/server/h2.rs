use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::sync::lock;
use h2::RecvStream;
use h2::server::SendResponse;
use http::header::{HeaderName, HeaderValue};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::SessionId;
use super::dispatch::{
    Classified, PacketBody, Route, admit_packet_up, classify, prepare_download, prepare_stream_up,
    push_date_if_absent, stream_one_headers, write_keepalive,
};
use super::parse::{Headers, RequestView};
use super::{HttpSession, XhttpServer, XhttpServerStream};
use crate::h2io::{H2Body, H2Reader, H2Writer, Incoming};
use crate::http1::{RequestPath, SimpleResponse};
use crate::server::{AuthHandle, Counted, OnStream, Target, Version};

pub(crate) struct H2Request {
    request: http::Request<RecvStream>,
    path: RequestPath,
}

impl H2Request {
    /// The refusal is the answer to a path that does not decode.
    pub(crate) fn new(
        request: http::Request<RecvStream>,
    ) -> Result<Self, (http::Method, SimpleResponse)> {
        match RequestPath::parse(request.uri().path().as_bytes()) {
            Ok(path) => Ok(Self { request, path }),
            Err(_) => Err((
                request.method().clone(),
                SimpleResponse::error(400, "Bad Request", b"bad request\n"),
            )),
        }
    }

    pub(crate) fn method(&self) -> &str {
        self.request.method().as_str()
    }

    pub(crate) fn head_only(&self) -> bool {
        self.request.method() == http::Method::HEAD
    }

    pub(crate) fn target(&self) -> Target<'_> {
        Target {
            version: Version::Http2 {
                content_type: self
                    .request
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .map(HeaderValue::as_bytes),
            },
            method: self.method(),
            path: &self.path,
        }
    }

    pub(crate) fn into_body(self) -> RecvStream {
        self.request.into_body()
    }

    /// Takes the request and the path by value: what they hold is charged to no budget, so
    /// none of it may wait along with a handler.
    fn classify(
        self,
        rest: Vec<u8>,
        server: &XhttpServer,
    ) -> (RecvStream, Result<Classified, SimpleResponse>) {
        let (parts, body) = self.request.into_parts();
        let host = parts
            .uri
            .authority()
            .map(|authority| authority.as_str().as_bytes())
            .or_else(|| {
                parts
                    .headers
                    .get(http::header::HOST)
                    .map(HeaderValue::as_bytes)
            });
        let headers: Vec<_> = parts
            .headers
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();
        let content_length = parts
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .or_else(|| body.is_end_stream().then_some(0));
        let view = RequestView {
            method: parts.method.as_str(),
            rest: &rest,
            raw_query: parts.uri.query().unwrap_or_default().as_bytes(),
            host: host.unwrap_or_default(),
            headers: &headers,
        };
        (body, classify(&view, server, content_length))
    }
}

struct H2Ctx {
    head_only: bool,
    server: Arc<XhttpServer>,
    tasks: Tasks,
    on_stream: OnStream,
    conn_cancel: CancellationToken,
}

pub(crate) async fn handle_h2_request(
    request: H2Request,
    mut respond: SendResponse<Bytes>,
    (server, rest): (Arc<XhttpServer>, Vec<u8>),
    tasks: Tasks,
    on_stream: OnStream,
    conn_cancel: CancellationToken,
    counted: Counted,
) {
    let head_only = request.head_only();
    let (body, classified) = request.classify(rest, &server);
    let classified = match classified {
        Ok(classified) => classified,
        Err(resp) => {
            send_h2_simple(&mut respond, head_only, resp);
            return;
        }
    };
    let ctx = H2Ctx {
        head_only,
        server,
        tasks,
        on_stream,
        conn_cancel,
    };

    match classified.route {
        Route::StreamOne => {
            let response = build_h2_response(200, &stream_one_headers(classified.resp_headers));
            if let Ok(response) = response
                && let Ok(send) = respond.send_response(response, false)
            {
                let h2_body = H2Body::new(send, Incoming::Body(body)).holding(counted);
                (ctx.on_stream)(Box::new(h2_body), AuthHandle::noop());
            }
        }
        Route::Download { session_id } => {
            handle_h2_download(respond, session_id, classified.resp_headers, ctx, counted).await;
        }
        Route::StreamUp {
            session_id,
            keepalive,
        } => {
            handle_h2_stream_up(
                body,
                respond,
                session_id,
                keepalive,
                classified.resp_headers,
                ctx,
                counted,
            )
            .await;
        }
        Route::PacketUp(data) => {
            let upload = async {
                match admit_packet_up(data, classified.resp_headers, &ctx.server, &ctx.tasks) {
                    Ok(upload) => upload.complete(PacketBody::H2(body)).await,
                    Err(refusal) => Some(refusal),
                }
            };
            let outcome = tokio::select! {
                biased;
                () = ctx.conn_cancel.cancelled() => None,
                outcome = upload => outcome,
            };
            match outcome {
                Some(resp) => send_h2_simple(&mut respond, ctx.head_only, resp),
                None => respond.send_reset(h2::Reason::CANCEL),
            }
        }
    }
}

/// Fan-out waker so both `SharedH2Writer` (waiting on flow-control capacity) and
/// `handle_h2_download` (watching `SendStream::poll_reset` for client `RST_STREAM`)
/// receive every send-side wake from `h2` without clobbering each other's waker.
#[derive(Default)]
struct SendWakers {
    writer: Mutex<Option<Waker>>,
    watcher: Mutex<Option<Waker>>,
}

impl Wake for SendWakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(w) = lock(&self.writer).take() {
            w.wake();
        }
        if let Some(w) = lock(&self.watcher).take() {
            w.wake();
        }
    }
}

struct SharedH2Writer<T> {
    inner: T,
    wakers: Arc<SendWakers>,
    shared_waker: Waker,
}

impl<T: std::ops::Deref<Target = Mutex<H2Writer>>> SharedH2Writer<T> {
    fn poll_with_waker<R>(
        &self,
        cx: &Context<'_>,
        op: impl FnOnce(Pin<&mut H2Writer>, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        *lock(&self.wakers.writer) = Some(cx.waker().clone());
        let mut wcx = Context::from_waker(&self.shared_waker);
        let mut guard = lock(&self.inner);
        let poll = op(Pin::new(&mut *guard), &mut wcx);
        if poll.is_ready() {
            *lock(&self.wakers.writer) = None;
        }
        poll
    }
}

impl<T: std::ops::Deref<Target = Mutex<H2Writer>> + Unpin> AsyncWrite for SharedH2Writer<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_with_waker(cx, |writer, cx| writer.poll_write(cx, data))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_waker(cx, H2Writer::poll_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_waker(cx, H2Writer::poll_shutdown)
    }
}

async fn watch_h2_reset(writer: &Mutex<H2Writer>, wakers: &Arc<SendWakers>) {
    let shared_waker = Waker::from(Arc::clone(wakers));
    let _ = std::future::poll_fn(|cx| {
        *lock(&wakers.watcher) = Some(cx.waker().clone());
        let mut wcx = Context::from_waker(&shared_waker);
        let mut guard = lock(writer);
        let poll = guard.poll_reset(&mut wcx);
        if poll.is_ready() {
            *lock(&wakers.watcher) = None;
        }
        poll
    })
    .await;
}

async fn handle_h2_download(
    respond: SendResponse<Bytes>,
    session_id: SessionId,
    resp_headers: Headers,
    ctx: H2Ctx,
    counted: Counted,
) {
    let ready = prepare_download(session_id, resp_headers, &ctx.server);
    let Some((session, send)) = send_session_head(respond, ready, &ctx) else {
        return;
    };
    let cleanup_server = ctx.server.clone();
    let cleanup_session = session.clone();
    let shared_writer = Arc::new(Mutex::new(H2Writer::new(send)));
    let wakers = Arc::new(SendWakers::default());
    let auth = ctx.server.auth_handle(&session);
    let reader = Box::new(session.queue.reader());
    let writer = Box::new(SharedH2Writer {
        inner: Arc::clone(&shared_writer),
        wakers: Arc::clone(&wakers),
        shared_waker: Waker::from(Arc::clone(&wakers)),
    });
    (ctx.on_stream)(
        Box::new(XhttpServerStream::new(reader, writer, move || {
            cleanup_server.store.delete_if_same(&cleanup_session);
            drop(counted);
        })),
        auth,
    );
    let connection_closed = tokio::select! {
        () = ctx.conn_cancel.cancelled() => true,
        () = session.queue.closed_token().cancelled() => false,
        () = watch_h2_reset(&shared_writer, &wakers) => {
            ctx.server.store.delete_if_same(&session);
            return;
        }
    };
    if connection_closed || !session.is_authenticated() {
        lock(&shared_writer).send_reset(h2::Reason::CANCEL);
    }
    if connection_closed {
        ctx.server.store.delete_if_same(&session);
    }
}

async fn handle_h2_stream_up(
    body: RecvStream,
    respond: SendResponse<Bytes>,
    session_id: SessionId,
    keepalive: bool,
    resp_headers: Headers,
    ctx: H2Ctx,
    _counted: Counted,
) {
    let reader = Box::new(H2Reader::new(Incoming::Body(body)));
    let ready = prepare_stream_up(session_id, reader, resp_headers, &ctx.server, &ctx.tasks);
    let Some((session, send)) = send_session_head(respond, ready, &ctx) else {
        return;
    };
    let stop = session.queue.closed_token();
    let mut sender = H2Writer::new(send);
    if keepalive {
        let shared_writer = Mutex::new(sender);
        let wakers = Arc::new(SendWakers::default());
        let mut writer = SharedH2Writer {
            inner: &shared_writer,
            wakers: Arc::clone(&wakers),
            shared_waker: Waker::from(Arc::clone(&wakers)),
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => {}
            () = write_keepalive(
                &mut writer,
                ctx.server.config.x_padding_bytes,
                ctx.server.config.sc_stream_up_server_secs,
                stop,
            ) => {}
            () = watch_h2_reset(&shared_writer, &wakers) => {}
            () = ctx.conn_cancel.cancelled() => {}
        }
        sender = shared_writer
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    } else {
        tokio::select! {
            () = stop.cancelled() => {}
            () = ctx.conn_cancel.cancelled() => {}
            _ = std::future::poll_fn(|cx| sender.poll_reset(cx)) => {}
        }
    }
    if !session.is_authenticated() || ctx.conn_cancel.is_cancelled() {
        sender.send_reset(h2::Reason::CANCEL);
    } else {
        let _ = sender.shutdown().await;
    }
}

fn send_session_head(
    mut respond: SendResponse<Bytes>,
    ready: Result<(Arc<HttpSession>, Headers), SimpleResponse>,
    ctx: &H2Ctx,
) -> Option<(Arc<HttpSession>, h2::SendStream<Bytes>)> {
    let (session, headers) = ready
        .map_err(|resp| send_h2_simple(&mut respond, ctx.head_only, resp))
        .ok()?;
    let send = build_h2_response(200, &headers)
        .ok()
        .and_then(|head| respond.send_response(head, false).ok());
    if send.is_none() {
        ctx.server.store.delete_if_same(&session);
    }
    send.map(|send| (session, send))
}

fn build_h2_response(
    status: u16,
    headers: &[(String, Vec<u8>)],
) -> Result<http::Response<()>, http::Error> {
    let mut builder = http::Response::builder().status(status);
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder.body(())
}

pub(crate) fn send_h2_simple(
    respond: &mut SendResponse<Bytes>,
    head_only: bool,
    mut resp: SimpleResponse,
) {
    push_date_if_absent(&mut resp.headers);
    // net/http's HTTP/2 server states a short reply's length (`h2_bundle.go:6693-6735`).
    if !resp.body.is_empty() {
        let length = resp.body.len().to_string().into_bytes();
        resp.headers.push(("content-length".to_string(), length));
    }
    let Ok(response) = build_h2_response(resp.status, &resp.headers) else {
        return;
    };
    let body = resp.wire_body(head_only);
    if let Ok(mut send) = respond.send_response(response, body.is_empty())
        && !body.is_empty()
    {
        let _ = send.send_data(Bytes::copy_from_slice(body), true);
    }
}
