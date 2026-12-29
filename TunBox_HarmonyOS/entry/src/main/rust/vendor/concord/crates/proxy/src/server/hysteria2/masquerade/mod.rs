//! What a hysteria2 listener answers a request that does not authenticate a client: Go's
//! 404, the files under a directory or a reverse proxy, as `masquerade` names
//! (`listener/sing_hysteria2/server.go:120-157`). Go's HTTP here is the net/http backport
//! mihomo serves it with, `github.com/metacubex/http` v0.1.8; a bare `fs.go`,
//! `transport.go` or `httputil/reverseproxy.go` line is in it.

mod gunzip;
mod reverse;

use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use concord_common::serve::InboundCx;
use concord_config::listener::Masquerade as Config;
use concord_platform::HomeDir;
use concord_platform::file_server::{Body, FileServer, Reply, http_date};
use futures_util::future::BoxFuture;
use h3::server::RequestStream;
use http::header;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};

use super::dispatch::Bidi;
use crate::server::ServerError;

/// quic-go's `maxSmallResponseSize`: a handler that writes less than this has its body held
/// until it returns, and given a `Content-Length`.
const SMALL_RESPONSE: usize = 4096;

pub(super) type H3Stream = RequestStream<Bidi<Bytes>, Bytes>;

/// The `Date` quic-go gives every final response that has none, as net/http does
/// (`http3/response_writer.go:100-105`).
pub(super) fn stamp_date(headers: &mut HeaderMap) {
    if !headers.contains_key(header::DATE)
        && let Some(Ok(now)) = http_date(SystemTime::now()).map(HeaderValue::try_from)
    {
        headers.insert(header::DATE, now);
    }
}

pub(super) enum Masquerade {
    NotFound,
    Files(FileServer),
    Proxy(reverse::Reverse),
}

impl Masquerade {
    pub(super) fn new(config: Option<&Config>, home: &Arc<HomeDir>) -> Result<Self, ServerError> {
        Ok(match config {
            None => Masquerade::NotFound,
            Some(Config::File(root)) => {
                let confined =
                    home.confine_profile_file(root)
                        .map_err(|source| ServerError::File {
                            diagnostic_name: root.clone(),
                            source,
                        })?;
                Masquerade::Files(FileServer::new(confined, home.clone()))
            }
            Some(Config::Proxy(target)) => Masquerade::Proxy(reverse::Reverse::new(target)?),
        })
    }

    /// Takes the request and the listener by value and boxes the answer: rustc cannot prove
    /// `Send` for a request task whose future borrows them across the answer's awaits.
    pub(super) fn answer(
        &self,
        request: Request<()>,
        stream: H3Stream,
        cx: Arc<InboundCx>,
    ) -> BoxFuture<'_, ()> {
        Box::pin(async move { self.reply(&request, stream, &cx).await })
    }

    async fn reply(&self, request: &Request<()>, mut stream: H3Stream, cx: &Arc<InboundCx>) {
        let reply = match self {
            Masquerade::NotFound => Reply::error(StatusCode::NOT_FOUND, "404 page not found"),
            Masquerade::Files(files) => files.answer(request, cx.tasks.clone()).await,
            Masquerade::Proxy(proxy) => return proxy.answer(request, stream, cx).await,
        };
        send(reply, &mut stream, request.method() == Method::HEAD).await;
    }
}

/// Sends a response the server makes itself, with the head as quic-go finishes it for a
/// handler: a `Date`, and the `Content-Length` of a body it still holds when the handler
/// returns, any for HEAD, whose body it drops
/// (`http3/response_writer.go:100-105,151-160`, `server_conn.go:235-240`).
async fn send<S: h3::quic::SendStream<Bytes>>(
    mut reply: Reply,
    stream: &mut RequestStream<S, Bytes>,
    head_only: bool,
) {
    let held = match &reply.body {
        Body::Empty => Some(0),
        Body::Bytes(bytes) => Some(bytes.len()),
        Body::File(_) => None,
    };
    if let Some(held) = held
        && (head_only || held < SMALL_RESPONSE)
        && !reply.headers.contains_key(header::CONTENT_LENGTH)
    {
        reply
            .headers
            .insert(header::CONTENT_LENGTH, HeaderValue::from(held));
    }
    stamp_date(&mut reply.headers);
    if head_only {
        reply.body = Body::Empty;
    }
    let mut head = Response::new(());
    *head.status_mut() = reply.status;
    *head.headers_mut() = reply.headers;
    if stream.send_response(head).await.is_err() {
        return;
    }
    match reply.body {
        Body::Empty => {}
        Body::Bytes(bytes) => {
            if stream.send_data(bytes).await.is_err() {
                return;
            }
        }
        Body::File(mut file) => loop {
            match file.chunk().await {
                Ok(Some(chunk)) => {
                    if stream.send_data(chunk).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        },
    }
    let _ = stream.finish().await;
}
