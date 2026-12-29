use std::io;
use std::sync::Arc;

use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, Tasks};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::task::AbortOnDropHandle;

use super::super::h1::{Chunked, H1Body, RequestFraming};
use super::SessionId;
use super::dispatch::{
    Classified, PacketBody, PacketUpData, Route, admit_packet_up, classify, headers_bytes,
    prepare_download, prepare_stream_up, push_date_if_absent, stream_one_headers, write_keepalive,
};
use super::parse::{HeadError, Headers, parse_h1_head};
use super::{HttpSession, XhttpServer, XhttpServerStream};
use crate::http1::{HeadReader, READ_CHUNK, SimpleResponse, invalid};
use crate::server::{
    AuthHandle, Carrier, GOAWAY_GRACE, HttpCarriers, IDLE, MAX_REQUEST_HEAD, OnStream, Target,
    Version, upgrade_parsed, write_all_timed,
};

/// A request head, what was read past it, and when its upgrade must be answered by.
pub(crate) struct HeadRead {
    pub head: Vec<u8>,
    pub rest: Vec<u8>,
    pub deadline: Instant,
}

/// What a handler gets of a request head.
#[derive(Clone, Copy)]
struct H1Meta {
    framing: RequestFraming,
    head_only: bool,
    expect_continue: bool,
    keep_alive: bool,
}

struct H1Conn {
    stream: BoxStream,
    rest: Vec<u8>,
    meta: H1Meta,
}

enum Next<'a> {
    /// With the headers, which the upgrade reads.
    Upgrade(Headers),
    Reply(SimpleResponse),
    Xhttp(&'a Arc<XhttpServer>, Result<Classified, SimpleResponse>),
}

/// Takes the head by value: what it holds is charged to no budget, so none of it may wait
/// along with a handler.
fn classify_h1(
    raw_head: Vec<u8>,
    carriers: &HttpCarriers,
) -> Result<(H1Meta, Next<'_>), HeadError> {
    let head = parse_h1_head(&raw_head)?;
    let meta = H1Meta {
        framing: head.framing,
        head_only: head.method == "HEAD",
        expect_continue: head.expect_continue,
        keep_alive: head.keep_alive,
    };
    let target = Target {
        version: Version::Http1,
        method: &head.method,
        path: &head.path,
    };
    let next = match carriers.route(target) {
        Carrier::Stream => Next::Upgrade(head.headers),
        Carrier::Reply(resp) => Next::Reply(resp),
        Carrier::Xhttp(server, path) => {
            let content_length = match head.framing {
                RequestFraming::Empty => Some(0),
                RequestFraming::Length(size) => Some(size),
                RequestFraming::Chunked => None,
            };
            Next::Xhttp(server, classify(&head.view(&path), server, content_length))
        }
    };
    Ok((meta, next))
}

async fn dispatch_h1_route(
    conn: H1Conn,
    classified: Classified,
    server: &Arc<XhttpServer>,
    tasks: &Tasks,
    on_stream: &OnStream,
) -> Option<(BoxStream, Vec<u8>)> {
    let headers = classified.resp_headers;
    match classified.route {
        Route::StreamOne => serve_h1_stream_one(conn, headers, on_stream).await,
        Route::Download { session_id } => {
            serve_h1_download(conn, session_id, headers, server, tasks, on_stream).await;
        }
        Route::StreamUp {
            session_id,
            keepalive,
        } => serve_h1_stream_up(conn, session_id, keepalive, headers, server, tasks).await,
        Route::PacketUp(data) => {
            return serve_h1_packet_up(conn, data, headers, server, tasks).await;
        }
    }
    None
}

/// Serves one connection until it is upgraded or closed. The error says why a websocket
/// listener got no stream.
pub(crate) async fn serve_h1(
    mut stream: BoxStream,
    mut read: HeadRead,
    carriers: HttpCarriers,
    tasks: Tasks,
    on_stream: OnStream,
) -> io::Result<()> {
    let closed = || invalid("no stream on this HTTP/1 connection");
    loop {
        let HeadRead {
            head,
            rest,
            deadline,
        } = read;
        let (meta, next) = match classify_h1(head, &carriers) {
            Ok(classified) => classified,
            Err(err) => {
                let refusal = err.response();
                answered(deadline, write_all_timed(&mut stream, refusal.as_bytes())).await??;
                return Err(invalid("not an HTTP request"));
            }
        };
        let mut conn = H1Conn { stream, rest, meta };
        let kept = match next {
            Next::Upgrade(headers) => {
                let upgrade = upgrade_parsed(conn.stream, &headers, conn.rest);
                on_stream(answered(deadline, upgrade).await??, AuthHandle::noop());
                return Ok(());
            }
            Next::Reply(resp) => {
                // A websocket listener closes after its one request.
                conn.meta.keep_alive &= carriers.xhttp.is_some();
                answered(deadline, reply(conn, resp)).await?
            }
            Next::Xhttp(server, Ok(classified)) => {
                dispatch_h1_route(conn, classified, server, &tasks, &on_stream).await
            }
            Next::Xhttp(_, Err(resp)) => reply(conn, resp).await,
        };
        let (next, rest) = kept.ok_or_else(closed)?;
        let (next, next_read) = read_next_h1_head(next, rest).await.ok_or_else(closed)?;
        stream = next;
        read = next_read;
    }
}

/// What answers a head without a session is due by the head's deadline.
async fn answered<F: Future>(deadline: Instant, answer: F) -> io::Result<F::Output> {
    timeout_at(deadline, answer)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "websocket upgrade timed out"))
}

async fn read_next_h1_head(mut stream: BoxStream, rest: Vec<u8>) -> Option<(BoxStream, HeadRead)> {
    let mut reader = HeadReader::with_limit(MAX_REQUEST_HEAD).with_initial(rest);
    let head = timeout(IDLE, reader.read_head(&mut stream))
        .await
        .ok()?
        .ok()?;
    let read = HeadRead {
        head,
        rest: reader.into_rest(),
        deadline: Instant::now() + HANDSHAKE_TIMEOUT,
    };
    Some((stream, read))
}

async fn write_continue(writer: &mut (impl AsyncWrite + Unpin), due: bool) -> io::Result<()> {
    if due {
        write_all_timed(writer, b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    }
    Ok(())
}

async fn serve_h1_stream_one(mut conn: H1Conn, resp_headers: Headers, on_stream: &OnStream) {
    if write_continue(&mut conn.stream, conn.meta.expect_continue)
        .await
        .is_err()
    {
        return;
    }
    let head = encode_h1_stream_head(&stream_one_headers(resp_headers));
    if write_all_timed(&mut conn.stream, &head).await.is_err() {
        return;
    }
    let (read_half, write_half) = conn.stream.into_split();
    let reader = Box::new(H1Body::for_request(read_half, conn.rest, conn.meta.framing));
    let writer = Box::new(Chunked::per_chunk(write_half));
    on_stream(
        Box::new(XhttpServerStream::new(reader, writer, || {})),
        AuthHandle::noop(),
    );
}

async fn serve_h1_download(
    conn: H1Conn,
    session_id: SessionId,
    resp_headers: Headers,
    server: &Arc<XhttpServer>,
    tasks: &Tasks,
    on_stream: &OnStream,
) {
    let mut stream = conn.stream;
    let (session, headers) = match prepare_download(session_id, resp_headers, server) {
        Ok(ready) => ready,
        Err(rejection) => {
            let _ = write_h1_simple(&mut stream, conn.meta.head_only, rejection, false).await;
            return;
        }
    };
    if !write_session_head(&mut stream, false, &headers, server, &session).await {
        return;
    }
    let (mut read_half, write_half) = stream.into_split();
    let watch_server = server.clone();
    let watch_session = session.clone();
    let watcher = AbortOnDropHandle::new(tasks.spawn(async move {
        let mut sink = [0u8; 64];
        while matches!(read_half.read(&mut sink).await, Ok(n) if n > 0) {}
        watch_server.store.delete_if_same(&watch_session);
    }));
    let auth = server.auth_handle(&session);
    let cleanup_server = server.clone();
    let cleanup_session = session.clone();
    let reader = Box::new(session.queue.reader());
    let writer = Box::new(Chunked::per_chunk(write_half));
    on_stream(
        Box::new(XhttpServerStream::new(reader, writer, move || {
            drop(watcher);
            cleanup_server.store.delete_if_same(&cleanup_session);
        })),
        auth,
    );
}

async fn serve_h1_stream_up(
    conn: H1Conn,
    session_id: SessionId,
    keepalive: bool,
    resp_headers: Headers,
    server: &Arc<XhttpServer>,
    tasks: &Tasks,
) {
    let (read_half, mut writer) = conn.stream.into_split();
    let body = Box::new(H1Body::for_request(read_half, conn.rest, conn.meta.framing));
    let (session, headers) = match prepare_stream_up(session_id, body, resp_headers, server, tasks)
    {
        Ok(ready) => ready,
        Err(rejection) => {
            let _ = write_h1_simple(&mut writer, conn.meta.head_only, rejection, false).await;
            return;
        }
    };
    let expect_continue = conn.meta.expect_continue;
    if !write_session_head(&mut writer, expect_continue, &headers, server, &session).await {
        return;
    }
    let stop = session.queue.closed_token();
    let mut chunked = Chunked::per_chunk(writer);
    if keepalive {
        write_keepalive(
            &mut chunked,
            server.config.x_padding_bytes,
            server.config.sc_stream_up_server_secs,
            stop,
        )
        .await;
    } else {
        stop.cancelled().await;
    }
    let _ = timeout(GOAWAY_GRACE, chunked.shutdown()).await;
}

async fn write_session_head(
    writer: &mut (impl AsyncWrite + Unpin),
    expect_continue: bool,
    headers: &[(String, Vec<u8>)],
    server: &XhttpServer,
    session: &Arc<HttpSession>,
) -> bool {
    let head = encode_h1_stream_head(headers);
    let written = tokio::select! {
        biased;
        () = session.queue.closed_token().cancelled() => false,
        res = async {
            write_continue(writer, expect_continue).await?;
            write_all_timed(writer, &head).await
        } => res.is_ok(),
    };
    if !written {
        server.store.delete_if_same(session);
    }
    written
}

async fn reply(mut conn: H1Conn, resp: SimpleResponse) -> Option<(BoxStream, Vec<u8>)> {
    let can_keep = conn.meta.keep_alive && is_empty_body(conn.meta.framing);
    write_h1_simple(&mut conn.stream, conn.meta.head_only, resp, can_keep)
        .await
        .ok()?;
    can_keep.then_some((conn.stream, conn.rest))
}

async fn serve_h1_packet_up(
    mut conn: H1Conn,
    data: PacketUpData,
    resp_headers: Headers,
    server: &XhttpServer,
    tasks: &Tasks,
) -> Option<(BoxStream, Vec<u8>)> {
    let upload = match admit_packet_up(data, resp_headers, server, tasks) {
        Ok(upload) => upload,
        Err(refusal) => {
            let _ = write_h1_simple(&mut conn.stream, conn.meta.head_only, refusal, false).await;
            return None;
        }
    };
    let expect_continue = conn.meta.expect_continue && upload.reads_body();
    tokio::select! {
        biased;
        () = upload.cancelled() => return None,
        written = write_continue(&mut conn.stream, expect_continue) => written.ok()?,
    }
    let mut body = H1Body::for_request(conn.stream, conn.rest, conn.meta.framing);
    let mut buffer = [0; READ_CHUNK];
    let source = PacketBody::H1(&mut body, &mut buffer);
    let resp = upload.complete(source).await?;
    let (mut stream, rest) = body.into_parts();
    let rest = rest.filter(|_| conn.meta.keep_alive && resp.status == 200);
    write_h1_simple(&mut stream, conn.meta.head_only, resp, rest.is_some())
        .await
        .ok()?;
    rest.map(|rest| (stream, rest))
}

fn is_empty_body(framing: RequestFraming) -> bool {
    matches!(framing, RequestFraming::Empty | RequestFraming::Length(0))
}

fn format_h1_headers(out: &mut Vec<u8>, headers: &[(String, Vec<u8>)]) {
    for (k, v) in headers {
        if k.bytes().any(|b| b == b'\r' || b == b'\n')
            || v.iter().any(|&b| b == b'\r' || b == b'\n')
        {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
}

async fn write_h1_simple<W: AsyncWrite + Unpin>(
    writer: &mut W,
    head_only: bool,
    mut resp: SimpleResponse,
    keep_alive: bool,
) -> io::Result<()> {
    push_date_if_absent(&mut resp.headers);
    let mut out = Vec::with_capacity(256 + resp.body.len());
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason).as_bytes());
    format_h1_headers(&mut out, &resp.headers);
    out.extend_from_slice(format!("Content-Length: {}\r\n", resp.body.len()).as_bytes());
    if !keep_alive {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(resp.wire_body(head_only));
    write_all_timed(writer, &out).await
}

fn encode_h1_stream_head(headers: &[(String, Vec<u8>)]) -> Box<[u8]> {
    let status = b"HTTP/1.1 200 OK\r\n";
    let framing = b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    let mut out = Vec::with_capacity(
        status.len() + headers_bytes(headers) + headers.len() * 4 + framing.len(),
    );
    out.extend_from_slice(status);
    format_h1_headers(&mut out, headers);
    out.extend_from_slice(framing);
    out.into_boxed_slice()
}
