use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, Tasks};
use h2::RecvStream;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::super::BoxRead;
use super::super::config::{Draw, Range};
use super::super::h1::H1Body;
use super::super::padding;
use super::SessionId;
use super::parse::{
    Headers, PayloadError, RequestView, append_response_padding, base_response_headers, equal_host,
    extract_header_cookie_payload, extract_meta, extract_x_padding, needs_body_payload,
};
use super::session::StreamUpError;
use super::upload_queue::PushError;
use super::{
    ConnectError, HttpSession, PRE_AUTH_SESSION_OVERHEAD, PacketPushError, PacketUpload,
    XhttpServer,
};
use crate::http1::SimpleResponse;
use crate::simple_obfs_server::rfc1123_utc;
use concord_common::xhttp::XhttpServerOptions;

pub(crate) enum Route {
    StreamUp {
        session_id: SessionId,
        keepalive: bool,
    },
    PacketUp(PacketUpData),
    Download {
        session_id: SessionId,
    },
    StreamOne,
}

pub(crate) struct PacketUpData {
    pub session_id: SessionId,
    pub seq: u64,
    pub header_payload: Vec<u8>,
    pub cookie_payload: Vec<u8>,
    /// The most its body may hold, when the upload comes in the body.
    body_len: Option<usize>,
}

pub(crate) struct Classified {
    pub route: Route,
    pub resp_headers: Headers,
}

pub(super) enum PacketBody<'a> {
    H1(&'a mut H1Body<BoxStream>, &'a mut [u8]),
    H2(RecvStream),
}

impl PacketBody<'_> {
    async fn next_chunk<'a>(&'a mut self, frame: &'a mut Bytes) -> Option<Result<&'a [u8], ()>> {
        match self {
            Self::H1(body, buffer) => match body.read(buffer).await {
                Ok(0) => None,
                Ok(n) => Some(buffer.get(..n).ok_or(())),
                Err(_) => Some(Err(())),
            },
            Self::H2(body) => match body.data().await {
                Some(Ok(data)) => {
                    *frame = data;
                    Some(Ok(&frame[..]))
                }
                Some(Err(_)) => Some(Err(())),
                None => None,
            },
        }
    }

    /// The error is the reply that refuses the upload, or none for one that was evicted.
    async fn read_bounded(
        mut self,
        max_bytes: usize,
        upload: &mut PacketUpload<'_>,
    ) -> Result<(), Option<SimpleResponse>> {
        let failed = || Some(bad_request("failed to read body\n"));
        let initial_len = upload.len();
        timeout(HANDSHAKE_TIMEOUT, async {
            loop {
                let mut frame = Bytes::new();
                let next = tokio::select! {
                    biased;
                    () = upload.cancelled() => return Err(None),
                    next = self.next_chunk(&mut frame) => next,
                };
                let Some(next) = next else {
                    return Ok(());
                };
                let bytes = next.map_err(|()| failed())?;
                let len = bytes.len();
                if (upload.len() - initial_len).saturating_add(len) > max_bytes {
                    return Err(Some(payload_too_large()));
                }
                upload.append(bytes);
                if let Self::H2(body) = &mut self {
                    let _ = body.flow_control().release_capacity(len);
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err(failed()))
    }
}

pub(crate) fn headers_bytes(headers: &[(String, Vec<u8>)]) -> usize {
    headers.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len()).saturating_add(v.len())
    })
}

/// The error is the short reply that answers the request.
pub(crate) fn classify(
    req: &RequestView<'_>,
    server: &XhttpServer,
    content_length: Option<u64>,
) -> Result<Classified, SimpleResponse> {
    let cfg = &server.config;
    if !cfg.host.is_empty() && !equal_host(req.host, &cfg.host) {
        return Err(SimpleResponse::not_found());
    }
    let route = classify_route(req, cfg, content_length);
    let mut resp_headers = base_response_headers(req, cfg);
    if req.method == "OPTIONS" || matches!(route, Ok(Route::StreamOne | Route::PacketUp(_))) {
        append_response_padding(&mut resp_headers, cfg);
    }
    match route {
        Ok(route) => Ok(Classified {
            route,
            resp_headers,
        }),
        Err(reply) => Err(reply.after(resp_headers)),
    }
}

fn classify_route(
    req: &RequestView<'_>,
    cfg: &XhttpServerOptions,
    content_length: Option<u64>,
) -> Result<Route, SimpleResponse> {
    if req.method == "OPTIONS" {
        return Err(SimpleResponse::ok(Vec::new()));
    }
    let padding_value = extract_x_padding(req, cfg);
    if !padding::is_valid(
        &padding_value,
        cfg.x_padding_bytes.min(),
        cfg.x_padding_bytes.max(),
        &cfg.x_padding_method,
    ) {
        return Err(bad_request("invalid xpadding\n"));
    }
    let obfs_accepted = cfg.x_padding_obfs_mode && !padding_value.is_empty();
    let (session_id, seq_str) = extract_meta(req, cfg);
    let is_get = req.method == "GET";

    if !is_get && !session_id.is_empty() && seq_str.is_empty() && cfg.mode.allow_stream_up_upload()
    {
        let has_referer = req.header("Referer").is_some_and(|v| !v.is_empty());
        let keepalive = (has_referer || obfs_accepted) && cfg.sc_stream_up_server_secs.max() > 0;
        Ok(Route::StreamUp {
            session_id: session_id.into(),
            keepalive,
        })
    } else if !is_get
        && !session_id.is_empty()
        && !seq_str.is_empty()
        && cfg.mode.allow_packet_up_upload()
    {
        classify_packet_up(req, cfg, session_id.into(), &seq_str, content_length)
    } else if is_get
        && !session_id.is_empty()
        && seq_str.is_empty()
        && cfg.mode.allow_session_download()
    {
        Ok(Route::Download {
            session_id: session_id.into(),
        })
    } else if !is_get && session_id.is_empty() && seq_str.is_empty() && cfg.mode.allow_stream_one()
    {
        Ok(Route::StreamOne)
    } else {
        Err(SimpleResponse::not_found())
    }
}

fn classify_packet_up(
    req: &RequestView<'_>,
    cfg: &XhttpServerOptions,
    session_id: SessionId,
    seq_str: &[u8],
    content_length: Option<u64>,
) -> Result<Route, SimpleResponse> {
    let (header_payload, cookie_payload) = match extract_header_cookie_payload(req, cfg) {
        Ok(pair) => pair,
        Err(PayloadError::BadHeaderBase64) => {
            return Err(bad_request("invalid base64 in header's payload\n"));
        }
        Err(PayloadError::BadCookieBase64) => {
            return Err(bad_request("invalid base64 in cookies' payload\n"));
        }
        Err(PayloadError::TooLarge) => return Err(payload_too_large()),
    };
    // The declared length, or the whole post when there is none, is reserved before the read.
    let body_len = if needs_body_payload(cfg) {
        let limit = cfg.sc_max_each_post_bytes.max() - header_payload.len() - cookie_payload.len();
        let declared = content_length.map(|length| usize::try_from(length).unwrap_or(usize::MAX));
        if declared.is_some_and(|length| length > limit) {
            return Err(payload_too_large());
        }
        Some(declared.unwrap_or(limit))
    } else {
        None
    };
    let seq = std::str::from_utf8(seq_str)
        .ok()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<u64>().ok());
    let Some(seq) = seq else {
        return Err(bad_request("invalid xhttp seq\n"));
    };
    Ok(Route::PacketUp(PacketUpData {
        session_id,
        seq,
        header_payload,
        cookie_payload,
        body_len,
    }))
}

fn pre_auth_rejected() -> SimpleResponse {
    SimpleResponse::error(
        500,
        "Internal Server Error",
        b"xhttp pre-auth buffer exceeded\n",
    )
}

fn bad_request(message: &str) -> SimpleResponse {
    SimpleResponse::error(400, "Bad Request", message)
}

fn payload_too_large() -> SimpleResponse {
    SimpleResponse::error(413, "Payload Too Large", b"body too large\n")
}

/// A `packet-up` request charged to the budget, its body still unread.
pub(super) struct Admitted<'a> {
    upload: PacketUpload<'a>,
    seq: u64,
    body_len: Option<usize>,
    resp_headers: Headers,
}

/// The error is the reply to an upload the budget refuses.
pub(super) fn admit_packet_up<'a>(
    data: PacketUpData,
    resp_headers: Headers,
    server: &'a XhttpServer,
    tasks: &Tasks,
) -> Result<Admitted<'a>, SimpleResponse> {
    let overhead = PRE_AUTH_SESSION_OVERHEAD.saturating_add(headers_bytes(&resp_headers));
    let upload = server
        .store
        .begin_packet_up(
            data.session_id,
            overhead,
            [data.header_payload, data.cookie_payload],
            data.body_len.unwrap_or(0),
            tasks,
        )
        .ok_or_else(pre_auth_rejected)?;
    Ok(Admitted {
        upload,
        seq: data.seq,
        body_len: data.body_len,
        resp_headers,
    })
}

impl Admitted<'_> {
    pub(super) fn reads_body(&self) -> bool {
        self.body_len.is_some()
    }

    pub(super) async fn cancelled(&self) {
        self.upload.cancelled().await;
    }

    pub(super) async fn complete(mut self, body: PacketBody<'_>) -> Option<SimpleResponse> {
        if let Some(body_len) = self.body_len
            && let Err(refusal) = body.read_bounded(body_len, &mut self.upload).await
        {
            return refusal.map(|reply| reply.after(self.resp_headers));
        }
        finish_packet_up(self.upload, self.seq, self.resp_headers).await
    }
}

pub(super) async fn finish_packet_up(
    upload: PacketUpload<'_>,
    seq: u64,
    mut resp_headers: Headers,
) -> Option<SimpleResponse> {
    let empty_payload = upload.len() == 0;
    if let Err(err) = upload.push(seq).await {
        let body = match err {
            PacketPushError::Evicted => return None,
            PacketPushError::TimedOut => b"xhttp upload queue timed out\n".to_vec(),
            PacketPushError::Queue(err) => format!("{err}\n").into_bytes(),
        };
        return Some(SimpleResponse::error(500, "Internal Server Error", body).after(resp_headers));
    }
    if empty_payload {
        resp_headers.push(("Cache-Control".to_string(), "no-store".into()));
    }
    Some(SimpleResponse::ok(resp_headers))
}

/// Admits the upload and returns the headers of its response.
pub(super) fn prepare_stream_up(
    session_id: SessionId,
    reader: BoxRead,
    resp_headers: Headers,
    server: &XhttpServer,
    tasks: &Tasks,
) -> Result<(Arc<HttpSession>, Headers), SimpleResponse> {
    match server.store.admit_stream_up(session_id, reader, tasks) {
        Ok(session) => Ok((session, session_headers(resp_headers, server))),
        Err(StreamUpError::Queue(err)) => {
            let (status, reason) = match err {
                PushError::ReaderExists => (409, "Conflict"),
                PushError::Closed => (500, "Internal Server Error"),
            };
            let body = format!("{err}\n");
            Err(SimpleResponse::error(status, reason, body).after(resp_headers))
        }
        Err(StreamUpError::BudgetExceeded) => Err(pre_auth_rejected()),
    }
}

pub(super) fn prepare_download(
    session_id: SessionId,
    resp_headers: Headers,
    server: &XhttpServer,
) -> Result<(Arc<HttpSession>, Headers), SimpleResponse> {
    match server.store.connect(session_id) {
        Ok(session) => Ok((session, session_headers(resp_headers, server))),
        Err(ConnectError::AlreadyConnected) => {
            Err(
                SimpleResponse::error(409, "Conflict", b"session already connected\n")
                    .after(resp_headers),
            )
        }
        Err(ConnectError::BudgetTooSmall) => Err(pre_auth_rejected()),
    }
}

fn session_headers(mut headers: Headers, server: &XhttpServer) -> Headers {
    append_response_padding(&mut headers, &server.config);
    append_stream_headers(&mut headers, !server.config.no_sse_header);
    headers
}

pub(super) fn stream_one_headers(mut headers: Headers) -> Headers {
    append_stream_headers(&mut headers, false);
    headers
}

fn append_stream_headers(headers: &mut Headers, sse: bool) {
    headers.push(("X-Accel-Buffering".to_string(), "no".into()));
    headers.push(("Cache-Control".to_string(), "no-store".into()));
    if sse {
        headers.push(("Content-Type".to_string(), "text/event-stream".into()));
    }
    push_date_if_absent(headers);
}

pub(crate) fn push_date_if_absent(headers: &mut Headers) {
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("date")) {
        headers.push(("Date".to_string(), rfc1123_utc(SystemTime::now()).into()));
    }
}

pub(crate) async fn write_keepalive<W: AsyncWrite + Unpin>(
    writer: &mut W,
    padding_bytes: Range,
    interval_secs: Range,
    stop: &CancellationToken,
) {
    loop {
        if stop.is_cancelled() {
            return;
        }
        let len = padding_bytes.rand();
        if len > 0 {
            let chunk = vec![b'X'; len];
            let write_fut = async {
                writer.write_all(&chunk).await?;
                writer.flush().await
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                res = write_fut => {
                    if res.is_err() {
                        return;
                    }
                }
            }
        }
        let wait = Duration::from_secs(interval_secs.rand() as u64);
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
    }
}
