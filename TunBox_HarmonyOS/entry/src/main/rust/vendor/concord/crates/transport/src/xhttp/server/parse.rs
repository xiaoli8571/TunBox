use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use concord_common::xhttp::XhttpServerOptions;

use super::super::config::{
    Draw, PLACEMENT_AUTO, PLACEMENT_BODY, PLACEMENT_COOKIE, PLACEMENT_HEADER, PLACEMENT_PATH,
    PLACEMENT_QUERY, PLACEMENT_QUERY_IN_HEADER,
};
use super::super::h1::RequestFraming;
use super::super::padding;
use crate::http1::RequestPath;
use crate::http1::query_unescape;
use crate::request_target::split_request_target;

/// Header values are the bytes received: Go compares and echoes them without decoding.
pub(crate) type Headers = Vec<(String, Vec<u8>)>;

#[derive(Clone, Debug)]
pub(crate) struct ParsedHead {
    pub method: String,
    pub path: RequestPath,
    pub raw_query: Vec<u8>,
    pub host: Vec<u8>,
    pub headers: Headers,
    pub framing: RequestFraming,
    pub expect_continue: bool,
    pub keep_alive: bool,
}

impl ParsedHead {
    pub(crate) fn view<'a>(&'a self, rest: &'a [u8]) -> RequestView<'a> {
        RequestView {
            method: &self.method,
            rest,
            raw_query: &self.raw_query,
            host: &self.host,
            headers: &self.headers,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RequestView<'a> {
    pub method: &'a str,
    /// The decoded path past the carrier's own.
    pub rest: &'a [u8],
    pub raw_query: &'a [u8],
    pub host: &'a [u8],
    pub headers: &'a [(String, Vec<u8>)],
}

impl<'a> RequestView<'a> {
    pub(crate) fn header(&self, name: &str) -> Option<&'a [u8]> {
        header_first(self.headers, name)
    }

    pub(crate) fn cookie(&self, name: &str) -> Option<&'a [u8]> {
        cookie_value(self.headers, name)
    }
}

/// Why a head is refused, answered in the bytes of Go's server (`server.go:2015-2040`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeadError {
    BadRequest,
    MissingHost,
    MalformedHost,
    UnsupportedTransferEncoding,
    UnsupportedVersion,
}

impl HeadError {
    pub(crate) fn response(self) -> String {
        let status = match self {
            Self::BadRequest => "400 Bad Request",
            Self::MissingHost => "400 Bad Request: missing required Host header",
            Self::MalformedHost => "400 Bad Request: malformed Host header",
            Self::UnsupportedTransferEncoding => "501 Not Implemented",
            Self::UnsupportedVersion => {
                "505 HTTP Version Not Supported: unsupported protocol version"
            }
        };
        let body = match self {
            Self::UnsupportedTransferEncoding => "Unsupported transfer encoding",
            _ => status,
        };
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Connection: close\r\n\r\n{body}"
        )
    }
}

struct HeaderSummary {
    headers: Headers,
    host: Option<Vec<u8>>,
    framing: RequestFraming,
    expect_continue: bool,
    keep_alive: bool,
}

/// `readRequest` and `readTransfer`: the protocol fields are consumed in Go's order and
/// leave the table the handlers see (`request.go:1133`, `transfer.go:632-721`,
/// `server.go:1039`).
fn parse_header_lines<'a>(
    lines: impl Iterator<Item = &'a [u8]>,
    http10: bool,
) -> Result<HeaderSummary, HeadError> {
    let mut headers = Headers::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            return Err(HeadError::BadRequest);
        }
        let colon = line.iter().position(|&b| b == b':');
        let (name, value) = colon
            .and_then(|at| Some((line.get(..at)?, line.get(at + 1..)?)))
            .ok_or(HeadError::BadRequest)?;
        let name = std::str::from_utf8(name)
            .ok()
            .filter(|name| is_token(name))
            .ok_or(HeadError::BadRequest)?;
        let value = trim_ows(value);
        if has_invalid_header_chars(value) {
            return Err(HeadError::BadRequest);
        }
        headers.push((name.to_string(), value.to_vec()));
    }
    let mut hosts = take(&mut headers, "host");
    if hosts.len() > 1 {
        return Err(HeadError::BadRequest);
    }
    let encodings = take(&mut headers, "transfer-encoding");
    let chunked = match encodings.as_slice() {
        _ if http10 => false,
        [] => false,
        [one] if one.eq_ignore_ascii_case(b"chunked") => true,
        _ => return Err(HeadError::UnsupportedTransferEncoding),
    };
    let lengths = take(&mut headers, "content-length");
    let length = lengths
        .first()
        .map(|first| {
            std::str::from_utf8(first)
                .ok()
                .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<i64>().ok())
                .and_then(|v| u64::try_from(v).ok())
                .filter(|_| lengths.iter().all(|other| other == first))
                .map(|length| (length, first))
                .ok_or(HeadError::BadRequest)
        })
        .transpose()?;
    let framing = match length {
        _ if chunked => RequestFraming::Chunked,
        Some((length, text)) => {
            headers.push(("Content-Length".to_string(), text.clone()));
            RequestFraming::Length(length)
        }
        None => RequestFraming::Empty,
    };
    let mut connection = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(|&b| b == b',').map(trim_ows));
    let keep_alive = if http10 {
        let tokens: Vec<_> = connection.collect();
        let has = |token: &[u8]| tokens.iter().any(|t| t.eq_ignore_ascii_case(token));
        has(b"keep-alive") && !has(b"close")
    } else {
        !connection.any(|token| token.eq_ignore_ascii_case(b"close"))
    };
    let expect_continue = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("expect") && value.eq_ignore_ascii_case(b"100-continue")
    });
    Ok(HeaderSummary {
        headers,
        host: hosts.pop(),
        framing,
        expect_continue,
        keep_alive,
    })
}

fn take(headers: &mut Headers, name: &str) -> Vec<Vec<u8>> {
    headers
        .extract_if(.., |(other, _)| other.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
        .collect()
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// `httpguts.ValidHostHeader`.
fn valid_host(host: &[u8]) -> bool {
    host.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&b))
}

pub(crate) fn parse_h1_head(raw: &[u8]) -> Result<ParsedHead, HeadError> {
    let mut lines = raw
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let request_line = lines.next().ok_or(HeadError::BadRequest)?;
    let mut parts = request_line.split(|&b| b == b' ');
    let method = parts
        .next()
        .and_then(|m| std::str::from_utf8(m).ok())
        .filter(|m| is_token(m))
        .ok_or(HeadError::BadRequest)?;
    let target = parts
        .next()
        .filter(|t| !t.is_empty())
        .ok_or(HeadError::BadRequest)?;
    let version = parts.next().ok_or(HeadError::BadRequest)?;
    if parts.next().is_some() {
        return Err(HeadError::BadRequest);
    }
    // `ParseHTTPVersion` (`request.go:812-840`).
    let (major, minor) = match version {
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            (*major, *minor)
        }
        _ => return Err(HeadError::BadRequest),
    };
    let http10 = (major, minor) < (b'1', b'1');
    let (target_host, raw_path, raw_query) =
        split_request_target(method.as_bytes(), target).ok_or(HeadError::BadRequest)?;
    let path = RequestPath::parse(raw_path).map_err(|_| HeadError::BadRequest)?;
    let summary = parse_header_lines(lines, http10)?;
    // `server.go:1014-1027`.
    if major != b'1' {
        return Err(HeadError::UnsupportedVersion);
    }
    if !http10 && summary.host.is_none() && method != "CONNECT" {
        return Err(HeadError::MissingHost);
    }
    if summary.host.as_deref().is_some_and(|h| !valid_host(h)) {
        return Err(HeadError::MalformedHost);
    }
    let host = target_host.or(summary.host).unwrap_or_default();
    Ok(ParsedHead {
        method: method.to_string(),
        path,
        raw_query: raw_query.to_vec(),
        host,
        headers: summary.headers,
        framing: summary.framing,
        expect_continue: summary.expect_continue,
        keep_alive: summary.keep_alive,
    })
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn has_invalid_header_chars(s: &[u8]) -> bool {
    s.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
}

pub(crate) fn header_first<'a>(headers: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

fn cookie_pairs(value: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    value.split(|&b| b == b';').filter_map(|part| {
        let part = part.trim_ascii();
        let at = part.iter().position(|&b| b == b'=')?;
        Some((
            part.get(..at)?.trim_ascii(),
            part.get(at + 1..)?.trim_ascii(),
        ))
    })
}

pub(crate) fn cookie_value<'a>(headers: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    if name.is_empty() {
        return None;
    }
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| cookie_pairs(v))
        .find(|(k, _)| *k == name.as_bytes())
        .map(|(_, val)| {
            val.strip_prefix(b"\"")
                .and_then(|v| v.strip_suffix(b"\""))
                .unwrap_or(val)
        })
}

pub(crate) fn query_get(raw_query: &[u8], key: &str) -> Vec<u8> {
    if raw_query.is_empty() || key.is_empty() {
        return Vec::new();
    }
    for pair in raw_query.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        let mut parts = pair.splitn(2, |&b| b == b'=');
        let raw_k = parts.next().unwrap_or_default();
        let raw_v = parts.next().unwrap_or_default();
        let Ok(k_bytes) = query_unescape(raw_k) else {
            continue;
        };
        if k_bytes != key.as_bytes() {
            continue;
        }
        let Ok(v_bytes) = query_unescape(raw_v) else {
            continue;
        };
        return v_bytes;
    }
    Vec::new()
}

/// Returns `None` if `raw_url` is malformed (contains ASCII control chars), `Some(val)`
/// with the query parameter when the URL parses cleanly.
fn url_query_get(raw_url: &[u8], key: &str) -> Option<Vec<u8>> {
    if raw_url.iter().any(u8::is_ascii_control) {
        return None;
    }
    let without_frag = raw_url.split(|&b| b == b'#').next().unwrap_or(raw_url);
    let mut parts = without_frag.splitn(2, |&b| b == b'?');
    let query = parts.nth(1).unwrap_or_default();
    Some(query_get(query, key))
}

pub(crate) fn equal_host(a: &[u8], b: &str) -> bool {
    let a = String::from_utf8_lossy(a).to_ascii_lowercase();
    let b = b.to_ascii_lowercase();
    let ah = strip_host_port(&a);
    let bh = strip_host_port(&b);
    ah == bh
}

/// Matches Go's `net.SplitHostPort` fallback in `equalHost`: strips `:port` only when valid.
fn strip_host_port(hostport: &str) -> &str {
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once("]:")
            && !after.contains(':')
        {
            return host;
        }
        return hostport;
    }
    if let Some((host, port)) = hostport.rsplit_once(':')
        && !host.contains(':')
        && !port.contains(['[', ']'])
    {
        return host;
    }
    hostport
}

pub(crate) fn extract_x_padding(req: &RequestView<'_>, cfg: &XhttpServerOptions) -> Vec<u8> {
    if !cfg.x_padding_obfs_mode {
        if let Some(referer) = req.header("Referer").filter(|r| !r.is_empty()) {
            if let Some(val) = url_query_get(referer, "x_padding") {
                return val;
            }
        } else {
            return query_get(req.raw_query, "x_padding");
        }
    }
    let key = &cfg.x_padding_key;
    let header = &cfg.x_padding_header;
    if let Some(val) = req.cookie(key).filter(|v| !v.is_empty()) {
        return val.to_vec();
    }
    if let Some(hv) = req.header(header).filter(|v| !v.is_empty()) {
        if cfg.x_padding_placement == PLACEMENT_HEADER {
            return hv.to_vec();
        }
        if let Some(val) = url_query_get(hv, key) {
            return val;
        }
    }
    query_get(req.raw_query, key)
}

pub(crate) fn extract_meta(req: &RequestView<'_>, cfg: &XhttpServerOptions) -> (Vec<u8>, Vec<u8>) {
    let mut segments = req.rest.split(|&b| b == b'/');
    let mut placed = |placement: &str, key: &str| match placement {
        PLACEMENT_PATH => segments.next().unwrap_or_default().to_vec(),
        PLACEMENT_QUERY => query_get(req.raw_query, key),
        PLACEMENT_HEADER => req.header(key).unwrap_or_default().to_vec(),
        PLACEMENT_COOKIE => req.cookie(key).unwrap_or_default().to_vec(),
        _ => Vec::new(),
    };
    let session_id = placed(&cfg.session_placement, &cfg.session_key);
    let seq = placed(&cfg.seq_placement, &cfg.seq_key);
    (session_id, seq)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PayloadError {
    BadHeaderBase64,
    BadCookieBase64,
    TooLarge,
}

fn parse_canonical_index(suffix: &[u8]) -> Option<usize> {
    if !suffix.iter().all(u8::is_ascii_digit) || (suffix.len() > 1 && suffix.starts_with(b"0")) {
        return None;
    }
    std::str::from_utf8(suffix).ok()?.parse().ok()
}

/// Decodes the base64 spread over `parts`, taken by their index suffix from 0 up to the first
/// gap; the first part of an index counts.
fn decode_indexed<'a>(
    parts: impl Iterator<Item = (&'a [u8], &'a [u8])>,
    max_b64: usize,
    stop_on_empty: bool,
    bad_err: PayloadError,
) -> Result<Vec<u8>, PayloadError> {
    let mut chunks: HashMap<usize, &[u8]> = HashMap::new();
    for (suffix, chunk) in parts {
        if let Some(index) = parse_canonical_index(suffix) {
            chunks.entry(index).or_insert(chunk);
        }
    }
    let mut encoded = Vec::new();
    for chunk in (0usize..).map_while(|index| chunks.get(&index)) {
        if stop_on_empty && chunk.is_empty() {
            break;
        }
        if encoded.len().saturating_add(chunk.len()) > max_b64 {
            return Err(PayloadError::TooLarge);
        }
        encoded.extend_from_slice(chunk);
    }
    URL_SAFE_NO_PAD.decode(&encoded).map_err(|_| bad_err)
}

pub(crate) fn extract_header_cookie_payload(
    req: &RequestView<'_>,
    cfg: &XhttpServerOptions,
) -> Result<(Vec<u8>, Vec<u8>), PayloadError> {
    let max_bytes = cfg.sc_max_each_post_bytes.max();
    let max_b64 = max_bytes.saturating_mul(4) / 3 + 4;
    let placement = cfg.uplink_data_placement.as_str();
    let key = &cfg.uplink_data_key;

    let header_payload = if placement == PLACEMENT_AUTO || placement == PLACEMENT_HEADER {
        // `<key>-<index>` headers, the name in any case.
        let parts = req.headers.iter().filter_map(|(name, value)| {
            let (head, rest) = name.as_bytes().split_at_checked(key.len())?;
            let suffix = rest.strip_prefix(b"-")?;
            head.eq_ignore_ascii_case(key.as_bytes())
                .then_some((suffix, value.as_slice()))
        });
        decode_indexed(parts, max_b64, true, PayloadError::BadHeaderBase64)?
    } else {
        Vec::new()
    };

    let cookie_payload = if placement == PLACEMENT_AUTO || placement == PLACEMENT_COOKIE {
        // `<key>_<index>` cookies.
        let parts = req
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, value)| cookie_pairs(value))
            .filter_map(|(name, value)| {
                let suffix = name.strip_prefix(key.as_bytes())?.strip_prefix(b"_")?;
                Some((suffix, value))
            });
        decode_indexed(parts, max_b64, false, PayloadError::BadCookieBase64)?
    } else {
        Vec::new()
    };

    if header_payload.len().saturating_add(cookie_payload.len()) > max_bytes {
        return Err(PayloadError::TooLarge);
    }
    Ok((header_payload, cookie_payload))
}

pub(crate) const MAX_CORS_ECHO: usize = 512;

pub(crate) fn base_response_headers(req: &RequestView<'_>, cfg: &XhttpServerOptions) -> Headers {
    let mut out = Vec::with_capacity(6);
    let echo = |name: &str| {
        req.header(name)
            .filter(|value| !value.is_empty() && value.len() <= MAX_CORS_ECHO)
            .unwrap_or(b"*")
            .to_vec()
    };
    out.push(("Access-Control-Allow-Origin".to_string(), echo("Origin")));
    if cfg.session_placement == PLACEMENT_COOKIE
        || cfg.seq_placement == PLACEMENT_COOKIE
        || cfg.x_padding_placement == PLACEMENT_COOKIE
        || cfg.uplink_data_placement == PLACEMENT_COOKIE
    {
        out.push((
            "Access-Control-Allow-Credentials".to_string(),
            "true".into(),
        ));
    }
    if req.method == "OPTIONS" {
        out.push((
            "Access-Control-Allow-Methods".to_string(),
            echo("Access-Control-Request-Method"),
        ));
        out.push((
            "Access-Control-Allow-Headers".to_string(),
            echo("Access-Control-Request-Headers"),
        ));
    }
    out
}

pub(crate) fn append_response_padding(out: &mut Headers, cfg: &XhttpServerOptions) {
    let length = cfg.x_padding_bytes.rand();
    if cfg.x_padding_obfs_mode {
        let val = padding::generate(&cfg.x_padding_method, length);
        match cfg.x_padding_placement.as_str() {
            PLACEMENT_HEADER if !cfg.x_padding_header.is_empty() => {
                out.push((cfg.x_padding_header.clone(), val.into()));
            }
            PLACEMENT_QUERY_IN_HEADER if !cfg.x_padding_header.is_empty() => {
                out.push((
                    cfg.x_padding_header.clone(),
                    format!("?{}={val}", cfg.x_padding_key).into(),
                ));
            }
            PLACEMENT_COOKIE if !cfg.x_padding_key.is_empty() && !val.is_empty() => {
                out.push((
                    "Set-Cookie".to_string(),
                    format!("{}={val}; Path=/", cfg.x_padding_key).into(),
                ));
            }
            _ => {}
        }
    } else {
        let val = padding::generate("", length);
        out.push(("X-Padding".to_string(), val.into()));
    }
}

pub(crate) fn needs_body_payload(cfg: &XhttpServerOptions) -> bool {
    matches!(
        cfg.uplink_data_placement.as_str(),
        PLACEMENT_AUTO | PLACEMENT_BODY
    )
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_parse(data: &[u8]) {
    use concord_common::xhttp::{Range, XhttpMode};

    let Some((&flags, raw)) = data.split_first() else {
        return;
    };
    let placements = [
        PLACEMENT_PATH,
        PLACEMENT_QUERY,
        PLACEMENT_HEADER,
        PLACEMENT_COOKIE,
    ];
    let data_placements = [
        PLACEMENT_BODY,
        PLACEMENT_HEADER,
        PLACEMENT_COOKIE,
        PLACEMENT_AUTO,
    ];
    let pad_placements = [
        PLACEMENT_HEADER,
        PLACEMENT_QUERY_IN_HEADER,
        PLACEMENT_COOKIE,
        PLACEMENT_QUERY,
    ];
    let cfg = XhttpServerOptions {
        host: if flags & 1 != 0 {
            "example.com".to_string()
        } else {
            String::new()
        },
        path: "/xh/".to_string(),
        mode: XhttpMode::Auto,
        x_padding_bytes: Range::new(10, 100),
        x_padding_obfs_mode: flags & 2 != 0,
        x_padding_key: "pad".to_string(),
        x_padding_header: "X-Pad".to_string(),
        x_padding_placement: pad_placements
            .get(usize::from((flags >> 2) & 3))
            .copied()
            .unwrap_or(PLACEMENT_HEADER)
            .to_string(),
        x_padding_method: if flags & 16 != 0 {
            "tokenish".to_string()
        } else {
            "repeat-x".to_string()
        },
        session_placement: placements
            .get(usize::from((flags >> 5) & 3))
            .copied()
            .unwrap_or(PLACEMENT_PATH)
            .to_string(),
        session_key: "x_session".to_string(),
        seq_placement: placements
            .get(usize::from((flags >> 6) & 3))
            .copied()
            .unwrap_or(PLACEMENT_PATH)
            .to_string(),
        seq_key: "x_seq".to_string(),
        uplink_data_placement: data_placements
            .get(usize::from(flags & 3))
            .copied()
            .unwrap_or(PLACEMENT_BODY)
            .to_string(),
        uplink_data_key: "X-Data".to_string(),
        no_sse_header: flags & 128 != 0,
        sc_stream_up_server_secs: Range::new(20, 80),
        ..XhttpServerOptions::default()
    };
    let server = super::XhttpServer::new(cfg);
    let cfg = &server.config;
    if let Ok(head) = parse_h1_head(raw)
        && let Some(rest) = server.under_path(head.path.decoded())
    {
        let view = head.view(rest);
        let _ = equal_host(view.host, &cfg.host);
        let pad = extract_x_padding(&view, cfg);
        let _ = padding::is_valid(
            &pad,
            cfg.x_padding_bytes.min(),
            cfg.x_padding_bytes.max(),
            &cfg.x_padding_method,
        );
        let _ = extract_meta(&view, cfg);
        let _ = extract_header_cookie_payload(&view, cfg);
        append_response_padding(&mut base_response_headers(&view, cfg), cfg);
    }
}
