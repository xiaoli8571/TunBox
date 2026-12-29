use std::collections::BTreeSet;
use std::io;
use std::num::NonZeroU64;

use bytes::BytesMut;
use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::head::{Headers, fill};

const MAX_LINE: usize = 4096;
const MAX_CHUNK_EXCESS: usize = 16 * 1024;
const MAX_TRAILER_BYTES: usize = 4096;
const MAX_CHUNK_HEX_DIGITS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MessageFraming {
    Empty,
    ZeroLength,
    HeaderOnlyLength(NonZeroU64),
    HeaderOnlyChunked(BTreeSet<String>),
    Length(NonZeroU64),
    Chunked(BTreeSet<String>),
    Eof,
}

impl MessageFraming {
    pub(crate) fn has_body(&self) -> bool {
        matches!(self, Self::Length(_) | Self::Chunked(_) | Self::Eof)
    }

    pub(crate) fn is_positive_length(&self) -> bool {
        matches!(self, Self::Length(_) | Self::HeaderOnlyLength(_))
    }

    pub(crate) fn is_eof(&self) -> bool {
        matches!(self, Self::Eof)
    }

    pub(crate) fn write_wire_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Empty | Self::Eof => {}
            Self::ZeroLength => out.extend_from_slice(b"Content-Length: 0\r\n"),
            Self::Length(len) | Self::HeaderOnlyLength(len) => {
                out.extend_from_slice(format!("Content-Length: {len}\r\n").as_bytes());
            }
            Self::Chunked(trailers) | Self::HeaderOnlyChunked(trailers) => {
                out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                if !trailers.is_empty() {
                    out.extend_from_slice(b"Trailer: ");
                    for (idx, key) in trailers.iter().enumerate() {
                        if idx > 0 {
                            out.push(b',');
                        }
                        out.extend_from_slice(key.as_bytes());
                    }
                    out.extend_from_slice(b"\r\n");
                }
            }
        }
    }
}

fn bad(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if !matches!(b, b' ' | b'\t') {
            break;
        }
        bytes = rest;
    }
    while let Some((&b, rest)) = bytes.split_last() {
        if !matches!(b, b' ' | b'\t') {
            break;
        }
        bytes = rest;
    }
    bytes
}

fn is_forbidden_trailer(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"Transfer-Encoding")
        || name.eq_ignore_ascii_case(b"Trailer")
        || name.eq_ignore_ascii_case(b"Content-Length")
}

fn is_header_token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

fn canonical_header_key(bytes: &[u8]) -> Option<String> {
    if !is_header_token(bytes) {
        return None;
    }
    let mut out = String::with_capacity(bytes.len());
    let mut upper = true;
    for &b in bytes {
        let c = if upper {
            b.to_ascii_uppercase()
        } else {
            b.to_ascii_lowercase()
        };
        out.push(c as char);
        upper = b == b'-';
    }
    Some(out)
}

fn is_valid_header_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn parse_transfer_headers(
    minor: u8,
    headers: &Headers,
) -> io::Result<(Option<BTreeSet<String>>, Option<u64>)> {
    let mut te = headers.get_all("Transfer-Encoding");
    let chunked = match te.next() {
        None => false,
        Some(_) if minor == 0 => false,
        Some(_) if te.next().is_some() => return Err(bad("too many transfer encodings")),
        Some(first) if !trim_ows(first).eq_ignore_ascii_case(b"chunked") => {
            return Err(bad("unsupported transfer encoding"));
        }
        Some(_) => true,
    };

    let mut found: Option<(&[u8], u64)> = None;
    for value in headers.get_all("Content-Length") {
        let trimmed = trim_ows(value);
        if trimmed.is_empty() || !trimmed.iter().all(u8::is_ascii_digit) {
            return Err(bad("invalid Content-Length"));
        }
        let parsed = std::str::from_utf8(trimmed)
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| bad("invalid Content-Length"))?;
        match found {
            Some((first, _)) if first != trimmed => return Err(bad("conflicting Content-Length")),
            Some(_) => {}
            None => found = Some((trimmed, parsed)),
        }
    }

    let declared_trailers = if chunked {
        let mut declared = BTreeSet::new();
        for value in headers.get_all("Trailer") {
            for raw in value.split(|&b| b == b',').map(trim_ows) {
                if raw.is_empty() {
                    continue;
                }
                if is_forbidden_trailer(raw) {
                    return Err(bad("bad trailer key"));
                }
                let key = canonical_header_key(raw).ok_or_else(|| bad("bad trailer key"))?;
                declared.insert(key);
            }
        }
        Some(declared)
    } else {
        None
    };
    Ok((declared_trailers, found.map(|(_, parsed)| parsed)))
}

fn method_sends_zero_cl(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH")
}

pub(crate) fn body_allowed_for_status(status: u16) -> bool {
    !(100..200).contains(&status) && status != 204 && status != 304
}

pub(crate) fn request_framing(
    minor: u8,
    method: &str,
    headers: &Headers,
) -> io::Result<MessageFraming> {
    let (chunked, length) = parse_transfer_headers(minor, headers)?;
    Ok(if let Some(declared) = chunked {
        MessageFraming::Chunked(declared)
    } else if let Some(len) = length.and_then(NonZeroU64::new) {
        MessageFraming::Length(len)
    } else if method_sends_zero_cl(method) {
        MessageFraming::ZeroLength
    } else {
        MessageFraming::Empty
    })
}

pub(crate) fn response_framing(
    minor: u8,
    method: &str,
    status: u16,
    headers: &Headers,
) -> io::Result<MessageFraming> {
    let (chunked, length) = parse_transfer_headers(minor, headers)?;
    let sized = length.and_then(NonZeroU64::new);
    let head = method == "HEAD";
    Ok(if !body_allowed_for_status(status) {
        match sized {
            Some(len) if head && chunked.is_none() => MessageFraming::HeaderOnlyLength(len),
            _ if method_sends_zero_cl(method) => MessageFraming::ZeroLength,
            _ => MessageFraming::Empty,
        }
    } else if let Some(declared) = chunked {
        if head {
            MessageFraming::HeaderOnlyChunked(declared)
        } else {
            MessageFraming::Chunked(declared)
        }
    } else {
        match sized {
            Some(len) if head => MessageFraming::HeaderOnlyLength(len),
            Some(len) => MessageFraming::Length(len),
            None if length == Some(0) => MessageFraming::ZeroLength,
            None if head => MessageFraming::Empty,
            None => MessageFraming::Eof,
        }
    })
}

/// A source that failed is not a sink that stopped reading: only the latter may still answer.
#[derive(Debug)]
pub(crate) enum CopyError {
    Source(io::Error),
    Sink(io::Error),
}

impl From<io::Error> for CopyError {
    fn from(error: io::Error) -> Self {
        Self::Source(error)
    }
}

impl From<CopyError> for io::Error {
    fn from(error: CopyError) -> Self {
        match error {
            CopyError::Source(error) | CopyError::Sink(error) => error,
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), CopyError> {
    writer.write_all(bytes).await.map_err(CopyError::Sink)
}

async fn copy_exact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    writer: &mut W,
    mut remaining: u64,
) -> Result<(), CopyError> {
    while remaining > 0 {
        if buf.is_empty() && fill(reader, buf).await? == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        let take = usize::try_from(remaining).map_or(buf.len(), |left| left.min(buf.len()));
        send(writer, &buf.split_to(take)).await?;
        remaining -= take as u64;
    }
    Ok(())
}

async fn read_crlf_line<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_wire_bytes: usize,
    too_long: &'static str,
) -> io::Result<BytesMut> {
    if max_wire_bytes < 2 {
        return Err(bad(too_long));
    }
    let mut scanned = 0usize;
    loop {
        let window = buf.get(..buf.len().min(max_wire_bytes)).unwrap_or_default();
        if let Some(offset) = window
            .get(scanned..)
            .and_then(|tail| tail.iter().position(|&b| b == b'\n'))
        {
            let nl = scanned + offset;
            let line = window.get(..=nl).unwrap_or_default();
            return match line.iter().position(|&b| b == b'\r') {
                Some(cr) if cr + 1 == nl => Ok(buf.split_to(nl + 1)),
                Some(_) => Err(bad("invalid CR in chunked line")),
                None => Err(bad("chunked line ends with bare LF")),
            };
        }
        if buf.len() >= max_wire_bytes {
            return Err(bad(too_long));
        }
        scanned = buf.len();
        if fill(reader, buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

async fn read_chunk_crlf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<()> {
    while buf.len() < 2 {
        if fill(reader, buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    if buf.split_to(2).as_ref() != b"\r\n" {
        return Err(bad("malformed chunked encoding"));
    }
    Ok(())
}

fn chunk_size(line: &[u8]) -> io::Result<u64> {
    let body = line.strip_suffix(b"\r\n").unwrap_or(line);
    let end = body
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t'))
        .map_or(0, |idx| idx + 1);
    let digits = body
        .get(..end)
        .unwrap_or_default()
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default();
    if digits.is_empty()
        || digits.len() > MAX_CHUNK_HEX_DIGITS
        || !digits.iter().all(u8::is_ascii_hexdigit)
    {
        return Err(bad("invalid chunk size"));
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or_else(|| bad("invalid chunk size"))
}

async fn read_canonical_trailers<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    declared: &BTreeSet<String>,
) -> io::Result<Vec<u8>> {
    let mut read_bytes = 0usize;
    let mut parsed: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        let line = read_crlf_line(
            reader,
            buf,
            MAX_TRAILER_BYTES.saturating_sub(read_bytes),
            "chunked trailers too large",
        )
        .await?;
        read_bytes += line.len();
        let body = line.strip_suffix(b"\r\n").unwrap_or(&line);
        if body.is_empty() {
            break;
        }
        if matches!(body.first(), Some(b' ' | b'\t')) {
            let cont = trim_ows(body);
            let Some((_, prev)) = parsed.last_mut().filter(|_| is_valid_header_value(cont)) else {
                return Err(bad("malformed chunked trailer"));
            };
            if !prev.is_empty() {
                prev.push(b' ');
            }
            prev.extend_from_slice(cont);
            continue;
        }
        let Some((name, rest)) = body
            .iter()
            .position(|&b| b == b':')
            .and_then(|c| Some((body.get(..c)?, body.get(c + 1..)?)))
        else {
            return Err(bad("malformed chunked trailer"));
        };
        let val = trim_ows(rest);
        let Some(key) = canonical_header_key(name).filter(|_| is_valid_header_value(val)) else {
            return Err(bad("malformed chunked trailer"));
        };
        parsed.push((key, val.to_vec()));
    }
    parsed.retain(|(key, _)| declared.contains(key));
    parsed.sort_by(|a, b| a.0.cmp(&b.0));
    let mut headers = Headers::default();
    for (key, val) in &parsed {
        headers.push(key, val);
    }
    let mut out = Vec::with_capacity(read_bytes.min(MAX_TRAILER_BYTES) + 2);
    headers.write_into(&mut out);
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Decodes and canonically re-encodes one message body (`metacubex/http` `internal/chunked.go`
/// and `transfer.go`), writing each chunk by its actual read length and forwarding only declared
/// trailers.
pub(crate) async fn copy_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    framing: MessageFraming,
    reader: &mut R,
    buf: &mut BytesMut,
    writer: &mut W,
) -> Result<(), CopyError> {
    match framing {
        MessageFraming::Empty
        | MessageFraming::ZeroLength
        | MessageFraming::HeaderOnlyLength(_)
        | MessageFraming::HeaderOnlyChunked(_) => Ok(()),
        MessageFraming::Length(length) => copy_exact(reader, buf, writer, length.get()).await,
        MessageFraming::Eof => loop {
            if buf.is_empty() && fill(reader, buf).await? == 0 {
                return Ok(());
            }
            send(writer, &buf.split()).await?;
        },
        MessageFraming::Chunked(declared) => {
            let mut excess = 0i64;
            loop {
                let line = read_crlf_line(reader, buf, MAX_LINE, "chunk line too long").await?;
                let size = chunk_size(&line)?;
                let line_len = line.len().saturating_sub(2) as i64;
                excess = excess
                    .wrapping_add(line_len)
                    .wrapping_add(2)
                    .wrapping_sub(16_i64.wrapping_add(2_i64.wrapping_mul(size as i64)))
                    .max(0);
                if size == 0 {
                    let trailers = read_canonical_trailers(reader, buf, &declared).await?;
                    send(writer, b"0\r\n").await?;
                    send(writer, &trailers).await?;
                    return Ok(());
                }
                if excess > MAX_CHUNK_EXCESS as i64 {
                    return Err(bad("chunked encoding contains too much non-data").into());
                }
                let mut remaining = size;
                while remaining > 0 {
                    if buf.is_empty() && fill(reader, buf).await? == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                    let take = usize::try_from(remaining)
                        .map_or(buf.len(), |left| left.min(buf.len()))
                        .min(COPY_BUFFER_SIZE);
                    let chunk = buf.split_to(take);
                    send(writer, format!("{:x}\r\n", chunk.len()).as_bytes()).await?;
                    send(writer, &chunk).await?;
                    send(writer, b"\r\n").await?;
                    remaining -= take as u64;
                }
                read_chunk_crlf(reader, buf).await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        let mut out = Headers::default();
        for (name, value) in pairs {
            out.push(name, value.as_bytes());
        }
        out
    }

    fn nz(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }

    fn declared(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|&k| k.to_owned()).collect()
    }

    #[test]
    fn request_framing_matches_go_method_and_d1_rules() {
        assert_eq!(
            request_framing(1, "GET", &Headers::default()).unwrap(),
            MessageFraming::Empty
        );
        for method in ["POST", "PUT", "PATCH"] {
            assert_eq!(
                request_framing(1, method, &Headers::default()).unwrap(),
                MessageFraming::ZeroLength
            );
            assert_eq!(
                request_framing(1, method, &headers(&[("Content-Length", "0")])).unwrap(),
                MessageFraming::ZeroLength
            );
        }
        for method in ["GET", "HEAD", "DELETE", "OPTIONS"] {
            assert_eq!(
                request_framing(1, method, &headers(&[("Content-Length", "0")])).unwrap(),
                MessageFraming::Empty
            );
        }
        assert_eq!(
            request_framing(1, "DELETE", &headers(&[("Content-Length", "12")])).unwrap(),
            MessageFraming::Length(nz(12))
        );
        assert_eq!(
            request_framing(
                1,
                "POST",
                &headers(&[("Content-Length", "12"), ("Content-Length", "12")])
            )
            .unwrap(),
            MessageFraming::Length(nz(12))
        );
        for bad_hdr in [
            &[("Content-Length", "05"), ("Content-Length", "5")][..],
            &[("Content-Length", "1, 1")][..],
            &[
                ("Transfer-Encoding", "chunked"),
                ("Trailer", "Transfer-Encoding"),
            ][..],
            &[("Transfer-Encoding", "chunked"), ("Trailer", "Trailer")][..],
            &[
                ("Transfer-Encoding", "chunked"),
                ("Trailer", "X-Ok, Content-Length"),
            ][..],
        ] {
            assert_eq!(
                request_framing(1, "POST", &headers(bad_hdr))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        let chunked = request_framing(
            1,
            "POST",
            &headers(&[
                ("Transfer-Encoding", "chunked"),
                ("Content-Length", "5"),
                ("Trailer", "x-b, x-a, X-A"),
            ]),
        )
        .unwrap();
        assert_eq!(chunked, MessageFraming::Chunked(declared(&["X-A", "X-B"])));
        let mut wire_out = Vec::new();
        chunked.write_wire_into(&mut wire_out);
        assert_eq!(
            wire_out,
            b"Transfer-Encoding: chunked\r\nTrailer: X-A,X-B\r\n"
        );
        assert_eq!(
            request_framing(
                0,
                "POST",
                &headers(&[("Transfer-Encoding", "chunked"), ("Content-Length", "5")])
            )
            .unwrap(),
            MessageFraming::Length(nz(5))
        );
        assert!(request_framing(1, "POST", &headers(&[("Trailer", "Content-Length")])).is_ok());
    }

    #[test]
    fn response_framing_matches_go_head_304_204_and_methods() {
        assert_eq!(
            response_framing(1, "GET", 304, &headers(&[("Content-Length", "50")])).unwrap(),
            MessageFraming::Empty
        );
        assert_eq!(
            response_framing(1, "GET", 304, &headers(&[("Transfer-Encoding", "chunked")])).unwrap(),
            MessageFraming::Empty
        );
        for method in ["POST", "PUT", "PATCH"] {
            assert_eq!(
                response_framing(1, method, 304, &headers(&[("Content-Length", "50")])).unwrap(),
                MessageFraming::ZeroLength
            );
            assert_eq!(
                response_framing(
                    1,
                    method,
                    304,
                    &headers(&[("Transfer-Encoding", "chunked")])
                )
                .unwrap(),
                MessageFraming::ZeroLength
            );
        }
        assert_eq!(
            response_framing(1, "DELETE", 304, &headers(&[("Content-Length", "50")])).unwrap(),
            MessageFraming::Empty
        );
        let head_50 =
            response_framing(1, "HEAD", 200, &headers(&[("Content-Length", "50")])).unwrap();
        assert_eq!(head_50, MessageFraming::HeaderOnlyLength(nz(50)));
        assert!(head_50.is_positive_length());
        assert!(!head_50.has_body());
        assert_eq!(
            response_framing(1, "HEAD", 200, &headers(&[("Content-Length", "0")])).unwrap(),
            MessageFraming::ZeroLength
        );
        assert_eq!(
            response_framing(1, "HEAD", 304, &headers(&[("Content-Length", "0")])).unwrap(),
            MessageFraming::Empty
        );
        assert_eq!(
            response_framing(
                1,
                "HEAD",
                304,
                &headers(&[("Transfer-Encoding", "chunked")])
            )
            .unwrap(),
            MessageFraming::Empty
        );
        assert_eq!(
            response_framing(
                1,
                "HEAD",
                200,
                &headers(&[("Transfer-Encoding", "chunked"), ("Content-Length", "10")])
            )
            .unwrap(),
            MessageFraming::HeaderOnlyChunked(BTreeSet::new())
        );
        assert_eq!(
            response_framing(1, "head", 200, &headers(&[("Content-Length", "5")])).unwrap(),
            MessageFraming::Length(nz(5))
        );
        assert_eq!(
            response_framing(1, "GET", 200, &Headers::default()).unwrap(),
            MessageFraming::Eof
        );
        let get_zero =
            response_framing(1, "GET", 200, &headers(&[("Content-Length", "0")])).unwrap();
        assert_eq!(get_zero, MessageFraming::ZeroLength);
        assert!(!get_zero.is_positive_length());
    }

    async fn relay(framing: MessageFraming, input: &[u8]) -> (io::Result<()>, Vec<u8>, Vec<u8>) {
        let mut reader = input;
        let mut buf = BytesMut::new();
        let mut out = Vec::new();
        let result = copy_body(framing, &mut reader, &mut buf, &mut out)
            .await
            .map_err(io::Error::from);
        (result, out, buf.to_vec())
    }

    #[tokio::test]
    async fn a_length_body_stops_at_its_length_and_keeps_the_next_message() {
        let (result, out, rest) = relay(MessageFraming::Length(nz(5)), b"helloGET /").await;
        result.unwrap();
        assert_eq!(out, b"hello");
        assert_eq!(rest, b"GET /");
    }

    #[tokio::test]
    async fn a_short_length_body_is_an_error() {
        let (result, ..) = relay(MessageFraming::Length(nz(9)), b"short").await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn chunked_body_forwards_only_declared_trailers_unfolds_blank_continuations_and_streams()
    {
        let wire = b"0004;ext=1 \r\nWiki\r\n5;foo=bar\r\npedia\r\n00;fin\r\n\
                     x-undeclared: drop-me\r\n\
                     Content-Length: 99\r\n\
                     x-b: a\r\n \r\n b\r\n\
                     x-a: first\r\n\tsecond\r\n\r\nNEXT";
        let (result, out, rest) =
            relay(MessageFraming::Chunked(declared(&["X-A", "X-B"])), wire).await;
        result.unwrap();
        assert_eq!(
            out,
            b"4\r\nWiki\r\n5\r\npedia\r\n0\r\nX-A: first second\r\nX-B: a  b\r\n\r\n"
        );
        assert_eq!(rest, b"NEXT");

        // Undeclared trailers are validated then dropped when no Trailer header was declared.
        let (result, out, _) = relay(
            MessageFraming::Chunked(BTreeSet::new()),
            b"0\r\nX-Undeclared: 1\r\nContent-Length: 5\r\n\r\n",
        )
        .await;
        result.unwrap();
        assert_eq!(out, b"0\r\n\r\n");

        // Streaming re-encoding writes actual read length, never the inbound declared huge size.
        let (result, out, _) = relay(
            MessageFraming::Chunked(BTreeSet::new()),
            b"7fffffff\r\nhello",
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(out, b"5\r\nhello\r\n");
    }

    #[tokio::test]
    async fn malformed_chunk_lines_delimiters_lengths_and_trailers_are_rejected() {
        for bad_wire in [
            &b"zz\r\n"[..],
            &b"3\r\nab"[..],
            &b"4\nWiki\r\n0\r\n\r\n"[..],
            &b"4\r;x\r\nWiki\r\n0\r\n\r\n"[..],
            &b" 4\r\nWiki\r\n0\r\n\r\n"[..],
            &b"4 ;ext=1\r\nWiki\r\n0\r\n\r\n"[..],
            &b"00000000000000004\r\nWiki\r\n0\r\n\r\n"[..],
            &b"4\r\nWikiXX0\r\n\r\n"[..],
            &b"0\r\n   \r\n\r\n"[..],
            &b"0\r\nNotAHeader\r\n\r\n"[..],
            &b"0\r\nX-T: 1\n\n"[..],
        ] {
            assert!(
                relay(MessageFraming::Chunked(BTreeSet::new()), bad_wire)
                    .await
                    .0
                    .is_err()
            );
        }

        let (result, out, _) = relay(
            MessageFraming::Chunked(declared(&["X-Ok"])),
            b"0\r\nX-Ok: 1\r\nBadLine\r\n\r\n",
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(out.is_empty());

        let mut long_line = b"0;".to_vec();
        long_line.extend_from_slice(&vec![b'a'; MAX_LINE]);
        long_line.extend_from_slice(b"\r\n\r\n");
        assert_eq!(
            relay(MessageFraming::Chunked(BTreeSet::new()), &long_line)
                .await
                .0
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut spam = Vec::new();
        let ext = "a".repeat(2000);
        for _ in 0..16 {
            spam.extend_from_slice(format!("1;{ext}\r\nx\r\n").as_bytes());
        }
        spam.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(
            relay(MessageFraming::Chunked(BTreeSet::new()), &spam)
                .await
                .0
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut final_zero = Vec::new();
        for _ in 0..8 {
            final_zero.extend_from_slice(format!("1;{ext}\r\nx\r\n").as_bytes());
        }
        final_zero.extend_from_slice(format!("0;{ext}\r\n\r\n").as_bytes());
        assert!(
            relay(MessageFraming::Chunked(BTreeSet::new()), &final_zero)
                .await
                .0
                .is_ok()
        );

        let mut trailers = b"0\r\n".to_vec();
        for i in 0..40 {
            trailers.extend_from_slice(format!("X-T-{i}: {}\r\n", "v".repeat(120)).as_bytes());
        }
        trailers.extend_from_slice(b"\r\n");
        let (result, out, _) = relay(MessageFraming::Chunked(BTreeSet::new()), &trailers).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn an_eof_body_copies_everything() {
        let (result, out, _) = relay(MessageFraming::Eof, b"until close").await;
        result.unwrap();
        assert_eq!(out, b"until close");
    }
}
