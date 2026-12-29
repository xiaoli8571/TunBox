use std::io;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const MAX_REQUEST_HEAD: usize = 1 << 20;
pub(crate) const MAX_RESPONSE_HEAD: usize = 10 << 20;

fn header_lines(buf: &[u8]) -> usize {
    buf.iter().filter(|&&byte| byte == b'\n').count()
}

/// Byte offset immediately after the blank line ending a head (`\n\n` or `\n\r\n`,
/// matching httparse), scanning only from `from.saturating_sub(2)`.
fn find_head_end(buf: &[u8], from: usize) -> Option<usize> {
    let start = from.saturating_sub(2);
    let tail = buf.get(start..)?;
    for (idx, &byte) in tail.iter().enumerate() {
        if byte == b'\n' {
            if tail.get(idx + 1) == Some(&b'\n') {
                return Some(start + idx + 2);
            }
            if tail.get(idx + 1..idx + 3) == Some(b"\r\n") {
                return Some(start + idx + 3);
            }
        }
    }
    None
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Headers(Vec<(String, Vec<u8>)>);

impl Headers {
    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.0
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
    }

    pub(crate) fn push(&mut self, name: &str, value: &[u8]) {
        self.0.push((name.to_owned(), value.to_vec()));
    }

    pub(crate) fn get(&self, name: &str) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }

    pub(crate) fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.0
            .iter()
            .filter(move |(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_slice())
    }

    pub(crate) fn remove(&mut self, name: &str) {
        self.0
            .retain(|(candidate, _)| !candidate.eq_ignore_ascii_case(name));
    }

    /// Whether any comma-separated element of any `name` header equals `token`.
    pub(crate) fn has_token(&self, name: &str, token: &str) -> bool {
        self.get_all(name).any(|value| {
            value
                .split(|&byte| byte == b',')
                .any(|part| part.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
        })
    }

    pub(crate) fn write_into(&self, out: &mut Vec<u8>) {
        for (name, value) in &self.0 {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
    }

    fn from_parsed(parsed: &[httparse::Header<'_>]) -> Self {
        Headers(
            parsed
                .iter()
                .map(|header| (header.name.to_owned(), header.value.to_vec()))
                .collect(),
        )
    }
}

#[derive(Debug)]
pub(crate) struct RequestHead {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) minor: u8,
    pub(crate) headers: Headers,
}

#[derive(Debug)]
pub(crate) struct ResponseHead {
    pub(crate) minor: u8,
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) headers: Headers,
}

pub(crate) async fn fill<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<usize> {
    buf.reserve(16 * 1024);
    reader.read_buf(buf).await
}

async fn fill_at_most<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    limit: usize,
) -> io::Result<usize> {
    buf.reserve(limit.min(16 * 1024));
    reader.take(limit as u64).read_buf(buf).await
}

fn bad(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

trait HeadParser: Sized {
    const TOO_LARGE: &'static str;
    const MALFORMED: &'static str;

    fn check_start_line(line: &[u8]) -> io::Result<()>;
    fn parse_full(slice: &[u8]) -> io::Result<Option<(Self, usize)>>;
}

fn accept_start_line(
    result: Result<httparse::Status<usize>, httparse::Error>,
    malformed: &'static str,
) -> io::Result<()> {
    match result {
        Ok(_) | Err(httparse::Error::TooManyHeaders) => Ok(()),
        Err(_) => Err(bad(malformed)),
    }
}

fn finish_parse<T>(
    result: Result<httparse::Status<usize>, httparse::Error>,
    malformed: &'static str,
    build: impl FnOnce() -> T,
) -> io::Result<Option<(T, usize)>> {
    match result {
        Ok(httparse::Status::Complete(used)) => Ok(Some((build(), used))),
        Ok(httparse::Status::Partial) => Ok(None),
        Err(_) => Err(bad(malformed)),
    }
}

impl HeadParser for RequestHead {
    const TOO_LARGE: &'static str = "request head too large";
    const MALFORMED: &'static str = "malformed request head";

    fn check_start_line(line: &[u8]) -> io::Result<()> {
        accept_start_line(httparse::Request::new(&mut []).parse(line), Self::MALFORMED)
    }

    fn parse_full(slice: &[u8]) -> io::Result<Option<(Self, usize)>> {
        let mut slots = vec![httparse::EMPTY_HEADER; header_lines(slice)];
        let mut request = httparse::Request::new(&mut slots);
        let status = request.parse(slice);
        finish_parse(status, Self::MALFORMED, || RequestHead {
            method: request.method.unwrap_or_default().to_owned(),
            target: request.path.unwrap_or_default().to_owned(),
            minor: request.version.unwrap_or(1),
            headers: Headers::from_parsed(request.headers),
        })
    }
}

impl HeadParser for ResponseHead {
    const TOO_LARGE: &'static str = "response head too large";
    const MALFORMED: &'static str = "malformed response head";

    fn check_start_line(line: &[u8]) -> io::Result<()> {
        accept_start_line(
            httparse::Response::new(&mut []).parse(line),
            Self::MALFORMED,
        )
    }

    fn parse_full(slice: &[u8]) -> io::Result<Option<(Self, usize)>> {
        let mut slots = vec![httparse::EMPTY_HEADER; header_lines(slice)];
        let mut response = httparse::Response::new(&mut slots);
        let status = response.parse(slice);
        finish_parse(status, Self::MALFORMED, || ResponseHead {
            minor: response.version.unwrap_or(1),
            status: response.code.unwrap_or(502),
            reason: response.reason.unwrap_or_default().to_owned(),
            headers: Headers::from_parsed(response.headers),
        })
    }
}

async fn read_head_bounded<R, P>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_bytes: usize,
) -> io::Result<Option<(P, usize)>>
where
    R: AsyncRead + Unpin,
    P: HeadParser,
{
    let mut scanned = 0usize;
    let mut start_line_checked = false;
    loop {
        if !buf.is_empty() {
            let window_len = buf.len().min(max_bytes);
            let window = buf.get(..window_len).unwrap_or_default();
            if let Some(end) = find_head_end(window, scanned) {
                let slice = window.get(..end).unwrap_or_default();
                if let Some((head, used)) = P::parse_full(slice)? {
                    buf.advance(used);
                    return Ok(Some((head, used)));
                }
                return Err(bad(P::MALFORMED));
            }
            if buf.len() >= max_bytes {
                return Err(bad(P::TOO_LARGE));
            }
            if !start_line_checked {
                let tail = window.get(scanned..).unwrap_or_default();
                if let Some(rel) = tail.iter().position(|&byte| byte == b'\n') {
                    let line_end = scanned + rel + 1;
                    P::check_start_line(window.get(..line_end).unwrap_or_default())?;
                    start_line_checked = true;
                } else if scanned == 0 {
                    P::check_start_line(window)?;
                }
            }
            scanned = buf.len();
        }
        let limit = max_bytes.saturating_sub(buf.len()).saturating_add(1);
        if fill_at_most(reader, buf, limit).await? == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            // A start line without its newline is checked as it first arrives only, so one
            // that arrived in pieces is judged here, as it would have been arriving whole.
            if !start_line_checked {
                let window = buf.get(..buf.len().min(max_bytes)).unwrap_or_default();
                P::check_start_line(window)?;
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
}

/// `Ok(None)` is a clean end of stream before the first byte of a message.
pub(crate) async fn read_request_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
) -> io::Result<Option<RequestHead>> {
    read_head_bounded::<_, RequestHead>(reader, buf, MAX_REQUEST_HEAD)
        .await
        .map(|opt| opt.map(|(head, _)| head))
}

pub(crate) async fn read_response_head_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_bytes: usize,
) -> io::Result<Option<(ResponseHead, usize)>> {
    if max_bytes == 0 {
        return Err(bad(ResponseHead::TOO_LARGE));
    }
    read_head_bounded::<_, ResponseHead>(reader, buf, max_bytes).await
}

/// `listener/http/utils.go`: the three `Proxy-*` headers go, and so does what
/// RFC 2616 names hop-by-hop plus anything `Connection` lists.
pub(crate) fn strip_proxy_headers(headers: &mut Headers) {
    headers.remove("Proxy-Connection");
    headers.remove("Proxy-Authenticate");
    headers.remove("Proxy-Authorization");
}

pub(crate) fn strip_hop_by_hop(headers: &mut Headers) {
    strip_proxy_headers(headers);
    for name in [
        "TE",
        "Trailers",
        "Transfer-Encoding",
        "Upgrade",
        "Keep-Alive",
    ] {
        headers.remove(name);
    }
    let named: Vec<String> = headers
        .get_all("Connection")
        .flat_map(|v| v.split(|&b| b == b','))
        .map(|p| String::from_utf8_lossy(p.trim_ascii()).into_owned())
        .collect();
    headers.remove("Connection");
    for name in named.iter().filter(|n| !n.is_empty()) {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        let mut headers = Headers::default();
        for (name, value) in pairs {
            headers.push(name, value.as_bytes());
        }
        headers
    }

    #[test]
    fn hop_by_hop_headers_go_with_the_ones_connection_names() {
        let mut h = headers(&[
            ("Host", "a"),
            ("Proxy-Connection", "keep-alive"),
            ("Proxy-Authorization", "Basic x"),
            ("Connection", "close, X-Private"),
            ("X-Private", "1"),
            ("TE", "trailers"),
            ("Upgrade", "websocket"),
            ("Accept", "*/*"),
        ]);
        strip_hop_by_hop(&mut h);
        let names: Vec<&str> = h.iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["Host", "Accept"]);
    }

    #[test]
    fn tokens_match_case_insensitively_across_values() {
        let h = headers(&[("Connection", "keep-alive"), ("connection", " Upgrade ")]);
        assert!(h.has_token("Connection", "upgrade"));
        assert!(!h.has_token("Connection", "close"));
    }

    #[tokio::test]
    async fn a_start_line_cut_before_its_newline_fails_as_it_would_whole() {
        for line in [&b"tp://a/ GET"[..], &b"HTTP/1.1 200 O\x01"[..]] {
            for cuts in [&[][..], &[1][..], &[2, 5][..]] {
                let mut reader = concord_common::fuzzing::Pieces::new(line, cuts);
                let mut buf = BytesMut::new();
                let got = if line.starts_with(b"HTTP") {
                    read_response_head_bounded(&mut reader, &mut buf, MAX_RESPONSE_HEAD)
                        .await
                        .map(|_| ())
                } else {
                    read_request_head(&mut reader, &mut buf).await.map(|_| ())
                };
                let kind = got.err().map(|err| err.kind());
                assert_eq!(
                    kind,
                    Some(io::ErrorKind::InvalidData),
                    "{line:?} cut at {cuts:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_head_split_across_reads_parses_and_leaves_the_rest() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            client.write_all(b"GET http://a/ HTT").await.unwrap();
            tokio::task::yield_now().await;
            client
                .write_all(b"P/1.1\r\nHost: a\r\n\r\nrest")
                .await
                .unwrap();
        });
        let mut buf = BytesMut::new();
        let head = read_request_head(&mut server, &mut buf)
            .await
            .unwrap()
            .unwrap();
        writer.await.unwrap();
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "http://a/");
        assert_eq!(head.minor, 1);
        assert_eq!(head.headers.get("host"), Some(&b"a"[..]));
        fill(&mut server, &mut buf).await.ok();
        assert_eq!(&buf[..], b"rest");
    }

    #[tokio::test]
    async fn a_head_with_hundreds_of_headers_parses() {
        let mut text = b"GET http://a/ HTTP/1.1\r\nHost: a\r\n".to_vec();
        for n in 0..300 {
            text.extend_from_slice(format!("X-{n}: v\r\n").as_bytes());
        }
        text.extend_from_slice(b"\r\n");
        let mut buf = BytesMut::new();
        let head = read_request_head(&mut text.as_slice(), &mut buf)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.headers.get("x-299"), Some(&b"v"[..]));
    }

    #[tokio::test]
    async fn garbage_is_an_error_and_a_clean_close_is_none() {
        let mut buf = BytesMut::new();
        let mut garbage: &[u8] = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n";
        assert!(read_request_head(&mut garbage, &mut buf).await.is_err());
        let mut buf = BytesMut::new();
        let mut empty: &[u8] = b"";
        assert!(
            read_request_head(&mut empty, &mut buf)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn heads_are_held_to_go_server_limit() {
        let filler = "X-Filler: ".to_string() + &"a".repeat(1000) + "\r\n";
        let mut text = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        for _ in 0..100 {
            text.extend_from_slice(filler.as_bytes());
        }
        text.extend_from_slice(b"\r\n");
        let mut buf = BytesMut::new();
        let head = read_request_head(&mut text.as_slice(), &mut buf)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.headers.iter().count(), 101);

        let mut oversized = b"GET / HTTP/1.1\r\n".to_vec();
        while oversized.len() <= MAX_REQUEST_HEAD {
            oversized.extend_from_slice(filler.as_bytes());
        }
        let mut buf = BytesMut::new();
        let err = read_request_head(&mut oversized.as_slice(), &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    use std::cell::Cell;

    thread_local! {
        static START_CALLS: Cell<usize> = const { Cell::new(0) };
        static FULL_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[derive(Debug)]
    struct CountingRequest(RequestHead);

    impl HeadParser for CountingRequest {
        const TOO_LARGE: &'static str = RequestHead::TOO_LARGE;
        const MALFORMED: &'static str = RequestHead::MALFORMED;

        fn check_start_line(line: &[u8]) -> io::Result<()> {
            START_CALLS.with(|c| c.set(c.get() + 1));
            RequestHead::check_start_line(line)
        }

        fn parse_full(slice: &[u8]) -> io::Result<Option<(Self, usize)>> {
            FULL_CALLS.with(|c| c.set(c.get() + 1));
            RequestHead::parse_full(slice).map(|opt| opt.map(|(h, n)| (CountingRequest(h), n)))
        }
    }

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        index: usize,
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            while let Some(chunk) = self.chunks.get(self.index) {
                if chunk.is_empty() {
                    self.index += 1;
                    continue;
                }
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take == chunk.len() {
                    self.index += 1;
                } else {
                    let idx = self.index;
                    self.chunks[idx].drain(..take);
                }
                break;
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn find_head_end_only_scans_incremental_tail() {
        let buf = b"GET / HTTP/1.1\r\n\r\nHost: a\r\nX-Extra: 123456";
        assert_eq!(find_head_end(buf, 0), Some(18));
        // Starting past the earlier blank line must not rescan bytes before `from - 2`.
        assert_eq!(find_head_end(buf, 22), None);
    }

    #[tokio::test]
    async fn single_burst_complete_oversized_head_is_rejected_before_parsing() {
        let mut oversized = b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec();
        let line = format!("X-Pad: {}\r\n", "a".repeat(1000));
        while oversized.len() + 2 <= MAX_REQUEST_HEAD {
            oversized.extend_from_slice(line.as_bytes());
        }
        oversized.extend_from_slice(b"\r\n");
        assert!(oversized.len() > MAX_REQUEST_HEAD);

        FULL_CALLS.with(|c| c.set(0));
        let mut buf = BytesMut::from(oversized.as_slice());
        let err =
            read_head_bounded::<_, CountingRequest>(&mut (&[][..]), &mut buf, MAX_REQUEST_HEAD)
                .await
                .expect_err("oversized head must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            FULL_CALLS.with(Cell::get),
            0,
            "oversized head must not invoke full parse"
        );
    }

    #[tokio::test]
    async fn trickle_input_parses_in_linear_time_without_reparsing_each_byte() {
        let mut wire = b"GET http://a.test/path HTTP/1.1\r\nHost: a.test\r\n".to_vec();
        for i in 0..50 {
            wire.extend_from_slice(format!("X-H-{i}: {}\r\n", "v".repeat(32)).as_bytes());
        }
        wire.extend_from_slice(b"\r\n");

        START_CALLS.with(|c| c.set(0));
        FULL_CALLS.with(|c| c.set(0));
        let mut reader = ChunkedReader {
            chunks: wire.into_iter().map(|b| vec![b]).collect(),
            index: 0,
        };
        let mut buf = BytesMut::new();
        let (CountingRequest(head), _) =
            read_head_bounded::<_, CountingRequest>(&mut reader, &mut buf, MAX_REQUEST_HEAD)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(head.method, "GET");
        assert!(
            START_CALLS.with(Cell::get) <= 2,
            "start line must be checked at most twice (first chunk + LF)"
        );
        assert_eq!(
            FULL_CALLS.with(Cell::get),
            1,
            "full head must be parsed exactly once"
        );
    }

    #[tokio::test]
    async fn utf8_request_target_parses_identically_across_chunk_splits() {
        let wire = "GET http://a.test/你好/世界 HTTP/1.1\r\nHost: a.test\r\n\r\n".as_bytes();
        let split_at = "GET http://a.test/你".len();
        let splits: Vec<Vec<Vec<u8>>> = vec![
            vec![wire.to_vec()],
            vec![wire[..split_at].to_vec(), wire[split_at..].to_vec()],
            wire.iter().map(|&b| vec![b]).collect(),
        ];
        for chunks in splits {
            let mut reader = ChunkedReader { chunks, index: 0 };
            let mut buf = BytesMut::new();
            let head = read_request_head(&mut reader, &mut buf)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(head.method, "GET");
            assert_eq!(head.target, "http://a.test/你好/世界");
            assert_eq!(head.minor, 1);
            assert_eq!(head.headers.get("Host"), Some(&b"a.test"[..]));
        }
    }

    #[tokio::test]
    async fn small_head_followed_by_large_body_in_buffer_still_parses() {
        let mut buf = BytesMut::from(&b"POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n"[..]);
        buf.extend_from_slice(&vec![b'x'; MAX_REQUEST_HEAD + 1024]);
        let head = read_request_head(&mut (&[][..]), &mut buf)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(head.method, "POST");
        assert_eq!(buf.len(), MAX_REQUEST_HEAD + 1024);
    }

    #[tokio::test]
    async fn binary_garbage_without_newline_fails_on_first_read() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut client, b"\x16\x03\x01")
            .await
            .unwrap();
        let mut buf = BytesMut::new();
        let err = read_request_head(&mut server, &mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
