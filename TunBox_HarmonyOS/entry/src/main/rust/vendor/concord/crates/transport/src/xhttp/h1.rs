use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, ready};

use concord_common::BoxStream;
use concord_common::sync::lock;
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::request::Built;
use super::{BoxRead, BoxWrite};
use crate::DialFn;
use crate::http1::{HeadReader, ResponseHead, invalid};
use crate::outgoing::Outgoing;

const MAX_LINE: usize = 4096;
pub(crate) const MAX_TRAILER_BYTES: usize = 4096;

#[derive(Clone, Copy)]
enum Framing {
    None,
    Length(usize),
    Chunked,
}

fn write_head(req: &Built, framing: Framing) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(
        format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            req.method,
            req.path_and_query(),
            req.host
        )
        .as_bytes(),
    );
    let user_agent = req
        .headers
        .get("User-Agent")
        .unwrap_or("Go-http-client/1.1");
    if !user_agent.is_empty() {
        out.extend_from_slice(format!("User-Agent: {}\r\n", user_agent.trim()).as_bytes());
    }
    match framing {
        Framing::None => {}
        Framing::Length(n) => out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        Framing::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    req.headers.write_sorted(
        &mut out,
        &[
            "Host",
            "User-Agent",
            "Content-Length",
            "Transfer-Encoding",
            "Trailer",
        ],
    );
    out.extend_from_slice(b"\r\n");
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkState {
    Size,
    Data(u64),
    DataEnd,
    Trailer(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Length(u64),
    Chunked(ChunkState),
    UntilClose,
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestFraming {
    Empty,
    Length(u64),
    Chunked,
}

/// A response body as `net/http` frames it: by length, chunked, or until the
/// peer closes.
pub(crate) struct H1Body<R> {
    io: R,
    inbuf: Vec<u8>,
    pos: usize,
    kind: Kind,
}

impl<R: AsyncRead + Unpin> H1Body<R> {
    pub(crate) fn for_request(io: R, rest: Vec<u8>, framing: RequestFraming) -> H1Body<R> {
        let kind = match framing {
            RequestFraming::Empty | RequestFraming::Length(0) => Kind::Done,
            RequestFraming::Length(n) => Kind::Length(n),
            RequestFraming::Chunked => Kind::Chunked(ChunkState::Size),
        };
        H1Body {
            io,
            inbuf: rest,
            pos: 0,
            kind,
        }
    }

    pub(crate) fn into_parts(self) -> (R, Option<Vec<u8>>) {
        let rest = (self.kind == Kind::Done)
            .then(|| self.inbuf.get(self.pos..).unwrap_or_default().to_vec());
        (self.io, rest)
    }

    fn new(io: R, rest: Vec<u8>, head: &ResponseHead) -> H1Body<R> {
        let chunked = head
            .header("Transfer-Encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let length = head
            .header("Content-Length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let kind = if head.status == 204 || head.status == 304 || head.status / 100 == 1 {
            Kind::Done
        } else if chunked {
            Kind::Chunked(ChunkState::Size)
        } else if let Some(n) = length {
            if n == 0 { Kind::Done } else { Kind::Length(n) }
        } else {
            Kind::UntilClose
        };
        H1Body {
            io,
            inbuf: rest,
            pos: 0,
            kind,
        }
    }

    fn buffered(&self) -> &[u8] {
        self.inbuf.get(self.pos..).unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn inbuf_capacity(&self) -> usize {
        self.inbuf.capacity()
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.pos >= self.inbuf.len() {
            self.inbuf.clear();
            self.pos = 0;
        } else if self.pos > 0 {
            let remaining = self.inbuf.len() - self.pos;
            self.inbuf.copy_within(self.pos.., 0);
            self.inbuf.truncate(remaining);
            self.pos = 0;
        }
        let mut chunk = [0u8; 4096];
        let mut read = ReadBuf::new(&mut chunk);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut read))?;
        self.inbuf.extend_from_slice(read.filled());
        Poll::Ready(Ok(read.filled().len()))
    }

    fn poll_line(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Vec<u8>>> {
        loop {
            if let Some(offset) = self.buffered().iter().position(|b| *b == b'\n') {
                let line = self.buffered().get(..offset).unwrap_or_default();
                let line = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
                self.pos += offset + 1;
                return Poll::Ready(Ok(line));
            }
            if self.buffered().len() > MAX_LINE {
                return Poll::Ready(Err(invalid("chunk line too long")));
            }
            if ready!(self.poll_fill(cx))? == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        limit: Option<u64>,
    ) -> Poll<io::Result<usize>> {
        let cap = limit
            .map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX))
            .min(buf.remaining());
        if let Some(pending) = Some(self.buffered()).filter(|p| !p.is_empty()) {
            let take = pending.len().min(cap);
            if let Some(chunk) = pending.get(..take) {
                buf.put_slice(chunk);
            }
            self.pos += take;
            return Poll::Ready(Ok(take));
        }
        let target = buf.initialize_unfilled_to(cap);
        let mut window = ReadBuf::new(target);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut window))?;
        let got = window.filled().len();
        buf.advance(got);
        Poll::Ready(Ok(got))
    }

    /// The connection back, once the body ended exactly where the buffer ends.
    fn into_reusable(self) -> Option<R> {
        (self.kind == Kind::Done && self.buffered().is_empty()).then_some(self.io)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for H1Body<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.kind {
                Kind::Done => return Poll::Ready(Ok(())),
                Kind::Length(0) => this.kind = Kind::Done,
                Kind::Length(left) => {
                    let got = ready!(this.poll_data(cx, buf, Some(left)))?;
                    if got == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    this.kind = Kind::Length(left - got as u64);
                    return Poll::Ready(Ok(()));
                }
                Kind::UntilClose => {
                    let got = ready!(this.poll_data(cx, buf, None))?;
                    if got == 0 {
                        this.kind = Kind::Done;
                    }
                    return Poll::Ready(Ok(()));
                }
                Kind::Chunked(ChunkState::Size) => {
                    let line = ready!(this.poll_line(cx))?;
                    let text = String::from_utf8_lossy(&line);
                    let digits = text.split(';').next().unwrap_or_default().trim();
                    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Poll::Ready(Err(invalid("invalid chunk size")));
                    }
                    let size = u64::from_str_radix(digits, 16)
                        .map_err(|_| invalid("invalid chunk size"))?;
                    this.kind = Kind::Chunked(if size == 0 {
                        ChunkState::Trailer(0)
                    } else {
                        ChunkState::Data(size)
                    });
                }
                Kind::Chunked(ChunkState::Data(left)) => {
                    let got = ready!(this.poll_data(cx, buf, Some(left)))?;
                    if got == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let left = left - got as u64;
                    this.kind = Kind::Chunked(if left == 0 {
                        ChunkState::DataEnd
                    } else {
                        ChunkState::Data(left)
                    });
                    return Poll::Ready(Ok(()));
                }
                Kind::Chunked(ChunkState::DataEnd) => {
                    let line = ready!(this.poll_line(cx))?;
                    if !line.is_empty() {
                        return Poll::Ready(Err(invalid("missing chunk terminator")));
                    }
                    this.kind = Kind::Chunked(ChunkState::Size);
                }
                Kind::Chunked(ChunkState::Trailer(bytes)) => {
                    let line = ready!(this.poll_line(cx))?;
                    let next_bytes = bytes.saturating_add(line.len().saturating_add(2));
                    if next_bytes > MAX_TRAILER_BYTES {
                        return Poll::Ready(Err(invalid("chunked trailer too large")));
                    }
                    if line.is_empty() {
                        this.kind = Kind::Done;
                    } else {
                        this.kind = Kind::Chunked(ChunkState::Trailer(next_bytes));
                    }
                }
            }
        }
    }
}

enum FlushMode {
    Buffered,
    PerChunk { flush_due: bool },
}

pub(crate) struct Chunked<W> {
    inner: W,
    out: Outgoing,
    flush: FlushMode,
    finished: bool,
}

impl<W: AsyncWrite + Unpin> Chunked<W> {
    pub(crate) fn buffered(inner: W) -> Self {
        Chunked {
            inner,
            out: Outgoing::new(),
            flush: FlushMode::Buffered,
            finished: false,
        }
    }

    pub(crate) fn per_chunk(inner: W) -> Self {
        Chunked {
            inner,
            out: Outgoing::new(),
            flush: FlushMode::PerChunk { flush_due: false },
            finished: false,
        }
    }

    fn clear_flush_due(&mut self) {
        if let FlushMode::PerChunk { flush_due } = &mut self.flush {
            *flush_due = false;
        }
    }

    fn poll_drain_and_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.out.poll_drain(&mut self.inner, cx))?;
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.clear_flush_due();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(self.out.fail(err))),
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Chunked<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            this.out.check_state()?;
            return Poll::Ready(Ok(0));
        }
        if let FlushMode::PerChunk { flush_due: true } = this.flush {
            ready!(this.poll_drain_and_flush(cx))?;
        }
        let written = ready!(this.out.poll_write_record(
            &mut this.inner,
            cx,
            data,
            usize::MAX,
            |out, chunk| {
                out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                out.extend_from_slice(chunk);
                out.extend_from_slice(b"\r\n");
            },
        ))?;
        if let FlushMode::PerChunk { flush_due } = &mut this.flush
            && this.out.is_active()
        {
            if this.out.is_empty() {
                match Pin::new(&mut this.inner).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Pending => *flush_due = true,
                    Poll::Ready(Err(err)) => this.out.defer_error(err),
                }
            } else {
                *flush_due = true;
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_drain_and_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.out.check_state()?;
        if !this.finished {
            this.finished = true;
            this.out.queue_raw(b"0\r\n\r\n");
        }
        this.poll_drain_and_flush(cx)
    }
}

/// HTTP/1.1 requests over connections from `dial`; finished request/response
/// pairs hand their connection back for the next fixed-length request.
pub(crate) struct H1Transport {
    dial: DialFn,
    idle: Mutex<Vec<BoxStream>>,
}

impl H1Transport {
    pub fn new(dial: DialFn) -> H1Transport {
        H1Transport {
            dial,
            idle: Mutex::new(Vec::new()),
        }
    }

    async fn connection(
        &self,
        allow_idle: bool,
        scope: &crate::DialScope,
    ) -> io::Result<(BoxStream, bool)> {
        if allow_idle
            && !scope.is_barred()
            && let Some(conn) = lock(&self.idle).pop()
        {
            return Ok((conn, true));
        }
        let conn = scope.scoped((self.dial)()).await?;
        Ok((conn, false))
    }

    async fn exchange(
        &self,
        req: &Built,
        body: &[u8],
        mut conn: BoxStream,
    ) -> io::Result<(u16, H1Body<BoxStream>, bool)> {
        let mut wire = write_head(req, Framing::Length(body.len()));
        wire.extend_from_slice(body);
        conn.write_all(&wire).await?;
        conn.flush().await?;
        let mut reader = HeadReader::default();
        let head = reader.read_head(&mut conn).await?;
        let head = ResponseHead::parse(&head)?;
        let keep_alive = !head
            .header("Connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let status = head.status;
        Ok((
            status,
            H1Body::new(conn, reader.into_rest(), &head),
            keep_alive,
        ))
    }

    pub async fn fixed(
        &self,
        req: &Built,
        body: Vec<u8>,
        scope: &crate::DialScope,
    ) -> io::Result<u16> {
        let mut attempts = 0;
        let (status, mut response, keep_alive) = loop {
            let (conn, reused) = self.connection(true, scope).await?;
            match self.exchange(req, &body, conn).await {
                Ok((status, response, keep_alive)) => {
                    break (status, response, keep_alive);
                }
                Err(err) if reused && attempts == 0 => {
                    attempts += 1;
                    tracing::debug!("retrying on a fresh connection after {err}");
                }
                Err(err) => return Err(err),
            }
        };
        let mut sink = [0u8; 1024];
        while response.read(&mut sink).await? > 0 {}
        if !scope.is_barred()
            && keep_alive
            && let Some(conn) = response.into_reusable()
        {
            lock(&self.idle).push(conn);
        }
        Ok(status)
    }

    pub async fn download(
        &self,
        req: &Built,
        scope: &crate::DialScope,
    ) -> io::Result<BoxFuture<'static, io::Result<(u16, BoxRead)>>> {
        let (mut conn, _) = self.connection(true, scope).await?;
        conn.write_all(&write_head(req, Framing::None)).await?;
        conn.flush().await?;
        Ok(Box::pin(async move {
            let mut reader = HeadReader::default();
            let head = reader.read_head(&mut conn).await?;
            let head = ResponseHead::parse(&head)?;
            let status = head.status;
            let body: BoxRead = Box::new(H1Body::new(conn, reader.into_rest(), &head));
            Ok((status, body))
        }))
    }

    pub async fn stream(
        &self,
        req: &Built,
        scope: &crate::DialScope,
    ) -> io::Result<(BoxWrite, BoxFuture<'static, io::Result<(u16, BoxRead)>>)> {
        let (mut conn, _) = self.connection(false, scope).await?;
        conn.write_all(&write_head(req, Framing::Chunked)).await?;
        conn.flush().await?;
        let (mut read, write) = conn.into_split();
        let response = Box::pin(async move {
            let mut reader = HeadReader::default();
            let head = reader.read_head(&mut read).await?;
            let head = ResponseHead::parse(&head)?;
            let status = head.status;
            let body: BoxRead = Box::new(H1Body::new(read, reader.into_rest(), &head));
            Ok((status, body))
        });
        let writer: BoxWrite = Box::new(Chunked::buffered(write));
        Ok((writer, response))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::duplex;

    use super::*;

    fn head(text: &str) -> ResponseHead {
        ResponseHead::parse(text.as_bytes()).unwrap()
    }

    async fn read_all(mut body: impl AsyncRead + Unpin) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        body.read_to_end(&mut out).await?;
        Ok(out)
    }

    #[tokio::test]
    async fn chunked_bodies_decode_across_arbitrary_splits() {
        let (client, mut server) = duplex(64);
        let h = head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let body = H1Body::new(client, b"5\r\nhel".to_vec(), &h);
        let writer = tokio::spawn(async move {
            server.write_all(b"lo\r\n").await.unwrap();
            server
                .write_all(b"A;ext=1\r\n0123456789\r\n0\r\n")
                .await
                .unwrap();
            server.write_all(b"X-Trailer: 1\r\n\r\n").await.unwrap();
            server
        });
        assert_eq!(read_all(body).await.unwrap(), b"hello0123456789");
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn length_and_close_delimited_bodies() {
        let (client, mut server) = duplex(64);
        let body = H1Body::new(
            client,
            Vec::new(),
            &head("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"),
        );
        server.write_all(b"abcdEXTRA").await.unwrap();
        assert_eq!(read_all(body).await.unwrap(), b"abcd");

        let (client, mut server) = duplex(64);
        let body = H1Body::new(client, Vec::new(), &head("HTTP/1.1 200 OK\r\n\r\n"));
        server.write_all(b"until-close").await.unwrap();
        drop(server);
        assert_eq!(read_all(body).await.unwrap(), b"until-close");
    }

    #[tokio::test]
    async fn malformed_chunking_and_truncation_are_errors() {
        for wire in [&b"zz\r\nabc\r\n"[..], b"3\r\nabcXX", b"5\r\nab"] {
            let (client, mut server) = duplex(64);
            let body = H1Body::new(
                client,
                Vec::new(),
                &head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
            );
            server.write_all(wire).await.unwrap();
            drop(server);
            assert!(read_all(body).await.is_err(), "{wire:?}");
        }
    }

    #[tokio::test]
    async fn fixed_requests_reuse_the_connection() {
        let (client, server) = duplex(1 << 16);
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let slot = Arc::new(Mutex::new(Some(client)));
        let counter = dials.clone();
        let dial: DialFn = Arc::new(move || {
            let slot = slot.clone();
            let counter = counter.clone();
            Box::pin(async move {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let conn = lock(&slot)
                    .take()
                    .ok_or_else(|| io::Error::other("only one connection"))?;
                Ok(Box::new(conn) as BoxStream)
            })
        });
        let transport = H1Transport::new(dial);
        let server_task = tokio::spawn(async move {
            let mut server = server;
            let mut seen = Vec::new();
            for _ in 0..2 {
                let mut reader = HeadReader::default();
                let head = reader.read_head(&mut server).await.unwrap();
                let text = String::from_utf8(head).unwrap();
                let len: usize = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let mut body = reader.into_rest();
                while body.len() < len {
                    let mut buf = [0u8; 64];
                    let n = server.read(&mut buf).await.unwrap();
                    body.extend_from_slice(&buf[..n]);
                }
                seen.push((text, body));
                server
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
            seen
        });
        let factory_req = {
            let mut headers = crate::http1::HeaderMap::default();
            headers.set("User-Agent", "test");
            let mut req =
                super::super::request::Built::test_new("POST", "h.example", "/p/1", headers);
            req.finish();
            req
        };
        assert_eq!(
            transport
                .fixed(&factory_req, b"one".to_vec(), &crate::DialScope::default())
                .await
                .unwrap(),
            200
        );
        assert_eq!(
            transport
                .fixed(&factory_req, b"two!".to_vec(), &crate::DialScope::default())
                .await
                .unwrap(),
            200
        );
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 1);
        let seen = server_task.await.unwrap();
        assert!(seen[0].0.starts_with(
            "POST /p/1 HTTP/1.1\r\nHost: h.example\r\nUser-Agent: test\r\nContent-Length: 3\r\n"
        ));
        assert_eq!(seen[0].1, b"one");
        assert_eq!(seen[1].1, b"two!");
    }

    #[tokio::test]
    async fn a_large_write_is_one_chunk() {
        let (near, mut far) = duplex(1 << 18);
        let mut chunked = Chunked::buffered(near);
        let payload = vec![9u8; 100_000];
        assert_eq!(chunked.write(&payload).await.unwrap(), payload.len());
        let mut wire = vec![0u8; 7 + payload.len() + 2];
        far.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[..7], b"186a0\r\n");
        assert_eq!(&wire[7..7 + payload.len()], &payload[..]);
        assert_eq!(&wire[7 + payload.len()..], b"\r\n");
    }

    #[tokio::test]
    async fn stream_requests_are_chunked_both_ways() {
        let (client, server) = duplex(1 << 16);
        let slot = Arc::new(Mutex::new(Some(client)));
        let dial: DialFn = Arc::new(move || {
            let slot = slot.clone();
            Box::pin(async move {
                Ok(
                    Box::new(lock(&slot).take().ok_or_else(|| io::Error::other("one"))?)
                        as BoxStream,
                )
            })
        });
        let transport = H1Transport::new(dial);
        let req = {
            let mut req = super::super::request::Built::test_new(
                "POST",
                "h",
                "/s",
                crate::http1::HeaderMap::default(),
            );
            req.finish();
            req
        };
        let (mut writer, response) = transport
            .stream(&req, &crate::DialScope::default())
            .await
            .unwrap();
        let mut server = server;
        writer.write_all(b"up-data").await.unwrap();
        writer.flush().await.unwrap();
        let mut reader = HeadReader::default();
        let head = reader.read_head(&mut server).await.unwrap();
        assert!(
            String::from_utf8(head)
                .unwrap()
                .contains("Transfer-Encoding: chunked\r\n")
        );
        let mut rest = reader.into_rest();
        while rest.len() < "7\r\nup-data\r\n".len() {
            let mut buf = [0u8; 32];
            let n = server.read(&mut buf).await.unwrap();
            rest.extend_from_slice(&buf[..n]);
        }
        assert_eq!(rest, b"7\r\nup-data\r\n");
        server
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndown\r\n")
            .await
            .unwrap();
        let (status, mut body) = response.await.unwrap();
        assert_eq!(status, 200);
        let mut got = [0u8; 4];
        body.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"down");
        writer.shutdown().await.unwrap();
        let mut tail = vec![0u8; 5];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(tail, b"0\r\n\r\n");
    }

    #[test]
    fn chunked_cancelled_write_with_replacement_preserves_both_chunks() {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        for per_chunk in [false, true] {
            let inner = crate::outgoing::GateWriter::new(6);
            let mut chunked = if per_chunk {
                Chunked::per_chunk(inner)
            } else {
                Chunked::buffered(inner)
            };
            let first = Pin::new(&mut chunked).poll_write(&mut cx, b"FIRST-LONG");
            if matches!(first, Poll::Ready(Ok(10))) {
                let cancelled = Pin::new(&mut chunked).poll_write(&mut cx, b"CANCELLED!");
                assert!(cancelled.is_pending(), "per_chunk={per_chunk}");
            } else {
                assert!(first.is_pending(), "per_chunk={per_chunk}");
            }

            chunked.inner.budget = usize::MAX;
            let second = Pin::new(&mut chunked).poll_write(&mut cx, b"HI");
            assert!(
                matches!(second, Poll::Ready(Ok(2))),
                "per_chunk={per_chunk}, got {second:?}"
            );
            assert!(matches!(
                Pin::new(&mut chunked).poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(
                chunked.inner.written, b"a\r\nFIRST-LONG\r\n2\r\nHI\r\n",
                "per_chunk={per_chunk}"
            );
        }

        // Also cover per_chunk when the chunk itself drained but inner poll_flush was Pending.
        let mut inner = crate::outgoing::GateWriter::new(usize::MAX);
        inner.flush_pending = true;
        let mut chunked = Chunked::per_chunk(inner);
        assert!(matches!(
            Pin::new(&mut chunked).poll_write(&mut cx, b"FIRST-LONG"),
            Poll::Ready(Ok(10))
        ));
        assert!(
            Pin::new(&mut chunked)
                .poll_write(&mut cx, b"CANCELLED!")
                .is_pending()
        );
        chunked.inner.flush_pending = false;
        assert!(matches!(
            Pin::new(&mut chunked).poll_write(&mut cx, b"HI"),
            Poll::Ready(Ok(2))
        ));
        assert_eq!(chunked.inner.written, b"a\r\nFIRST-LONG\r\n2\r\nHI\r\n");
        assert!(chunked.inner.flushes >= 2);
    }

    #[test]
    fn chunked_per_chunk_single_write_drains_on_flush_and_defers_inline_flush_error() {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Single backpressured chunk completes cleanly on flush without needing a second write.
        let mut chunked = Chunked::per_chunk(crate::outgoing::GateWriter::new(5));
        assert!(matches!(
            Pin::new(&mut chunked).poll_write(&mut cx, b"HELLO"),
            Poll::Ready(Ok(5))
        ));
        assert!(Pin::new(&mut chunked).poll_flush(&mut cx).is_pending());
        chunked.inner.budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut chunked).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(chunked.inner.written, b"5\r\nHELLO\r\n");
        assert_eq!(chunked.inner.flushes, 1);

        // Inline flush error after a chunk was written is deferred once and closes the writer.
        let mut inner = crate::outgoing::GateWriter::new(usize::MAX);
        inner.flush_err = Some(io::ErrorKind::ConnectionReset);
        let mut chunked = Chunked::per_chunk(inner);
        assert!(matches!(
            Pin::new(&mut chunked).poll_write(&mut cx, b"ONE"),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(chunked.inner.written, b"3\r\nONE\r\n");
        chunked.inner.flush_err = None;
        let next = Pin::new(&mut chunked).poll_flush(&mut cx);
        assert!(
            matches!(next, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected deferred ConnectionReset, got {next:?}"
        );
        let after = Pin::new(&mut chunked).poll_write(&mut cx, b"TWO");
        assert!(
            matches!(after, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "expected BrokenPipe after closed, got {after:?}"
        );
        assert_eq!(chunked.inner.written, b"3\r\nONE\r\n");
    }
}
