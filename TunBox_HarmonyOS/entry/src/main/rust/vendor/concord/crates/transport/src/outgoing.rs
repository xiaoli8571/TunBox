use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::AsyncWrite;

enum State {
    Active,
    Deferred(io::Error),
    Closed,
}

pub struct Outgoing {
    buf: Vec<u8>,
    off: usize,
    state: State,
}

impl Default for Outgoing {
    fn default() -> Self {
        Self::new()
    }
}

impl Outgoing {
    pub fn new() -> Self {
        Outgoing {
            buf: Vec::new(),
            off: 0,
            state: State::Active,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.off >= self.buf.len()
    }

    pub fn is_active(&self) -> bool {
        matches!(self.state, State::Active)
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.off = 0;
    }

    pub fn check_state(&mut self) -> io::Result<()> {
        match std::mem::replace(&mut self.state, State::Closed) {
            State::Active => {
                self.state = State::Active;
                Ok(())
            }
            State::Deferred(err) => Err(err),
            State::Closed => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    pub fn fail(&mut self, err: io::Error) -> io::Error {
        self.clear();
        self.state = State::Closed;
        err
    }

    pub fn defer_error(&mut self, err: io::Error) {
        self.clear();
        self.state = State::Deferred(err);
    }

    #[cfg(test)]
    pub(crate) fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.off)
    }

    pub fn queue_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn queue_vec(&mut self, bytes: Vec<u8>) {
        if self.is_empty() {
            self.buf = bytes;
            self.off = 0;
        } else {
            self.buf.extend_from_slice(&bytes);
        }
    }

    pub fn queue_with(&mut self, encode: impl FnOnce(&mut Vec<u8>)) {
        encode(&mut self.buf);
    }

    pub fn poll_drain_chunked<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        mut next_chunk: impl FnMut(usize) -> usize,
    ) -> Poll<io::Result<()>> {
        self.check_state()?;
        while let Some(pending) = self.buf.get(self.off..) {
            if pending.is_empty() {
                break;
            }
            let take = next_chunk(pending.len()).clamp(1, pending.len());
            let chunk = pending.get(..take).unwrap_or(pending);
            match Pin::new(&mut *inner).poll_write(cx, chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(self.fail(io::ErrorKind::WriteZero.into())));
                }
                Poll::Ready(Ok(n)) => self.off += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(self.fail(err))),
            }
        }
        self.buf.clear();
        self.off = 0;
        Poll::Ready(Ok(()))
    }

    pub fn poll_drain<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_drain_chunked(inner, cx, |remaining| remaining)
    }

    /// Opportunistically drains a just-committed record, deferring any error to the next poll
    /// so the partial record is never resent.
    pub fn poll_drain_committed_chunked<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        next_chunk: impl FnMut(usize) -> usize,
    ) {
        if let Poll::Ready(Err(err)) = self.poll_drain_chunked(inner, cx, next_chunk) {
            self.defer_error(err);
        }
    }

    /// Drains any previously accepted record, then encodes up to `max` bytes of `data`
    /// and starts draining it. Returns `Ready(Ok(take))` once encoded so `Pending` never
    /// consumes caller bytes (`tokio::io::AsyncWrite` contract). If the opportunistic
    /// drain errors after commit, the buffer is cleared and the error is deferred to the
    /// next poll so the partial record is never resent.
    pub fn poll_write_record_try<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        data: &[u8],
        max: usize,
        encode: impl FnOnce(&mut Vec<u8>, &[u8]) -> io::Result<()>,
    ) -> Poll<io::Result<usize>> {
        let take = data.len().min(max);
        let Some(chunk) = data.get(..take).filter(|chunk| !chunk.is_empty()) else {
            self.check_state()?;
            return Poll::Ready(Ok(0));
        };
        ready!(self.poll_drain(inner, cx))?;
        if let Err(err) = encode(&mut self.buf, chunk) {
            return Poll::Ready(Err(self.fail(err)));
        }
        self.poll_drain_committed_chunked(inner, cx, |remaining| remaining);
        Poll::Ready(Ok(take))
    }

    pub fn poll_write_record<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        data: &[u8],
        max: usize,
        encode: impl FnOnce(&mut Vec<u8>, &[u8]),
    ) -> Poll<io::Result<usize>> {
        self.poll_write_record_try(inner, cx, data, max, |out, chunk| {
            encode(out, chunk);
            Ok(())
        })
    }

    pub fn poll_write_passthrough<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            self.check_state()?;
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain(inner, cx))?;
        Pin::new(inner).poll_write(cx, data)
    }

    /// Sends `prefix` ahead of the first non-empty write as one record, then passes later
    /// writes straight through once the first write drains.
    pub fn poll_write_prefixed<S: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        prefix: &mut Option<Vec<u8>>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if prefix.is_none() {
            return self.poll_write_passthrough(inner, cx, data);
        }
        self.poll_write_record(inner, cx, data, usize::MAX, |out, chunk| {
            if let Some(head) = prefix.take() {
                *out = head;
            }
            out.extend_from_slice(chunk);
        })
    }
}

#[cfg(test)]
pub(crate) struct GateWriter {
    pub(crate) budget: usize,
    pub(crate) written: Vec<u8>,
    pub(crate) write_err: Option<io::ErrorKind>,
    pub(crate) flush_pending: bool,
    pub(crate) flush_err: Option<io::ErrorKind>,
    pub(crate) flushes: usize,
}

#[cfg(test)]
impl GateWriter {
    pub(crate) fn new(budget: usize) -> Self {
        Self {
            budget,
            written: Vec::new(),
            write_err: None,
            flush_pending: false,
            flush_err: None,
            flushes: 0,
        }
    }
}

#[cfg(test)]
impl AsyncWrite for GateWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.budget == 0 {
            if let Some(kind) = self.write_err {
                return Poll::Ready(Err(kind.into()));
            }
            return Poll::Pending;
        }
        let take = buf.len().min(self.budget);
        self.written.extend_from_slice(&buf[..take]);
        self.budget -= take;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(kind) = self.flush_err {
            return Poll::Ready(Err(kind.into()));
        }
        if self.flush_pending {
            return Poll::Pending;
        }
        self.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    fn encode_len_prefixed(out: &mut Vec<u8>, chunk: &[u8]) {
        out.push(chunk.len() as u8);
        out.extend_from_slice(chunk);
    }

    fn decode_len_prefixed(mut raw: &[u8]) -> Vec<Vec<u8>> {
        let mut records = Vec::new();
        while !raw.is_empty() {
            let len = raw[0] as usize;
            records.push(raw[1..1 + len].to_vec());
            raw = &raw[1 + len..];
        }
        records
    }

    #[test]
    fn cancelled_backpressured_write_with_shorter_replacement_never_returns_old_len_or_drops() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut io = GateWriter::new(4);
        let mut out = Outgoing::new();

        // First write hits backpressure after 4 wire bytes.
        let first = out.poll_write_record(&mut io, &mut cx, b"FIRST-LONG", 64, encode_len_prefixed);
        if matches!(first, Poll::Ready(Ok(10))) {
            // New contract: frame 1 was accepted; next write sees backpressure and is cancelled.
            let cancelled =
                out.poll_write_record(&mut io, &mut cx, b"CANCELLED!", 64, encode_len_prefixed);
            assert!(cancelled.is_pending());
        } else {
            assert!(first.is_pending());
        }

        // Unblock and write a shorter replacement buffer.
        io.budget = usize::MAX;
        let second = out.poll_write_record(&mut io, &mut cx, b"HI", 64, encode_len_prefixed);
        assert!(matches!(second, Poll::Ready(Ok(2))), "got {second:?}");
        assert!(matches!(
            out.poll_drain(&mut io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decode_len_prefixed(&io.written),
            vec![b"FIRST-LONG".to_vec(), b"HI".to_vec()]
        );
    }

    #[test]
    fn cancelled_backpressured_write_with_equal_len_replacement_delivers_replacement() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut io = GateWriter::new(3);
        let mut out = Outgoing::new();

        let first = out.poll_write_record(&mut io, &mut cx, b"AAAA", 64, encode_len_prefixed);
        if matches!(first, Poll::Ready(Ok(4))) {
            let cancelled =
                out.poll_write_record(&mut io, &mut cx, b"ZZZZ", 64, encode_len_prefixed);
            assert!(cancelled.is_pending());
        } else {
            assert!(first.is_pending());
        }

        io.budget = usize::MAX;
        // Flush between cancelled write and replacement must not leave stale state.
        assert!(matches!(
            out.poll_drain(&mut io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        let second = out.poll_write_record(&mut io, &mut cx, b"BBBB", 64, encode_len_prefixed);
        assert!(matches!(second, Poll::Ready(Ok(4))), "got {second:?}");
        assert!(matches!(
            out.poll_drain(&mut io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decode_len_prefixed(&io.written),
            vec![b"AAAA".to_vec(), b"BBBB".to_vec()]
        );
    }

    #[test]
    fn post_commit_drain_error_clears_buffer_delivers_error_once_and_never_resends() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut io = GateWriter::new(4);
        io.write_err = Some(io::ErrorKind::ConnectionReset);
        let mut out = Outgoing::new();

        // Encodes 11 bytes, writes 4, then hits ConnectionReset.
        let first = out.poll_write_record(&mut io, &mut cx, b"FIRST-LONG", 64, encode_len_prefixed);
        assert!(matches!(first, Poll::Ready(Ok(10))), "got {first:?}");
        assert!(out.is_empty());
        let partial = io.written.clone();
        assert_eq!(partial, vec![10, b'F', b'I', b'R']);

        // Even if the underlying sink recovers, the partial record must never be resent.
        io.write_err = None;
        io.budget = usize::MAX;
        let retry = out.poll_write_record(&mut io, &mut cx, b"SECOND", 64, encode_len_prefixed);
        assert!(
            matches!(retry, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected deferred ConnectionReset once, got {retry:?}"
        );
        assert_eq!(io.written, partial);

        // Subsequent drain or write stays terminally closed with BrokenPipe.
        let after = out.poll_drain(&mut io, &mut cx);
        assert!(
            matches!(after, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "expected BrokenPipe after closed, got {after:?}"
        );
        assert_eq!(io.written, partial);
    }

    #[test]
    fn pre_commit_drain_error_discards_buffered_tail_and_closes() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut io = GateWriter::new(4);
        let mut out = Outgoing::new();

        assert!(matches!(
            out.poll_write_record(&mut io, &mut cx, b"FIRST-LONG", 64, encode_len_prefixed),
            Poll::Ready(Ok(10))
        ));
        let partial = io.written.clone();
        assert_eq!(partial, vec![10, b'F', b'I', b'R']);

        io.write_err = Some(io::ErrorKind::ConnectionAborted);
        let second = out.poll_write_record(&mut io, &mut cx, b"SECOND", 64, encode_len_prefixed);
        assert!(
            matches!(second, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionAborted),
            "expected immediate ConnectionAborted, got {second:?}"
        );
        assert!(out.is_empty());

        io.write_err = None;
        io.budget = usize::MAX;
        let flush = out.poll_drain(&mut io, &mut cx);
        assert!(
            matches!(flush, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "expected BrokenPipe, got {flush:?}"
        );
        assert_eq!(io.written, partial);
    }
}
