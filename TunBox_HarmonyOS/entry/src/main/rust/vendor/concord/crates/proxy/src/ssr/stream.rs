use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker, ready};

use bytes::{Buf, BytesMut};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxWrite, Stream};
use concord_transport::Outgoing;
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const READ_CHUNK: usize = 32 * 1024;

/// One SSR layer. `encode` frames outbound bytes; `decode` turns inbound bytes into
/// payload and may ask for bytes to be sent back, which the TLS and random-head
/// obfuscations need to finish their handshakes.
pub(super) trait Layer: Send + Unpin + 'static {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()>;

    fn decode(
        &mut self,
        input: &mut BytesMut,
        decoded: &mut BytesMut,
        reply: &mut Vec<u8>,
    ) -> io::Result<()>;

    /// True while `decode` may still ask for a reply and `encode` depends on the answer.
    fn handshaking(&self) -> bool {
        false
    }

    /// Detaches the decode half of a settled layer, leaving `self` as the encode half.
    fn split_decoder(&mut self) -> BoxLayer;
}

pub(super) type BoxLayer = Box<dyn Layer>;

/// The bytes owed to the transport, in order: a handshake reply goes behind the upload already
/// encoded, and nothing is encoded behind it until the transport has flushed it.
#[derive(Default)]
struct PendingOut {
    queued: Outgoing,
    reply_unflushed: bool,
}

impl PendingOut {
    fn queue_reply(&mut self, reply: Vec<u8>) {
        if reply.is_empty() {
            return;
        }
        self.queued.queue_vec(reply);
        self.reply_unflushed = true;
    }

    /// `true` when this call saw a reply out.
    fn poll_reply<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<bool>> {
        if !self.reply_unflushed {
            return Poll::Ready(Ok(false));
        }
        ready!(self.queued.poll_drain(io, cx))?;
        ready!(Pin::new(io).poll_flush(cx))?;
        self.reply_unflushed = false;
        Poll::Ready(Ok(true))
    }

    /// [`PendingOut::poll_reply`] for the write half, which also says whether to wake the reader.
    fn poll_reply_first<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> (Poll<io::Result<()>>, bool) {
        match self.poll_reply(io, cx) {
            Poll::Pending => (Poll::Pending, false),
            Poll::Ready(Err(err)) => (Poll::Ready(Err(err)), true),
            Poll::Ready(Ok(sent)) => (Poll::Ready(Ok(())), sent),
        }
    }

    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        layer: &mut dyn Layer,
        data: &[u8],
    ) -> (Poll<io::Result<usize>>, bool) {
        match self.poll_reply_first(io, cx) {
            (Poll::Pending, wake) => (Poll::Pending, wake),
            (Poll::Ready(Err(err)), wake) => (Poll::Ready(Err(err)), wake),
            (Poll::Ready(Ok(())), wake) => (
                self.queued
                    .poll_write_record_try(io, cx, data, usize::MAX, |out, chunk| {
                        layer.encode(out, chunk)
                    }),
                wake,
            ),
        }
    }

    fn poll_drain_all<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> (Poll<io::Result<()>>, bool) {
        match self.poll_reply_first(io, cx) {
            (Poll::Ready(Ok(())), wake) => (self.queued.poll_drain(io, cx), wake),
            other => other,
        }
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> (Poll<io::Result<()>>, bool) {
        let (drained, wake_reader) = self.poll_drain_all(io, cx);
        match drained {
            Poll::Ready(Ok(())) => (Pin::new(io).poll_flush(cx), wake_reader),
            other => (other, wake_reader),
        }
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> (Poll<io::Result<()>>, bool) {
        let (drained, wake_reader) = self.poll_drain_all(io, cx);
        match drained {
            Poll::Ready(Ok(())) => (Pin::new(io).poll_shutdown(cx), wake_reader),
            other => (other, wake_reader),
        }
    }
}

pub(super) struct CodecStream<S, L> {
    inner: S,
    layer: L,
    out: PendingOut,
    wakers: Arc<Wakers>,
    input: BytesMut,
    decoded: BytesMut,
}

impl<S, L> CodecStream<S, L> {
    pub(super) fn new(inner: S, layer: L) -> Self {
        CodecStream {
            inner,
            layer,
            out: PendingOut::default(),
            wakers: Arc::default(),
            input: BytesMut::new(),
            decoded: BytesMut::new(),
        }
    }

    pub(super) fn layer(&self) -> &L {
        &self.layer
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, L: Layer> CodecStream<S, L> {
    fn poll_reply_as_reader(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.out.reply_unflushed {
            return Poll::Ready(Ok(()));
        }
        let waker = self.wakers.reader(cx);
        let result = self
            .out
            .poll_reply(&mut self.inner, &mut Context::from_waker(&waker));
        if result.is_ready() {
            self.wakers.write.wake();
        }
        result.map_ok(drop)
    }

    fn poll_as_writer<T>(
        &mut self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut PendingOut, &mut S, &mut L, &mut Context<'_>) -> (Poll<io::Result<T>>, bool),
    ) -> Poll<io::Result<T>> {
        // A settled layer queues no more replies, so the reader never drives `inner` again.
        if !self.layer.handshaking() && !self.out.reply_unflushed {
            return f(&mut self.out, &mut self.inner, &mut self.layer, cx).0;
        }
        let waker = self.wakers.writer(cx);
        let mut both = Context::from_waker(&waker);
        let (out, wake_reader) = f(&mut self.out, &mut self.inner, &mut self.layer, &mut both);
        if wake_reader {
            self.wakers.read.wake();
        }
        out
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, L: Layer> AsyncRead for CodecStream<S, L> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded.is_empty() {
                let take = this.decoded.len().min(buf.remaining());
                buf.put_slice(this.decoded.get(..take).unwrap_or_default());
                this.decoded.advance(take);
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_reply_as_reader(cx))?;
            let mut chunk = [0u8; READ_CHUNK];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.input.extend_from_slice(read.filled());
            let mut reply = Vec::new();
            this.layer
                .decode(&mut this.input, &mut this.decoded, &mut reply)?;
            if !reply.is_empty() {
                this.out.queue_reply(reply);
                if let Poll::Ready(Err(err)) = this.poll_reply_as_reader(cx) {
                    return Poll::Ready(Err(err));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, L: Layer> AsyncWrite for CodecStream<S, L> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_as_writer(cx, |out, inner, layer, cx| {
            out.poll_write(inner, cx, layer, data)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_as_writer(cx, |out, inner, _, cx| out.poll_flush(inner, cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .poll_as_writer(cx, |out, inner, _, cx| out.poll_shutdown(inner, cx))
    }
}

impl<S: Stream, L: Layer> Stream for CodecStream<S, L> {
    concord_common::stream_policy!(inner;
        forward: peer_addr;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, needs_handshake, direct, into_tcp;
        own: into_split);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let CodecStream {
            inner,
            mut layer,
            out,
            wakers,
            input,
            decoded,
        } = *self;
        let (io_read, io_write) = Box::new(inner).into_split();
        let side = WriteSide { io: io_write, out };
        let (read_mode, shared) = if layer.handshaking() || side.out.reply_unflushed {
            let shared = Arc::new(Shared::new(layer, side, wakers));
            (ReadMode::Shared(shared.clone()), shared)
        } else {
            let decode = layer.split_decoder();
            (
                ReadMode::Free(decode),
                Arc::new(Shared::new(layer, side, wakers)),
            )
        };
        (
            Box::new(ReadPart {
                io: io_read,
                mode: read_mode,
                input,
                decoded,
            }),
            Box::new(WritePart { shared }),
        )
    }
}

struct WriteSide {
    io: BoxWrite,
    out: PendingOut,
}

/// Fan-out waker held separately from `Shared` so an inner writer that retains a waker
/// cannot keep the shared write side or its buffers alive after both halves are dropped.
#[derive(Default)]
struct Wakers {
    read: AtomicWaker,
    write: AtomicWaker,
}

impl Wakers {
    /// Registers the read half and returns the waker to poll the write side's `io` with.
    fn reader(self: &Arc<Self>, cx: &Context<'_>) -> Waker {
        self.read.register(cx.waker());
        Waker::from(self.clone())
    }

    /// As [`Wakers::reader`], for the write half.
    fn writer(self: &Arc<Self>, cx: &Context<'_>) -> Waker {
        self.write.register(cx.waker());
        Waker::from(self.clone())
    }
}

impl Wake for Wakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.read.wake();
        self.write.wake();
    }
}

/// While a layer handshakes, its reply has to leave in order with the writer's bytes, so
/// the layer and the write side stay together behind a lock that the read half takes to
/// decode and the write half takes to encode. Once the layer is settled it is split, the
/// write half takes its side out and neither half locks again.
struct Shared<L> {
    slot: Mutex<Slot<L>>,
    wakers: Arc<Wakers>,
}

struct Slot<L> {
    layer: L,
    write: WriteSide,
}

impl<L> Shared<L> {
    fn new(layer: L, write: WriteSide, wakers: Arc<Wakers>) -> Self {
        Self {
            slot: Mutex::new(Slot { layer, write }),
            wakers,
        }
    }

    fn slot(&self) -> MutexGuard<'_, Slot<L>> {
        lock(&self.slot)
    }
}

impl<L: Layer> Shared<L> {
    fn try_settle_locked(slot: &mut Slot<L>) -> Option<BoxLayer> {
        if slot.layer.handshaking() {
            return None;
        }
        Some(slot.layer.split_decoder())
    }

    /// Sends any pending reply and settles the layer once it is out.
    /// Returns `(outcome, wake_writer)`.
    fn advance_reply_and_settle_locked(
        slot: &mut Slot<L>,
        cx: &mut Context<'_>,
    ) -> (Poll<io::Result<Option<BoxLayer>>>, bool) {
        match slot.write.out.poll_reply(&mut slot.write.io, cx) {
            Poll::Pending => (Poll::Pending, false),
            Poll::Ready(Err(err)) => (Poll::Ready(Err(err)), true),
            Poll::Ready(Ok(sent)) => {
                let decode = Self::try_settle_locked(slot);
                let wake_writer = sent || decode.is_some();
                (Poll::Ready(Ok(decode)), wake_writer)
            }
        }
    }

    fn poll_settle(&self, cx: &mut Context<'_>) -> Poll<io::Result<Option<BoxLayer>>> {
        let waker = self.wakers.reader(cx);
        let mut both = Context::from_waker(&waker);
        let mut guard = self.slot();
        let (result, wake_writer) = Self::advance_reply_and_settle_locked(&mut guard, &mut both);
        drop(guard);
        if wake_writer {
            self.wakers.write.wake();
        }
        result
    }
}

enum ReadMode<L> {
    Shared(Arc<Shared<L>>),
    Free(BoxLayer),
}

struct ReadPart<L> {
    io: BoxRead,
    mode: ReadMode<L>,
    input: BytesMut,
    decoded: BytesMut,
}

impl<L: Layer> ReadPart<L> {
    fn decode(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut reply = Vec::new();
        let shared = match &mut self.mode {
            ReadMode::Free(layer) => {
                layer.decode(&mut self.input, &mut self.decoded, &mut reply)?;
                if reply.is_empty() {
                    return Ok(());
                }
                return Err(io::Error::other("a settled ssr layer asked to reply"));
            }
            ReadMode::Shared(shared) => shared.clone(),
        };
        let waker = shared.wakers.reader(cx);
        let mut both = Context::from_waker(&waker);
        let (result, wake_writer) = {
            let mut guard = shared.slot();
            guard
                .layer
                .decode(&mut self.input, &mut self.decoded, &mut reply)?;
            guard.write.out.queue_reply(reply);
            Shared::advance_reply_and_settle_locked(&mut guard, &mut both)
        };
        if wake_writer {
            shared.wakers.write.wake();
        }
        match result {
            Poll::Ready(Err(err)) => Err(err),
            Poll::Ready(Ok(Some(layer))) => {
                self.mode = ReadMode::Free(layer);
                Ok(())
            }
            Poll::Ready(Ok(None)) | Poll::Pending => Ok(()),
        }
    }
}

impl<L: Layer> AsyncRead for ReadPart<L> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded.is_empty() {
                let take = this.decoded.len().min(buf.remaining());
                buf.put_slice(this.decoded.get(..take).unwrap_or_default());
                this.decoded.advance(take);
                return Poll::Ready(Ok(()));
            }
            if let ReadMode::Shared(shared) = &this.mode {
                let shared = shared.clone();
                if let Some(layer) = ready!(shared.poll_settle(cx))? {
                    this.mode = ReadMode::Free(layer);
                }
            }
            let mut chunk = [0u8; READ_CHUNK];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.input.extend_from_slice(read.filled());
            this.decode(cx)?;
        }
    }
}

struct WritePart<L> {
    shared: Arc<Shared<L>>,
}

impl<L: Layer> WritePart<L> {
    fn with<T>(
        &mut self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut WriteSide, &mut dyn Layer, &mut Context<'_>) -> (Poll<io::Result<T>>, bool),
    ) -> Poll<io::Result<T>> {
        // Once ReadPart drops its Arc after settling (or closing), WritePart owns the slot
        // exclusively without locking the mutex again.
        if let Some(shared) = Arc::get_mut(&mut self.shared) {
            let slot = shared.slot.get_mut().unwrap_or_else(|e| e.into_inner());
            return f(&mut slot.write, &mut slot.layer, cx).0;
        }
        let waker = self.shared.wakers.writer(cx);
        let mut both = Context::from_waker(&waker);
        let mut guard = self.shared.slot();
        let slot = &mut *guard;
        let (out, wake_reader) = f(&mut slot.write, &mut slot.layer, &mut both);
        drop(guard);
        if wake_reader {
            self.shared.wakers.read.wake();
        }
        out
    }
}

impl<L: Layer> AsyncWrite for WritePart<L> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().with(cx, |side, layer, cx| {
            side.out.poll_write(&mut side.io, cx, layer, data)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .with(cx, |side, _, cx| side.out.poll_flush(&mut side.io, cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .with(cx, |side, _, cx| side.out.poll_shutdown(&mut side.io, cx))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    /// Answers the first input with a reply larger than the test transport takes at once.
    struct Replying {
        handshaking: bool,
    }

    impl Layer for Replying {
        fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }

        fn decode(
            &mut self,
            input: &mut BytesMut,
            decoded: &mut BytesMut,
            reply: &mut Vec<u8>,
        ) -> io::Result<()> {
            if self.handshaking {
                reply.extend_from_slice(&[9; 100]);
                self.handshaking = false;
            }
            decoded.extend_from_slice(&input.split());
            Ok(())
        }

        fn handshaking(&self) -> bool {
            self.handshaking
        }

        fn split_decoder(&mut self) -> BoxLayer {
            Box::new(Replying { handshaking: false })
        }
    }

    #[tokio::test]
    async fn a_failed_handshake_reply_fails_the_read_on_both_shapes() {
        for split in [false, true] {
            let (near, mut far) = duplex(16);
            let stream = CodecStream::new(near, Replying { handshaking: true });
            let mut read: BoxRead = if split {
                Box::new(stream).into_split().0
            } else {
                Box::new(stream)
            };
            far.write_all(b"x").await.unwrap();
            let mut buf = [0u8; 1];
            read.read_exact(&mut buf).await.unwrap();
            drop(far);
            let err = read.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "split {split}");
        }
    }

    struct BufferedReplyIo {
        read_buf: Vec<u8>,
        read_off: usize,
        staged: Vec<u8>,
        flushed: Vec<u8>,
        flush_pending: bool,
        reply_after_flush: Vec<u8>,
    }

    impl BufferedReplyIo {
        fn new(initial: &[u8], reply_after_flush: &[u8]) -> Self {
            Self {
                read_buf: initial.to_vec(),
                read_off: 0,
                staged: Vec::new(),
                flushed: Vec::new(),
                flush_pending: true,
                reply_after_flush: reply_after_flush.to_vec(),
            }
        }
    }

    struct SharedBufferedIo(Arc<Mutex<BufferedReplyIo>>);

    impl AsyncRead for SharedBufferedIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut inner = lock(&self.0);
            let rem = &inner.read_buf[inner.read_off..];
            if rem.is_empty() {
                return Poll::Pending;
            }
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            inner.read_off += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for SharedBufferedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).staged.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut inner = lock(&self.0);
            if inner.flush_pending {
                return Poll::Pending;
            }
            let staged = std::mem::take(&mut inner.staged);
            inner.flushed.extend_from_slice(&staged);
            if !inner.flushed.is_empty() && !inner.reply_after_flush.is_empty() {
                let next = std::mem::take(&mut inner.reply_after_flush);
                inner.read_buf.extend_from_slice(&next);
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for SharedBufferedIo {
        concord_common::stream_policy!(own: into_split;
            default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                tcp, peer_addr, needs_handshake, direct, into_tcp);

        fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
            (
                Box::new(SharedBufferedIo(self.0.clone())),
                Box::new(SharedBufferedIo(self.0)),
            )
        }
    }

    /// Consumes a handshake server message with no decoded plaintext and emits a reply.
    struct HandshakeOnly {
        handshaking: bool,
    }

    impl Layer for HandshakeOnly {
        fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }

        fn decode(
            &mut self,
            input: &mut BytesMut,
            decoded: &mut BytesMut,
            reply: &mut Vec<u8>,
        ) -> io::Result<()> {
            if self.handshaking {
                let _ = input.split();
                reply.extend_from_slice(b"FINISHED");
                self.handshaking = false;
                return Ok(());
            }
            decoded.extend_from_slice(&input.split());
            Ok(())
        }

        fn handshaking(&self) -> bool {
            self.handshaking
        }

        fn split_decoder(&mut self) -> BoxLayer {
            Box::new(HandshakeOnly { handshaking: false })
        }
    }

    #[test]
    fn handshake_reply_flushes_inner_stream_before_waiting_for_next_input_on_both_shapes() {
        let mut cx = Context::from_waker(Waker::noop());
        for split in [false, true] {
            let state = Arc::new(Mutex::new(BufferedReplyIo::new(b"SH", b"DATA")));
            let stream = CodecStream::new(
                SharedBufferedIo(state.clone()),
                HandshakeOnly { handshaking: true },
            );
            let mut read: BoxRead = if split {
                Box::new(stream).into_split().0
            } else {
                Box::new(stream)
            };
            let mut dst = [0u8; 4];
            let mut rb = ReadBuf::new(&mut dst);
            // Reads "SH", writes "FINISHED" into staged buffer, then blocks on inner poll_flush.
            assert!(Pin::new(&mut read).poll_read(&mut cx, &mut rb).is_pending());
            assert_eq!(lock(&state).staged, b"FINISHED", "split={split}");
            assert!(lock(&state).flushed.is_empty(), "split={split}");

            // Unblocking inner poll_flush delivers "FINISHED" and lets peer's "DATA" arrive.
            lock(&state).flush_pending = false;
            assert!(matches!(
                Pin::new(&mut read).poll_read(&mut cx, &mut rb),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(lock(&state).flushed, b"FINISHED", "split={split}");
            assert_eq!(rb.filled(), b"DATA", "split={split}");
        }
    }

    #[test]
    fn read_proceeds_while_normal_upload_is_backpressured_on_both_shapes() {
        struct BlockedWriteIo {
            read_ready: Vec<u8>,
            write_open: bool,
            written: Vec<u8>,
        }

        struct Handle(Arc<Mutex<BlockedWriteIo>>);

        impl AsyncRead for Handle {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut inner = lock(&self.0);
                if inner.read_ready.is_empty() {
                    return Poll::Pending;
                }
                let take = inner.read_ready.len().min(buf.remaining());
                buf.put_slice(&inner.read_ready[..take]);
                inner.read_ready.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Handle {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut inner = lock(&self.0);
                if !inner.write_open {
                    return Poll::Pending;
                }
                inner.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for Handle {
            concord_common::stream_policy!(own: into_split;
                default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                    tcp, peer_addr, needs_handshake, direct, into_tcp);

            fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
                (Box::new(Handle(self.0.clone())), Box::new(Handle(self.0)))
            }
        }

        /// Stays in `handshaking = true` without emitting any decode reply so `Shared` stays active.
        struct QuietHandshake;
        impl Layer for QuietHandshake {
            fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
                out.extend_from_slice(data);
                Ok(())
            }
            fn decode(
                &mut self,
                input: &mut BytesMut,
                decoded: &mut BytesMut,
                _reply: &mut Vec<u8>,
            ) -> io::Result<()> {
                decoded.extend_from_slice(&input.split());
                Ok(())
            }
            fn handshaking(&self) -> bool {
                true
            }
            fn split_decoder(&mut self) -> BoxLayer {
                Box::new(QuietHandshake)
            }
        }

        let mut cx = Context::from_waker(Waker::noop());
        for split in [false, true] {
            let state = Arc::new(Mutex::new(BlockedWriteIo {
                read_ready: b"DOWN".to_vec(),
                write_open: false,
                written: Vec::new(),
            }));
            let stream = CodecStream::new(Handle(state.clone()), QuietHandshake);
            let mut dst = [0u8; 4];
            let mut rb = ReadBuf::new(&mut dst);
            if split {
                let (mut read, mut write) = Box::new(stream).into_split();
                // Upload is accepted into PendingOut, then inner poll_write returns Pending.
                assert_eq!(
                    Pin::new(&mut write)
                        .poll_write(&mut cx, b"UP")
                        .map(|r| r.unwrap()),
                    Poll::Ready(2)
                );
                assert!(lock(&state).written.is_empty());
                // Read must still succeed immediately instead of blocking on normal upload drain.
                assert!(matches!(
                    Pin::new(&mut read).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(rb.filled(), b"DOWN");
                lock(&state).write_open = true;
                assert!(matches!(
                    Pin::new(&mut write).poll_flush(&mut cx),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).written, b"UP");
            } else {
                let mut stream = stream;
                assert_eq!(
                    Pin::new(&mut stream)
                        .poll_write(&mut cx, b"UP")
                        .map(|r| r.unwrap()),
                    Poll::Ready(2)
                );
                assert!(lock(&state).written.is_empty());
                assert!(matches!(
                    Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(rb.filled(), b"DOWN");
                lock(&state).write_open = true;
                assert!(matches!(
                    Pin::new(&mut stream).poll_flush(&mut cx),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).written, b"UP");
            }
        }
    }

    #[test]
    fn dropping_both_halves_releases_writer_even_when_inner_retains_waker() {
        struct RetainingWriter {
            saved_waker: Arc<Mutex<Option<Waker>>>,
            dropped: Arc<AtomicBool>,
        }

        impl Drop for RetainingWriter {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }

        impl AsyncWrite for RetainingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                *lock(&self.saved_waker) = Some(cx.waker().clone());
                Poll::Pending
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                *lock(&self.saved_waker) = Some(cx.waker().clone());
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        struct MockRead {
            data: Vec<u8>,
        }

        impl AsyncRead for MockRead {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.data.is_empty() {
                    return Poll::Pending;
                }
                let take = self.data.len().min(buf.remaining());
                buf.put_slice(&self.data[..take]);
                self.data.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        struct SplitPair {
            read: MockRead,
            write: RetainingWriter,
        }

        impl AsyncRead for SplitPair {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for SplitPair {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().write).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
            }
        }

        impl Stream for SplitPair {
            concord_common::stream_policy!(own: into_split;
                default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                    tcp, peer_addr, needs_handshake, direct, into_tcp);

            fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
                let SplitPair { read, write } = *self;
                (Box::new(read), Box::new(write))
            }
        }

        let saved_waker = Arc::new(Mutex::new(None));
        let writer_dropped = Arc::new(AtomicBool::new(false));
        let stream = CodecStream::new(
            SplitPair {
                read: MockRead {
                    data: b"SH".to_vec(),
                },
                write: RetainingWriter {
                    saved_waker: saved_waker.clone(),
                    dropped: writer_dropped.clone(),
                },
            },
            HandshakeOnly { handshaking: true },
        );
        let (mut read, write) = Box::new(stream).into_split();
        let mut cx = Context::from_waker(Waker::noop());
        let mut dst = [0u8; 4];
        let mut rb = ReadBuf::new(&mut dst);
        // Triggers decode reply -> inner writer saves the fan-out waker and returns Pending.
        assert!(Pin::new(&mut read).poll_read(&mut cx, &mut rb).is_pending());
        assert!(
            lock(&saved_waker).is_some(),
            "inner writer should retain the waker"
        );
        assert!(!writer_dropped.load(Ordering::Acquire));

        // Dropping both halves must release the inner writer even while the saved waker is held.
        drop(read);
        drop(write);
        assert!(
            writer_dropped.load(Ordering::Acquire),
            "inner writer must be dropped when both SSR halves drop, even if its waker is retained"
        );
        // Keep saved_waker alive past the assertion to prove it holds no reference to Shared.
        assert!(lock(&saved_waker).is_some());
    }

    #[test]
    fn upload_during_pending_reply_flush_does_not_block_reader_behind_inner_buffer() {
        /// Simulates a buffered inner writer (like `Outgoing`): accepts any `poll_write`
        /// immediately, and `poll_flush` succeeds only while `staged.len() <= max_flush_bytes`.
        struct CappedFlushIo {
            read_buf: Vec<u8>,
            staged: Vec<u8>,
            flushed: Vec<u8>,
            flush_limit: usize,
            waker: Option<Waker>,
        }

        struct Handle(Arc<Mutex<CappedFlushIo>>);

        impl AsyncRead for Handle {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut inner = lock(&self.0);
                if inner.read_buf.is_empty() {
                    return Poll::Pending;
                }
                let take = inner.read_buf.len().min(buf.remaining());
                buf.put_slice(&inner.read_buf[..take]);
                inner.read_buf.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Handle {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                lock(&self.0).staged.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let mut inner = lock(&self.0);
                if inner.staged.len() > inner.flush_limit {
                    inner.waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let staged = std::mem::take(&mut inner.staged);
                inner.flushed.extend_from_slice(&staged);
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for Handle {
            concord_common::stream_policy!(own: into_split;
                default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                    tcp, peer_addr, needs_handshake, direct, into_tcp);

            fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
                (Box::new(Handle(self.0.clone())), Box::new(Handle(self.0)))
            }
        }

        use std::sync::atomic::AtomicUsize;

        struct Wakes(AtomicUsize);

        impl Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut cx = Context::from_waker(Waker::noop());
        for split in [false, true] {
            let upload = Arc::new(Wakes(AtomicUsize::new(0)));
            let upload_waker = Waker::from(upload.clone());
            let mut upload_cx = Context::from_waker(&upload_waker);
            // Initially flush_limit = 0 so reply "FINISHED" (8 bytes) is accepted by inner
            // poll_write but its poll_flush returns Pending.
            let state = Arc::new(Mutex::new(CappedFlushIo {
                read_buf: b"SH".to_vec(),
                staged: Vec::new(),
                flushed: Vec::new(),
                flush_limit: 0,
                waker: None,
            }));
            let stream =
                CodecStream::new(Handle(state.clone()), HandshakeOnly { handshaking: true });
            let mut dst = [0u8; 4];
            let mut rb = ReadBuf::new(&mut dst);

            if split {
                let (mut read, mut write) = Box::new(stream).into_split();
                assert!(Pin::new(&mut read).poll_read(&mut cx, &mut rb).is_pending());
                assert_eq!(lock(&state).staged, b"FINISHED");

                // Upload U stays with the caller while R is still Flushing, NOT handed to inner.
                // The inner keeps only the last waker, which is the reader's from here on.
                for woken in [1, 2] {
                    assert!(
                        Pin::new(&mut write)
                            .poll_write(&mut upload_cx, b"UPLOAD-BIG")
                            .is_pending()
                    );
                    assert!(Pin::new(&mut read).poll_read(&mut cx, &mut rb).is_pending());
                    if woken == 1 {
                        lock(&state).waker.take().unwrap().wake();
                        assert_eq!(upload.0.load(Ordering::Relaxed), woken);
                    }
                }
                assert_eq!(lock(&state).staged, b"FINISHED");

                // Now R (8 bytes) is flushable, U (10 bytes) would exceed flush_limit = 8,
                // and downlink "DATA" is ready. Reader must finish flushing R and read "DATA".
                {
                    let mut g = lock(&state);
                    g.flush_limit = 8;
                    g.read_buf.extend_from_slice(b"DATA");
                }
                assert!(matches!(
                    Pin::new(&mut read).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).flushed, b"FINISHED");
                assert_eq!(rb.filled(), b"DATA");
                assert_eq!(upload.0.load(Ordering::Relaxed), 2);

                // Open U's gate and resubmit it: U must be written exactly once.
                lock(&state).flush_limit = usize::MAX;
                assert!(matches!(
                    Pin::new(&mut write).poll_write(&mut cx, b"UPLOAD-BIG"),
                    Poll::Ready(Ok(10))
                ));
                assert!(matches!(
                    Pin::new(&mut write).poll_flush(&mut cx),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).flushed, b"FINISHEDUPLOAD-BIG");
            } else {
                let mut stream = stream;
                assert!(
                    Pin::new(&mut stream)
                        .poll_read(&mut cx, &mut rb)
                        .is_pending()
                );
                assert_eq!(lock(&state).staged, b"FINISHED");

                for woken in [1, 2] {
                    assert!(
                        Pin::new(&mut stream)
                            .poll_write(&mut upload_cx, b"UPLOAD-BIG")
                            .is_pending()
                    );
                    assert!(
                        Pin::new(&mut stream)
                            .poll_read(&mut cx, &mut rb)
                            .is_pending()
                    );
                    if woken == 1 {
                        lock(&state).waker.take().unwrap().wake();
                        assert_eq!(upload.0.load(Ordering::Relaxed), woken);
                    }
                }
                assert_eq!(lock(&state).staged, b"FINISHED");

                {
                    let mut g = lock(&state);
                    g.flush_limit = 8;
                    g.read_buf.extend_from_slice(b"DATA");
                }
                assert!(matches!(
                    Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).flushed, b"FINISHED");
                assert_eq!(rb.filled(), b"DATA");
                assert_eq!(upload.0.load(Ordering::Relaxed), 2);

                lock(&state).flush_limit = usize::MAX;
                assert!(matches!(
                    Pin::new(&mut stream).poll_write(&mut cx, b"UPLOAD-BIG"),
                    Poll::Ready(Ok(10))
                ));
                assert!(matches!(
                    Pin::new(&mut stream).poll_flush(&mut cx),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).flushed, b"FINISHEDUPLOAD-BIG");
            }
        }
    }

    #[test]
    fn write_part_handover_after_read_settles_without_false_broken_pipe() {
        use std::sync::Condvar;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        struct Signal {
            done: Mutex<bool>,
            cv: Condvar,
        }

        impl Signal {
            fn new() -> Arc<Self> {
                Arc::new(Self {
                    done: Mutex::new(false),
                    cv: Condvar::new(),
                })
            }

            fn signal(&self) {
                *lock(&self.done) = true;
                self.cv.notify_all();
            }

            fn is_set(&self) -> bool {
                *lock(&self.done)
            }

            fn wait(&self, label: &str) {
                let mut done = lock(&self.done);
                while !*done {
                    let (guard, res) = self.cv.wait_timeout(done, Duration::from_secs(5)).unwrap();
                    done = guard;
                    assert!(*done || !res.timed_out(), "timed out waiting for {label}");
                }
            }
        }

        struct DropSignalWaker {
            dropped: Arc<Signal>,
            wakes: Arc<AtomicUsize>,
        }

        impl Wake for DropSignalWaker {
            fn wake(self: Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::Relaxed);
            }
        }

        impl Drop for DropSignalWaker {
            fn drop(&mut self) {
                self.dropped.signal();
            }
        }

        struct IoState {
            input: Vec<u8>,
            written: Vec<u8>,
            flush_pending: bool,
            flush_pause: Option<(Arc<Signal>, Arc<Signal>)>,
        }

        struct ContendedIo(Arc<Mutex<IoState>>);

        impl AsyncRead for ContendedIo {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut g = lock(&self.0);
                if g.input.is_empty() {
                    return Poll::Pending;
                }
                let take = g.input.len().min(buf.remaining());
                buf.put_slice(&g.input[..take]);
                g.input.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for ContendedIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                lock(&self.0).written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let pause = {
                    let mut g = lock(&self.0);
                    if g.flush_pending {
                        return Poll::Pending;
                    }
                    g.flush_pause.take()
                };
                if let Some((entered, release)) = pause {
                    entered.signal();
                    release.wait("writer entering slot contention window");
                }
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for ContendedIo {
            concord_common::stream_policy!(
                default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                    tcp, peer_addr, needs_handshake, into_tcp, direct;
                own: into_split
            );

            fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
                (Box::new(ContendedIo(self.0.clone())), self)
            }
        }

        struct ContendedSettle {
            handshaking: bool,
            emit_reply: bool,
            decode_pause: Option<(Arc<Signal>, Arc<Signal>)>,
        }

        impl Layer for ContendedSettle {
            fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
                out.extend_from_slice(data);
                Ok(())
            }

            fn decode(
                &mut self,
                input: &mut BytesMut,
                decoded: &mut BytesMut,
                reply: &mut Vec<u8>,
            ) -> io::Result<()> {
                if self.handshaking {
                    if let Some((entered, release)) = self.decode_pause.take() {
                        entered.signal();
                        release.wait("writer entering slot contention window");
                    }
                    if self.emit_reply {
                        reply.extend_from_slice(b"ACK");
                    }
                    self.handshaking = false;
                }
                decoded.extend_from_slice(&input.split());
                Ok(())
            }

            fn handshaking(&self) -> bool {
                self.handshaking
            }

            fn split_decoder(&mut self) -> BoxLayer {
                Box::new(ContendedSettle {
                    handshaking: false,
                    emit_reply: false,
                    decode_pause: None,
                })
            }
        }

        for emit_reply in [false, true] {
            let in_lock = Signal::new();
            let writer_registered = Signal::new();
            let primed_wakes = Arc::new(AtomicUsize::new(0));
            let io_state = Arc::new(Mutex::new(IoState {
                input: b"hi".to_vec(),
                written: Vec::new(),
                flush_pending: true,
                flush_pause: None,
            }));
            let stream = CodecStream::new(
                ContendedIo(io_state.clone()),
                ContendedSettle {
                    handshaking: true,
                    emit_reply,
                    decode_pause: (!emit_reply)
                        .then(|| (in_lock.clone(), writer_registered.clone())),
                },
            );
            let (mut read, mut write) = Box::new(stream).into_split();
            let mut noop = Context::from_waker(Waker::noop());

            if emit_reply {
                let mut storage = [0u8; 2];
                let mut buf = ReadBuf::new(&mut storage);
                assert!(matches!(
                    Pin::new(&mut read).poll_read(&mut noop, &mut buf),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(buf.filled(), b"hi");
            }

            {
                let primed_waker = Waker::from(Arc::new(DropSignalWaker {
                    dropped: writer_registered.clone(),
                    wakes: primed_wakes.clone(),
                }));
                let mut primed_cx = Context::from_waker(&primed_waker);
                assert!(Pin::new(&mut write).poll_flush(&mut primed_cx).is_pending());
            }
            assert!(!writer_registered.is_set());

            {
                let mut g = lock(&io_state);
                g.flush_pending = false;
                if emit_reply {
                    g.flush_pause = Some((in_lock.clone(), writer_registered.clone()));
                }
            }

            let reader_thread = std::thread::spawn(move || {
                let mut storage = [0u8; 2];
                let mut buf = ReadBuf::new(&mut storage);
                let mut cx = Context::from_waker(Waker::noop());
                (
                    Pin::new(&mut read).poll_read(&mut cx, &mut buf),
                    buf.filled().to_vec(),
                )
            });

            in_lock.wait("reader holding shared slot before settle");

            assert!(matches!(
                Pin::new(&mut write).poll_write(&mut noop, b"after-settle"),
                Poll::Ready(Ok(12))
            ));
            assert!(writer_registered.is_set());
            assert_eq!(primed_wakes.load(Ordering::Relaxed), 0);

            let (read_res, read_bytes) = reader_thread.join().unwrap();
            if emit_reply {
                assert!(read_res.is_pending());
                assert!(read_bytes.is_empty());
            } else {
                assert!(matches!(read_res, Poll::Ready(Ok(()))));
                assert_eq!(read_bytes, b"hi");
            }

            assert!(matches!(
                Pin::new(&mut write).poll_flush(&mut noop),
                Poll::Ready(Ok(()))
            ));
            let expected: &[u8] = if emit_reply {
                b"ACKafter-settle"
            } else {
                b"after-settle"
            };
            assert_eq!(lock(&io_state).written, expected);
        }
    }
}
