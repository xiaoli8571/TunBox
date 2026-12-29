use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};

use concord_common::stream_buffer::{
    BufferRequirements, ReadBufferOptions, StreamBuffer, poll_write_buffer,
};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxWrite, Stream};
use concord_transport::Outgoing;
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Holds the protocol header back until the first write and sends both in one
/// `write`. A zero-length write sends the header alone.
pub(crate) struct HeadFirst<S> {
    inner: S,
    head: Option<Vec<u8>>,
    out: Outgoing,
}

impl<S> HeadFirst<S> {
    pub(crate) fn new(inner: S, head: Vec<u8>) -> Self {
        HeadFirst {
            inner,
            head: (!head.is_empty()).then_some(head),
            out: Outgoing::new(),
        }
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HeadFirst<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> HeadFirst<S> {
    fn poll_commit_head(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.out.check_state()?;
        if let Some(head) = self.head.take() {
            self.out.queue_vec(head);
        }
        self.out.poll_drain(&mut self.inner, cx)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HeadFirst<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            std::task::ready!(this.poll_commit_head(cx))?;
            return Poll::Ready(Ok(0));
        }
        this.out
            .poll_write_prefixed(&mut this.inner, cx, &mut this.head, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_commit_head(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.out.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: Stream> Stream for HeadFirst<S> {
    concord_common::stream_policy!(inner;
        forward: read_requirements, poll_read_buffer, peer_addr;
        own: into_split, write_requirements, poll_write_buffer;
        default: tcp, needs_handshake, direct, into_tcp);

    fn write_requirements(&self) -> BufferRequirements {
        BufferRequirements {
            front: self.head.as_ref().map_or(0, Vec::len),
            ..Default::default()
        }
        .compose_writer(self.inner.write_requirements())
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        if self.head.is_none() && self.out.is_empty() && self.out.is_active() {
            self.inner.poll_write_buffer(cx, buffer)
        } else {
            poll_write_buffer(self, cx, buffer)
        }
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let HeadFirst { inner, head, out } = *self;
        let (read, write) = Box::new(inner).into_split();
        let write = HeadFirst {
            inner: write,
            head,
            out,
        };
        (read, Box::new(write))
    }
}

/// A read before any write would hang on a server that waits for the header, so it writes
/// nothing first; the tunnel already gave the client its window to send bytes along.
pub(crate) struct Kick<S> {
    inner: S,
    state: KickState,
}

/// A read and a write can come from different tasks. The staged header carries whichever
/// started first, so the other must not finish it in its place and take its count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KickState {
    Fresh,
    Kicking,
    Flushing,
    Writing,
    Done,
}

impl<S> Kick<S> {
    pub(crate) fn new(inner: S) -> Self {
        Kick {
            inner,
            state: KickState::Fresh,
        }
    }
}

/// Single settlement point for the flush required after a read-triggered empty kick write.
fn poll_finish_kick_flush<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    state: &mut KickState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    if *state == KickState::Flushing {
        std::task::ready!(Pin::new(io).poll_flush(cx))?;
        *state = KickState::Done;
    }
    Poll::Ready(Ok(()))
}

fn kick<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    state: &mut KickState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    loop {
        match *state {
            KickState::Fresh | KickState::Kicking => {
                *state = KickState::Kicking;
                std::task::ready!(Pin::new(&mut *io).poll_write(cx, &[]))?;
                *state = KickState::Flushing;
            }
            KickState::Flushing => return poll_finish_kick_flush(io, state, cx),
            KickState::Writing | KickState::Done => return Poll::Ready(Ok(())),
        }
    }
}

fn kick_write<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    state: &mut KickState,
    cx: &mut Context<'_>,
    data: &[u8],
) -> Poll<io::Result<usize>> {
    std::task::ready!(poll_finish_kick_flush(io, state, cx))?;
    loop {
        match Pin::new(&mut *io).poll_write(cx, data) {
            Poll::Pending => {
                if *state == KickState::Fresh && !data.is_empty() {
                    *state = KickState::Writing;
                }
                return Poll::Pending;
            }
            Poll::Ready(Ok(0)) if *state == KickState::Kicking && !data.is_empty() => {
                *state = KickState::Done;
            }
            Poll::Ready(Ok(n)) => {
                *state = KickState::Done;
                return Poll::Ready(Ok(n));
            }
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
        }
    }
}

fn kick_flush<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    state: &mut KickState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    if *state == KickState::Flushing {
        return poll_finish_kick_flush(io, state, cx);
    }
    Pin::new(io).poll_flush(cx)
}

fn kick_shutdown<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    state: &mut KickState,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    std::task::ready!(poll_finish_kick_flush(io, state, cx))?;
    Pin::new(io).poll_shutdown(cx)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Kick<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(kick(&mut this.inner, &mut this.state, cx))?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Kick<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        kick_write(&mut this.inner, &mut this.state, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        kick_flush(&mut this.inner, &mut this.state, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        kick_shutdown(&mut this.inner, &mut this.state, cx)
    }
}

/// Fan-out waker owned separately from `KickShared` so the inner writer cannot pin the slot.
struct KickWakers {
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Wake for KickWakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.reader.wake();
        self.writer.wake();
    }
}

/// The write half until the header is out, shared with the read half that may have to send it.
struct KickShared {
    done: AtomicBool,
    slot: Mutex<Slot>,
    wakers: Arc<KickWakers>,
}

struct Slot {
    write: Option<BoxWrite>,
    state: KickState,
}

#[derive(Clone, Copy)]
enum KickSide {
    Read,
    Write,
}

impl KickWakers {
    fn sides(&self, side: KickSide) -> (&AtomicWaker, &AtomicWaker) {
        match side {
            KickSide::Read => (&self.reader, &self.writer),
            KickSide::Write => (&self.writer, &self.reader),
        }
    }
}

impl KickShared {
    fn slot(&self) -> MutexGuard<'_, Slot> {
        lock(&self.slot)
    }

    /// Runs `f` on the shared write slot for `side`, publishing `done` once `KickState::Done`
    /// is reached and waking the opposite side on completion or error.
    fn poll_side<T>(
        &self,
        side: KickSide,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut BoxWrite, &mut KickState, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Option<Poll<io::Result<T>>> {
        let (own, peer) = self.wakers.sides(side);
        own.register(cx.waker());
        let waker = Waker::from(self.wakers.clone());
        let mut both = Context::from_waker(&waker);
        let mut slot = self.slot();
        let Slot { write, state } = &mut *slot;
        let write = write.as_mut()?;
        let out = f(write, state, &mut both);
        let finished = *state == KickState::Done;
        if finished {
            self.done.store(true, Ordering::Release);
        }
        let notify_peer = finished || matches!(out, Poll::Ready(Err(_)));
        drop(slot);
        if notify_peer {
            peer.wake();
        }
        Some(out)
    }
}

struct KickRead {
    read: BoxRead,
    shared: Arc<KickShared>,
}

impl AsyncRead for KickRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shared.done.load(Ordering::Acquire)
            && let Some(res) = this.shared.poll_side(KickSide::Read, cx, kick)
        {
            std::task::ready!(res)?;
        }
        Pin::new(&mut this.read).poll_read(cx, buf)
    }
}

struct KickWrite {
    own: Option<BoxWrite>,
    shared: Arc<KickShared>,
}

impl KickWrite {
    fn with_slot<T>(
        &mut self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut BoxWrite, &mut KickState, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if self.own.is_none() && self.shared.done.load(Ordering::Acquire) {
            self.own = self.shared.slot().write.take();
        }
        if let Some(write) = &mut self.own {
            return f(write, &mut KickState::Done, cx);
        }
        self.shared
            .poll_side(KickSide::Write, cx, f)
            .unwrap_or_else(|| Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())))
    }
}

impl AsyncWrite for KickWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .with_slot(cx, |io, state, cx| kick_write(io, state, cx, data))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().with_slot(cx, kick_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().with_slot(cx, kick_shutdown)
    }
}

impl<S: Stream> Stream for Kick<S> {
    concord_common::stream_policy!(inner;
        forward: read_requirements, write_requirements, peer_addr;
        own: into_split, poll_read_buffer, poll_write_buffer, needs_handshake;
        default: tcp, direct, into_tcp);

    fn poll_read_buffer(
        &mut self,
        cx: &mut Context<'_>,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        std::task::ready!(kick(&mut self.inner, &mut self.state, cx))?;
        self.inner.poll_read_buffer(cx, options)
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        if self.state == KickState::Done {
            self.inner.poll_write_buffer(cx, buffer)
        } else {
            poll_write_buffer(self, cx, buffer)
        }
    }

    fn needs_handshake(&self) -> bool {
        self.state != KickState::Done
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let Kick { inner, state } = *self;
        let (read, write) = Box::new(inner).into_split();
        if state == KickState::Done {
            return (read, write);
        }
        let shared = Arc::new(KickShared {
            done: AtomicBool::new(false),
            slot: Mutex::new(Slot {
                write: Some(write),
                state,
            }),
            wakers: Arc::new(KickWakers {
                reader: AtomicWaker::new(),
                writer: AtomicWaker::new(),
            }),
        });
        (
            Box::new(KickRead {
                read,
                shared: shared.clone(),
            }),
            Box::new(KickWrite { own: None, shared }),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    struct OwnedReply {
        inner: tokio::io::DuplexStream,
        reply: Option<StreamBuffer>,
    }

    impl AsyncRead for OwnedReply {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::Unsupported.into()))
        }
    }

    impl AsyncWrite for OwnedReply {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    impl Stream for OwnedReply {
        fn poll_read_buffer(
            &mut self,
            _: &mut Context<'_>,
            _: ReadBufferOptions,
        ) -> Poll<io::Result<StreamBuffer>> {
            Poll::Ready(Ok(self.reply.take().unwrap_or_default()))
        }
    }

    fn bytes(options: ReadBufferOptions, data: &[u8]) -> StreamBuffer {
        let mut buffer = options.take();
        buffer.spare_mut()[..data.len()].copy_from_slice(data);
        buffer.advance(data.len()).unwrap();
        buffer
    }

    async fn bounded<T>(future: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), future)
            .await
            .expect("the test hung")
    }

    fn options() -> ReadBufferOptions {
        ReadBufferOptions::for_copy(Default::default(), Default::default()).unwrap()
    }

    #[tokio::test]
    async fn data_written_over_a_pending_kick_is_sent_after_the_header() {
        let (near, mut far) = duplex(2);
        let mut stream = Kick::new(HeadFirst::new(near, b"HEAD".to_vec()));
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = [0u8; 1];
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut ReadBuf::new(&mut buf))
                .is_pending()
        );
        assert!(stream.needs_handshake());
        let mut seen = [0u8; 8];
        let (written, read) =
            bounded(async { tokio::join!(stream.write_all(b"data"), far.read_exact(&mut seen)) })
                .await;
        written.unwrap();
        read.unwrap();
        assert_eq!(&seen, b"HEADdata");
        assert!(!stream.needs_handshake());
    }

    #[tokio::test]
    async fn a_write_buffer_carries_the_header_then_goes_straight_through() {
        let (near, mut far) = duplex(1024);
        let mut stream = Kick::new(HeadFirst::new(near, b"HEAD".to_vec()));
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = bytes(options(), b"data");
        assert!(matches!(
            stream.poll_write_buffer(&mut cx, &mut first),
            Poll::Ready(Ok(4))
        ));
        assert!(first.is_empty());
        assert!(!stream.needs_handshake());
        let mut second = bytes(options(), b"more");
        assert!(matches!(
            stream.poll_write_buffer(&mut cx, &mut second),
            Poll::Ready(Ok(4))
        ));
        let mut seen = [0u8; 12];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEADdatamore");
    }

    #[tokio::test]
    async fn a_pending_write_buffer_keeps_its_bytes_and_the_header_pending() {
        let (near, mut far) = duplex(2);
        let mut stream = Kick::new(HeadFirst::new(near, b"HEAD".to_vec()));
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = bytes(options(), b"data");
        assert!(matches!(
            stream.poll_write_buffer(&mut cx, &mut first),
            Poll::Ready(Ok(4))
        ));
        assert!(first.is_empty());
        assert!(!stream.needs_handshake());

        let mut second = bytes(options(), b"xy");
        assert!(stream.poll_write_buffer(&mut cx, &mut second).is_pending());
        assert_eq!(second.as_slice(), b"xy");
        let mut seen = [0u8; 10];
        let (written, read) = bounded(async {
            tokio::join!(
                poll_fn(|cx| stream.poll_write_buffer(cx, &mut second)),
                far.read_exact(&mut seen)
            )
        })
        .await;
        assert_eq!(written.unwrap(), 2);
        read.unwrap();
        assert_eq!(&seen, b"HEADdataxy");
        assert!(second.is_empty());
    }

    #[tokio::test]
    async fn a_split_write_half_finishes_the_header_staged_before_the_split() {
        let (inner, mut far) = duplex(2);
        let mut stream = HeadFirst::new(OwnedReply { inner, reply: None }, b"HEAD".to_vec());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"data"),
            Poll::Ready(Ok(4))
        ));
        let (_read, mut write) = Box::new(stream).into_split();
        let mut seen = [0u8; 12];
        let (written, read) = bounded(async {
            tokio::join!(
                async {
                    write.write_all(b"more").await?;
                    write.shutdown().await
                },
                far.read_exact(&mut seen)
            )
        })
        .await;
        written.unwrap();
        read.unwrap();
        assert_eq!(&seen, b"HEADdatamore");
        let mut extra = Vec::new();
        bounded(far.read_to_end(&mut extra)).await.unwrap();
        assert!(extra.is_empty());
    }

    #[tokio::test]
    async fn shutdown_before_any_write_does_not_send_the_header() {
        let (near, mut far) = duplex(1024);
        let mut stream = HeadFirst::new(near, b"HEAD".to_vec());
        bounded(stream.shutdown()).await.unwrap();
        let mut seen = Vec::new();
        bounded(far.read_to_end(&mut seen)).await.unwrap();
        assert!(seen.is_empty());
    }

    #[tokio::test]
    async fn an_owned_read_kicks_a_partial_header_and_forwards_the_owner() {
        let options = ReadBufferOptions::for_copy(Default::default(), Default::default()).unwrap();
        let mut reply = options.take();
        reply.spare_mut()[..5].copy_from_slice(b"reply");
        reply.advance(5).unwrap();
        let pointer = reply.as_slice().as_ptr() as usize;
        let (inner, mut far) = duplex(2);
        let mut stream = Kick::new(HeadFirst::new(
            OwnedReply {
                inner,
                reply: Some(reply),
            },
            b"HEAD".to_vec(),
        ));
        let reader = tokio::spawn(async move {
            let buffer = poll_fn(|cx| stream.poll_read_buffer(cx, options))
                .await
                .unwrap();
            assert!(!stream.needs_handshake());
            buffer
        });
        let mut header = [0; 4];
        far.read_exact(&mut header).await.unwrap();
        assert_eq!(&header, b"HEAD");
        let buffer = reader.await.unwrap();
        assert_eq!(buffer.as_slice(), b"reply");
        assert_eq!(buffer.as_slice().as_ptr() as usize, pointer);
    }

    #[tokio::test]
    async fn the_header_and_first_payload_leave_together() {
        let (near, mut far) = duplex(1024);
        let mut stream = HeadFirst::new(near, b"HEAD".to_vec());
        stream.write_all(b"payload").await.unwrap();
        stream.write_all(b"-more").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut seen = Vec::new();
        far.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"HEADpayload-more");
    }

    #[tokio::test]
    async fn flush_sends_the_header_alone() {
        let (near, mut far) = duplex(1024);
        let mut stream = HeadFirst::new(near, b"HEAD".to_vec());
        stream.flush().await.unwrap();
        let mut seen = [0u8; 4];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEAD");
    }

    #[tokio::test]
    async fn an_empty_write_sends_the_header_alone() {
        let (near, mut far) = duplex(1024);
        let mut stream = HeadFirst::new(near, b"HEAD".to_vec());
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        let mut seen = [0u8; 4];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEAD");
    }

    #[tokio::test]
    async fn a_read_before_any_write_kicks_the_handshake() {
        let (near, mut far) = duplex(1024);
        let mut stream = Kick::new(HeadFirst::new(near, b"HEAD".to_vec()));
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf).await.unwrap();
            buf
        });
        let mut seen = [0u8; 4];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEAD");
        far.write_all(b"ok").await.unwrap();
        assert_eq!(&reader.await.unwrap(), b"ok");
    }

    #[tokio::test]
    async fn a_first_write_carries_the_header_and_ends_the_handshake() {
        let (near, mut far) = duplex(1024);
        let mut stream = Kick::new(HeadFirst::new(near, b"HEAD".to_vec()));
        assert!(stream.needs_handshake());
        stream.write_all(b"data").await.unwrap();
        assert!(!stream.needs_handshake());
        let mut seen = [0u8; 8];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEADdata");
    }

    #[tokio::test]
    async fn a_read_and_a_blocked_write_from_two_tasks_send_the_data_once() {
        let (near, mut far) = duplex(4);
        let stream = Kick::new(HeadFirst::new(near, b"HEAD".to_vec()));
        let (mut read, mut write) = tokio::io::split(stream);
        let writer = tokio::spawn(async move {
            write.write_all(b"data").await?;
            write.flush().await?;
            Ok::<_, io::Error>(write)
        });
        tokio::task::yield_now().await;
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 2];
            read.read_exact(&mut buf).await.unwrap();
            buf
        });
        let mut seen = [0u8; 8];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEADdata");
        let _write = writer.await.unwrap().unwrap();
        far.write_all(b"ok").await.unwrap();
        assert_eq!(&reader.await.unwrap(), b"ok");
        let mut extra = [0u8; 1];
        let more = tokio::time::timeout(Duration::from_millis(50), far.read(&mut extra)).await;
        assert!(more.is_err(), "the data went out twice");
    }

    #[tokio::test]
    async fn a_write_that_meets_a_pending_kick_still_sends_its_data() {
        let (near, mut far) = duplex(2);
        let stream = Kick::new(HeadFirst::new(near, b"HEAD".to_vec()));
        let (mut read, mut write) = tokio::io::split(stream);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 2];
            read.read_exact(&mut buf).await.unwrap();
            buf
        });
        tokio::task::yield_now().await;
        let writer = tokio::spawn(async move {
            write.write_all(b"data").await?;
            write.flush().await?;
            Ok::<_, io::Error>(write)
        });
        let mut seen = [0u8; 8];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEADdata");
        let _write = writer.await.unwrap().unwrap();
        far.write_all(b"ok").await.unwrap();
        assert_eq!(&reader.await.unwrap(), b"ok");
    }

    #[tokio::test]
    async fn a_split_read_half_kicks_while_the_write_half_stays_idle() {
        let (near, mut far) = duplex(1024);
        let (mut read, write) =
            Box::new(Kick::new(HeadFirst::new(near, b"HEAD".to_vec()))).into_split();
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 2];
            read.read_exact(&mut buf).await.unwrap();
            buf
        });
        let mut seen = [0u8; 4];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEAD");
        far.write_all(b"ok").await.unwrap();
        assert_eq!(&reader.await.unwrap(), b"ok");
        let mut write = write;
        write.write_all(b"data").await.unwrap();
        write.shutdown().await.unwrap();
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"data");
    }

    struct Flag(std::sync::atomic::AtomicBool);

    impl std::task::Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    fn flag() -> (Arc<Flag>, Waker) {
        let flag = Arc::new(Flag(AtomicBool::new(false)));
        (flag.clone(), Waker::from(flag))
    }

    #[tokio::test]
    async fn a_read_half_waiting_on_its_kick_wakes_when_the_write_half_sends_the_header() {
        let (near, mut far) = duplex(2);
        let (mut read, mut write) =
            Box::new(Kick::new(HeadFirst::new(near, b"HEAD".to_vec()))).into_split();
        let (read_woken, read_waker) = flag();
        let (_, write_waker) = flag();
        let mut buf = [0u8; 2];
        let mut read_buf = ReadBuf::new(&mut buf);
        let mut read_cx = Context::from_waker(&read_waker);
        let mut write_cx = Context::from_waker(&write_waker);
        assert!(
            Pin::new(&mut read)
                .poll_read(&mut read_cx, &mut read_buf)
                .is_pending()
        );
        assert!(
            Pin::new(&mut write)
                .poll_write(&mut write_cx, b"data")
                .is_pending()
        );
        let mut seen = [0u8; 2];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HE");
        assert!(
            Pin::new(&mut write)
                .poll_write(&mut write_cx, b"data")
                .is_pending()
        );
        assert!(read_woken.0.load(Ordering::Relaxed));
        let writer = tokio::spawn(async move {
            write.write_all(b"data").await?;
            write.flush().await?;
            Ok::<_, io::Error>(write)
        });
        let mut seen = [0u8; 6];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"ADdata");
        let _write = writer.await.unwrap().unwrap();
        far.write_all(b"ok").await.unwrap();
        read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
    }

    #[tokio::test]
    async fn split_halves_move_data_both_ways_and_shutdown_leaves_the_read_half() {
        let (near, mut far) = duplex(1024);
        let (mut read, mut write) =
            Box::new(Kick::new(HeadFirst::new(near, b"HEAD".to_vec()))).into_split();
        let writer = tokio::spawn(async move {
            write.write_all(b"up").await.unwrap();
            write.shutdown().await.unwrap();
        });
        let mut seen = [0u8; 6];
        far.read_exact(&mut seen).await.unwrap();
        assert_eq!(&seen, b"HEADup");
        writer.await.unwrap();
        far.write_all(b"down").await.unwrap();
        drop(far);
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"down");
    }

    #[tokio::test]
    async fn kick_server_first_completes_over_gun_with_backpressured_h2_window() {
        use crate::testing::{gun_window4_client, read_gun_message, send_gun_message};

        bounded(async {
            let gun = gun_window4_client(|mut body, mut send| {
                Box::pin(async move {
                    let mut buf = Vec::new();
                    let Some(header) = read_gun_message(&mut body, &mut buf).await else {
                        return;
                    };
                    assert_eq!(header, b"TROJAN-HEADER");
                    send_gun_message(&mut send, b"220 ready");
                    let _ = send.send_data(bytes::Bytes::new(), true);
                })
            })
            .await;

            // Negative control: empty write on HeadFirst without flush stalls under the 4-byte H2 window.
            let mut unflushed = HeadFirst::new(
                gun.dial(&Default::default()).await.unwrap(),
                b"TROJAN-HEADER".to_vec(),
            );
            assert_eq!(unflushed.write(&[]).await.unwrap(), 0);
            let mut banner = [0u8; 9];
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(120),
                    unflushed.read_exact(&mut banner)
                )
                .await
                .is_err(),
                "expected HeadFirst empty write without Kick flush to stall"
            );
            drop(unflushed);

            // Positive control (both unsplit and split): Kick flushes the header before reading.
            for split in [false, true] {
                let raw = gun.dial(&Default::default()).await.unwrap();
                let stream = Kick::new(HeadFirst::new(raw, b"TROJAN-HEADER".to_vec()));
                let mut banner = [0u8; 9];
                if split {
                    let (mut read, _write) = Box::new(stream).into_split();
                    read.read_exact(&mut banner).await.unwrap();
                } else {
                    let mut stream = stream;
                    stream.read_exact(&mut banner).await.unwrap();
                    assert!(!stream.needs_handshake());
                }
                assert_eq!(&banner, b"220 ready", "split={split}");
            }
        })
        .await;
    }

    #[test]
    fn split_kick_flush_serializes_non_empty_write_and_notifies_both_wakers() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Clone, Copy)]
        enum FlushOutcome {
            Pending,
            Ok,
            Err,
        }

        struct CountingWake(AtomicUsize);
        impl Wake for CountingWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        struct GatedState {
            flush: FlushOutcome,
            events: Vec<&'static str>,
            saved_waker: Option<Waker>,
        }

        struct GatedStream {
            state: Arc<Mutex<GatedState>>,
            read_ready: Vec<u8>,
        }

        impl AsyncRead for GatedStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.read_ready.is_empty() {
                    return Poll::Pending;
                }
                let take = self.read_ready.len().min(buf.remaining());
                buf.put_slice(&self.read_ready[..take]);
                self.read_ready.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for GatedStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut state = lock(&self.state);
                if buf.is_empty() {
                    state.events.push("write-empty");
                } else {
                    state.events.push("write-data");
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let mut state = lock(&self.state);
                match state.flush {
                    FlushOutcome::Pending => {
                        state.saved_waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                    FlushOutcome::Ok => {
                        state.events.push("flush-ok");
                        Poll::Ready(Ok(()))
                    }
                    FlushOutcome::Err => {
                        state.events.push("flush-err");
                        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
                    }
                }
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for GatedStream {
            concord_common::stream_policy!(
                default: read_requirements, write_requirements, poll_read_buffer,
                    poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp,
                    into_split
            );
        }

        let make = |reply: &[u8]| {
            let state = Arc::new(Mutex::new(GatedState {
                flush: FlushOutcome::Pending,
                events: Vec::new(),
                saved_waker: None,
            }));
            let stream = Kick::new(GatedStream {
                state: state.clone(),
                read_ready: reply.to_vec(),
            });
            let (read, write) = Box::new(stream).into_split();
            let r_hits = Arc::new(CountingWake(AtomicUsize::new(0)));
            let w_hits = Arc::new(CountingWake(AtomicUsize::new(0)));
            (state, read, write, r_hits, w_hits)
        };

        // Case 1: writer sees Flushing on non-empty write (must NOT skip flush), reader completes flush and wakes writer.
        {
            let (state, mut read, mut write, r_hits, w_hits) = make(b"ok");
            let rw = Waker::from(r_hits.clone());
            let ww = Waker::from(w_hits.clone());
            let mut rcx = Context::from_waker(&rw);
            let mut wcx = Context::from_waker(&ww);
            let mut buf = [0u8; 2];

            assert!(
                Pin::new(&mut read)
                    .poll_read(&mut rcx, &mut ReadBuf::new(&mut buf))
                    .is_pending()
            );
            assert!(
                Pin::new(&mut write)
                    .poll_write(&mut wcx, b"body")
                    .is_pending(),
                "non-empty write must wait for kick flush instead of skipping to Done"
            );
            assert_eq!(lock(&state).events, vec!["write-empty"]);

            lock(&state).flush = FlushOutcome::Ok;
            assert!(
                Pin::new(&mut read)
                    .poll_read(&mut rcx, &mut ReadBuf::new(&mut buf))
                    .is_ready()
            );
            assert_eq!(&buf, b"ok");
            assert!(
                w_hits.0.load(Ordering::Relaxed) >= 1,
                "reader completing kick flush must wake waiting writer"
            );
            assert_eq!(
                Pin::new(&mut write)
                    .poll_write(&mut wcx, b"body")
                    .map(|r| r.unwrap()),
                Poll::Ready(4)
            );
            assert_eq!(
                lock(&state).events,
                vec!["write-empty", "flush-ok", "write-data"]
            );
        }

        // Case 2: reader waits on Flushing; writer finishes flush before writing its own data and wakes reader.
        {
            let (state, mut read, mut write, r_hits, w_hits) = make(b"hi");
            let rw = Waker::from(r_hits.clone());
            let ww = Waker::from(w_hits.clone());
            let mut rcx = Context::from_waker(&rw);
            let mut wcx = Context::from_waker(&ww);
            let mut buf = [0u8; 2];

            assert!(
                Pin::new(&mut read)
                    .poll_read(&mut rcx, &mut ReadBuf::new(&mut buf))
                    .is_pending()
            );
            lock(&state).flush = FlushOutcome::Ok;
            assert_eq!(
                Pin::new(&mut write)
                    .poll_write(&mut wcx, b"body")
                    .map(|r| r.unwrap()),
                Poll::Ready(4)
            );
            assert_eq!(
                lock(&state).events,
                vec!["write-empty", "flush-ok", "write-data"]
            );
            assert!(
                r_hits.0.load(Ordering::Relaxed) >= 1,
                "writer completing kick flush must wake waiting reader"
            );
            assert!(
                Pin::new(&mut read)
                    .poll_read(&mut rcx, &mut ReadBuf::new(&mut buf))
                    .is_ready()
            );
            assert_eq!(&buf, b"hi");
        }

        // Case 3: flush error notifies the waiting peer in both directions.
        for reader_drives_error in [true, false] {
            let (state, mut read, mut write, r_hits, w_hits) = make(b"no");
            let rw = Waker::from(r_hits.clone());
            let ww = Waker::from(w_hits.clone());
            let mut rcx = Context::from_waker(&rw);
            let mut wcx = Context::from_waker(&ww);
            let mut buf = [0u8; 2];

            assert!(
                Pin::new(&mut read)
                    .poll_read(&mut rcx, &mut ReadBuf::new(&mut buf))
                    .is_pending()
            );
            assert!(
                Pin::new(&mut write)
                    .poll_write(&mut wcx, b"body")
                    .is_pending()
            );
            lock(&state).flush = FlushOutcome::Err;
            if reader_drives_error {
                let res = Pin::new(&mut read).poll_read(&mut rcx, &mut ReadBuf::new(&mut buf));
                assert!(
                    matches!(res, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
                );
                assert!(
                    w_hits.0.load(Ordering::Relaxed) >= 1,
                    "reader error on kick flush must wake waiting writer"
                );
            } else {
                let res = Pin::new(&mut write).poll_write(&mut wcx, b"body");
                assert!(
                    matches!(res, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
                );
                assert!(
                    r_hits.0.load(Ordering::Relaxed) >= 1,
                    "writer error on kick flush must wake waiting reader"
                );
            }
        }
    }

    #[test]
    fn head_first_cancelled_write_and_partial_flush_preserve_header_and_replacement() {
        struct GateIo {
            budget: usize,
            written: Vec<u8>,
            flushes: usize,
        }

        impl AsyncWrite for GateIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.budget == 0 {
                    return Poll::Pending;
                }
                let take = buf.len().min(self.budget);
                self.written.extend_from_slice(&buf[..take]);
                self.budget -= take;
                Poll::Ready(Ok(take))
            }

            fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flushes += 1;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut cx = Context::from_waker(Waker::noop());

        // 1. Cancelled write replaced with same-length buffer delivers both A and B.
        let mut stream = HeadFirst::new(
            GateIo {
                budget: 5,
                written: Vec::new(),
                flushes: 0,
            },
            b"HEAD".to_vec(),
        );
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"AAAA"),
            Poll::Ready(Ok(4))
        ));
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"BBBB")
                .is_pending()
        );
        stream.get_mut().budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"BBBB"),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.get_mut().written, b"HEADAAAABBBB");

        // 2. Partial flush of Held header must keep returning Pending until header finishes draining.
        let mut flush_only = HeadFirst::new(
            GateIo {
                budget: 2,
                written: Vec::new(),
                flushes: 0,
            },
            b"HEAD".to_vec(),
        );
        assert!(Pin::new(&mut flush_only).poll_flush(&mut cx).is_pending());
        assert_eq!(flush_only.get_mut().written, b"HE");
        assert_eq!(flush_only.get_mut().flushes, 0);
        // Second poll_flush while still blocked must NOT skip remaining header bytes.
        assert!(Pin::new(&mut flush_only).poll_flush(&mut cx).is_pending());
        assert_eq!(flush_only.get_mut().flushes, 0);
        flush_only.get_mut().budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut flush_only).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(flush_only.get_mut().written, b"HEAD");
        assert_eq!(flush_only.get_mut().flushes, 1);
    }
}
