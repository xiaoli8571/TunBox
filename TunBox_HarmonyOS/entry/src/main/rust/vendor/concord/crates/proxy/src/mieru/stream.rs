use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxWrite, CoreError, Stream};
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::{Instant, Sleep, sleep_until};
use tokio_util::sync::PollSender;

use super::meta::MAX_PDU;
use super::underlay::{Event, Link, Out, Queues, broken};

const RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct Response {
    raw: Vec<u8>,
    done: bool,
}

impl Response {
    fn new() -> Self {
        Response {
            raw: Vec::new(),
            done: false,
        }
    }

    /// Takes the socks5 reply off the front of `data`; the rest is application data.
    fn feed(&mut self, data: &mut Bytes) -> io::Result<()> {
        while !self.done && !data.is_empty() {
            self.raw.push(data.get_u8());
            if self.raw.first().is_some_and(|version| *version != 5) {
                return Err(io::Error::other("invalid socks5 version in the reply"));
            }
            let Some(total) = self.total() else {
                continue;
            };
            if self.raw.len() < total {
                continue;
            }
            self.done = true;
            let code = self.raw.get(1).copied().unwrap_or(1);
            if code != 0 {
                return Err(CoreError::TargetRefused(format!(
                    "server returned socks5 error code {code}"
                ))
                .into());
            }
        }
        Ok(())
    }

    fn total(&self) -> Option<usize> {
        let atyp = self.raw.get(3).copied()?;
        match atyp {
            1 => Some(4 + 4 + 2),
            4 => Some(4 + 16 + 2),
            3 => Some(4 + 1 + usize::from(self.raw.get(4).copied()?) + 2),
            _ => Some(4),
        }
    }
}

fn poll_send(
    link: &dyn Link,
    id: u32,
    sink: &mut PollSender<Out>,
    cx: &mut Context<'_>,
    frame: impl FnOnce() -> Out,
) -> Poll<io::Result<()>> {
    let reserved = sink.poll_reserve(cx).map_err(broken)?;
    link.submit(id, sink, reserved.is_ready().then(frame))?;
    reserved.map(Ok)
}

/// What both halves send through. The sender is the stream's only one, so a packet session
/// sees its queue close on a shutdown or once both halves are gone, not with one of them.
struct Sending {
    sink: PollSender<Out>,
    stage: Stage,
}

/// The unsent stage owns the first segment, whose reservation both halves share.
enum Stage {
    NotSent(First),
    Sent(Instant),
    /// Shut down after the first segment; the peer's data still arrives.
    ShutDown(Instant),
    /// Shut down before it, so the peer never learns of the session.
    ClosedUnsent,
}

/// Wakes both halves, since either may be the one waiting on the reservation.
#[derive(Default)]
struct Halves {
    read: AtomicWaker,
    write: AtomicWaker,
}

impl Wake for Halves {
    fn wake(self: Arc<Self>) {
        self.read.wake();
        self.write.wake();
    }
}

struct First {
    head: Vec<u8>,
    halves: Arc<Halves>,
}

impl First {
    /// The caller has registered its half's waker in `halves`.
    fn poll(
        &mut self,
        shared: &Shared,
        sink: &mut PollSender<Out>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.halves));
        let frame = || {
            let mut data_with_head = std::mem::take(&mut self.head);
            data_with_head.extend_from_slice(data);
            Out::First {
                id: shared.id,
                data: data_with_head,
            }
        };
        poll_send(
            &*shared.underlay,
            shared.id,
            sink,
            &mut Context::from_waker(&waker),
            frame,
        )
    }
}

impl Sending {
    fn complete_first(sending: MutexGuard<'_, Self>, sent: io::Result<()>) -> io::Result<Instant> {
        let started = sent.map(|()| Instant::now());
        let next = started
            .as_ref()
            .map_or(Stage::ClosedUnsent, |&at| Stage::Sent(at));
        Self::transition(sending, next);
        started
    }

    fn transition(mut sending: MutexGuard<'_, Self>, next: Stage) {
        // Neither half can send again, so let go of the queue even while both are kept.
        if matches!(next, Stage::ClosedUnsent) {
            sending.sink.abort_send();
            sending.sink.close();
        }
        let previous = std::mem::replace(&mut sending.stage, next);
        drop(sending);
        if let Stage::NotSent(first) = previous {
            Wake::wake(first.halves);
        }
    }

    /// A half still waiting for the first segment's place asks for it again.
    fn ask_again(sending: MutexGuard<'_, Self>) {
        let Stage::NotSent(first) = &sending.stage else {
            return;
        };
        let halves = Arc::clone(&first.halves);
        drop(sending);
        Wake::wake(halves);
    }
}

struct Shared {
    id: u32,
    underlay: Arc<dyn Link>,
    close_on_drop: bool,
    sending: Mutex<Sending>,
    ended: AtomicBool,
}

impl Shared {
    fn sending(&self) -> MutexGuard<'_, Sending> {
        lock(&self.sending)
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let sent = matches!(self.sending().stage, Stage::Sent(_));
        let close = sent && !*self.ended.get_mut();
        self.underlay.release(self.id, close);
        if self.close_on_drop {
            self.underlay.close();
        }
    }
}

struct ReadPart {
    shared: Arc<Shared>,
    events: mpsc::Receiver<Event>,
    pending: Bytes,
    response: Response,
    deadline: Option<Pin<Box<Sleep>>>,
    deadline_spent: bool,
}

struct WritePart {
    shared: Arc<Shared>,
    fragment: usize,
}

impl Drop for ReadPart {
    fn drop(&mut self) {
        let mut sending = self.shared.sending();
        // It may leave nobody to use the place it asked for.
        if matches!(sending.stage, Stage::NotSent(_)) {
            sending.sink.abort_send();
        }
        Sending::ask_again(sending);
    }
}

impl Drop for WritePart {
    fn drop(&mut self) {
        let mut sending = self.shared.sending();
        // The sender outlives this half, which alone uses it once the first segment is out.
        sending.sink.abort_send();
        Sending::ask_again(sending);
    }
}

pub(crate) struct MieruStream {
    read: ReadPart,
    write: WritePart,
}

impl MieruStream {
    pub(super) fn new(
        id: u32,
        underlay: Arc<dyn Link>,
        close_on_drop: bool,
        (out, events): Queues,
        fragment: usize,
        request: Vec<u8>,
    ) -> Self {
        let sending = Sending {
            sink: PollSender::new(out),
            stage: Stage::NotSent(First {
                head: request,
                halves: Arc::default(),
            }),
        };
        Self::assemble(id, underlay, close_on_drop, events, fragment, sending)
    }

    /// The accepting end's stream: there is no first segment to send and no reply to read.
    #[cfg(feature = "server")]
    pub(crate) fn accepted(id: u32, underlay: Arc<dyn Link>, (out, events): Queues) -> Self {
        let sending = Sending {
            sink: PollSender::new(out),
            stage: Stage::Sent(Instant::now()),
        };
        let mut stream = Self::assemble(id, underlay, false, events, MAX_PDU, sending);
        stream.read.response.done = true;
        stream
    }

    fn assemble(
        id: u32,
        underlay: Arc<dyn Link>,
        close_on_drop: bool,
        events: mpsc::Receiver<Event>,
        fragment: usize,
        sending: Sending,
    ) -> Self {
        let shared = Arc::new(Shared {
            id,
            underlay,
            close_on_drop,
            sending: Mutex::new(sending),
            ended: AtomicBool::new(false),
        });
        MieruStream {
            read: ReadPart {
                shared: shared.clone(),
                events,
                pending: Bytes::new(),
                response: Response::new(),
                deadline: None,
                deadline_spent: false,
            },
            write: WritePart { shared, fragment },
        }
    }

    pub(super) async fn handshake(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.read.poll_open(cx)).await?;
        let wait = poll_fn(|cx| self.read.poll_response(cx));
        tokio::time::timeout(RESPONSE_TIMEOUT, wait)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mieru handshake timed out"))?
    }
}

impl ReadPart {
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                self.response.feed(&mut self.pending)?;
            }
            if self.response.done {
                return Poll::Ready(Ok(()));
            }
            ready!(self.poll_event(cx))?;
        }
    }

    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shared.ended.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        match ready!(self.events.poll_recv(cx)) {
            Some(Event::Data(bytes)) => {
                self.pending = bytes;
                Poll::Ready(Ok(()))
            }
            Some(Event::Closed) => {
                self.shared.ended.store(true, Ordering::Release);
                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            }
            None => {
                self.shared.ended.store(true, Ordering::Release);
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "mieru connection closed",
                )))
            }
        }
    }

    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Instant>> {
        let shared = &self.shared;
        let mut sending = shared.sending();
        let Sending { sink, stage } = &mut *sending;
        match stage {
            Stage::NotSent(first) => {
                first.halves.read.register(cx.waker());
                let sent = ready!(first.poll(shared, sink, &[]));
                Poll::Ready(Sending::complete_first(sending, sent))
            }
            Stage::Sent(started) | Stage::ShutDown(started) => Poll::Ready(Ok(*started)),
            Stage::ClosedUnsent => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl AsyncRead for ReadPart {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let started = ready!(this.poll_open(cx))?;
        loop {
            if !this.pending.is_empty() {
                if !this.response.done {
                    this.response.feed(&mut this.pending)?;
                    continue;
                }
                let take = this.pending.len().min(out.remaining());
                out.put_slice(&this.pending.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if this.response.done {
                this.deadline = None;
                this.deadline_spent = true;
            }
            if this.deadline.is_none() && !this.deadline_spent {
                this.deadline = Some(Box::pin(sleep_until(started + RESPONSE_TIMEOUT)));
            }
            if let Some(deadline) = this.deadline.as_mut()
                && deadline.as_mut().poll(cx).is_ready()
            {
                this.deadline = None;
                this.deadline_spent = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mieru handshake timed out",
                )));
            }
            if this.shared.ended.load(Ordering::Acquire) {
                return if this.response.done {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
            match ready!(this.events.poll_recv(cx)) {
                Some(Event::Data(bytes)) => this.pending = bytes,
                Some(Event::Closed) => this.shared.ended.store(true, Ordering::Release),
                None => {
                    this.shared.ended.store(true, Ordering::Release);
                    if matches!(this.shared.sending().stage, Stage::ShutDown(_)) {
                        continue;
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "mieru connection closed",
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for WritePart {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let shared = &this.shared;
        let mut sending = shared.sending();
        if matches!(sending.stage, Stage::ShutDown(_) | Stage::ClosedUnsent) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let link = &*shared.underlay;
        let Sending { sink, stage } = &mut *sending;
        if data.is_empty() {
            return Poll::Ready(link.submit(shared.id, sink, None).map(|()| 0));
        }
        let take = data.len().min(this.fragment);
        if let Stage::NotSent(first) = stage {
            let take = take.min(MAX_PDU - first.head.len());
            first.halves.write.register(cx.waker());
            let sent = ready!(first.poll(shared, sink, data.get(..take).unwrap_or_default()));
            return Poll::Ready(Sending::complete_first(sending, sent).map(|_| take));
        }
        let frame = || Out::Data {
            id: shared.id,
            data: data.get(..take).unwrap_or_default().to_vec(),
        };
        let sent = ready!(poll_send(link, shared.id, sink, cx, frame));
        if sent.is_err() {
            sink.abort_send();
        }
        Poll::Ready(sent.map(|()| take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let shared = &this.shared;
        let mut sending = shared.sending();
        let started = match sending.stage {
            Stage::NotSent(_) => {
                Sending::transition(sending, Stage::ClosedUnsent);
                return Poll::Ready(Ok(()));
            }
            Stage::Sent(started) => started,
            Stage::ShutDown(_) | Stage::ClosedUnsent => return Poll::Ready(Ok(())),
        };
        // After the read has ended nothing is left to close, and a session that stopped
        // sending has nothing either: mieru's repeated `Close` returns nil too.
        let kept = if shared.ended.load(Ordering::Acquire) {
            sending.sink.abort_send();
            !sending.sink.is_closed()
        } else {
            ready!(shared.underlay.poll_close(shared.id, &mut sending.sink, cx))
        };
        // `ShutDown` would turn the read side's report of a lost session into a clean end.
        if kept {
            sending.stage = Stage::ShutDown(started);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for MieruStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, out)
    }
}

impl AsyncWrite for MieruStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl Stream for MieruStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let MieruStream { read, write } = *self;
        (Box::new(read), Box::new(write))
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn a_socks5_error_reply_is_a_target_refusal() {
        let mut response = Response::new();
        let mut data = Bytes::from_static(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]);
        let err = response.feed(&mut data).unwrap_err();
        assert_eq!(err.to_string(), "server returned socks5 error code 4");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(matches!(
            CoreError::of(&err),
            Some(CoreError::TargetRefused(_))
        ));
        let err = Response::new()
            .feed(&mut Bytes::from_static(&[4]))
            .unwrap_err();
        assert!(CoreError::of(&err).is_none());
    }
}

#[cfg(test)]
mod abandon_tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    struct Full {
        out: mpsc::Sender<Out>,
        marked: Mutex<usize>,
    }

    impl Link for Full {
        fn release(&self, _: u32, close: bool) {
            *lock(&self.marked) += usize::from(close);
        }
    }

    #[tokio::test]
    async fn a_handshake_dropped_before_its_request_is_queued_closes_nothing() {
        let (out, _queue) = mpsc::channel(1);
        out.try_send(Out::Close { id: 9 }).ok().unwrap();
        let wire = Arc::new(Full {
            out: out.clone(),
            marked: Mutex::new(0),
        });
        let (_tx, events) = mpsc::channel(1);
        let mut stream = MieruStream::new(1, wire.clone(), false, (out, events), 1024, vec![5]);
        let handshake = stream.handshake();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), handshake)
                .await
                .is_err()
        );
        drop(stream);
        assert_eq!(*lock(&wire.marked), 0);
    }

    fn full(
        places: usize,
    ) -> (
        MieruStream,
        mpsc::Receiver<Out>,
        Arc<Full>,
        mpsc::Sender<Event>,
    ) {
        let (out, queue) = mpsc::channel(places);
        let wire = Arc::new(Full {
            out,
            marked: Mutex::new(0),
        });
        let (keep, events) = mpsc::channel(1);
        let queues = (wire.out.clone(), events);
        let stream = MieruStream::new(1, wire.clone(), false, queues, 1024, vec![5]);
        (stream, queue, wire, keep)
    }

    fn fill(wire: &Full, places: usize) {
        for _ in 0..places {
            assert!(wire.out.try_send(Out::Close { id: 9 }).is_ok());
        }
    }

    fn drain(queue: &mut mpsc::Receiver<Out>) {
        while queue.try_recv().is_ok() {}
    }

    type Half = Box<dyn FnMut(&mut Context<'_>) -> Poll<io::Result<()>>>;

    /// The half to drop and the one that stays; each polls its side of the first segment.
    fn split(stream: MieruStream, read_leaves: bool) -> (Half, Half) {
        let MieruStream {
            mut read,
            mut write,
        } = stream;
        let read: Half = Box::new(move |cx| read.poll_open(cx).map_ok(drop));
        let write: Half =
            Box::new(move |cx| Pin::new(&mut write).poll_write(cx, b"x").map_ok(drop));
        if read_leaves {
            (read, write)
        } else {
            (write, read)
        }
    }

    #[tokio::test]
    async fn a_half_that_goes_away_gives_back_the_place_it_was_waiting_for() {
        for read_leaves in [true, false] {
            let (stream, mut queue, wire, _events) = full(1);
            fill(&wire, 1);
            let (mut leaving, mut staying) = split(stream, read_leaves);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(leaving(&mut cx).is_pending());
            drop(leaving);
            drain(&mut queue);
            fill(&wire, 1);
            drain(&mut queue);
            assert!(matches!(staying(&mut cx), Poll::Ready(Ok(()))));
            let first = queue.try_recv();
            assert!(
                matches!(&first, Ok(Out::First { data, .. }) if data.first() == Some(&5)),
                "{read_leaves}"
            );
        }
    }

    #[tokio::test]
    async fn a_half_that_goes_away_wakes_the_other_to_ask_again() {
        for read_leaves in [true, false] {
            let (stream, mut queue, wire, _events) = full(1);
            fill(&wire, 1);
            let (mut leaving, mut staying) = split(stream, read_leaves);
            let notified = Arc::new(Notified(AtomicBool::new(false)));
            let waker = Waker::from(notified.clone());
            let mut cx = Context::from_waker(&waker);
            assert!(leaving(&mut Context::from_waker(Waker::noop())).is_pending());
            assert!(staying(&mut cx).is_pending());
            notified.0.store(false, Ordering::Relaxed);
            drop(leaving);
            assert!(notified.0.load(Ordering::Relaxed), "{read_leaves}");
            assert!(staying(&mut cx).is_pending());
            notified.0.store(false, Ordering::Relaxed);
            drain(&mut queue);
            assert!(notified.0.load(Ordering::Relaxed), "{read_leaves}");
            assert!(matches!(staying(&mut cx), Poll::Ready(Ok(()))));
        }
    }

    #[tokio::test]
    async fn a_write_half_gives_back_the_place_its_pending_write_asked_for() {
        let (stream, mut queue, wire, _events) = full(1);
        let MieruStream {
            read: _read,
            mut write,
        } = stream;
        write.write_all(b"x").await.unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut write).poll_write(&mut cx, b"y").is_pending());
        drop(write);
        drain(&mut queue);
        fill(&wire, 1);
    }

    #[tokio::test]
    async fn a_shutdown_gives_back_the_place_a_cancelled_write_was_waiting_for() {
        let (mut stream, mut queue, wire, _events) = full(1);
        stream.write_all(b"x").await.unwrap();
        let write = stream.write_all(b"y");
        assert!(
            tokio::time::timeout(Duration::from_millis(10), write)
                .await
                .is_err()
        );
        drain(&mut queue);
        stream.shutdown().await.unwrap();
        fill(&wire, 1);
    }

    #[tokio::test]
    async fn a_writer_uses_the_first_send_place_after_the_read_is_cancelled() {
        let (mut stream, mut queue, wire, _events) = full(1);
        fill(&wire, 1);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.read.poll_open(&mut cx).is_pending());
        drain(&mut queue);
        assert!(matches!(
            Pin::new(&mut stream.write).poll_write(&mut cx, b"x"),
            Poll::Ready(Ok(1))
        ));
        assert!(matches!(queue.try_recv(), Ok(Out::First { .. })));
        fill(&wire, 1);
    }

    struct Notified(AtomicBool);
    impl Wake for Notified {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn one_first_send_reservation_wakes_both_waiters() {
        let (mut stream, mut queue, wire, _events) = full(1);
        fill(&wire, 1);
        let writer = Arc::new(Notified(AtomicBool::new(false)));
        let reader = Arc::new(Notified(AtomicBool::new(false)));
        let write_waker = Waker::from(writer.clone());
        let read_waker = Waker::from(reader.clone());
        assert!(
            Pin::new(&mut stream.write)
                .poll_write(&mut Context::from_waker(&write_waker), b"x")
                .is_pending()
        );
        assert!(
            stream
                .read
                .poll_open(&mut Context::from_waker(&read_waker))
                .is_pending()
        );
        writer.0.store(false, Ordering::Relaxed);
        reader.0.store(false, Ordering::Relaxed);
        drain(&mut queue);
        assert!(writer.0.load(Ordering::Relaxed));
        assert!(reader.0.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn shutdown_releases_the_cancelled_read_reservation() {
        let (mut stream, mut queue, wire, _events) = full(1);
        fill(&wire, 1);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(stream.read.poll_open(&mut cx).is_pending());
        stream.shutdown().await.unwrap();
        drain(&mut queue);
        fill(&wire, 1);
    }

    #[tokio::test]
    async fn shutdown_wakes_the_reader_waiting_for_its_first_segment() {
        let (mut stream, mut queue, wire, _events) = full(1);
        fill(&wire, 1);
        let notified = Arc::new(Notified(AtomicBool::new(false)));
        let waker = Waker::from(notified.clone());
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0; 8];
        let mut buf = ReadBuf::new(&mut buf);
        assert!(
            Pin::new(&mut stream.read)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );
        notified.0.store(false, Ordering::Relaxed);

        stream.shutdown().await.unwrap();
        assert!(notified.0.load(Ordering::Relaxed));
        drain(&mut queue);
        assert!(
            matches!(Pin::new(&mut stream.read).poll_read(&mut cx, &mut buf), Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(matches!(
            queue.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        drop(stream);
        assert_eq!(*lock(&wire.marked), 0);
    }
}
