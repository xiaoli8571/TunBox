use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};

use concord_common::waiters::{Ticket, Waiters};
use concord_common::{Address, BoxRead, BoxStream, BoxWrite, PacketBuf, PacketSession, Tasks};
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};

use super::{Decoded, Decoder, Encoder};
use crate::util::lock;

const INITIAL_READ_BUFFER: usize = 16 * 1024;
const MAX_READ_BUFFER: usize = 2 * 65_536;

/// Frames a send handed over that the writer task has not taken yet.
struct Outbox<S> {
    state: S,
    frames: Vec<u8>,
    error: Option<(io::ErrorKind, String)>,
    closed: bool,
    senders: Waiters,
    writer: Option<Waker>,
}

fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

/// Bounded write queue paired with one writer task that drains batches with `write_all` + `flush`.
pub(crate) struct StreamOutbox<S> {
    inner: Arc<Mutex<Outbox<S>>>,
}

fn signal_close<S>(inner: &Mutex<Outbox<S>>) {
    let (writer, senders) = {
        let mut outbox = lock(inner);
        outbox.closed = true;
        (outbox.writer.take(), outbox.senders.take())
    };
    if let Some(writer) = writer {
        writer.wake();
    }
    wake_all(senders);
}

struct WriterDropGuard<S>(Arc<Mutex<Outbox<S>>>);

impl<S> Drop for WriterDropGuard<S> {
    fn drop(&mut self) {
        signal_close(&self.0);
    }
}

impl<S: Send + 'static> StreamOutbox<S> {
    pub(crate) fn new(io: BoxWrite, state: S, tasks: &Tasks) -> Self {
        let inner = Arc::new(Mutex::new(Outbox {
            state,
            frames: Vec::new(),
            error: None,
            closed: false,
            senders: Waiters::default(),
            writer: None,
        }));
        let guard = WriterDropGuard(inner.clone());
        tasks.spawn(write_out(guard, io));
        StreamOutbox { inner }
    }

    pub(crate) fn poll_enqueue(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        encode: impl FnOnce(&mut S, &mut Vec<u8>) -> io::Result<()>,
    ) -> Poll<io::Result<()>> {
        let writer = {
            let mut outbox = lock(&self.inner);
            if let Some((kind, message)) = &outbox.error {
                return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
            }
            if outbox.closed {
                return Poll::Ready(Err(closed_error()));
            }
            if outbox.frames.len() >= MAX_QUEUED {
                outbox.senders.register(ticket, cx.waker());
                return Poll::Pending;
            }
            let Outbox { state, frames, .. } = &mut *outbox;
            encode(state, frames)?;
            outbox.writer.take()
        };
        if let Some(writer) = writer {
            writer.wake();
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn close(&self) {
        signal_close(&self.inner);
    }
}

impl<S> Drop for StreamOutbox<S> {
    fn drop(&mut self) {
        signal_close(&self.inner);
    }
}

struct Reader<D> {
    io: BoxRead,
    decoder: D,
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

/// Datagrams over a byte stream (trojan, VLESS, VMess, UDP-over-TCP). A packet is
/// copied out of the session's read buffer once.
///
/// A send only queues its frame and wakes the session's writer task. Woken from a
/// runtime worker, the writer waits in that worker's LIFO slot until the sending task
/// yields, which an inbound does once it has drained the datagrams it was woken for;
/// the writer then puts the whole burst on the stream in one write. The writer is the
/// only one writing, so a frame never waits on the reader and the two halves seldom
/// meet on the socket.
pub(crate) struct StreamSession<E, D> {
    outbox: StreamOutbox<E>,
    reader: Mutex<Reader<D>>,
    remote: Address,
    headroom: usize,
    closed: AtomicBool,
}

/// Queued frames past this make a send wait for the writer.
pub(crate) const MAX_QUEUED: usize = 64 * 1024;

impl<E: Encoder, D: Decoder> StreamSession<E, D> {
    pub(crate) fn new(
        io: BoxStream,
        encoder: E,
        decoder: D,
        remote: Address,
        tasks: &Tasks,
    ) -> Self {
        let (read, write) = io.into_split();
        let headroom = encoder.headroom();
        StreamSession {
            headroom,
            outbox: StreamOutbox::new(write, encoder, tasks),
            reader: Mutex::new(Reader {
                io: read,
                decoder,
                buf: vec![0; INITIAL_READ_BUFFER],
                start: 0,
                end: 0,
            }),
            remote,
            closed: AtomicBool::new(false),
        }
    }
}

/// Takes everything queued, writes it, and flushes; ends once the session is closed or
/// dropped and the outbox drained, or on the first error, which the next send reports.
async fn write_out<S: Send + 'static>(guard: WriterDropGuard<S>, mut io: BoxWrite) {
    let outbox = &guard.0;
    loop {
        let batch = poll_fn(|cx| {
            let (result, senders) = {
                let mut outbox = lock(outbox);
                if !outbox.frames.is_empty() {
                    let batch = std::mem::take(&mut outbox.frames);
                    (Poll::Ready(Some(batch)), outbox.senders.take())
                } else if outbox.closed {
                    (Poll::Ready(None), Vec::new())
                } else {
                    outbox.writer = Some(cx.waker().clone());
                    (Poll::Pending, Vec::new())
                }
            };
            wake_all(senders);
            result
        })
        .await;
        let Some(batch) = batch else {
            return;
        };
        let written = match io.write_all(&batch).await {
            Ok(()) => io.flush().await,
            Err(err) => Err(err),
        };
        if let Err(err) = written {
            let senders = {
                let mut outbox = lock(outbox);
                outbox.error = Some((err.kind(), err.to_string()));
                outbox.senders.take()
            };
            wake_all(senders);
            return;
        }
    }
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "session closed")
}

impl<E: Encoder, D: Decoder> PacketSession for StreamSession<E, D> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.outbox.poll_enqueue(cx, ticket, |encoder, frames| {
            encoder.encode_into(pkt, dst, frames)
        })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, out: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(closed_error()));
        }
        let mut guard = lock(&self.reader);
        let reader = &mut *guard;
        loop {
            if reader.end > reader.start {
                let input = reader
                    .buf
                    .get_mut(reader.start..reader.end)
                    .unwrap_or_default();
                match reader.decoder.decode(input)? {
                    Decoded::NeedMore => {}
                    Decoded::Skip(consumed) => {
                        reader.start += consumed;
                        continue;
                    }
                    Decoded::Packet {
                        addr,
                        payload,
                        consumed,
                    } => {
                        if let Some(data) = input.get(payload) {
                            out.extend_from_slice(data);
                        }
                        reader.start += consumed;
                        return Poll::Ready(Ok(addr.unwrap_or_else(|| self.remote.clone())));
                    }
                }
            }
            if reader.start == reader.end {
                reader.start = 0;
                reader.end = 0;
            } else if reader.end == reader.buf.len() {
                if reader.start > 0 {
                    reader.buf.copy_within(reader.start..reader.end, 0);
                    reader.end -= reader.start;
                    reader.start = 0;
                } else if reader.buf.len() < MAX_READ_BUFFER {
                    let grown = reader.buf.len() * 2;
                    reader.buf.resize(grown, 0);
                } else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "datagram larger than the read buffer",
                    )));
                }
            }
            let end = reader.end;
            let space = reader.buf.get_mut(end..).unwrap_or_default();
            let mut read = ReadBuf::new(space);
            ready!(Pin::new(&mut reader.io).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            reader.end += n;
        }
    }

    fn headroom(&self) -> usize {
        self.headroom
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.outbox.close();
    }
}

#[cfg(test)]
pub(super) mod tests {
    use concord_common::{recv_packet, send_packet};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    struct LenPrefix;

    impl Encoder for LenPrefix {
        fn headroom(&self) -> usize {
            2
        }

        fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            let len = u16::try_from(pkt.len()).map_err(|_| io::Error::other("too long"))?;
            pkt.prepend(2).copy_from_slice(&len.to_be_bytes());
            Ok(())
        }
    }

    impl Decoder for LenPrefix {
        fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
            let Some(head) = input.get(..2) else {
                return Ok(Decoded::NeedMore);
            };
            let len = usize::from(u16::from_be_bytes([head[0], head[1]]));
            if input.len() < 2 + len {
                return Ok(Decoded::NeedMore);
            }
            Ok(Decoded::Packet {
                addr: None,
                payload: 2..2 + len,
                consumed: 2 + len,
            })
        }
    }

    fn remote() -> Address {
        Address::new("203.0.113.9", 53)
    }

    /// A session whose writer task has not run, on a transport nobody reads.
    pub(in crate::dgram) fn unread() -> (Arc<dyn PacketSession>, tokio::io::DuplexStream) {
        let (near, far) = duplex(64);
        let session = StreamSession::new(
            Box::new(near),
            LenPrefix,
            LenPrefix,
            remote(),
            &crate::testing::test_tasks(),
        );
        (Arc::new(session), far)
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter() {
        let (session, _far) = unread();
        crate::testing::assert_a_dropped_send_withdraws(&*session, &remote());
    }

    #[tokio::test]
    async fn packets_round_trip_over_a_stream() {
        let (near, mut far) = duplex(64 * 1024);
        let session = StreamSession::new(
            Box::new(near),
            LenPrefix,
            LenPrefix,
            remote(),
            &crate::testing::test_tasks(),
        );
        let mut packet = PacketBuf::with_headroom(session.headroom());
        packet.extend_from_slice(b"hello");
        send_packet(&session, &mut packet, &remote()).await.unwrap();
        let mut wire = [0u8; 7];
        far.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire, b"\0\x05hello");

        let big = vec![7u8; 5000];
        far.write_all(&[0x13, 0x88]).await.unwrap();
        far.write_all(&big).await.unwrap();
        far.write_all(b"\0\x02ok").await.unwrap();
        let (first, from) = recv_packet(&session).await.unwrap();
        assert_eq!(first.as_slice(), &big[..]);
        assert_eq!(from, remote());
        let (second, _) = recv_packet(&session).await.unwrap();
        assert_eq!(second.as_slice(), b"ok");
    }

    #[tokio::test]
    async fn a_stalled_stream_holds_sends_back_and_keeps_their_order() {
        let (near, mut far) = duplex(1024);
        let session = StreamSession::new(
            Box::new(near),
            LenPrefix,
            LenPrefix,
            remote(),
            &crate::testing::test_tasks(),
        );
        let target = remote();
        let mut sent = 0u32;
        loop {
            let mut packet = PacketBuf::with_headroom(2);
            packet.extend_from_slice(&sent.to_be_bytes());
            packet.extend_from_slice(&[0u8; 996]);
            let sending = send_packet(&session, &mut packet, &target);
            match tokio::time::timeout(std::time::Duration::from_millis(50), sending).await {
                Ok(result) => {
                    result.unwrap();
                    sent += 1;
                }
                Err(_) => break,
            }
            assert!(sent < 1000, "sends never waited for the stream");
        }
        assert!(sent as usize * 1002 >= MAX_QUEUED);
        for expected in 0..sent {
            let mut frame = [0u8; 1002];
            far.read_exact(&mut frame).await.unwrap();
            assert_eq!(&frame[..2], &1000u16.to_be_bytes());
            assert_eq!(frame[2..6], expected.to_be_bytes());
        }
    }

    #[tokio::test]
    async fn the_writer_task_ends_with_its_session() {
        for close_first in [false, true] {
            let (near, mut far) = duplex(1024);
            let session = StreamSession::new(
                Box::new(near),
                LenPrefix,
                LenPrefix,
                remote(),
                &crate::testing::test_tasks(),
            );
            let mut packet = PacketBuf::with_headroom(2);
            packet.extend_from_slice(b"last");
            send_packet(&session, &mut packet, &remote()).await.unwrap();
            let mut frame = [0u8; 6];
            far.read_exact(&mut frame).await.unwrap();
            tokio::task::yield_now().await;
            if close_first {
                session.close();
            }
            drop(session);
            let mut rest = Vec::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                far.read_to_end(&mut rest),
            )
            .await
            .expect("the writer task kept the stream after its session went away")
            .unwrap();
        }
    }

    #[tokio::test]
    async fn a_send_still_leaves_when_its_session_drops_right_after() {
        let (near, mut far) = duplex(1024);
        let session = StreamSession::new(
            Box::new(near),
            LenPrefix,
            LenPrefix,
            remote(),
            &crate::testing::test_tasks(),
        );
        for payload in [&b"one"[..], b"two"] {
            let mut packet = PacketBuf::with_headroom(2);
            packet.extend_from_slice(payload);
            send_packet(&session, &mut packet, &remote()).await.unwrap();
        }
        drop(session);
        let mut rest = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            far.read_to_end(&mut rest),
        )
        .await
        .expect("the writer task kept the stream after its session went away")
        .unwrap();
        assert_eq!(rest, b"\0\x03one\0\x03two");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_burst_across_many_sessions_reaches_every_stream() {
        const SESSIONS: usize = 64;
        const PACKETS: u32 = 50;
        let mut sessions = Vec::new();
        let mut fars = Vec::new();
        for _ in 0..SESSIONS {
            let (near, far) = duplex(64 * 1024);
            sessions.push(StreamSession::new(
                Box::new(near),
                LenPrefix,
                LenPrefix,
                remote(),
                &crate::testing::test_tasks(),
            ));
            fars.push(far);
        }
        let target = remote();
        for round in 0..PACKETS {
            for session in &sessions {
                let mut packet = PacketBuf::with_headroom(2);
                packet.extend_from_slice(&round.to_be_bytes());
                send_packet(session, &mut packet, &target).await.unwrap();
            }
        }
        let reads = fars.into_iter().map(|mut far| {
            tokio::spawn(async move {
                for round in 0..PACKETS {
                    let mut frame = [0u8; 6];
                    far.read_exact(&mut frame).await.unwrap();
                    assert_eq!(frame[2..], round.to_be_bytes());
                }
            })
        });
        let all = futures_util::future::join_all(reads);
        for read in tokio::time::timeout(std::time::Duration::from_secs(5), all)
            .await
            .expect("a session's frames never left")
        {
            read.unwrap();
        }
    }

    #[tokio::test]
    async fn a_datagram_over_a_shadowsocks_stream_leaves_whole() {
        use shadowsocks::config::ServerType;
        use shadowsocks::context::Context as SsContext;
        use shadowsocks::relay::tcprelay::ProxyServerStream;

        use crate::ss::crypto::{ClientStream, SsKey, new_context, parse_method};

        let kind = parse_method("aes-128-gcm").unwrap();
        let key = SsKey::new(kind, "secret").unwrap();
        let (near, far) = duplex(1 << 20);
        let carrier: BoxStream = Box::new(ClientStream::new(near, new_context(), &key, &remote()));
        let session = StreamSession::new(
            carrier,
            LenPrefix,
            LenPrefix,
            remote(),
            &crate::testing::test_tasks(),
        );
        let mut server = ProxyServerStream::from_stream(
            SsContext::new_shared(ServerType::Server),
            far,
            kind,
            key.key(),
        );
        for len in [10, 20_000] {
            let mut packet = PacketBuf::with_headroom(2);
            packet.extend_from_slice(&vec![3u8; len]);
            send_packet(&session, &mut packet, &remote()).await.unwrap();
        }
        let arrival = async {
            server.handshake().await.unwrap();
            let mut wire = vec![0u8; 12 + 20_002];
            server.read_exact(&mut wire).await.map(|_| wire)
        };
        let wire = tokio::time::timeout(std::time::Duration::from_secs(5), arrival)
            .await
            .expect("the end of the datagram waited for more data")
            .unwrap();
        assert_eq!(&wire[12..14], &20_000u16.to_be_bytes());
    }

    #[tokio::test]
    async fn a_frame_a_writer_only_buffered_still_reaches_the_transport() {
        let (near, mut far) = duplex(64 * 1024);
        let session = StreamSession::new(
            Box::new(tokio::io::BufStream::new(near)),
            LenPrefix,
            LenPrefix,
            remote(),
            &crate::testing::test_tasks(),
        );
        let mut packet = PacketBuf::with_headroom(session.headroom());
        packet.extend_from_slice(b"query");
        send_packet(&session, &mut packet, &remote()).await.unwrap();
        let mut wire = [0u8; 7];
        tokio::time::timeout(std::time::Duration::from_secs(5), far.read_exact(&mut wire))
            .await
            .expect("the frame stayed in the writer's buffer")
            .unwrap();
        assert_eq!(&wire, b"\0\x05query");
    }

    struct CountingWake(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct GateState {
        open: bool,
        fail: bool,
        written: Vec<u8>,
        waker: Option<Waker>,
        parked: Arc<tokio::sync::Notify>,
        exited: Option<tokio::sync::oneshot::Sender<()>>,
    }

    struct GateWrite(Arc<Mutex<GateState>>);

    impl Drop for GateWrite {
        fn drop(&mut self) {
            if let Some(tx) = lock(&self.0).exited.take() {
                let _ = tx.send(());
            }
        }
    }

    impl tokio::io::AsyncWrite for GateWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let parked = {
                let mut g = lock(&self.0);
                if g.fail {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "outbox-writer-reset",
                    )));
                }
                if !g.open {
                    g.waker = Some(cx.waker().clone());
                    Some(g.parked.clone())
                } else {
                    g.written.extend_from_slice(buf);
                    return Poll::Ready(Ok(buf.len()));
                }
            };
            if let Some(parked) = parked {
                parked.notify_one();
            }
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn make_gate() -> (
        Arc<Mutex<GateState>>,
        Arc<tokio::sync::Notify>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let parked = Arc::new(tokio::sync::Notify::new());
        let (exited_tx, exited_rx) = tokio::sync::oneshot::channel();
        let state = Arc::new(Mutex::new(GateState {
            open: false,
            fail: false,
            written: Vec::new(),
            waker: None,
            parked: parked.clone(),
            exited: Some(exited_tx),
        }));
        (state, parked, exited_rx)
    }

    async fn seed_and_park(outbox: &StreamOutbox<()>, parked: &tokio::sync::Notify) {
        let mut noop = Context::from_waker(Waker::noop());
        assert!(matches!(
            outbox.poll_enqueue(&mut noop, None, |(), frames| {
                frames.extend_from_slice(b"seed");
                Ok(())
            }),
            Poll::Ready(Ok(()))
        ));
        tokio::time::timeout(std::time::Duration::from_secs(2), parked.notified())
            .await
            .expect("writer did not take seed and park on GateWrite");
    }

    fn fill_to_full(outbox: &StreamOutbox<()>) {
        let mut noop = Context::from_waker(Waker::noop());
        loop {
            match outbox.poll_enqueue(&mut noop, None, |(), frames| {
                frames.extend_from_slice(&[b'x'; 16 * 1024]);
                Ok(())
            }) {
                Poll::Ready(Ok(())) => {}
                Poll::Pending => break,
                Poll::Ready(Err(err)) => panic!("unexpected error while filling: {err}"),
            }
        }
    }

    #[tokio::test]
    async fn multiple_pending_senders_all_wake_when_one_is_cancelled() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        // Cover all three wake reasons: capacity freed, writer error, and explicit close.
        for reason in ["capacity", "error", "close"] {
            let (state, parked, _exited_rx) = make_gate();
            let tasks = crate::testing::test_tasks();
            let outbox = StreamOutbox::new(Box::new(GateWrite(state.clone())), (), &tasks);

            // Deterministically wait until writer has taken `seed` and parked in GateWrite.
            seed_and_park(&outbox, &parked).await;
            fill_to_full(&outbox);

            // Sender A registers Pending, then sender B registers Pending, then B is cancelled/dropped.
            let wake_a = Arc::new(CountingWake(AtomicUsize::new(0)));
            let wake_b = Arc::new(CountingWake(AtomicUsize::new(0)));
            let wa = Waker::from(wake_a.clone());
            let wb = Waker::from(wake_b.clone());
            let mut first_cx = Context::from_waker(&wa);
            assert!(
                outbox
                    .poll_enqueue(&mut first_cx, None, |(), frames| {
                        frames.extend_from_slice(b"A");
                        Ok(())
                    })
                    .is_pending()
            );
            {
                let mut second_cx = Context::from_waker(&wb);
                assert!(
                    outbox
                        .poll_enqueue(&mut second_cx, None, |(), frames| {
                            frames.extend_from_slice(b"B");
                            Ok(())
                        })
                        .is_pending()
                );
            }
            drop(wb);

            match reason {
                "capacity" => {
                    let mut g = lock(&state);
                    g.open = true;
                    if let Some(w) = g.waker.take() {
                        w.wake();
                    }
                }
                "error" => {
                    let mut g = lock(&state);
                    g.fail = true;
                    if let Some(w) = g.waker.take() {
                        w.wake();
                    }
                }
                "close" => outbox.close(),
                _ => unreachable!(),
            }

            tokio::time::timeout(Duration::from_secs(2), async {
                while wake_a.0.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("sender A was not woken on {reason} after B cancelled"));

            let retry = outbox.poll_enqueue(&mut first_cx, None, |(), frames| {
                frames.extend_from_slice(b"A");
                Ok(())
            });
            match reason {
                "capacity" => assert!(matches!(retry, Poll::Ready(Ok(())))),
                "error" => match retry {
                    Poll::Ready(Err(err)) => {
                        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
                        assert!(err.to_string().contains("outbox-writer-reset"));
                    }
                    other => panic!("expected ConnectionReset, got {other:?}"),
                },
                "close" => assert!(
                    matches!(retry, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
                ),
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn close_and_send_never_drop_confirmed_packet_or_confirm_after_close() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        // Order 1: sender acquires enqueue lock while a concurrent close() contends on the mutex.
        // The confirmed packet must drain before writer exits; any later send must fail without encoding.
        {
            let (state, parked, exited_rx) = make_gate();
            let tasks = crate::testing::test_tasks();
            let outbox = Arc::new(StreamOutbox::new(
                Box::new(GateWrite(state.clone())),
                (),
                &tasks,
            ));
            seed_and_park(&outbox, &parked).await;

            let mut noop = Context::from_waker(Waker::noop());
            let encode_calls = AtomicUsize::new(0);
            let mut close_thread = None;
            let res = outbox.poll_enqueue(&mut noop, None, |(), frames| {
                encode_calls.fetch_add(1, Ordering::Relaxed);
                let outbox_for_close = outbox.clone();
                let (entered_tx, entered_rx) = std::sync::mpsc::channel();
                close_thread = Some(std::thread::spawn(move || {
                    let _ = entered_tx.send(());
                    outbox_for_close.close();
                }));
                entered_rx.recv().unwrap();
                frames.extend_from_slice(b"confirmed");
                Ok(())
            });
            assert!(matches!(res, Poll::Ready(Ok(()))));
            assert_eq!(encode_calls.load(Ordering::Relaxed), 1);
            close_thread.take().unwrap().join().unwrap();

            let mut post_close_encodes = 0usize;
            let after = outbox.poll_enqueue(&mut noop, None, |(), frames| {
                post_close_encodes += 1;
                frames.extend_from_slice(b"late");
                Ok(())
            });
            assert!(
                matches!(after, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
            );
            assert_eq!(post_close_encodes, 0);

            {
                let mut g = lock(&state);
                g.open = true;
                if let Some(w) = g.waker.take() {
                    w.wake();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), exited_rx)
                .await
                .expect("writer did not exit after close")
                .expect("writer exit signal dropped");
            assert_eq!(lock(&state).written, b"seedconfirmed");
        }

        // Order 2: close() wins before sender enters enqueue lock, both while writer is parked and
        // after writer has exited. Neither send may encode or confirm Ok.
        {
            let (state, parked, exited_rx) = make_gate();
            let tasks = crate::testing::test_tasks();
            let outbox = StreamOutbox::new(Box::new(GateWrite(state.clone())), (), &tasks);
            seed_and_park(&outbox, &parked).await;

            outbox.close();
            let mut noop = Context::from_waker(Waker::noop());
            let mut encodes = 0usize;
            let while_parked = outbox.poll_enqueue(&mut noop, None, |(), frames| {
                encodes += 1;
                frames.extend_from_slice(b"rejected-while-parked");
                Ok(())
            });
            assert!(
                matches!(while_parked, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
            );
            assert_eq!(encodes, 0);

            {
                let mut g = lock(&state);
                g.open = true;
                if let Some(w) = g.waker.take() {
                    w.wake();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), exited_rx)
                .await
                .expect("writer did not exit after close")
                .expect("writer exit signal dropped");

            let after_exit = outbox.poll_enqueue(&mut noop, None, |(), frames| {
                encodes += 1;
                frames.extend_from_slice(b"rejected-after-exit");
                Ok(())
            });
            assert!(
                matches!(after_exit, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
            );
            assert_eq!(encodes, 0);
            assert_eq!(lock(&state).written, b"seed");
        }
    }

    #[tokio::test]
    async fn writer_dropped_by_owner_stop_closes_outbox_and_wakes_senders() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;
        use tokio_util::sync::CancellationToken;
        use tokio_util::task::TaskTracker;

        // (a) Owner cancelled before write_out's first poll: drop guard closes outbox immediately.
        {
            let (state, _parked, exited_rx) = make_gate();
            let tracker = TaskTracker::new();
            let stop = CancellationToken::new();
            stop.cancel();
            let tasks = Tasks::current(tracker.clone(), stop);
            let outbox = StreamOutbox::new(Box::new(GateWrite(state)), (), &tasks);
            tracker.close();
            tokio::time::timeout(Duration::from_secs(2), tracker.wait())
                .await
                .expect("cancelled writer task did not complete");
            exited_rx.await.expect("writer gate did not drop");

            let mut noop = Context::from_waker(Waker::noop());
            let mut encodes = 0usize;
            let res = outbox.poll_enqueue(&mut noop, None, |(), frames| {
                encodes += 1;
                frames.extend_from_slice(b"never-sent");
                Ok(())
            });
            assert!(
                matches!(res, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
            );
            assert_eq!(encodes, 0);
        }

        // (b) Writer already parked Pending on GateWrite with full queue and parked sender:
        // owner stop drops write_out, waking the sender and returning Err instead of hanging.
        {
            let (state, parked, exited_rx) = make_gate();
            let tracker = TaskTracker::new();
            let stop = CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), stop.clone());
            let outbox = StreamOutbox::new(Box::new(GateWrite(state)), (), &tasks);

            seed_and_park(&outbox, &parked).await;
            fill_to_full(&outbox);

            let wake = Arc::new(CountingWake(AtomicUsize::new(0)));
            let waker = Waker::from(wake.clone());
            let mut sender_cx = Context::from_waker(&waker);
            assert!(
                outbox
                    .poll_enqueue(&mut sender_cx, None, |(), frames| {
                        frames.extend_from_slice(b"blocked");
                        Ok(())
                    })
                    .is_pending()
            );

            stop.cancel();
            tracker.close();
            tokio::time::timeout(Duration::from_secs(2), tracker.wait())
                .await
                .expect("stopped writer task did not complete");
            exited_rx.await.expect("writer gate did not drop");

            assert!(
                wake.0.load(Ordering::Relaxed) >= 1,
                "parked sender must be woken when owner stops writer"
            );
            let retry = outbox.poll_enqueue(&mut sender_cx, None, |(), frames| {
                frames.extend_from_slice(b"blocked");
                Ok(())
            });
            assert!(
                matches!(retry, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe)
            );
        }

        // (c) Recorded write error keeps priority over WriterDropGuard's signal_close on exit.
        {
            let (state, parked, exited_rx) = make_gate();
            let tasks = crate::testing::test_tasks();
            let outbox = StreamOutbox::new(Box::new(GateWrite(state.clone())), (), &tasks);
            seed_and_park(&outbox, &parked).await;
            {
                let mut g = lock(&state);
                g.fail = true;
                if let Some(w) = g.waker.take() {
                    w.wake();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), exited_rx)
                .await
                .expect("writer did not exit after error")
                .expect("writer exit signal dropped");

            let mut noop = Context::from_waker(Waker::noop());
            let err = match outbox.poll_enqueue(&mut noop, None, |(), frames| {
                frames.extend_from_slice(b"after-err");
                Ok(())
            }) {
                Poll::Ready(Err(err)) => err,
                other => panic!("expected ConnectionReset, got {other:?}"),
            };
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert!(err.to_string().contains("outbox-writer-reset"));
        }
    }

    #[tokio::test]
    async fn duplicate_waiters_dedup_and_cancelled_waiters_clear_on_drain_and_close() {
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        // 1. Duplicate wakers dedup; cancelled waiters clear on batch take.
        {
            let (state, parked, _exited_rx) = make_gate();
            let tasks = crate::testing::test_tasks();
            let outbox = StreamOutbox::new(Box::new(GateWrite(state.clone())), (), &tasks);
            seed_and_park(&outbox, &parked).await;
            // The noop waker this fills with stays listed, once.
            fill_to_full(&outbox);

            let live_wake = Arc::new(CountingWake(AtomicUsize::new(0)));
            let live_waker = Waker::from(live_wake.clone());
            let mut live_cx = Context::from_waker(&live_waker);
            for _ in 0..2 {
                assert!(
                    outbox
                        .poll_enqueue(&mut live_cx, None, |(), frames| {
                            frames.extend_from_slice(b"live");
                            Ok(())
                        })
                        .is_pending()
                );
            }
            // This test's two handles, and the table's one for both polls.
            assert_eq!(Arc::strong_count(&live_wake), 3);

            let mut abandoned = Vec::new();
            for _ in 0..4 {
                abandoned.push(Arc::new(CountingWake(AtomicUsize::new(0))));
                let cancelled = Waker::from(abandoned.last().unwrap().clone());
                let mut cancel_cx = Context::from_waker(&cancelled);
                assert!(
                    outbox
                        .poll_enqueue(&mut cancel_cx, None, |(), frames| {
                            frames.extend_from_slice(b"dropped");
                            Ok(())
                        })
                        .is_pending()
                );
            }
            assert!(abandoned.iter().all(|held| Arc::strong_count(held) == 2));

            // Unblock writer so it takes the queued batch; all waiters (including cancelled ones) clear.
            {
                let mut g = lock(&state);
                g.open = true;
                if let Some(w) = g.waker.take() {
                    w.wake();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while live_wake.0.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("live sender was not woken on batch take");
            assert!(
                abandoned.iter().all(|held| Arc::strong_count(held) == 1),
                "cancelled waiters must be cleared on batch take and not accumulate across batches"
            );
        }

        // 2. Cancelled waiters are also cleared when outbox.close() is called while writer is parked.
        {
            let (state, parked, _exited_rx) = make_gate();
            let tasks = crate::testing::test_tasks();
            let outbox = StreamOutbox::new(Box::new(GateWrite(state)), (), &tasks);
            seed_and_park(&outbox, &parked).await;
            fill_to_full(&outbox);

            let mut abandoned = Vec::new();
            for _ in 0..3 {
                abandoned.push(Arc::new(CountingWake(AtomicUsize::new(0))));
                let cancelled = Waker::from(abandoned.last().unwrap().clone());
                let mut cancel_cx = Context::from_waker(&cancelled);
                assert!(
                    outbox
                        .poll_enqueue(&mut cancel_cx, None, |(), frames| {
                            frames.extend_from_slice(b"dropped");
                            Ok(())
                        })
                        .is_pending()
                );
            }
            assert!(abandoned.iter().all(|held| Arc::strong_count(held) == 2));
            outbox.close();
            assert!(abandoned.iter().all(|held| {
                held.0.load(Ordering::Relaxed) == 1 && Arc::strong_count(held) == 1
            }));
        }
    }
}
