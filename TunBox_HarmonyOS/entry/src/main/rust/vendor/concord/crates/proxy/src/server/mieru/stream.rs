use std::io;
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant as StdInstant};

use bytes::{Bytes, BytesMut};
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_common::{BoxRead, BoxWrite};
use rand::RngExt;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use super::auth::new_session_id;
use super::{Shared, serve_over_tcp};
use crate::mieru::cipher::Opener;
use crate::mieru::meta::{self, Kinds, Meta, NONCE_LEN, invalid};
use crate::mieru::packet::NON_HEADER;
use crate::mieru::sessions::Sessions;
use crate::mieru::stream::MieruStream;
use crate::mieru::underlay::{
    End, Event, FrameWriter, Link, Out, ReadError, Reader, Underlay, fill,
};
use crate::server::bounded;

/// `enfein/mieru/v3` `pkg/protocol/underlay_stream.go:846-870` (`drainAfterError`).
const DRAIN_TIMEOUT_MIN: Duration = Duration::from_secs(1);
const DRAIN_TIMEOUT_BASE_MAX: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT_HOST_SPAN: Duration = Duration::from_secs(50);
const DRAIN_MIN_BUF: usize = 4096;
const DRAIN_BUF_SHIFT_MOD: usize = 4;
const DRAIN_HOST_READ_SPAN: usize = 256;
const DRAIN_RAND_MARGIN: usize = 254;
const DRAIN_SINK_BUF: usize = 4096;

static DRAIN_HOST_SEED: LazyLock<u32> = LazyLock::new(|| rand::rng().random::<u32>() & 0x7fff_ffff);

/// `enfein/mieru/v3` `pkg/rng/rng.go:34-36, 44-46, 136-139`:
/// `Intn(n) = int(float64(mrand.Intn(n+1)) * sqrt(u^3))` with `u in [0.0, 1.0)`.
fn scale_down_range_with(
    min: usize,
    max: usize,
    draw_int: &mut impl FnMut(usize) -> usize,
    draw_unit: &mut impl FnMut() -> f64,
) -> usize {
    if max <= min {
        return min;
    }
    let span = max - min;
    let uniform = draw_int(span + 1);
    let u = draw_unit();
    let scaled = (u * u * u).sqrt();
    min + (uniform as f64 * scaled) as usize
}

pub(super) fn drain_params_with(
    host_seed: u32,
    draw_int: &mut impl FnMut(usize) -> usize,
    draw_unit: &mut impl FnMut() -> f64,
) -> (Duration, usize, usize) {
    let host_fixed = |n: usize| (host_seed as usize) % n;
    let min_ms = usize::try_from(DRAIN_TIMEOUT_MIN.as_millis()).unwrap_or(1_000);
    let max_ms = usize::try_from(DRAIN_TIMEOUT_BASE_MAX.as_millis()).unwrap_or(10_000);
    let host_ms = usize::try_from(DRAIN_TIMEOUT_HOST_SPAN.as_millis()).unwrap_or(50_000);
    let timeout_ms =
        scale_down_range_with(min_ms, max_ms, draw_int, draw_unit) + host_fixed(host_ms);
    let buf_size = DRAIN_MIN_BUF << host_fixed(DRAIN_BUF_SHIFT_MOD); // 4, 8, 16, 32 KiB
    let min_read = scale_down_range_with(0, buf_size - DRAIN_RAND_MARGIN, draw_int, draw_unit)
        + host_fixed(DRAIN_HOST_READ_SPAN);
    (
        Duration::from_millis(timeout_ms as u64),
        buf_size,
        min_read.min(buf_size),
    )
}

fn drain_params() -> (Duration, usize, usize) {
    let mut draw_int = |bound: usize| rand::rng().random_range(0..bound);
    let mut draw_unit = || rand::rng().random::<f64>();
    drain_params_with(*DRAIN_HOST_SEED, &mut draw_int, &mut draw_unit)
}

/// Drains a randomized amount of data with a 1–60 s deadline before closing, matching
/// mieru's `drainAfterError` (`pkg/protocol/underlay_stream.go:844-870`).
pub(super) async fn drain_after_error_with(
    io: &mut BoxRead,
    timeout: Duration,
    buf_size: usize,
    min_read: usize,
    stop: &CancellationToken,
) {
    if min_read == 0 {
        return;
    }
    let _ = tokio::select! {
        () = stop.cancelled() => Ok(()),
        res = tokio::time::timeout(timeout, async {
            let mut sink = [0u8; DRAIN_SINK_BUF];
            let mut total = 0usize;
            while total < min_read {
                let want = (buf_size.saturating_sub(total)).min(sink.len());
                if want == 0 {
                    break;
                }
                let Some(slice) = sink.get_mut(..want) else {
                    break;
                };
                match io.read(slice).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        }) => res,
    };
}

/// `buffered` bytes of what follows the failure were already read, and count as drained.
async fn drain_after_error(io: &mut BoxRead, buffered: usize, stop: &CancellationToken) {
    let (timeout, buf_size, min_read) = drain_params();
    let min_read = min_read.saturating_sub(buffered);
    drain_after_error_with(io, timeout, buf_size, min_read, stop).await;
}

pub(super) struct MieruTcp {
    shared: Arc<Shared>,
}

impl MieruTcp {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        MieruTcp { shared }
    }
}

impl StreamService for MieruTcp {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let (read, write) = stream.into_split();
            let source: BoxRead = Box::new(read);
            let sink: BoxWrite = Box::new(write);
            let stop = cx.tasks.child_token();
            match bounded(authenticate(&self.shared, source)).await {
                Some(AuthOutcome::Ok(authed)) => {
                    start_underlay(*authed, sink, self.shared.clone(), peer, cx).await;
                }
                Some(AuthOutcome::Drain(mut source, buffered)) => {
                    // Hold `sink` open while draining so dropping OwnedWriteHalf does not
                    // send an early FIN before `drain_after_error` finishes.
                    drain_after_error(&mut source, buffered, &stop).await;
                    drop(sink);
                }
                None => {}
            }
        })
    }
}

struct Authenticated {
    reader: Reader,
    user: Arc<str>,
    key: [u8; 32],
    first_id: u32,
    first_payload: Vec<u8>,
}

enum AuthOutcome {
    Ok(Box<Authenticated>),
    /// The connection and how much of it is already read past what was refused.
    Drain(BoxRead, usize),
}

async fn authenticate(shared: &Shared, mut source: BoxRead) -> Option<AuthOutcome> {
    let mut buf = BytesMut::with_capacity(8 * 1024);
    fill(&mut source, &mut buf, NON_HEADER, &|| {}).await.ok()?;
    let header = buf.split_to(NON_HEADER);
    let Some(hit) = shared
        .users
        .discover(&header, shared.user_hint_is_mandatory, meta::unix_now())
    else {
        return Some(AuthOutcome::Drain(source, buf.len()));
    };
    if shared
        .replays
        .stream
        .is_duplicate(&header, None, StdInstant::now())
    {
        return Some(AuthOutcome::Drain(source, buf.len()));
    }
    let meta = Meta::decode(&hit.meta_bytes).ok()?;
    let first_id = new_session_id(&meta)?;
    let nonce = header.get(..NONCE_LEN)?;
    let Ok(opener) = Opener::started_after_first(&hit.key, nonce) else {
        return Some(AuthOutcome::Drain(source, buf.len()));
    };
    let mut reader = Reader::resume(source, buf, opener);
    let first_payload = match reader.body(meta, &|| {}).await {
        Ok(payload) => payload,
        Err(ReadError::Crypto) => {
            return Some(AuthOutcome::Drain(reader.io, reader.buf.len()));
        }
        Err(ReadError::Io(_)) => return None,
    };
    Some(AuthOutcome::Ok(Box::new(Authenticated {
        reader,
        user: hit.user,
        key: hit.key,
        first_id,
        first_payload,
    })))
}

struct Accepted {
    born: Instant,
    last_activity_ms: AtomicU64,
    idle_timeout: Option<Duration>,
    user: Arc<str>,
    peer: Peer,
    cx: Arc<InboundCx>,
}

impl Accepted {
    fn touch(&self) {
        let elapsed = u64::try_from(self.born.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms.store(elapsed, Ordering::Relaxed);
    }
}

impl End for Accepted {
    const KINDS: &'static Kinds = &meta::SERVER;

    async fn opened(underlay: &Arc<Underlay<Self>>, id: u32, payload: Vec<u8>) -> io::Result<()> {
        if id == 0 {
            return Err(invalid("reserved session id 0"));
        }
        if !open_server_session(underlay, id, payload).await {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    async fn idle(&self, _: &Sessions) {
        let Some(limit) = self.idle_timeout else {
            return std::future::pending().await;
        };
        loop {
            let last = Duration::from_millis(self.last_activity_ms.load(Ordering::Relaxed));
            let deadline = self.born + last + limit;
            if Instant::now() >= deadline {
                return;
            }
            sleep_until(deadline).await;
        }
    }

    fn read_chunk(&self) {
        self.touch();
    }

    fn wrote(&self, _len: usize) {
        self.touch();
    }
}

async fn start_underlay(
    authed: Authenticated,
    sink: BoxWrite,
    shared: Arc<Shared>,
    peer: Peer,
    cx: Arc<InboundCx>,
) {
    let end = Accepted {
        born: Instant::now(),
        last_activity_ms: AtomicU64::new(0),
        idle_timeout: shared.tcp_idle_timeout,
        user: authed.user,
        peer,
        cx: cx.clone(),
    };
    let writer = FrameWriter::new(&authed.key, &end.user, shared.pattern.clone());
    let (underlay, queue) = Underlay::new(end, &cx.tasks);
    if !open_server_session(&underlay, authed.first_id, authed.first_payload).await {
        return;
    }
    underlay.spawn_writer(sink, queue, writer);
    let mut reader = authed.reader;
    cx.tasks.spawn(async move {
        match underlay.read(&mut reader).await {
            Ok(()) => {}
            Err(ReadError::Crypto) => {
                tracing::debug!("mieru server: tcp AEAD decryption failed; draining");
                let buffered = reader.buf.len();
                drain_after_error(&mut reader.io, buffered, underlay.die()).await;
            }
            Err(ReadError::Io(err)) => tracing::debug!(%err, "mieru server: tcp read failed"),
        }
        underlay.close();
    });
}

/// False when the underlay can no longer take sessions.
async fn open_server_session(
    underlay: &Arc<Underlay<Accepted>>,
    id: u32,
    initial_payload: Vec<u8>,
) -> bool {
    let (events, events_rx) = match underlay.register(id, false) {
        Ok(channel) => channel,
        Err(err) => return err.kind() == io::ErrorKind::AlreadyExists,
    };
    if !initial_payload.is_empty() {
        let _ = events.try_send(Event::Data(Bytes::from(initial_payload)));
    }
    // Waiting for a place in the writer's queue is what stops a peer that does not read
    // from opening more sessions.
    if underlay.sender().send(Out::OpenResp { id }).await.is_err() {
        underlay.release(id, false);
        return false;
    }
    let stream = MieruStream::accepted(id, underlay.clone(), (underlay.sender(), events_rx));
    let end = underlay.end();
    end.cx.tasks.spawn(serve_over_tcp(
        stream,
        end.user.clone(),
        end.peer,
        end.cx.clone(),
    ));
    true
}

#[cfg(test)]
mod tests {
    use concord_common::{BoxStream, FlowHandler, FlowMeta, Tasks, UdpFlow, UdpPayload, UdpReply};

    use super::*;
    use crate::mieru::pattern::Pattern;

    struct NoFlows;

    impl FlowHandler for NoFlows {
        fn handle_tcp(&self, _: FlowMeta, _: BoxStream) {}

        fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}
    }

    fn accepted(idle_timeout: Option<Duration>) -> (Accepted, Tasks) {
        let peer = Peer {
            src: "127.0.0.1:1".parse().unwrap(),
            local: "127.0.0.1:2".parse().unwrap(),
        };
        let cx = Arc::new(InboundCx {
            name: "mieru".into(),
            special: None,
            handler: Arc::new(NoFlows),
            tasks: crate::testing::test_tasks(),
        });
        let tasks = cx.tasks.clone();
        let end = Accepted {
            born: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            idle_timeout,
            user: "alice".into(),
            peer,
            cx,
        };
        (end, tasks)
    }

    #[tokio::test]
    async fn the_idle_timeout_ends_an_underlay_whose_write_is_stuck() {
        let (end, tasks) = accepted(Some(Duration::from_millis(50)));
        let (underlay, queue) = Underlay::new(end, &tasks);
        let (conn, _unread) = tokio::io::duplex(1);
        let pattern = Arc::new(Pattern::parse("").unwrap());
        let writer = FrameWriter::new(&[7; 32], "alice", pattern);
        underlay.spawn_writer(Box::new(conn), queue, writer);
        Accepted::opened(&underlay, 1, Vec::new()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), underlay.die().cancelled())
            .await
            .expect("the stuck underlay is closed as idle");
    }

    #[tokio::test(start_paused = true)]
    async fn the_idle_timeout_counts_each_write_that_takes_bytes() {
        let (end, tasks) = accepted(Some(Duration::from_millis(200)));
        let (underlay, queue) = Underlay::new(end, &tasks);
        let (conn, mut peer) = tokio::io::duplex(64);
        let pattern = Arc::new(Pattern::parse("").unwrap());
        let writer = FrameWriter::new(&[7; 32], "alice", pattern);
        underlay.spawn_writer(Box::new(conn), queue, writer);
        let data = vec![0; 2048];
        let sender = underlay.sender();
        sender.send(Out::Data { id: 1, data }).await.ok().unwrap();
        let mut taken = 0;
        while taken < 2048 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let len = peer.read(&mut [0; 64]).await.unwrap();
            assert!(len > 0, "closed as idle after {taken} bytes");
            taken += len;
        }
        assert!(!underlay.die().is_cancelled());
    }

    #[tokio::test]
    async fn bytes_already_read_count_toward_the_drain() {
        let (conn, _silent) = tokio::io::duplex(64);
        let mut io: BoxRead = Box::new(conn);
        let stop = CancellationToken::new();
        let drain = drain_after_error(&mut io, usize::MAX, &stop);
        tokio::time::timeout(Duration::from_millis(500), drain)
            .await
            .expect("nothing is left to drain");
    }

    /// With nobody taking the writer's queue, as with a peer that stops reading, opening
    /// stops once the queue is full, and so the underlay stops reading.
    #[tokio::test]
    async fn opening_sessions_waits_for_a_place_in_the_writer_queue() {
        let (end, tasks) = accepted(None);
        let (underlay, _queue) = Underlay::new(end, &tasks);
        let places = underlay.sender().max_capacity();
        let mut opened = 0;
        for id in 1..=2 * places as u32 {
            let open = Accepted::opened(&underlay, id, Vec::new());
            match tokio::time::timeout(Duration::from_millis(100), open).await {
                Ok(done) => done.unwrap(),
                Err(_) => break,
            }
            opened += 1;
        }
        assert_eq!(opened, places);
    }
}
