use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use concord_common::{BoxRead, BoxStream, BoxWrite, Tasks};
use rand::RngExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_util::sync::{CancellationToken, PollSender};

use super::cipher::{Opener, Sealer};
use super::frame::{self, DataFrame};
use super::meta::{self, Kinds, META_LEN, Meta, NONCE_LEN, TAG_LEN, invalid};
use super::padding;
use super::pattern::{LowEntropy, Pattern};
use super::sessions::{CloseFrame, Sessions};
use crate::util::lock;

const OUT_QUEUE: usize = 32;
const EVENT_QUEUE: usize = 256;
const BATCH: usize = 16;
const STREAM_OVERHEAD: usize = META_LEN + TAG_LEN * 2;
const WINDOW: u16 = 4096;
const TICK: Duration = Duration::from_secs(5);
const IDLE_BASE: Duration = Duration::from_secs(120);

/// What a session's stream asks of whatever carries it, at either end.
pub(crate) trait Link: Send + Sync {
    /// Queues `frame` in the place reserved in `sink`, refusing a session that takes no
    /// more writes.
    fn submit(&self, _id: u32, sink: &mut PollSender<Out>, frame: Option<Out>) -> io::Result<()> {
        frame.map_or(Ok(()), |frame| sink.send_item(frame).map_err(broken))
    }

    /// Ends what the stream sends; false when the session was lost. A packet session's stream
    /// holds the only sender of its queue, so letting go of it is the whole close.
    fn poll_close(
        &self,
        _id: u32,
        sink: &mut PollSender<Out>,
        _cx: &mut Context<'_>,
    ) -> Poll<bool> {
        let kept = sink.get_ref().is_some_and(|queue| !queue.is_closed());
        sink.abort_send();
        sink.close();
        Poll::Ready(kept)
    }

    /// The stream is gone; `close` says the peer is still to be told, which a packet session's
    /// queue has done by closing.
    fn release(&self, _id: u32, _close: bool) {}

    fn close(&self) {}
}

/// Queues a close without waiting, which neither a `Drop` nor a reader may.
fn queue_detached(out: &mpsc::Sender<Out>, tasks: &Tasks, close: Out) {
    if let Err(TrySendError::Full(close)) = out.try_send(close) {
        let out = out.clone();
        tasks.spawn_detached(async move {
            let _ = out.send(close).await;
        });
    }
}

/// What a new session's stream holds: the queue it writes to, and what it reads.
pub(crate) type Queues = (mpsc::Sender<Out>, mpsc::Receiver<Event>);

pub(super) trait Wire: Link {
    fn open_session(&self, id: u32) -> io::Result<Queues>;
    fn is_closed(&self) -> bool;
    fn usable(&self) -> bool;
}

pub(crate) enum Out {
    First {
        id: u32,
        data: Vec<u8>,
    },
    #[cfg_attr(
        not(feature = "server"),
        expect(dead_code, reason = "only the accepting end sends it")
    )]
    OpenResp {
        id: u32,
    },
    Data {
        id: u32,
        data: Vec<u8>,
    },
    Close {
        id: u32,
    },
    CloseAck {
        id: u32,
    },
}

pub(crate) enum Event {
    Data(Bytes),
    Closed,
}

/// What the two ends of a TCP underlay do differently.
pub(crate) trait End: Send + Sync + Sized + 'static {
    const KINDS: &'static Kinds;

    /// Takes the peer's segment of the opening kind.
    fn opened(
        underlay: &Arc<Underlay<Self>>,
        id: u32,
        payload: Vec<u8>,
    ) -> impl Future<Output = io::Result<()>> + Send;

    /// Resolves once the underlay has been idle too long.
    fn idle(&self, sessions: &Sessions) -> impl Future<Output = ()> + Send;

    fn read_chunk(&self) {}
    fn read_segment(&self, _len: usize) {}
    fn wrote(&self, _len: usize) {}
    fn released(&self) {}
}

pub(crate) struct Underlay<E> {
    out: mpsc::Sender<Out>,
    pub(super) sessions: Arc<Sessions>,
    die: CancellationToken,
    tasks: Tasks,
    end: E,
}

/// What the writer takes. Dropping it ends the sessions, also when the writer is cancelled
/// before its first poll.
pub(crate) struct Outbox {
    frames: mpsc::Receiver<Out>,
    sessions: Arc<Sessions>,
}

impl Drop for Outbox {
    fn drop(&mut self) {
        self.sessions.end();
    }
}

impl<E: End> Underlay<E> {
    pub(crate) fn new(end: E, tasks: &Tasks) -> (Arc<Self>, Outbox) {
        let (out, frames) = mpsc::channel(OUT_QUEUE);
        let sessions = Sessions::new();
        let queue = Outbox {
            frames,
            sessions: Arc::clone(&sessions),
        };
        let underlay = Arc::new(Underlay {
            out,
            sessions,
            die: tasks.child_token(),
            tasks: tasks.clone(),
            end,
        });
        (underlay, queue)
    }

    #[cfg(feature = "server")]
    pub(crate) fn end(&self) -> &E {
        &self.end
    }

    #[cfg(feature = "server")]
    pub(crate) fn die(&self) -> &CancellationToken {
        &self.die
    }

    pub(crate) fn sender(&self) -> mpsc::Sender<Out> {
        self.out.clone()
    }

    pub(crate) fn close(&self) {
        self.die.cancel();
        self.sessions.end();
    }

    pub(crate) fn register(
        &self,
        id: u32,
        low: bool,
    ) -> io::Result<(mpsc::Sender<Event>, mpsc::Receiver<Event>)> {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        self.sessions.insert(id, tx.clone(), low)?;
        Ok((tx, rx))
    }

    pub(crate) fn spawn_writer(
        self: &Arc<Self>,
        sink: BoxWrite,
        queue: Outbox,
        writer: FrameWriter,
    ) {
        self.tasks
            .spawn(Arc::clone(self).write_loop(sink, queue, writer));
    }

    async fn write_loop(
        self: Arc<Self>,
        mut sink: BoxWrite,
        mut queue: Outbox,
        mut writer: FrameWriter,
    ) {
        let result = tokio::select! {
            () = self.die.cancelled() => Ok(()),
            () = self.end.idle(&self.sessions) => Ok(()),
            result = self.write(&mut sink, &mut queue.frames, &mut writer) => result,
        };
        if let Err(err) = result {
            tracing::debug!(%err, "mieru: write failed");
        }
        self.close();
    }

    async fn write(
        &self,
        sink: &mut BoxWrite,
        queue: &mut mpsc::Receiver<Out>,
        writer: &mut FrameWriter,
    ) -> io::Result<()> {
        while let Some(first) = queue.recv().await {
            let mut closes = Vec::new();
            let encode = |writer: &mut FrameWriter, frame| {
                if let Out::Close { id } | Out::CloseAck { id } = &frame {
                    closes.push(*id);
                }
                encode_out(writer, E::KINDS, &self.sessions, frame)
            };
            writer
                .write_batch(sink, queue, first, encode, |len| self.end.wrote(len))
                .await?;
            for id in closes {
                self.sessions.written(id);
            }
        }
        Ok(())
    }

    pub(crate) async fn read(self: &Arc<Self>, reader: &mut Reader) -> Result<(), ReadError> {
        let on_read = || self.end.read_chunk();
        loop {
            let segment = tokio::select! {
                () = self.die.cancelled() => return Ok(()),
                segment = reader.segment(&on_read) => segment?,
            };
            self.end.read_segment(segment.payload.len() + META_LEN);
            tokio::select! {
                () = self.die.cancelled() => return Ok(()),
                done = self.dispatch(segment) => done?,
            }
        }
    }

    async fn dispatch(self: &Arc<Self>, segment: Segment) -> io::Result<()> {
        let kinds = E::KINDS;
        match segment.meta {
            Meta::Session { kind, id, .. } => match CloseFrame::decode(kind) {
                Some(frame) => {
                    if let Some((events, answer)) = self.sessions.peer_close(id, frame) {
                        if answer {
                            queue_detached(&self.out, &self.tasks, Out::CloseAck { id });
                        }
                        let _ = events.send(Event::Closed).await;
                    }
                }
                None if kind == kinds.open_in => E::opened(self, id, segment.payload).await?,
                None => return Err(invalid("unexpected session segment")),
            },
            Meta::Data { kind, id, .. } if kind == kinds.data_in || kind == kinds.data_in_low => {
                if kind == kinds.data_in_low {
                    self.sessions.set_low(id);
                }
                if segment.payload.is_empty() {
                    return Ok(());
                }
                if let Some(events) = self.sessions.target_or_owe(id) {
                    let _ = events.send(Event::Data(Bytes::from(segment.payload))).await;
                } else {
                    self.out.send(Out::Close { id }).await.map_err(broken)?;
                }
            }
            Meta::Data { kind, .. } if kind == kinds.ack_in => {}
            Meta::Data { .. } => return Err(invalid("unexpected data segment")),
        }
        Ok(())
    }
}

impl<E: End> Link for Underlay<E> {
    fn submit(&self, id: u32, sink: &mut PollSender<Out>, frame: Option<Out>) -> io::Result<()> {
        self.sessions.submit(id, sink, frame)
    }

    /// The queue is every session's, so the close takes a place in it like any frame.
    fn poll_close(&self, id: u32, sink: &mut PollSender<Out>, cx: &mut Context<'_>) -> Poll<bool> {
        let queued = ready!(sink.poll_reserve(cx)).is_ok() && self.sessions.submit_close(id, sink);
        sink.abort_send();
        Poll::Ready(queued && !sink.is_closed())
    }

    fn release(&self, id: u32, close: bool) {
        if self.sessions.release(id, close) {
            queue_detached(&self.out, &self.tasks, Out::Close { id });
        }
        self.end.released();
    }

    fn close(&self) {
        Underlay::close(self);
    }
}

pub(super) struct Dialed {
    last_used: Mutex<Instant>,
    idle_limit: Duration,
    volume_limit: u64,
    bytes: AtomicU64,
}

impl End for Dialed {
    const KINDS: &'static Kinds = &meta::CLIENT;

    async fn opened(underlay: &Arc<Underlay<Self>>, id: u32, payload: Vec<u8>) -> io::Result<()> {
        if !payload.is_empty()
            && let Some(events) = underlay.sessions.get(id)
        {
            let _ = events.send(Event::Data(Bytes::from(payload))).await;
        }
        Ok(())
    }

    async fn idle(&self, sessions: &Sessions) {
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            if lock(&self.last_used).elapsed() > self.idle_limit * 2 && sessions.none_live() {
                return;
            }
        }
    }

    fn read_segment(&self, len: usize) {
        self.bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    fn wrote(&self, len: usize) {
        self.bytes.fetch_add(len as u64, Ordering::Relaxed);
    }

    fn released(&self) {
        *lock(&self.last_used) = Instant::now();
    }
}

impl Underlay<Dialed> {
    pub(super) fn start(
        conn: BoxStream,
        key: &[u8; 32],
        user: &str,
        pattern: Arc<Pattern>,
        factor: usize,
        tasks: &Tasks,
    ) -> Arc<Self> {
        let end = Dialed {
            last_used: Mutex::new(Instant::now()),
            idle_limit: IDLE_BASE + Duration::from_secs(rand::rng().random_range(0..61)),
            volume_limit: (512u64 << 20) << factor.min(8),
            bytes: AtomicU64::new(0),
        };
        let (underlay, queue) = Underlay::new(end, tasks);
        let (source, sink) = conn.into_split();
        underlay.spawn_writer(sink, queue, FrameWriter::new(key, user, pattern));
        let mut reader = Reader::new(source, key);
        let reading = Arc::clone(&underlay);
        tasks.spawn(async move {
            if let Err(err) = reading.read(&mut reader).await {
                tracing::debug!(%err, "mieru: read failed");
            }
            reading.close();
        });
        underlay
    }
}

impl Wire for Underlay<Dialed> {
    fn open_session(&self, id: u32) -> io::Result<Queues> {
        let (_, events) = self.register(id, true)?;
        *lock(&self.end.last_used) = Instant::now();
        Ok((self.sender(), events))
    }

    fn is_closed(&self) -> bool {
        self.die.is_cancelled()
    }

    fn usable(&self) -> bool {
        let end = &self.end;
        if self.is_closed() || end.bytes.load(Ordering::Relaxed) > end.volume_limit {
            return false;
        }
        lock(&end.last_used).elapsed() <= end.idle_limit || !self.sessions.none_live()
    }
}

/// The sending half of a TCP underlay, which both ends batch and fragment alike.
pub(crate) struct FrameWriter {
    sealer: Sealer,
    user: String,
    pattern: Arc<Pattern>,
    seqs: HashMap<u32, u32>,
    batch: Vec<u8>,
}

impl FrameWriter {
    pub(crate) fn new(key: &[u8; 32], user: &str, pattern: Arc<Pattern>) -> Self {
        FrameWriter {
            sealer: Sealer::new(key, user, pattern.nonce.clone()),
            user: user.to_string(),
            pattern,
            seqs: HashMap::new(),
            batch: Vec::new(),
        }
    }

    fn low_entropy(&self) -> Option<LowEntropy> {
        self.pattern.low_entropy
    }

    fn seq(&mut self, id: u32) -> u32 {
        let slot = self.seqs.entry(id).or_insert(0);
        let seq = *slot;
        *slot = slot.wrapping_add(1);
        seq
    }

    /// Returns where the segment starts in the batch when the pattern splits it.
    fn session(&mut self, kind: u8, id: u32, payload: &[u8]) -> io::Result<Option<usize>> {
        let seq = self.seq(id);
        let padding = padding::session_padding(
            self.pattern.max_end.min(255),
            STREAM_OVERHEAD + payload.len(),
            &self.user,
        );
        let start = self.batch.len();
        frame::write_session(
            &mut self.sealer,
            kind,
            id,
            seq,
            payload,
            &padding,
            &mut self.batch,
        )?;
        Ok(self.pattern.fragment.enable.then_some(start))
    }

    /// The session's closing frame, after which its sequence numbers are forgotten.
    fn close(&mut self, kind: u8, id: u32) -> io::Result<Option<usize>> {
        let alone = self.session(kind, id, &[])?;
        self.seqs.remove(&id);
        Ok(alone)
    }

    fn send_data(
        &mut self,
        kind: u8,
        id: u32,
        data: &[u8],
        low: Option<LowEntropy>,
    ) -> io::Result<()> {
        let size = padding::fragment_size(low);
        for part in data.chunks(size.max(1)) {
            let seq = self.seq(id);
            let prefix = padding::middle_padding(self.pattern.max_middle.min(255));
            let suffix = padding::middle_padding(self.pattern.max_end.min(255));
            let frame = DataFrame {
                kind,
                id,
                seq,
                unack: 0,
                window: WINDOW,
                fragment: 0,
                prefix: &prefix,
                suffix: &suffix,
                payload: part,
                low,
            };
            frame::write_data(&mut self.sealer, &frame, &mut self.batch)?;
        }
        Ok(())
    }

    /// The data the opening segment does not carry follows it.
    fn open(&mut self, id: u32, data: Vec<u8>) -> io::Result<Encoded> {
        if !meta::separate_open(self.pattern.low_entropy.is_some(), data.len()) {
            let alone = self.session(meta::OPEN_REQUEST, id, &data)?;
            return Ok(Encoded { alone, then: None });
        }
        Ok(Encoded {
            alone: self.session(meta::OPEN_REQUEST, id, &[])?,
            then: (!data.is_empty()).then_some(Out::Data { id, data }),
        })
    }

    /// Writes `first` and what else is queued, up to [`BATCH`] frames, then flushes. Under a
    /// fragmenting pattern each session segment goes out on its own, split, before the next
    /// frame is stamped and sealed (`pkg/protocol/underlay_stream.go` `writeOneSegment`).
    /// `wrote` hears of every write that takes bytes.
    async fn write_batch(
        &mut self,
        sink: &mut BoxWrite,
        queue: &mut mpsc::Receiver<Out>,
        first: Out,
        mut encode: impl FnMut(&mut Self, Out) -> io::Result<Encoded>,
        wrote: impl Fn(usize) + Send + Sync,
    ) -> io::Result<()> {
        self.batch.clear();
        let mut next = Some(first);
        let mut taken = 1;
        while let Some(frame) = next {
            let Encoded { alone, then } = encode(self, frame)?;
            if let Some(start) = alone {
                let (before, alone) = self.batch.split_at(start);
                write_noting(sink, before, &wrote).await?;
                write_fragmented(sink, alone, self.pattern.fragment.max_sleep_ms, &wrote).await?;
                self.batch.clear();
            }
            next = then.or_else(|| {
                let queued = (taken < BATCH).then(|| queue.try_recv().ok()).flatten();
                taken += 1;
                queued
            });
        }
        write_noting(sink, &self.batch, &wrote).await?;
        sink.flush().await
    }
}

/// What encoding one frame leaves for the writer.
struct Encoded {
    /// Where the batch's last segment starts, when it is to be written on its own, split.
    alone: Option<usize>,
    /// A frame that must follow this one.
    then: Option<Out>,
}

impl Encoded {
    fn alone(alone: Option<usize>) -> Self {
        Encoded { alone, then: None }
    }
}

pub(crate) fn broken<T>(_: T) -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

async fn write_noting(
    sink: &mut BoxWrite,
    mut data: &[u8],
    wrote: &(dyn Fn(usize) + Send + Sync),
) -> io::Result<()> {
    while !data.is_empty() {
        let len = sink.write(data).await?;
        if len == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        wrote(len);
        data = data.get(len..).unwrap_or_default();
    }
    Ok(())
}

async fn write_fragmented(
    sink: &mut BoxWrite,
    data: &[u8],
    max_sleep_ms: u32,
    wrote: &(dyn Fn(usize) + Send + Sync),
) -> io::Result<()> {
    let total = data.len();
    let min = total.isqrt() + 1;
    let max = min.max(total / 2);
    let mut rest = data;
    while !rest.is_empty() {
        let size = rand::rng().random_range(min..=max).min(rest.len());
        let (head, tail) = rest.split_at(size);
        write_noting(sink, head, wrote).await?;
        if max_sleep_ms > 0 {
            let pause = rand::rng().random_range(0..=max_sleep_ms);
            tokio::time::sleep(Duration::from_millis(u64::from(pause))).await;
        }
        rest = tail;
    }
    Ok(())
}

fn encode_out(
    writer: &mut FrameWriter,
    kinds: &Kinds,
    sessions: &Sessions,
    frame: Out,
) -> io::Result<Encoded> {
    let alone = match frame {
        Out::First { id, data } => return writer.open(id, data),
        Out::OpenResp { id } => writer.session(meta::OPEN_RESPONSE, id, &[])?,
        Out::Data { id, data } => {
            let low = writer.low_entropy().filter(|_| sessions.takes_low(id));
            writer.send_data(kinds.data_out, id, &data, low)?;
            None
        }
        Out::Close { id } => writer.close(meta::CLOSE_REQUEST, id)?,
        Out::CloseAck { id } => writer.close(meta::CLOSE_RESPONSE, id)?,
    };
    Ok(Encoded::alone(alone))
}

#[derive(Debug)]
pub(crate) enum ReadError {
    /// The peer's bytes do not open under the session key.
    Crypto,
    Io(io::Error),
}

impl From<io::Error> for ReadError {
    fn from(err: io::Error) -> Self {
        ReadError::Io(err)
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Crypto => f.write_str("decryption failed"),
            ReadError::Io(err) => err.fmt(f),
        }
    }
}

pub(crate) async fn fill(
    io: &mut BoxRead,
    buf: &mut BytesMut,
    len: usize,
    on_read: &(dyn Fn() + Sync),
) -> io::Result<()> {
    while buf.len() < len {
        buf.reserve(len - buf.len());
        if io.read_buf(buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        on_read();
    }
    Ok(())
}

pub(crate) struct Reader {
    pub(crate) io: BoxRead,
    /// Read from `io` and not yet parsed.
    pub(crate) buf: BytesMut,
    opener: Opener,
}

pub(crate) struct Segment {
    pub(crate) meta: Meta,
    pub(crate) payload: Vec<u8>,
}

impl Reader {
    pub(super) fn new(io: BoxRead, key: &[u8; 32]) -> Reader {
        Self::resume(io, BytesMut::with_capacity(8 * 1024), Opener::new(key))
    }

    pub(crate) fn resume(io: BoxRead, buf: BytesMut, opener: Opener) -> Reader {
        Reader { io, buf, opener }
    }

    async fn take(&mut self, len: usize, on_read: &(dyn Fn() + Sync)) -> io::Result<BytesMut> {
        fill(&mut self.io, &mut self.buf, len, on_read).await?;
        Ok(self.buf.split_to(len))
    }

    pub(super) async fn segment(
        &mut self,
        on_read: &(dyn Fn() + Sync),
    ) -> Result<Segment, ReadError> {
        if !self.opener.started() {
            fill(
                &mut self.io,
                &mut self.buf,
                NONCE_LEN + META_LEN + TAG_LEN,
                on_read,
            )
            .await?;
            let nonce = self.buf.split_to(NONCE_LEN);
            self.opener.start(&nonce)?;
        }
        let sealed = self.take(META_LEN + TAG_LEN, on_read).await?;
        let plain = self.opener.open(&sealed).map_err(|_| ReadError::Crypto)?;
        let meta = Meta::decode(&plain)?;
        let payload = self.body(meta, on_read).await?;
        Ok(Segment { meta, payload })
    }

    pub(crate) async fn body(
        &mut self,
        meta: Meta,
        on_read: &(dyn Fn() + Sync),
    ) -> Result<Vec<u8>, ReadError> {
        let (prefix, len, suffix, low) = match meta {
            Meta::Session {
                payload_len,
                suffix_len,
                ..
            } => (0, payload_len, suffix_len, None),
            Meta::Data {
                kind,
                prefix_len,
                payload_len,
                suffix_len,
                low,
                ..
            } => (
                prefix_len,
                payload_len,
                suffix_len,
                meta::is_low_entropy(kind).then_some(low),
            ),
        };
        self.take(usize::from(prefix), on_read).await?;
        let payload = self.payload(usize::from(len), low, on_read).await?;
        self.take(usize::from(suffix), on_read).await?;
        Ok(payload)
    }

    async fn payload(
        &mut self,
        len: usize,
        low: Option<meta::LowEntropyMeta>,
        on_read: &(dyn Fn() + Sync),
    ) -> Result<Vec<u8>, ReadError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let wire = self.take(len + TAG_LEN, on_read).await?;
        let opened = match low {
            Some(low) => self.opener.open(&padding::restore_sealed(&wire, low)?),
            None => self.opener.open(&wire),
        };
        opened.map_err(|_| ReadError::Crypto)
    }
}

#[cfg(test)]
mod writer_tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

    use std::sync::atomic::AtomicUsize;

    use tokio_util::task::TaskTracker;

    use super::*;

    /// One entry per write, and `None` where a frame was encoded.
    type Log = Arc<Mutex<Vec<Option<Vec<u8>>>>>;

    struct Writes(Log);

    impl AsyncWrite for Writes {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).push(Some(data.to_vec()));
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn written(pattern: Pattern, frames: Vec<Out>) -> Vec<Option<Vec<u8>>> {
        let mut writer = FrameWriter::new(&[7; 32], "alice", Arc::new(pattern));
        let log = Log::default();
        let mut sink: BoxWrite = Box::new(Writes(log.clone()));
        let (tx, mut queue) = mpsc::channel(8);
        let mut frames = frames.into_iter();
        let first = frames.next().unwrap();
        for frame in frames {
            tx.try_send(frame).ok().unwrap();
        }
        let sessions = Sessions::new();
        // Registered as a client session, whose data takes the pattern's low entropy.
        sessions.insert(1, mpsc::channel(1).0, true).unwrap();
        let encode = |writer: &mut FrameWriter, frame| {
            lock(&log).push(None);
            encode_out(writer, &meta::CLIENT, &sessions, frame)
        };
        writer
            .write_batch(&mut sink, &mut queue, first, encode, |_| {})
            .await
            .unwrap();
        std::mem::take(&mut *lock(&log))
    }

    /// Hands a reader one byte at a time, so what it has taken is what it has parsed.
    struct ByteByByte(std::io::Cursor<Vec<u8>>, Arc<AtomicUsize>);

    impl AsyncRead for ByteByByte {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let at = self.0.position() as usize;
            if let Some(byte) = self.0.get_ref().get(at).copied() {
                buf.put_slice(&[byte]);
                self.0.set_position(at as u64 + 1);
                self.1.fetch_add(1, Ordering::Relaxed);
            }
            Poll::Ready(Ok(()))
        }
    }

    /// The segments a peer reads from `bytes`, each with where it ends.
    async fn segments(bytes: Vec<u8>) -> Vec<(u8, Vec<u8>, usize)> {
        let total = bytes.len();
        let taken = Arc::new(AtomicUsize::new(0));
        let source = ByteByByte(std::io::Cursor::new(bytes), taken.clone());
        let mut reader = Reader::new(Box::new(source), &[7; 32]);
        let mut read = Vec::new();
        while let Ok(segment) = reader.segment(&|| {}).await {
            let (Meta::Session { kind, .. } | Meta::Data { kind, .. }) = segment.meta;
            read.push((kind, segment.payload, taken.load(Ordering::Relaxed)));
        }
        assert_eq!(
            read.last().map(|(.., end)| *end),
            Some(total),
            "a segment was cut short"
        );
        read
    }

    fn pattern(fragment: bool, low_entropy: bool) -> Pattern {
        let mut pattern = Pattern::parse("").unwrap();
        pattern.fragment.enable = fragment;
        pattern.fragment.max_sleep_ms = 0;
        pattern.low_entropy = low_entropy.then_some(LowEntropy {
            mode: 1,
            rotation: 0,
        });
        pattern
    }

    #[tokio::test]
    async fn a_first_writes_open_segment_alone_is_fragmented() {
        let large = 4 * meta::MAX_OPEN_PAYLOAD;
        let cases = [
            (false, 5, None),
            (false, large, Some(meta::DATA_C2S)),
            (true, 5, Some(meta::DATA_C2S_LOW)),
        ];
        for fragment in [false, true] {
            for (low_entropy, len, follows) in cases {
                let data = vec![1; len];
                let first = Out::First {
                    id: 1,
                    data: data.clone(),
                };
                let log = written(pattern(fragment, low_entropy), vec![first]).await;
                let writes: Vec<Vec<u8>> = log.into_iter().flatten().collect();
                let all = segments(writes.concat()).await;
                let case = format!("fragment {fragment}, low entropy {low_entropy}, {len} bytes");
                let got: Vec<_> = all.iter().map(|(kind, part, _)| (*kind, part)).collect();
                let Some(follows) = follows else {
                    assert_eq!(got, [(meta::OPEN_REQUEST, &data)], "{case}");
                    assert_eq!(writes.len() > 1, fragment, "{case}");
                    continue;
                };
                assert_eq!(
                    got,
                    [(meta::OPEN_REQUEST, &Vec::new()), (follows, &data)],
                    "{case}"
                );
                if !fragment {
                    assert_eq!(writes.len(), 1, "{case}");
                    continue;
                }
                let (_, split) = writes.split_last().unwrap();
                assert!(split.len() > 1, "{case}");
                assert_eq!(split.concat().len(), all[0].2, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn a_split_segment_is_written_before_the_next_frame_is_encoded() {
        let frames = vec![Out::Close { id: 1 }, Out::Close { id: 2 }];
        let log = written(pattern(true, false), frames).await;
        let second = log.iter().rposition(Option::is_none).unwrap();
        assert!(
            second > 1 && log[1..second].iter().all(Option::is_some),
            "{second}"
        );
        assert!(log.len() > second + 1);
    }

    /// What an underlay wrote, behind a flush that completes once for each time it is let
    /// through.
    #[derive(Default)]
    struct Held {
        wire: Vec<u8>,
        passes: usize,
        flush: Option<std::task::Waker>,
    }

    struct HeldFlush(Arc<Mutex<Held>>);

    impl AsyncRead for HeldFlush {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for HeldFlush {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).wire.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut held = lock(&self.0);
            if held.passes > 0 {
                held.passes -= 1;
                return Poll::Ready(Ok(()));
            }
            held.flush = Some(cx.waker().clone());
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl concord_common::Stream for HeldFlush {}

    async fn close_on_wire(held: &Mutex<Held>) -> bool {
        let wire = lock(held).wire.clone();
        let mut peer = Reader::new(Box::new(std::io::Cursor::new(wire)), &[7; 32]);
        while let Ok(segment) = peer.segment(&|| {}).await {
            if matches!(segment.meta, Meta::Session { kind, .. } if kind == meta::CLOSE_REQUEST) {
                return true;
            }
        }
        false
    }

    async fn flushing(held: &Mutex<Held>) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while lock(held).flush.is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the writer is flushing");
    }

    fn pass_flush(held: &Mutex<Held>) {
        let flush = {
            let mut held = lock(held);
            held.passes += 1;
            held.flush.take()
        };
        flush.expect("the writer is flushing").wake();
    }

    #[tokio::test]
    async fn an_id_stays_taken_until_its_close_is_written() {
        for (shutdown, full) in [(true, false), (false, false), (false, true)] {
            let tasks = crate::testing::test_tasks();
            let held = Arc::new(Mutex::new(Held::default()));
            let conn = Box::new(HeldFlush(held.clone()));
            let pattern = Arc::new(pattern(false, false));
            let underlay = Underlay::start(conn, &[7; 32], "alice", pattern, 1, &tasks);
            let events = underlay.open_session(1).unwrap();
            let wire: Arc<dyn Wire> = underlay.clone();
            let mut stream =
                crate::mieru::stream::MieruStream::new(1, wire, false, events, 1024, vec![0; 8]);
            stream.write_all(&[0; 64]).await.unwrap();
            // The writer stops in the flush of what came before the close.
            flushing(&held).await;
            if shutdown {
                stream.shutdown().await.unwrap();
            }
            while full && underlay.sender().capacity() > 0 {
                stream.write_all(&[0]).await.unwrap();
            }
            drop(stream);
            let taken = underlay.open_session(1).unwrap_err();
            assert_eq!(
                taken.kind(),
                io::ErrorKind::AlreadyExists,
                "{shutdown} {full}"
            );
            underlay.open_session(2).unwrap();

            while !close_on_wire(&held).await {
                pass_flush(&held);
                flushing(&held).await;
            }
            // The close is encoded and handed over, but its write has not completed.
            let taken = underlay.open_session(1).unwrap_err();
            assert_eq!(
                taken.kind(),
                io::ErrorKind::AlreadyExists,
                "{shutdown} {full}"
            );
            pass_flush(&held);
            tokio::task::yield_now().await;
            underlay.open_session(1).unwrap();
        }
    }

    #[test]
    fn a_close_for_no_session_holds_the_id_until_it_is_written() {
        let sessions = Sessions::new();
        let events = mpsc::channel(1).0;
        let insert = || sessions.insert(1, events.clone(), true);
        assert!(sessions.target_or_owe(1).is_none());
        assert!(sessions.target_or_owe(1).is_none());
        assert_eq!(insert().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert!(sessions.get(1).is_none() && sessions.none_live());
        sessions.written(1);
        assert_eq!(insert().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        sessions.written(1);
        insert().unwrap();
        // A live session takes the data and owes nothing.
        assert!(sessions.target_or_owe(1).is_some());
        assert!(!sessions.release(1, false));
        insert().unwrap();
    }

    #[tokio::test]
    async fn a_session_that_sent_nothing_frees_its_id_at_once() {
        let tasks = crate::testing::test_tasks();
        let (conn, _peer) = tokio::io::duplex(64);
        let pattern = Arc::new(pattern(false, false));
        let underlay = Underlay::start(Box::new(conn), &[7; 32], "alice", pattern, 1, &tasks);
        let events = underlay.open_session(1).unwrap();
        let wire: Arc<dyn Wire> = underlay.clone();
        drop(crate::mieru::stream::MieruStream::new(
            1,
            wire,
            false,
            events,
            1024,
            Vec::new(),
        ));
        underlay.open_session(1).unwrap();
    }

    #[tokio::test]
    async fn a_writer_cancelled_before_its_first_poll_ends_the_sessions() {
        let stop = CancellationToken::new();
        let tasks = Tasks::current(TaskTracker::new(), stop.clone());
        let (conn, _peer) = tokio::io::duplex(64);
        let pattern = Arc::new(pattern(false, false));
        let underlay = Underlay::start(Box::new(conn), &[7; 32], "alice", pattern, 1, &tasks);
        let _events = underlay.open_session(1).unwrap();
        stop.cancel();
        underlay.sender().closed().await;
        assert_eq!(
            underlay.open_session(2).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn a_shutdown_on_an_ended_underlay_leaves_the_read_to_report_the_loss() {
        let tasks = crate::testing::test_tasks();
        let (conn, _peer) = tokio::io::duplex(1024);
        let pattern = Arc::new(pattern(false, false));
        let underlay = Underlay::start(Box::new(conn), &[7; 32], "alice", pattern, 1, &tasks);
        let events = underlay.open_session(1).unwrap();
        let wire: Arc<dyn Wire> = underlay.clone();
        let mut stream =
            crate::mieru::stream::MieruStream::new(1, wire, false, events, 1024, vec![0; 8]);
        stream.write_all(b"x").await.unwrap();
        underlay.close();
        // On this one-thread runtime the writer has not run yet, so its queue is still open.
        assert!(!underlay.sender().is_closed());
        stream.shutdown().await.unwrap();
        let lost = stream.read(&mut [0; 8]).await.unwrap_err();
        assert_eq!(lost.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn dropping_the_read_half_does_not_seal_writes() {
        let tasks = crate::testing::test_tasks();
        let (conn, _peer) = tokio::io::duplex(64);
        let pattern = Arc::new(pattern(false, false));
        let underlay = Underlay::start(Box::new(conn), &[7; 32], "alice", pattern, 1, &tasks);
        let events = underlay.open_session(1).unwrap();
        let wire: Arc<dyn Wire> = underlay.clone();
        let stream = crate::mieru::stream::MieruStream::new(1, wire, false, events, 1024, vec![]);
        let (read, mut write) = concord_common::Stream::into_split(Box::new(stream));
        write.write_all(b"before").await.unwrap();
        drop(read);
        underlay
            .dispatch(Segment {
                meta: Meta::Data {
                    kind: meta::DATA_S2C,
                    id: 1,
                    seq: 0,
                    unack: 0,
                    window: WINDOW,
                    fragment: 0,
                    prefix_len: 0,
                    payload_len: 1,
                    suffix_len: 0,
                    low: Default::default(),
                },
                payload: vec![0],
            })
            .await
            .unwrap();
        write.write_all(b"after").await.unwrap();
    }

    #[tokio::test]
    async fn peer_close_ack_seals_writes_and_retires_the_sequence() {
        let sessions = Sessions::new();
        let events = mpsc::channel(1).0;
        sessions.insert(1, events.clone(), true).unwrap();
        let mut writer = FrameWriter::new(&[7; 32], "alice", Arc::new(pattern(false, false)));
        let encode = |writer: &mut FrameWriter, frame| {
            encode_out(writer, &meta::CLIENT, &sessions, frame).unwrap();
        };
        let first = Out::First {
            id: 1,
            data: vec![],
        };
        encode(&mut writer, first);
        assert!(writer.seqs.contains_key(&1));

        let (_events, answer) = sessions.peer_close(1, CloseFrame::Request).unwrap();
        assert!(answer);
        let (tx, _rx) = mpsc::channel(1);
        let mut sender = PollSender::new(tx);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(sender.poll_reserve(&mut cx).is_ready());
        let data = Out::Data {
            id: 1,
            data: vec![1],
        };
        let write = sessions.submit(1, &mut sender, Some(data));
        assert_eq!(write.unwrap_err().kind(), io::ErrorKind::BrokenPipe);

        encode(&mut writer, Out::CloseAck { id: 1 });
        assert!(!writer.seqs.contains_key(&1));
        sessions.written(1);
        assert!(!sessions.release(1, false));
        sessions.insert(1, events.clone(), true).unwrap();
    }

    #[test]
    fn a_dropped_session_holds_its_id_through_both_close_frames() {
        let sessions = Sessions::new();
        let events = mpsc::channel(1).0;
        let insert = || sessions.insert(1, events.clone(), true);
        insert().unwrap();
        assert!(sessions.release(1, true));
        assert!(matches!(
            sessions.peer_close(1, CloseFrame::Request),
            Some((_, true))
        ));
        sessions.written(1);
        assert_eq!(insert().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        sessions.written(1);
        insert().unwrap();
    }
}
