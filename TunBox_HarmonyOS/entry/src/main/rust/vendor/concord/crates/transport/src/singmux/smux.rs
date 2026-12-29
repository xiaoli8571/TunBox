use std::collections::{HashMap, hash_map};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxStream, BoxWrite, Stream, Tasks};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

mod writer;

use self::writer::{FrameWriter, Port, put_frame};
use super::MuxSession;
use super::inbox::Inbox;
use crate::h2io::{StreamGuard, reserve_stream};
use crate::http1::invalid;

const VERSION: u8 = 1;
const FIRST_STREAM_ID: u32 = 3;
/// sagernet/smux numbers a server's own streams from 2; a sing-mux server never opens one.
const FIRST_SERVER_STREAM_ID: u32 = 2;
/// sagernet/smux's `defaultAcceptBacklog`: how many streams a served session holds before
/// their request is read; a SYN past it is refused.
const ACCEPT_BACKLOG: usize = 1024;
const CMD_SYN: u8 = 0;
const CMD_FIN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_NOP: u8 = 3;
const CMD_UPD: u8 = 4;
const MAX_FRAME: usize = 32768;
const MAX_RECEIVE_BUFFER: i64 = 4 * 1024 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

enum Mode {
    /// Each stream sends its own FIN, and a dropped session closes the connection at once.
    Shared,
    /// A dropped session writes out every frame it accepted and ends the one stream with a
    /// FIN unless it already sent one.
    Single { fin_sent: AtomicBool },
}

/// Where a served session puts the streams its peer opens.
struct Accept {
    queue: mpsc::Sender<SmuxStream>,
    /// A permit for each stream held whose request is not read.
    unclaimed: Arc<Quota>,
}

struct Live {
    streams: HashMap<u32, Arc<Inbox>>,
    accept: Option<Accept>,
}

struct Core {
    /// None once the session is closed.
    live: Mutex<Option<Live>>,
    /// The id of the stream opened last, as sagernet/smux keeps it (`session.go:169-185`).
    last_id: AtomicU32,
    writer: Arc<FrameWriter>,
    bucket: AtomicI64,
    bucket_notify: Notify,
    mode: Mode,
    tasks: Tasks,
}

impl Core {
    /// Fails every stream and takes no more; false if that was already done.
    fn end(&self) -> bool {
        self.end_locked(lock(&self.live))
    }

    fn end_locked(&self, mut guard: MutexGuard<'_, Option<Live>>) -> bool {
        let Some(live) = guard.take() else {
            return false;
        };
        drop(guard);
        for inbox in live.streams.values() {
            inbox.fail(io::ErrorKind::BrokenPipe, "smux session closed");
        }
        self.bucket_notify.notify_one();
        true
    }

    fn close(&self) {
        let live = lock(&self.live);
        // Sealed before the close can be seen, so that no write succeeds after it.
        let queued = live.is_some().then(|| self.writer.seal());
        self.end_locked(live);
        if let Some(queued) = queued {
            self.writer.finish(queued);
        }
    }

    /// Closes the session before returning a failed write's error.
    fn close_on_err<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.close();
        }
        result
    }

    /// Queues `sid`'s FIN without waiting, closing the session if it cannot.
    fn send_fin(&self, sid: u32) -> io::Result<()> {
        let sent = self
            .writer
            .send_control(|out| put_frame(out, CMD_FIN, sid, &[]));
        self.close_on_err(sent)
    }

    fn is_closed(&self) -> bool {
        lock(&self.live).is_none()
    }

    fn return_tokens(&self, n: usize) {
        let n = i64::try_from(n).unwrap_or(i64::MAX);
        if self.bucket.fetch_add(n, Ordering::Relaxed) <= 0 {
            self.bucket_notify.notify_one();
        }
    }
}

struct CloseOnDrop(Arc<Core>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub(super) struct SmuxSession {
    reserved: Arc<AtomicUsize>,
    core: Arc<Core>,
    task: Option<JoinHandle<()>>,
}

impl SmuxSession {
    pub fn client(io: BoxStream, tasks: &Tasks, reserved: Arc<AtomicUsize>) -> Self {
        Self::start(io, Mode::Shared, FIRST_STREAM_ID, None, tasks, reserved)
    }

    /// A session that takes the streams its peer opens, as `smux.Server`, holding at most
    /// [`ACCEPT_BACKLOG`] of them [unclaimed](SmuxStream::claim).
    pub(super) fn server(io: BoxStream, tasks: &Tasks) -> (Self, mpsc::Receiver<SmuxStream>) {
        let (queue, accepted) = mpsc::channel(ACCEPT_BACKLOG);
        let accept = Some(Accept {
            queue,
            unclaimed: Arc::new(Quota::new(ACCEPT_BACKLOG as u64)),
        });
        let first_id = FIRST_SERVER_STREAM_ID;
        let session = Self::start(io, Mode::Shared, first_id, accept, tasks, Arc::default());
        (session, accepted)
    }

    /// A session for one stream, which it ends itself when dropped.
    pub(super) fn single(io: BoxStream, tasks: &Tasks) -> Self {
        let mode = Mode::Single {
            fin_sent: AtomicBool::new(false),
        };
        Self::start(io, mode, FIRST_STREAM_ID, None, tasks, Arc::default())
    }

    fn start(
        io: BoxStream,
        mode: Mode,
        first_id: u32,
        accept: Option<Accept>,
        tasks: &Tasks,
        reserved: Arc<AtomicUsize>,
    ) -> Self {
        let (read, write) = Box::new(io).into_split();
        let core = Arc::new(Core {
            live: Mutex::new(Some(Live {
                streams: HashMap::new(),
                accept,
            })),
            last_id: AtomicU32::new(first_id - 2),
            writer: FrameWriter::new(write),
            bucket: AtomicI64::new(MAX_RECEIVE_BUFFER),
            bucket_notify: Notify::new(),
            mode,
            tasks: tasks.clone(),
        });
        let guard = CloseOnDrop(core.clone());
        let task = tasks.spawn(async move {
            let core = &guard.0;
            tokio::select! {
                _ = read_loop(core, read) => {}
                () = poll_fn(|cx| core.writer.poll_drive(cx)) => {}
            }
        });
        SmuxSession {
            reserved,
            core,
            task: Some(task),
        }
    }
}

async fn read_loop(core: &Arc<Core>, mut io: BoxRead) -> io::Result<()> {
    loop {
        while core.bucket.load(Ordering::Relaxed) <= 0 {
            if core.is_closed() {
                return Ok(());
            }
            core.bucket_notify.notified().await;
        }
        let mut first = [0u8; 1];
        if io.read(&mut first).await? == 0 {
            return Ok(());
        }
        let mut rest = [0u8; 7];
        io.read_exact(&mut rest).await?;
        let [version] = first;
        let [cmd, l0, l1, s0, s1, s2, s3] = rest;
        if version != VERSION {
            return Err(invalid("smux: invalid protocol version"));
        }
        let len = usize::from(u16::from_le_bytes([l0, l1]));
        let sid = u32::from_le_bytes([s0, s1, s2, s3]);
        match cmd {
            CMD_NOP => {}
            CMD_SYN => accept(core, sid),
            CMD_FIN => {
                if let Some(inbox) = lock(&core.live).as_ref().and_then(|l| l.streams.get(&sid)) {
                    inbox.fin();
                }
            }
            CMD_PSH => {
                if len == 0 {
                    continue;
                }
                let mut payload = vec![0u8; len];
                io.read_exact(&mut payload).await?;
                // Held through the push: a close takes this lock before it fails the inboxes,
                // so a frame whose stream was found is queued ahead of the close's error.
                let live = lock(&core.live);
                if let Some(inbox) = live.as_ref().and_then(|l| l.streams.get(&sid)) {
                    core.bucket
                        .fetch_sub(i64::try_from(len).unwrap_or(i64::MAX), Ordering::Relaxed);
                    if !inbox.push(Bytes::from(payload)) {
                        core.return_tokens(len);
                    }
                }
            }
            CMD_UPD => {
                let mut update = [0u8; 8];
                io.read_exact(&mut update).await?;
            }
            _ => return Err(invalid("smux: invalid command")),
        }
    }
}

/// A SYN for a stream id already open is ignored, as sagernet/smux does (`session.go:429`).
/// One past the unclaimed bound is refused with a FIN, queued by [`Core::send_fin`] so that the
/// read loop never waits for the connection to take it.
fn accept(core: &Arc<Core>, sid: u32) {
    let mut live = lock(&core.live);
    let Some(Live {
        streams,
        accept: Some(accept),
    }) = live.as_mut()
    else {
        return;
    };
    let hash_map::Entry::Vacant(slot) = streams.entry(sid) else {
        return;
    };
    if let Some(permit) = accept.unclaimed.try_acquire_owned(1) {
        let inbox = slot.insert(Arc::default()).clone();
        // Every queued stream holds a permit, so the queue has room.
        let sent = accept
            .queue
            .try_send(SmuxStream::new(sid, core.clone(), inbox, Some(permit)));
        // A refused send drops the stream, which takes this lock.
        drop(live);
        drop(sent);
        return;
    }
    drop(live);
    let _ = core.send_fin(sid);
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        if matches!(self.core.mode, Mode::Shared) {
            self.core.close();
        }
        let ended = self.core.end();
        let task = self.task.take();
        task.iter().for_each(JoinHandle::abort);
        let Mode::Single { fin_sent } = &self.core.mode else {
            return;
        };
        if !ended {
            return;
        }
        let fin = !fin_sent.load(Ordering::Relaxed);
        let id = FIRST_STREAM_ID;
        let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
        let writer = scopeguard::guard(self.core.writer.clone(), |writer| writer.close());
        self.core.tasks.spawn_detached(async move {
            let _ = tokio::time::timeout_at(deadline, async {
                if let Some(task) = task {
                    let _ = task.await;
                }
                if fin {
                    writer.send_control(|out| put_frame(out, CMD_FIN, id, &[]))?;
                }
                poll_fn(|cx| writer.poll_shutdown(cx)).await
            })
            .await;
        });
    }
}

impl MuxSession for SmuxSession {
    fn reserve(&self) -> StreamGuard {
        reserve_stream(&self.reserved)
    }

    fn open_reserved(&self, guard: StreamGuard) -> BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async move {
            if self.core.is_closed() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let id = self
                .core
                .last_id
                .try_update(Ordering::Relaxed, Ordering::Relaxed, next_id)
                .ok()
                .and_then(next_id)
                .ok_or_else(|| io::Error::other("smux: streams exhausted"))?;
            let inbox = Arc::<Inbox>::default();
            // Listed in the step that queues the SYN, before the read loop can look for an
            // answer.
            let sent = match lock(&self.core.live).as_mut() {
                None => Err(io::ErrorKind::BrokenPipe.into()),
                Some(live) => {
                    let sent = self
                        .core
                        .writer
                        .send_control(|out| put_frame(out, CMD_SYN, id, &[]));
                    if sent.is_ok() {
                        live.streams.insert(id, inbox.clone());
                        drop(guard);
                    }
                    sent
                }
            };
            self.core.close_on_err(sent)?;
            let mut stream = SmuxStream::new(id, self.core.clone(), inbox, None);
            stream.write.port.queued();
            Ok(Box::new(stream) as BoxStream)
        })
    }

    fn streams(&self) -> usize {
        lock(&self.core.live).as_ref().map_or(0, |live| {
            live.streams.len() + self.reserved.load(Ordering::Relaxed)
        })
    }

    fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    fn close(&self) {
        self.core.close();
        self.task.iter().for_each(JoinHandle::abort);
    }

    fn can_take_new_request(&self) -> bool {
        next_id(self.core.last_id.load(Ordering::Relaxed)).is_some()
    }
}

/// The id after `last`, none past the last one.
fn next_id(last: u32) -> Option<u32> {
    last.checked_add(2)
}

struct Shared {
    id: u32,
    core: Arc<Core>,
    inbox: Arc<Inbox>,
    closed: AtomicBool,
}

impl Shared {
    fn close_inbox(&self) {
        let dropped = self.inbox.close_read();
        if dropped > 0 {
            self.core.return_tokens(dropped);
        }
    }

    fn release(&self) {
        if let Some(live) = lock(&self.core.live).as_mut() {
            live.streams.remove(&self.id);
        }
        self.close_inbox();
    }
}

struct SmuxRead {
    shared: Arc<Shared>,
}

struct SmuxWrite {
    shared: Arc<Shared>,
    port: Port,
    /// A served stream's place in the unclaimed bound, until [`SmuxStream::claim`].
    unclaimed: Option<OwnedQuotaGuard>,
}

pub(super) struct SmuxStream {
    write: SmuxWrite,
    read: SmuxRead,
}

impl SmuxStream {
    fn new(
        id: u32,
        core: Arc<Core>,
        inbox: Arc<Inbox>,
        unclaimed: Option<OwnedQuotaGuard>,
    ) -> Self {
        let port = Port::new(core.writer.clone());
        let shared = Arc::new(Shared {
            id,
            core,
            inbox,
            closed: AtomicBool::new(false),
        });
        SmuxStream {
            write: SmuxWrite {
                shared: shared.clone(),
                port,
                unclaimed,
            },
            read: SmuxRead { shared },
        }
    }

    /// Frees the stream's place in the unclaimed bound once its request has been read;
    /// None if the session closed first.
    pub(super) fn claim(mut self) -> Option<BoxStream> {
        if self.write.shared.core.is_closed() {
            return None;
        }
        self.write.unclaimed = None;
        Some(Box::new(self))
    }
}

impl AsyncRead for SmuxRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let shared = &*self.get_mut().shared;
        if shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let n = ready!(shared.inbox.poll_read(cx, buf))?;
        if n > 0 {
            shared.core.return_tokens(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for SmuxRead {
    fn drop(&mut self) {
        self.shared.close_inbox();
    }
}

impl AsyncWrite for SmuxWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let shared = &*this.shared;
        if shared.closed.load(Ordering::Relaxed) || shared.inbox.finned() {
            this.port.retire();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let take = data.len().min(MAX_FRAME);
        let Some(chunk) = data.get(..take).filter(|chunk| !chunk.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let id = shared.id;
        this.port
            .poll_send(cx, |out| put_frame(out, CMD_PSH, id, chunk))
            .map_ok(|()| take)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().port.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let id = this.shared.id;
        let shared = &*this.shared;
        shared.core.send_fin(id)?;
        shared.closed.store(true, Ordering::Relaxed);
        if let Mode::Single { fin_sent } = &shared.core.mode {
            fin_sent.store(true, Ordering::Relaxed);
        }
        shared.release();
        this.port.queued();
        this.port.retire();
        Poll::Ready(Ok(()))
    }
}

/// Smux has no half-close, so like `poll_shutdown` this ends the whole stream. A stream of
/// a closed or single-stream session sends no FIN of its own.
impl Drop for SmuxWrite {
    fn drop(&mut self) {
        let shared = &self.shared;
        if shared.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        if !matches!(shared.core.mode, Mode::Shared) || shared.core.is_closed() {
            shared.release();
            return;
        }
        shared.close_inbox();
        let _ = shared.core.send_fin(shared.id);
        shared.release();
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for SmuxStream {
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

impl Stream for SmuxStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let SmuxStream { write, read } = *self;
        (Box::new(read), Box::new(write))
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Wake, Waker};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::writer::{DEPTH, MAX_CONTROL};
    use super::*;

    impl SmuxSession {
        fn new(io: BoxStream, tasks: &Tasks) -> Self {
            Self::client(io, tasks, Arc::default())
        }
    }

    fn frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_frame(&mut out, cmd, sid, payload);
        out
    }

    async fn read_frame(far: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
        let mut header = [0u8; 8];
        far.read_exact(&mut header).await.unwrap();
        let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
        let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
        far.read_exact(&mut payload).await.unwrap();
        (cmd, u32::from_le_bytes([s0, s1, s2, s3]), payload)
    }

    async fn next_frame(far: &mut (impl AsyncRead + Unpin)) -> (u8, u32) {
        let mut header = [0u8; 8];
        far.read_exact(&mut header).await.unwrap();
        let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
        let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
        far.read_exact(&mut payload).await.unwrap();
        (cmd, u32::from_le_bytes([s0, s1, s2, s3]))
    }

    #[tokio::test]
    async fn first_smux_syn_matches_mihomo_and_sing_box_client_bytes() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let _first = session.open().await.unwrap();
        let mut header = [0; 8];
        far.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 3, 0, 0, 0]);
        let _second = session.open().await.unwrap();
        far.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 5, 0, 0, 0]);
    }

    #[tokio::test]
    async fn opening_past_the_last_id_fails_without_reusing_one() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        session.core.last_id.store(u32::MAX - 2, Ordering::Relaxed);
        assert!(session.can_take_new_request());
        let _last = session.open().await.unwrap();
        assert_eq!(next_frame(&mut far).await, (CMD_SYN, u32::MAX));
        for _ in 0..2 {
            assert!(session.open().await.is_err());
        }
        assert_eq!(session.streams(), 1);
        assert!(!session.can_take_new_request());
    }

    #[tokio::test]
    async fn a_stream_the_peer_has_ended_takes_no_more_writes() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        assert_eq!(next_frame(&mut far).await, (CMD_SYN, 3));
        far.write_all(&frame(CMD_FIN, 3, &[])).await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        let err = stream.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    async fn psh_frames(far: &mut (impl AsyncRead + Unpin), count: usize) -> Vec<u32> {
        let mut ids = Vec::new();
        while ids.len() < count {
            let (cmd, sid) = next_frame(far).await;
            if cmd == CMD_PSH {
                ids.push(sid);
            }
        }
        ids
    }

    #[tokio::test]
    async fn the_frames_of_streams_queue_in_the_order_the_streams_wrote() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(session.open().await.unwrap());
            next_frame(&mut far).await;
        }
        let mut writers = Vec::new();
        for (n, mut stream) in streams.into_iter().enumerate() {
            writers.push(tokio::spawn(async move {
                stream.write_all(&[2; 1000]).await.unwrap();
                if n == 0 {
                    stream.write_all(&[2; 1000]).await.unwrap();
                }
                stream
            }));
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        let ids = tokio::time::timeout(Duration::from_secs(5), psh_frames(&mut far, 5))
            .await
            .expect("a waiting stream never got the session");
        let first_id = FIRST_STREAM_ID;
        assert_eq!(
            ids,
            [first_id, first_id, first_id + 2, first_id + 4, first_id + 6]
        );
        for writer in writers {
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_writer_gone_mid_frame_leaves_the_whole_frame_before_the_next() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut first = session.open().await.unwrap();
        let mut second = session.open().await.unwrap();
        next_frame(&mut far).await;
        next_frame(&mut far).await;
        tokio::time::timeout(Duration::from_secs(1), first.write_all(&[1; 1000]))
            .await
            .expect("a taken frame kept its write pending")
            .unwrap();
        drop(first);
        let other = tokio::spawn(async move {
            second.write_all(&[2; 500]).await.unwrap();
            second
        });
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut frames = Vec::new();
            while frames.len() < 2 {
                let (cmd, sid, payload) = read_frame(&mut far).await;
                if cmd == CMD_PSH {
                    frames.push((sid, payload));
                }
            }
            frames
        })
        .await
        .expect("the frame left half written held up the session");
        assert_eq!(frames[0], (FIRST_STREAM_ID, vec![1; 1000]));
        assert_eq!(frames[1], (FIRST_STREAM_ID + 2, vec![2; 500]));
        other.await.unwrap();
    }

    #[tokio::test]
    async fn a_frame_nobody_follows_is_finished_by_the_session() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        next_frame(&mut far).await;
        stream.write_all(&[4; 5000]).await.unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut far))
            .await
            .expect("a half-written frame waited for another writer");
        assert_eq!(frame, (CMD_PSH, FIRST_STREAM_ID, vec![4; 5000]));
        drop(stream);
    }

    #[derive(Default)]
    struct Wakes(std::sync::atomic::AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn writes_cancelled_at_random_never_tear_a_frame_or_stall_the_session() {
        const STREAMS: u32 = 8;
        const WRITES: u32 = 300;
        let (near, far) = duplex(256);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let reader = tokio::spawn(async move {
            let mut far = far;
            let mut frames = 0usize;
            loop {
                let mut header = [0u8; 8];
                if far.read_exact(&mut header).await.is_err() {
                    return frames;
                }
                let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
                let sid = u32::from_le_bytes([s0, s1, s2, s3]);
                let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
                // The close that ends the session drops what is queued and cuts the frame
                // in progress.
                if far.read_exact(&mut payload).await.is_err() {
                    return frames;
                }
                if cmd == CMD_PSH {
                    let marker = u8::try_from(sid % 251).unwrap();
                    assert!(
                        payload.iter().all(|&b| b == marker),
                        "stream {sid} sent a torn frame"
                    );
                    frames += 1;
                }
            }
        });
        let mut writers = Vec::new();
        for n in 0..STREAMS {
            let mut stream = session.open().await.unwrap();
            writers.push(tokio::spawn(async move {
                let sid = FIRST_STREAM_ID + 2 * n;
                let marker = u8::try_from(sid % 251).unwrap();
                let mut seed = sid.wrapping_mul(2_654_435_761);
                for _ in 0..WRITES {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    let len = 1 + usize::try_from(seed >> 20).unwrap() % 3000;
                    let wait = Duration::from_micros(u64::from(seed >> 24) % 200);
                    let _ = tokio::time::timeout(wait, stream.write_all(&vec![marker; len])).await;
                }
                stream.write_all(&[marker; 10]).await.unwrap();
                stream
            }));
        }
        let mut streams = Vec::new();
        for writer in writers {
            streams.push(
                tokio::time::timeout(Duration::from_secs(20), writer)
                    .await
                    .expect("a cancelled write stalled the session")
                    .unwrap(),
            );
        }
        drop(streams);
        drop(session);
        let frames = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the session never closed")
            .unwrap();
        assert!(frames >= usize::try_from(STREAMS).unwrap());
    }

    #[tokio::test]
    async fn streams_contending_for_the_session_alternate() {
        const FRAMES: usize = 200;
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut writers = Vec::new();
        for _ in 0..2 {
            let mut stream = session.open().await.unwrap();
            writers.push(tokio::spawn(async move {
                for _ in 0..FRAMES {
                    stream.write_all(&[3; 1000]).await.unwrap();
                }
                stream
            }));
        }
        let ids = tokio::time::timeout(Duration::from_secs(10), psh_frames(&mut far, 2 * FRAMES))
            .await
            .expect("a stream starved");
        for id in [FIRST_STREAM_ID, FIRST_STREAM_ID + 2] {
            assert_eq!(ids.iter().filter(|&&sid| sid == id).count(), FRAMES);
        }
        // The first stream fills the queue before the second is polled, and the second
        // empties it once the first is done; in between the places go out in the order they
        // were asked for.
        let runs: Vec<usize> = ids.chunk_by(|a, b| a == b).map(<[u32]>::len).collect();
        let longest_run = runs[1..runs.len() - 1].iter().max().unwrap();
        assert!(
            *longest_run <= 2,
            "one stream held the session for {longest_run} frames"
        );
        for writer in writers {
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dropping_either_half_first_leaves_the_session_to_other_streams() {
        for read_first in [true, false] {
            let (near, far) = duplex(64 * 1024);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = SmuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let first = session.open().await.unwrap();
            let mut second = session.open().await.unwrap();
            assert_eq!(next_frame(&mut far_read).await, (CMD_SYN, FIRST_STREAM_ID));
            assert_eq!(
                next_frame(&mut far_read).await,
                (CMD_SYN, FIRST_STREAM_ID + 2)
            );
            let (read, write) = first.into_split();
            let rest: Box<dyn Send> = if read_first {
                drop(read);
                Box::new(write)
            } else {
                drop(write);
                Box::new(read)
            };
            let flood = usize::try_from(MAX_RECEIVE_BUFFER).unwrap() / MAX_FRAME + 8;
            tokio::time::timeout(Duration::from_secs(10), async {
                if !read_first {
                    assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, FIRST_STREAM_ID));
                }
                let chunk = vec![7u8; MAX_FRAME];
                for _ in 0..flood {
                    far_write
                        .write_all(&frame(CMD_PSH, FIRST_STREAM_ID, &chunk))
                        .await
                        .unwrap();
                }
                far_write
                    .write_all(&frame(CMD_PSH, FIRST_STREAM_ID + 2, b"ok"))
                    .await
                    .unwrap();
                let mut got = [0u8; 2];
                second.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"ok");
                drop(rest);
                if read_first {
                    assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, FIRST_STREAM_ID));
                }
            })
            .await
            .expect("a dropped half held the session up");
        }
    }

    #[tokio::test]
    async fn accepted_smux_dropped_before_poll_releases_quota_and_sends_fin() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);

        let mut syns = Vec::with_capacity(ACCEPT_BACKLOG * 8);
        for i in 0..ACCEPT_BACKLOG {
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            syns.extend_from_slice(&frame(CMD_SYN, sid, &[]));
        }
        far_write.write_all(&syns).await.unwrap();

        let first = accepted.recv().await.unwrap();
        drop(first);
        assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, 3));

        let replacement_sid = 3 + 2 * u32::try_from(ACCEPT_BACKLOG).unwrap();
        let excess_sid = replacement_sid + 2;
        far_write
            .write_all(&frame(CMD_SYN, replacement_sid, &[]))
            .await
            .unwrap();
        far_write
            .write_all(&frame(CMD_SYN, excess_sid, &[]))
            .await
            .unwrap();
        assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, excess_sid));

        drop((session, accepted));
        tracker.close();
        tracker.wait().await;
    }

    #[tokio::test]
    async fn data_after_peer_fin_is_dropped_and_its_tokens_returned() {
        let (near, mut far) = duplex(1 << 10);
        let (session, mut accepted) = SmuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        let mut stream = accepted.recv().await.unwrap().claim().unwrap();
        for wire in [
            frame(CMD_PSH, 3, b"a"),
            frame(CMD_FIN, 3, &[]),
            frame(CMD_PSH, 3, b"late"),
            frame(CMD_SYN, 5, &[]),
        ] {
            far.write_all(&wire).await.unwrap();
        }
        accepted.recv().await.unwrap();

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"a");
        assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
        assert_eq!(
            session.core.bucket.load(Ordering::Relaxed),
            MAX_RECEIVE_BUFFER
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_close_cannot_overtake_a_frame_whose_stream_was_found() {
        /// A chunk whose drop, which the inbox runs under its own lock, waits for `release`.
        struct Held {
            entered: std::sync::mpsc::Sender<()>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl AsRef<[u8]> for Held {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }
        impl Drop for Held {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                let _ = self.release.recv();
            }
        }

        let (near, mut far) = duplex(1 << 10);
        let (session, mut accepted) = SmuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        let mut stream = accepted.recv().await.unwrap().claim().unwrap();
        let inbox = lock(&session.core.live).as_ref().unwrap().streams[&3].clone();

        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        assert!(inbox.push(Bytes::from_owner(Held {
            entered: entered_tx,
            release: release_rx,
        })));
        let holder = std::thread::spawn({
            let inbox = inbox.clone();
            move || {
                let mut byte = [0u8; 1];
                let mut cx = Context::from_waker(Waker::noop());
                let _ = inbox.poll_read(&mut cx, &mut ReadBuf::new(&mut byte));
            }
        });
        entered.recv_timeout(Duration::from_secs(5)).unwrap();

        far.write_all(&frame(CMD_PSH, 3, b"data")).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while session.core.bucket.load(Ordering::Relaxed) == MAX_RECEIVE_BUFFER {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(session.core.live.try_lock().is_err());
        let closer = std::thread::spawn({
            let core = session.core.clone();
            move || core.close_on_err::<()>(Err(io::ErrorKind::BrokenPipe.into()))
        });
        release.send(()).unwrap();
        holder.join().unwrap();
        assert!(closer.join().unwrap().is_err());

        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"data");
        let end = stream.read(&mut got).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn closed_session_drops_send_no_fin() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);
        far_write.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        far_write.write_all(&frame(CMD_SYN, 5, &[])).await.unwrap();
        let unclaimed = accepted.recv().await.unwrap();
        let claimed = accepted.recv().await.unwrap().claim().unwrap();
        far_write.shutdown().await.unwrap();
        assert!(accepted.recv().await.is_none());
        assert!(unclaimed.claim().is_none());
        drop((claimed, session));
        tracker.close();
        tracker.wait().await;
        let mut stray = Vec::new();
        far_read.read_to_end(&mut stray).await.unwrap();
        assert!(stray.is_empty(), "stray FIN bytes: {stray:?}");
    }

    #[tokio::test]
    async fn paused_receiver_non_empty_fined_streams_deliver_and_enforce_cap() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);

        // Receiver stays paused while 1024 short streams each send SYN + PSH("ok") + FIN,
        // followed by excess SYN(2051). Non-empty FINed streams must stay queued (bounded at 1024),
        // rejecting the 1025th SYN with FIN while preserving every stream's buffered payload.
        let mut wire = Vec::with_capacity(ACCEPT_BACKLOG * 26 + 8);
        for i in 0..ACCEPT_BACKLOG {
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            wire.extend_from_slice(&frame(CMD_SYN, sid, &[]));
            wire.extend_from_slice(&frame(CMD_PSH, sid, b"ok"));
            wire.extend_from_slice(&frame(CMD_FIN, sid, &[]));
        }
        let excess_sid = 3 + 2 * u32::try_from(ACCEPT_BACKLOG).unwrap();
        wire.extend_from_slice(&frame(CMD_SYN, excess_sid, &[]));
        far_write.write_all(&wire).await.unwrap();

        let (cmd, sid) = tokio::time::timeout(Duration::from_secs(2), next_frame(&mut far_read))
            .await
            .expect("excess SYN past 1024 buffered FINed streams did not receive rejection FIN");
        assert_eq!(
            (cmd, sid),
            (CMD_FIN, excess_sid),
            "non-empty FINed stream was prematurely dropped or excess SYN was not rejected"
        );

        for i in 0..ACCEPT_BACKLOG {
            let expected_sid = 3 + 2 * u32::try_from(i).unwrap();
            let mut s = tokio::time::timeout(Duration::from_secs(2), accepted.recv())
                .await
                .expect("accept timed out draining buffered FINed streams")
                .expect("session ended before delivering all 1024 buffered streams");
            assert_eq!(s.write.shared.id, expected_sid);
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            assert_eq!(
                buf, b"ok",
                "buffered PSH payload on sid={expected_sid} was lost on peer FIN before accept"
            );
            drop(s);
        }

        drop((session, accepted));
        tracker.close();
        tracker.wait().await;
    }

    #[tokio::test]
    async fn claimed_stream_drop_write_error_closes_the_session() {
        use std::sync::atomic::AtomicBool;

        struct FailDropWrite {
            read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
            allow_writes: Arc<std::sync::atomic::AtomicUsize>,
            block: Arc<AtomicBool>,
            waker: Arc<Mutex<Option<Waker>>>,
        }
        impl AsyncRead for FailDropWrite {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.read).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for FailDropWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.block.load(Ordering::Acquire) {
                    *lock(&self.waker) = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                if self.allow_writes.load(Ordering::Acquire) > 0 {
                    self.allow_writes.fetch_sub(1, Ordering::AcqRel);
                    return Poll::Ready(Ok(buf.len()));
                }
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "write failed on drop",
                )))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for FailDropWrite {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        // Case 1: synchronous SmuxWrite::drop hits ConnectionReset directly in poll_send.
        // Case 2: blocked first frame finishes (1 allowed write), then async fallback FIN hits
        //         ConnectionReset, so the task alone sees the error.
        for async_fallback in [false, true] {
            let (near, far) = duplex(1 << 16);
            let (near_read, _near_write) = tokio::io::split(near);
            let (_far_read, mut far_write) = tokio::io::split(far);
            let allow_writes = Arc::new(std::sync::atomic::AtomicUsize::new(usize::from(
                async_fallback,
            )));
            let block = Arc::new(AtomicBool::new(async_fallback));
            let waker: Arc<Mutex<Option<Waker>>> = Arc::default();
            let tracker = tokio_util::task::TaskTracker::new();
            let stop = tokio_util::sync::CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), stop.clone());
            let (session, mut accepted) = SmuxSession::server(
                Box::new(FailDropWrite {
                    read: near_read,
                    allow_writes,
                    block: block.clone(),
                    waker: waker.clone(),
                }),
                &tasks,
            );
            far_write.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
            let mut claimed = accepted.recv().await.unwrap().claim().unwrap();
            if async_fallback {
                // Park a half-written frame in FrameWriter so Drop takes the async fallback path.
                let mut write_fut = std::pin::pin!(claimed.write_all(b"x"));
                let _ = poll_fn(|cx| {
                    let _ = write_fut.as_mut().poll(cx);
                    Poll::Ready(())
                })
                .await;
            }
            drop(claimed);
            if async_fallback {
                // Let the async fallback task queue behind the parked frame before unblocking.
                tokio::task::yield_now().await;
                block.store(false, Ordering::Release);
                if let Some(w) = lock(&waker).take() {
                    w.wake();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while !session.is_closed() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("write error on claimed Drop did not close session");
            drop((session, accepted));
            tracker.close();
            tracker.wait().await;
        }
    }

    #[tokio::test]
    async fn an_owner_stop_during_the_drain_closes_the_connection() {
        let (near, mut far) = duplex(8);
        let stop = tokio_util::sync::CancellationToken::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let session = SmuxSession::single(Box::new(near), &tasks);
        let stream = session.open().await.unwrap();
        // The far side reads nothing, so the drain cannot send its FIN.
        drop(session);
        tokio::task::yield_now().await;
        stop.cancel();
        tracker.close();
        tracker.wait().await;
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), far.read_to_end(&mut rest))
            .await
            .expect("the write half outlived its owner")
            .unwrap();
        drop(stream);
    }

    /// A connection that takes `budget` bytes, flushes once `flushes` is set, and keeps the
    /// waker of whoever polled it last.
    #[derive(Default)]
    struct Gate {
        budget: usize,
        flushes: bool,
        flushed: bool,
        taken: Vec<u8>,
        waker: Option<Waker>,
    }

    struct Gated(Arc<Mutex<Gate>>);

    impl AsyncWrite for Gated {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut gate = lock(&self.0);
            let n = data.len().min(gate.budget);
            if n == 0 {
                gate.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            gate.budget -= n;
            gate.flushed = false;
            gate.taken.extend_from_slice(&data[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut gate = lock(&self.0);
            if !gate.flushes {
                gate.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            gate.flushed = true;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct Task {
        wakes: Arc<Wakes>,
        waker: Waker,
    }

    impl Task {
        fn new() -> Self {
            let wakes = Arc::new(Wakes::default());
            Task {
                waker: Waker::from(wakes.clone()),
                wakes,
            }
        }

        fn cx(&self) -> Context<'_> {
            Context::from_waker(&self.waker)
        }

        fn woken(&self) -> usize {
            self.wakes.0.load(Ordering::Relaxed)
        }
    }

    /// A writer whose one frame is half written: 8 bytes of it are left for the connection.
    fn stalled() -> (Arc<FrameWriter>, Arc<Mutex<Gate>>, Task) {
        let gate = Arc::new(Mutex::new(Gate {
            budget: 4,
            flushes: true,
            ..Gate::default()
        }));
        let writer = FrameWriter::new(Box::new(Gated(gate.clone())));
        let driver = Task::new();
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        let sent = Port::new(writer.clone())
            .poll_send(&mut Context::from_waker(Waker::noop()), |out| {
                put_frame(out, CMD_PSH, 3, b"last")
            });
        assert!(matches!(sent, Poll::Ready(Ok(()))));
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert_eq!(lock(&gate).taken.len(), 4);
        (writer, gate, driver)
    }

    #[test]
    fn a_frame_the_driver_finishes_is_flushed_in_the_same_drive() {
        let (writer, gate, driver) = stalled();
        lock(&gate).budget = usize::MAX;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(lock(&gate).flushed);
    }

    fn psh(out: &mut Vec<u8>) {
        put_frame(out, CMD_PSH, 3, b"x");
    }

    fn sent(port: &mut Port, make: impl FnOnce(&mut Vec<u8>)) -> bool {
        let task = Task::new();
        matches!(port.poll_send(&mut task.cx(), make), Poll::Ready(Ok(())))
    }

    /// A port whose frame is queued, and the stalled writer it writes to.
    fn dirty() -> (Port, Arc<FrameWriter>, Arc<Mutex<Gate>>, Task) {
        let (writer, gate, driver) = stalled();
        let mut port = Port::new(writer.clone());
        assert!(sent(&mut port, psh));
        (port, writer, gate, driver)
    }

    #[test]
    fn a_flush_given_up_is_still_finished_by_the_driver() {
        let (mut half, writer, gate, driver) = dirty();
        lock(&gate).flushes = false;
        lock(&gate).budget = usize::MAX;
        assert!(half.poll_flush(&mut Task::new().cx()).is_pending());
        drop(half);
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(!lock(&gate).flushed);
        lock(&gate).flushes = true;
        let before = driver.woken();
        lock(&gate).waker.take().unwrap().wake();
        assert!(driver.woken() > before);
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(lock(&gate).flushed);
    }

    #[test]
    fn a_waiting_flush_is_woken_when_the_driver_completes_it() {
        let (mut half, writer, gate, driver) = dirty();
        lock(&gate).budget = usize::MAX;
        lock(&gate).flushes = false;
        let stream = Task::new();
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        lock(&gate).flushes = true;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(stream.woken() > 0);
        assert!(matches!(
            half.poll_flush(&mut stream.cx()),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn closing_the_writer_fails_a_waiting_flush() {
        let (mut half, writer, _gate, _driver) = dirty();
        let stream = Task::new();
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        writer.close();
        assert!(stream.woken() > 0);
        assert!(matches!(
            half.poll_flush(&mut stream.cx()),
            Poll::Ready(Err(_))
        ));
    }

    #[test]
    fn a_write_waits_for_a_place_only_with_depth_frames_queued() {
        let (writer, gate, driver) = stalled();
        let mut port = Port::new(writer.clone());
        for _ in 0..DEPTH {
            assert!(sent(&mut port, psh));
        }
        let task = Task::new();
        assert!(port.poll_send(&mut task.cx(), psh).is_pending());
        lock(&gate).budget = usize::MAX;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(task.woken() > 0);
        assert!(matches!(
            port.poll_send(&mut task.cx(), psh),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn a_write_given_up_while_waiting_queues_nothing() {
        let (writer, gate, driver) = stalled();
        let mut port = Port::new(writer.clone());
        for _ in 0..DEPTH {
            assert!(sent(&mut port, psh));
        }
        let mut waiting = Port::new(writer.clone());
        let never = |out: &mut Vec<u8>| put_frame(out, CMD_PSH, 5, b"never");
        assert!(waiting.poll_send(&mut Task::new().cx(), never).is_pending());
        drop(waiting);
        lock(&gate).budget = usize::MAX;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        let taken = lock(&gate).taken.clone();
        assert_eq!(taken.len(), 12 + DEPTH * 9);
        assert!(!taken.windows(5).any(|window| window == b"never"));
    }

    #[test]
    fn a_writer_that_stops_polling_holds_one_place_not_the_queue() {
        let (writer, gate, driver) = stalled();
        let mut port = Port::new(writer.clone());
        for _ in 0..DEPTH {
            assert!(sent(&mut port, psh));
        }
        let (mut stopped, mut live) = (Port::new(writer.clone()), Port::new(writer.clone()));
        assert!(stopped.poll_send(&mut Task::new().cx(), psh).is_pending());
        let task = Task::new();
        assert!(live.poll_send(&mut task.cx(), psh).is_pending());
        // The connection takes the frame in progress and one more, which frees two places.
        lock(&gate).budget = 8 + 9;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(task.woken() > 0);
        assert!(matches!(
            live.poll_send(&mut task.cx(), psh),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn a_fin_and_a_syn_pass_a_full_queue_and_a_stopped_writer() {
        let (writer, gate, driver) = stalled();
        let mut port = Port::new(writer.clone());
        for _ in 0..DEPTH {
            assert!(sent(&mut port, psh));
        }
        let mut stopped = Port::new(writer.clone());
        assert!(stopped.poll_send(&mut Task::new().cx(), psh).is_pending());
        writer
            .send_control(|out| put_frame(out, CMD_FIN, 3, &[]))
            .unwrap();
        writer
            .send_control(|out| put_frame(out, CMD_SYN, 5, &[]))
            .unwrap();
        lock(&gate).budget = usize::MAX;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        let gate = lock(&gate);
        let tail = [frame(CMD_FIN, 3, &[]), frame(CMD_SYN, 5, &[])].concat();
        assert!(gate.taken.ends_with(&tail));
        assert!(gate.flushed);
        drop(stopped);
    }

    #[tokio::test]
    async fn control_frames_are_bounded_and_one_more_ends_the_session() {
        let (near, far) = duplex(8);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);
        // The far side reads nothing: the writer holds one FIN and the queue the rest.
        for i in 0..MAX_CONTROL + 3 {
            if i <= MAX_CONTROL {
                assert!(!session.is_closed(), "ended at stream {i}");
            }
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            far_write
                .write_all(&frame(CMD_SYN, sid, &[]))
                .await
                .unwrap();
            drop(accepted.recv().await.unwrap().claim().unwrap());
        }
        assert!(session.is_closed());
        assert!(connection_released(far_write).await);
        drop((session, accepted));
        tracker.close();
        tracker.wait().await;
    }

    /// Writes on its stream the moment the stream's reader is woken.
    struct WriteOnWake {
        stream: Mutex<SmuxWrite>,
        wrote: Mutex<Option<bool>>,
    }

    impl Wake for WriteOnWake {
        fn wake(self: Arc<Self>) {
            let mut cx = Context::from_waker(Waker::noop());
            let wrote = Pin::new(&mut *lock(&self.stream)).poll_write(&mut cx, b"late");
            *lock(&self.wrote) = Some(matches!(wrote, Poll::Ready(Ok(_))));
        }
    }

    #[tokio::test]
    async fn no_write_succeeds_once_a_reader_has_seen_the_session_close() {
        for dropped in [false, true] {
            let (near, mut far) = duplex(1 << 16);
            let tasks = Tasks::current(Default::default(), Default::default());
            let (session, mut accepted) = SmuxSession::server(Box::new(near), &tasks);
            far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
            let SmuxStream { mut read, write } = accepted.recv().await.unwrap();
            let woken = Arc::new(WriteOnWake {
                stream: Mutex::new(write),
                wrote: Mutex::new(None),
            });
            let waker = Waker::from(woken.clone());
            let mut buf = [0; 1];
            let pending = Pin::new(&mut read).poll_read(
                &mut Context::from_waker(&waker),
                &mut ReadBuf::new(&mut buf),
            );
            assert!(pending.is_pending());
            if dropped {
                drop(session);
            } else {
                session.close();
            }
            assert_eq!(*lock(&woken.wrote), Some(false), "dropped: {dropped}");
        }
    }

    /// Runs `work` on a thread and ends the process if it is stuck: the thread holds a lock
    /// that unwinding would wait for.
    fn within_five_seconds(what: &str, work: impl FnOnce() + Send + 'static) {
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            work();
            let _ = done.send(());
        });
        if finished.recv_timeout(Duration::from_secs(5)).is_err() {
            eprintln!("{what} is stuck on a lock its own thread holds");
            std::process::exit(1);
        }
    }

    /// Closes the writer the moment it is woken, on the thread that woke it.
    struct CloseOnWake(Arc<FrameWriter>);

    impl Wake for CloseOnWake {
        fn wake(self: Arc<Self>) {
            self.0.close();
        }
    }

    #[test]
    fn a_writer_woken_by_the_driver_may_close_the_writer_at_once() {
        for case in ["a place freed", "a flush answered", "a flush given up"] {
            let flushes = case != "a flush given up";
            let gate = Arc::new(Mutex::new(Gate {
                budget: usize::MAX,
                flushes,
                ..Gate::default()
            }));
            let writer = FrameWriter::new(Box::new(Gated(gate)));
            let waker = Waker::from(Arc::new(CloseOnWake(writer.clone())));
            let mut cx = Context::from_waker(&waker);
            let mut port = Port::new(writer.clone());
            if case == "a place freed" {
                for _ in 0..DEPTH {
                    assert!(sent(&mut port, psh));
                }
                assert!(port.poll_send(&mut cx, psh).is_pending());
            } else {
                assert!(sent(&mut port, psh));
                assert!(port.poll_flush(&mut cx).is_pending());
            }
            let driver = writer.clone();
            within_five_seconds(case, move || {
                let _ = driver.poll_drive(&mut Task::new().cx());
            });
            if !flushes {
                let closing = writer.clone();
                within_five_seconds(case, move || closing.close());
            }
            assert!(matches!(port.poll_send(&mut cx, psh), Poll::Ready(Err(_))));
        }
    }

    /// A connection whose write waits, inside the poll, until it is let go.
    struct HeldWrite {
        entered: std::sync::mpsc::Sender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl AsyncWrite for HeldWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let _ = self.entered.send(());
            let _ = lock(&self.release).recv();
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_close_while_the_driver_writes_waits_for_it_and_ends_the_flush() {
        let (entered, in_write) = std::sync::mpsc::channel();
        let (release, held) = std::sync::mpsc::channel();
        let writer = FrameWriter::new(Box::new(HeldWrite {
            entered,
            release: Mutex::new(held),
        }));
        let mut port = Port::new(writer.clone());
        assert!(sent(&mut port, psh));
        assert!(port.poll_flush(&mut Task::new().cx()).is_pending());
        let driver = writer.clone();
        let driving = std::thread::spawn(move || {
            let _ = driver.poll_drive(&mut Task::new().cx());
        });
        in_write.recv_timeout(Duration::from_secs(5)).unwrap();
        let closer = writer.clone();
        let closing = std::thread::spawn(move || closer.close());
        std::thread::sleep(Duration::from_millis(300));
        release.send(()).unwrap();
        within_five_seconds("a close beside the driver", move || {
            closing.join().unwrap();
            driving.join().unwrap();
        });
        let flushed = port.poll_flush(&mut Task::new().cx());
        assert!(matches!(flushed, Poll::Ready(Err(_))));
    }

    /// Polls its write half again and asks if the session is closed, on the thread that woke
    /// it, as a task run in place would.
    struct RepollOnWake {
        core: Arc<Core>,
        write: Mutex<BoxWrite>,
        flush: bool,
        failed: Mutex<Option<bool>>,
    }

    impl Wake for RepollOnWake {
        fn wake(self: Arc<Self>) {
            let waker = Waker::from(self.clone());
            let mut cx = Context::from_waker(&waker);
            let mut write = lock(&self.write);
            let polled = if self.flush {
                Pin::new(&mut *write).poll_flush(&mut cx).map_ok(|()| 0)
            } else {
                Pin::new(&mut *write).poll_write(&mut cx, b"x")
            };
            if let Poll::Ready(result) = polled {
                *lock(&self.failed) = Some(result.is_err());
            }
            let _ = self.core.is_closed();
        }
    }

    #[tokio::test]
    async fn a_close_wakes_a_waiting_write_and_flush_with_no_lock_of_the_session_held() {
        for flush in [false, true] {
            let (near, _far) = duplex(1 << 16);
            let tasks = Tasks::current(Default::default(), Default::default());
            let session = SmuxSession::new(Box::new(near), &tasks);
            let (_read, write) = session.open().await.unwrap().into_split();
            let woken = Arc::new(RepollOnWake {
                core: session.core.clone(),
                write: Mutex::new(write),
                flush,
                failed: Mutex::new(None),
            });
            let waker = Waker::from(woken.clone());
            let mut cx = Context::from_waker(&waker);
            let mut write = lock(&woken.write);
            let pending = if flush {
                Pin::new(&mut *write).poll_flush(&mut cx).is_pending()
            } else {
                !(0..=DEPTH).all(|_| Pin::new(&mut *write).poll_write(&mut cx, b"x").is_ready())
            };
            drop(write);
            assert!(pending, "flush: {flush}");
            let core = session.core.clone();
            within_five_seconds("a session close", move || core.close());
            assert_eq!(*lock(&woken.failed), Some(true), "flush: {flush}");
        }
    }

    #[test]
    fn a_write_half_waits_for_its_flush_with_only_its_last_task() {
        let (mut half, writer, _gate, _driver) = dirty();
        let tasks = [Task::new(), Task::new(), Task::new()];
        for task in &tasks {
            assert!(half.poll_flush(&mut task.cx()).is_pending());
        }
        let mut gone = Port::new(writer.clone());
        assert!(sent(&mut gone, psh));
        let left = Task::new();
        assert!(gone.poll_flush(&mut left.cx()).is_pending());
        drop(gone);
        writer.close();
        let woken = tasks.each_ref().map(Task::woken);
        assert_eq!((woken, left.woken()), ([0, 0, 1], 0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn many_streams_on_one_session_keep_every_frame_whole_and_in_order() {
        const STREAMS: u32 = 16;
        const WRITES: u32 = 200;
        let (near, mut far) = duplex(1024);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let reader = tokio::spawn(async move {
            let mut next = HashMap::new();
            let mut frames = 0;
            while frames < STREAMS * WRITES {
                let (cmd, sid, payload) = read_frame(&mut far).await;
                if cmd != CMD_PSH {
                    continue;
                }
                let marker = u8::try_from(sid % 251).unwrap();
                assert!(payload[4..].iter().all(|&b| b == marker), "torn frame");
                let seq = u32::from_le_bytes(payload[..4].try_into().unwrap());
                let want = next.entry(sid).or_insert(0);
                assert_eq!(seq, *want, "stream {sid} out of order");
                *want += 1;
                frames += 1;
            }
            next.len()
        });
        let mut writers = Vec::new();
        for n in 0..STREAMS {
            let mut stream = session.open().await.unwrap();
            writers.push(tokio::spawn(async move {
                let marker = u8::try_from((FIRST_STREAM_ID + 2 * n) % 251).unwrap();
                for seq in 0..WRITES {
                    let mut data = vec![marker; 4 + usize::try_from(seq * 37 % 1500).unwrap()];
                    data[..4].copy_from_slice(&seq.to_le_bytes());
                    stream.write_all(&data).await.unwrap();
                }
                stream
            }));
        }
        let seen = tokio::time::timeout(Duration::from_secs(30), reader)
            .await
            .expect("a stream starved")
            .unwrap();
        assert_eq!(seen, usize::try_from(STREAMS).unwrap());
        for writer in writers {
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_session_closed_with_frames_queued_drops_at_most_depth_plus_one() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let task = Task::new();
        let mut accepted = 0;
        for _ in 0..3 {
            tokio::task::yield_now().await;
            while let Poll::Ready(sent) =
                Pin::new(&mut stream).poll_write(&mut task.cx(), &[9; 100])
            {
                sent.unwrap();
                accepted += 1;
            }
        }
        assert!(
            (DEPTH..=DEPTH + 2).contains(&accepted),
            "{accepted} writes taken"
        );
        session.close();
        let mut wire = Vec::new();
        far.read_to_end(&mut wire).await.unwrap();
        let mut delivered = 0;
        let mut rest = &wire[..];
        while let [_, cmd, l0, l1, _, _, _, _, tail @ ..] = rest {
            let len = usize::from(u16::from_le_bytes([*l0, *l1]));
            let Some(tail) = tail.get(len..) else { break };
            delivered += usize::from(*cmd == CMD_PSH);
            rest = tail;
        }
        assert!(
            accepted - delivered <= DEPTH + 1,
            "{accepted} accepted, {delivered} delivered"
        );
        let err = stream.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let err = stream.flush().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn a_frame_a_write_returned_for_goes_out_before_its_streams_fin() {
        let (near, mut far) = duplex(1 << 16);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        for byte in 1..=3 {
            stream.write_all(&[byte; 100]).await.unwrap();
        }
        drop(stream);
        let mut got = Vec::new();
        for _ in 0..5 {
            got.push(read_frame(&mut far).await);
        }
        let id = FIRST_STREAM_ID;
        let want = [
            (CMD_SYN, id, vec![]),
            (CMD_PSH, id, vec![1; 100]),
            (CMD_PSH, id, vec![2; 100]),
            (CMD_PSH, id, vec![3; 100]),
            (CMD_FIN, id, vec![]),
        ];
        assert_eq!(got, want);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_single_session_drains_its_queue_then_ends_the_stream() {
        let (near, mut far) = duplex(64);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::single(Box::new(near), &tasks);
        let mut stream = session.open().await.unwrap();
        for byte in 1..=10 {
            stream.write_all(&[byte; 100]).await.unwrap();
        }
        drop(session);
        let mut got = Vec::new();
        for _ in 0..12 {
            got.push(read_frame(&mut far).await);
        }
        assert_eq!(got[0].0, CMD_SYN);
        for (n, frame) in got[1..11].iter().enumerate() {
            let byte = u8::try_from(n + 1).unwrap();
            assert_eq!(frame, &(CMD_PSH, FIRST_STREAM_ID, vec![byte; 100]));
        }
        assert_eq!(got[11], (CMD_FIN, FIRST_STREAM_ID, vec![]));
        assert_eq!(far.read(&mut [0; 1]).await.unwrap(), 0);
        drop(stream);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_single_session_gives_up_the_drain_after_the_bound() {
        let (near, mut far) = duplex(8);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::single(Box::new(near), &tasks);
        let mut stream = session.open().await.unwrap();
        for byte in 1..=5 {
            stream.write_all(&[byte; 100]).await.unwrap();
        }
        drop(session);
        tokio::time::advance(DRAIN_TIMEOUT + Duration::from_secs(1)).await;
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), far.read_to_end(&mut rest))
            .await
            .expect("the drain outlived its bound")
            .unwrap();
        assert!(rest.len() < 8 + 5 * 108 + 8);
        drop(stream);
    }

    #[tokio::test]
    async fn a_stopped_writer_holds_up_neither_other_writes_nor_fins() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stopped = session.open().await.unwrap();
        let mut other = session.open().await.unwrap();
        let task = Task::new();
        while let Poll::Ready(sent) = Pin::new(&mut stopped).poll_write(&mut task.cx(), &[1; 100]) {
            sent.unwrap();
        }
        let writer = tokio::spawn(async move {
            for byte in 2..5 {
                other.write_all(&[byte; 100]).await.unwrap();
            }
        });
        let id = FIRST_STREAM_ID + 2;
        let seen = tokio::time::timeout(Duration::from_secs(5), async {
            let mut seen = Vec::new();
            loop {
                let (cmd, sid, payload) = read_frame(&mut far).await;
                if sid == id {
                    seen.push((cmd, payload));
                    if cmd == CMD_FIN {
                        return seen;
                    }
                }
            }
        })
        .await
        .expect("a stopped writer held up the streams behind it");
        let want = [
            (CMD_SYN, vec![]),
            (CMD_PSH, vec![2; 100]),
            (CMD_PSH, vec![3; 100]),
            (CMD_PSH, vec![4; 100]),
            (CMD_FIN, vec![]),
        ];
        assert_eq!(seen, want);
        writer.await.unwrap();
        drop(stopped);
    }

    #[test]
    fn a_write_after_a_given_up_flush_is_not_flushed_by_the_old_marker() {
        let (mut half, writer, gate, driver) = dirty();
        let stream = Task::new();
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        assert!(sent(&mut half, psh));
        // The connection takes the frame in progress, the first frame and the first flush, but
        // not the second frame.
        lock(&gate).budget = 8 + 9;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(lock(&gate).flushed);
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        lock(&gate).budget = usize::MAX;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(matches!(
            half.poll_flush(&mut stream.cx()),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn a_flush_after_the_writer_closed_fails_though_nothing_is_unflushed() {
        let (mut half, writer, gate, driver) = dirty();
        lock(&gate).budget = usize::MAX;
        let stream = Task::new();
        assert!(half.poll_flush(&mut stream.cx()).is_pending());
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        let mut idle = Port::new(writer.clone());
        assert!(matches!(
            idle.poll_flush(&mut stream.cx()),
            Poll::Ready(Ok(()))
        ));
        writer.close();
        for port in [&mut half, &mut idle] {
            assert!(matches!(
                port.poll_flush(&mut stream.cx()),
                Poll::Ready(Err(_))
            ));
        }
    }

    #[test]
    fn a_flush_answered_before_the_writer_closed_fails_when_taken_after() {
        let (mut half, writer, gate, driver) = dirty();
        lock(&gate).budget = usize::MAX;
        let given_up = Task::new();
        assert!(half.poll_flush(&mut given_up.cx()).is_pending());
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        assert!(lock(&gate).flushed);
        writer.close();
        let flushed = half.poll_flush(&mut Task::new().cx());
        assert!(matches!(flushed, Poll::Ready(Err(_))));
    }

    /// Queues a FIN the moment it is woken.
    struct FinOnWake {
        writer: Arc<FrameWriter>,
        queued: Mutex<Option<bool>>,
    }

    impl Wake for FinOnWake {
        fn wake(self: Arc<Self>) {
            let sent = self
                .writer
                .send_control(|out| put_frame(out, CMD_FIN, 5, &[]));
            *lock(&self.queued) = Some(sent.is_ok());
        }
    }

    #[test]
    fn a_fin_may_join_a_full_control_queue_while_a_frame_leaves_it() {
        let gate = Arc::new(Mutex::new(Gate {
            budget: usize::MAX,
            flushes: true,
            ..Gate::default()
        }));
        let writer = FrameWriter::new(Box::new(Gated(gate)));
        let answered = Arc::new(FinOnWake {
            writer: writer.clone(),
            queued: Mutex::new(None),
        });
        let mut port = Port::new(writer.clone());
        port.queued();
        let waker = Waker::from(answered.clone());
        assert!(
            port.poll_flush(&mut Context::from_waker(&waker))
                .is_pending()
        );
        for sid in 0..MAX_CONTROL {
            let sid = u32::try_from(sid).unwrap();
            writer
                .send_control(|out| put_frame(out, CMD_SYN, sid, &[]))
                .unwrap();
        }
        assert!(writer.poll_drive(&mut Task::new().cx()).is_pending());
        assert_eq!(*lock(&answered.queued), Some(true));
    }

    #[test]
    fn a_retired_port_gives_back_the_place_it_waited_for() {
        let (writer, gate, driver) = stalled();
        let mut port = Port::new(writer.clone());
        for _ in 0..DEPTH {
            assert!(sent(&mut port, psh));
        }
        let mut ended = Port::new(writer.clone());
        assert!(ended.poll_send(&mut Task::new().cx(), psh).is_pending());
        ended.retire();
        lock(&gate).budget = usize::MAX;
        assert!(writer.poll_drive(&mut driver.cx()).is_pending());
        let mut other = Port::new(writer);
        for _ in 0..DEPTH {
            assert!(sent(&mut other, psh));
        }
        assert!(matches!(
            ended.poll_send(&mut Task::new().cx(), psh),
            Poll::Ready(Err(_))
        ));
    }

    /// Fills the session's queue from `held`, leaves it waiting for a place and ends its
    /// writes, then checks that every place is left to another stream.
    async fn places_left_by_a_write_that_ended(split: bool, peer_fin: bool) {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::new(Box::new(near), &tasks);
        let held = session.open().await.unwrap();
        let mut other = session.open().await.unwrap();
        let held_id = FIRST_STREAM_ID;
        let mut read_half = None;
        let mut held: BoxWrite = if split {
            let (read, write) = held.into_split();
            read_half = Some(read);
            write
        } else {
            Box::new(held)
        };
        let task = Task::new();
        while let Poll::Ready(sent) = Pin::new(&mut held).poll_write(&mut task.cx(), &[1; 10]) {
            sent.unwrap();
        }
        if peer_fin {
            let inbox = lock(&session.core.live).as_ref().unwrap().streams[&held_id].clone();
            far_write
                .write_all(&frame(CMD_FIN, held_id, &[]))
                .await
                .unwrap();
            while !inbox.finned() {
                tokio::task::yield_now().await;
            }
        } else {
            held.shutdown().await.unwrap();
        }
        for _ in 0..DEPTH + 2 + usize::from(!peer_fin) {
            read_frame(&mut far_read).await;
        }
        if peer_fin {
            let wrote = poll_fn(|cx| Pin::new(&mut held).poll_write(cx, &[1; 10])).await;
            assert!(wrote.is_err());
        }
        for _ in 0..DEPTH {
            let wrote = Pin::new(&mut other).poll_write(&mut task.cx(), &[2; 10]);
            assert!(
                matches!(wrote, Poll::Ready(Ok(10))),
                "split {split}, peer fin {peer_fin}"
            );
        }
        drop((held, read_half, other, session));
    }

    #[tokio::test]
    async fn a_write_that_ended_while_waiting_leaves_its_place_to_the_others() {
        for split in [false, true] {
            for peer_fin in [false, true] {
                places_left_by_a_write_that_ended(split, peer_fin).await;
            }
        }
    }

    #[tokio::test]
    async fn a_flush_follows_the_session_closing_on_a_whole_stream_and_on_its_write_half() {
        let (near, _far) = duplex(64);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::new(Box::new(near), &tasks);
        let mut whole = session.open().await.unwrap();
        let (_read, mut half) = session.open().await.unwrap().into_split();
        whole.flush().await.unwrap();
        half.flush().await.unwrap();
        session.close();
        assert!(whole.flush().await.is_err());
        assert!(half.flush().await.is_err());
    }

    /// Sixty-four frames and the FIN take the drain through more than one task budget, and
    /// the stream's own shutdown may have queued the FIN already. The reader sees the bytes in
    /// more than one piece only if the drain gave up the thread in between.
    async fn drained_past_the_task_budget(shut_down_first: bool) {
        let (near, mut far) = duplex(1 << 20);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::single(Box::new(near), &tasks);
        let mut stream = session.open().await.unwrap();
        let mut want = frame(CMD_SYN, FIRST_STREAM_ID, &[]);
        for byte in 0..DEPTH {
            let chunk = [u8::try_from(byte).unwrap(); 10];
            stream.write_all(&chunk).await.unwrap();
            want.extend(frame(CMD_PSH, FIRST_STREAM_ID, &chunk));
        }
        want.extend(frame(CMD_FIN, FIRST_STREAM_ID, &[]));
        if shut_down_first {
            stream.shutdown().await.unwrap();
        }
        let reader = tokio::spawn(async move {
            let (mut got, mut reads, mut piece) = (Vec::new(), 0, vec![0; 1 << 16]);
            while let n @ 1.. = far.read(&mut piece).await.unwrap() {
                got.extend_from_slice(&piece[..n]);
                reads += 1;
            }
            (got, reads)
        });
        drop(session);
        let (got, reads) = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the drain never ended")
            .unwrap();
        assert!(got == want, "shut down first: {shut_down_first}");
        assert!(reads > 1, "the drain never gave up the thread");
        drop(stream);
    }

    #[tokio::test]
    async fn a_dropped_single_session_drains_every_frame_past_the_task_budget() {
        drained_past_the_task_budget(false).await;
        drained_past_the_task_budget(true).await;
    }

    /// Writes valid frames to the session until the connection refuses them.
    async fn connection_released(mut far_write: impl AsyncWrite + Unpin) -> bool {
        let nop = frame(CMD_NOP, 0, &[]);
        tokio::time::timeout(Duration::from_secs(5), async {
            while far_write.write_all(&nop).await.is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn a_closed_session_lets_go_of_its_connection_though_it_is_held() {
        let (near, far) = duplex(64);
        let (_far_read, far_write) = tokio::io::split(far);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::new(Box::new(near), &tasks);
        session.core.close();
        assert!(connection_released(far_write).await);
        drop(session);
    }

    #[tokio::test]
    async fn a_write_error_lets_go_of_the_connection_though_the_session_is_held() {
        struct Refusing(tokio::io::DuplexStream);
        impl AsyncRead for Refusing {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for Refusing {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for Refusing {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        let (near, far) = duplex(64);
        let (_far_read, far_write) = tokio::io::split(far);
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::new(Box::new(Refusing(near)), &tasks);
        let _stream = session.open().await.unwrap();
        assert!(connection_released(far_write).await);
        drop(session);
    }

    /// The connection takes what the stream sent, as the far side of `near` reads it.
    fn read_to_end_in_background(mut far: tokio::io::DuplexStream) {
        tokio::spawn(async move {
            let mut sink = [0u8; 64];
            while far.read(&mut sink).await.is_ok_and(|n| n > 0) {}
        });
    }

    async fn flush_waits_for_the_stream_s_control_frames<W: AsyncWrite + Unpin>(
        case: u8,
        mut w: W,
        far: tokio::io::DuplexStream,
    ) {
        let task = Task::new();
        match case {
            0 => {}
            1 => {
                w.write_all(&[1; 10]).await.unwrap();
                w.flush().await.unwrap();
                w.shutdown().await.unwrap();
            }
            _ => {
                w.write_all(&[1; 10]).await.unwrap();
                assert!(Pin::new(&mut w).poll_flush(&mut task.cx()).is_pending());
                for _ in 0..16 {
                    tokio::task::yield_now().await;
                }
                w.shutdown().await.unwrap();
            }
        }
        let flushed = Pin::new(&mut w).poll_flush(&mut task.cx());
        assert!(flushed.is_pending(), "case {case}");
        read_to_end_in_background(far);
        tokio::time::timeout(Duration::from_secs(5), w.flush())
            .await
            .expect("the flush never finished")
            .unwrap();
    }

    #[tokio::test]
    async fn a_flush_waits_for_the_syn_and_the_fin_of_its_own_stream() {
        for case in 0..3 {
            for split in [false, true] {
                // The third case fills the connection with the SYN and the data, so its FIN
                // stays queued.
                let (near, far) = duplex(if case == 2 { 26 } else { 1 << 16 });
                let tasks = Tasks::current(Default::default(), Default::default());
                let session = SmuxSession::new(Box::new(near), &tasks);
                let stream = session.open().await.unwrap();
                if split {
                    let (read, write) = stream.into_split();
                    flush_waits_for_the_stream_s_control_frames(case, write, far).await;
                    drop(read);
                } else {
                    flush_waits_for_the_stream_s_control_frames(case, stream, far).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn the_driver_gives_up_the_thread_between_queued_flushes() {
        let writer = FrameWriter::new(Box::new(Gated(Arc::default())));
        let mut ports: Vec<_> = (0..300).map(|_| Port::new(writer.clone())).collect();
        let tasks: Vec<_> = ports.iter().map(|_| Task::new()).collect();
        for (port, task) in ports.iter_mut().zip(&tasks) {
            port.queued();
            assert!(port.poll_flush(&mut task.cx()).is_pending());
        }
        let polled = std::future::poll_fn(|cx| Poll::Ready(writer.poll_drive(cx))).await;
        assert!(polled.is_pending());
        let answered = tasks.iter().filter(|task| task.woken() > 0).count();
        assert!(answered > 0, "no flush was answered");
        assert!(answered < ports.len(), "every flush was taken in one poll");
    }

    #[test]
    fn a_new_port_starts_with_nothing_to_flush() {
        let (writer, _gate, _driver) = stalled();
        let mut port = Port::new(writer);
        let task = Task::new();
        assert!(matches!(
            port.poll_flush(&mut task.cx()),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn a_close_racing_a_flush_leaves_the_flush_an_answer() {
        for _ in 0..20_000 {
            let gate = Arc::new(Mutex::new(Gate::default()));
            let writer = FrameWriter::new(Box::new(Gated(gate)));
            let mut port = Port::new(writer.clone());
            assert!(sent(&mut port, psh));
            let start = std::sync::Barrier::new(2);
            let mut port = std::thread::scope(|scope| {
                let flushing = scope.spawn(|| {
                    start.wait();
                    let _ = port.poll_flush(&mut Task::new().cx());
                    port
                });
                start.wait();
                writer.close();
                flushing.join().unwrap()
            });
            let flushed = port.poll_flush(&mut Task::new().cx());
            assert!(matches!(flushed, Poll::Ready(Err(_))));
        }
    }

    /// The connection of a single session, whose read side stalls the session task inside a poll.
    struct Stalling {
        read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        polling: Arc<AtomicBool>,
        shut_while_polling: Arc<AtomicBool>,
    }

    struct StallingRead {
        read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        polling: Arc<AtomicBool>,
        stalled: bool,
    }

    struct StallingWrite {
        write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        polling: Arc<AtomicBool>,
        shut_while_polling: Arc<AtomicBool>,
    }

    impl AsyncRead for StallingRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.stalled {
                self.stalled = true;
                self.polling.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(300));
                self.polling.store(false, Ordering::SeqCst);
            }
            Pin::new(&mut self.read).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for StallingWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.write).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.write).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.polling.load(Ordering::SeqCst) {
                self.shut_while_polling.store(true, Ordering::SeqCst);
            }
            Pin::new(&mut self.write).poll_shutdown(cx)
        }
    }

    impl AsyncRead for Stalling {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.read).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Stalling {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.write).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.write).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.write).poll_shutdown(cx)
        }
    }

    impl Stream for Stalling {
        concord_common::stream_policy!(own: into_split;
            default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

        fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
            let Stalling {
                read,
                write,
                polling,
                shut_while_polling,
            } = *self;
            let read = StallingRead {
                read,
                polling: polling.clone(),
                stalled: false,
            };
            let write = StallingWrite {
                write,
                polling,
                shut_while_polling,
            };
            (Box::new(read), Box::new(write))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dropped_single_session_drains_only_once_its_task_has_ended() {
        let (near, mut far) = duplex(1 << 16);
        let (read, write) = tokio::io::split(near);
        let polling = Arc::new(AtomicBool::new(false));
        let shut_while_polling = Arc::new(AtomicBool::new(false));
        let stalling = Stalling {
            read,
            write,
            polling: polling.clone(),
            shut_while_polling: shut_while_polling.clone(),
        };
        let tasks = Tasks::current(Default::default(), Default::default());
        let session = SmuxSession::single(Box::new(stalling), &tasks);
        let mut stream = session.open().await.unwrap();
        stream.write_all(&[7; 100]).await.unwrap();
        while !polling.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(session);
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), far.read_to_end(&mut got))
            .await
            .expect("the drain never ended")
            .unwrap();
        let mut want = frame(CMD_SYN, FIRST_STREAM_ID, &[]);
        want.extend(frame(CMD_PSH, FIRST_STREAM_ID, &[7; 100]));
        want.extend(frame(CMD_FIN, FIRST_STREAM_ID, &[]));
        assert!(got == want);
        assert!(!shut_while_polling.load(Ordering::SeqCst));
        drop(stream);
    }
}
