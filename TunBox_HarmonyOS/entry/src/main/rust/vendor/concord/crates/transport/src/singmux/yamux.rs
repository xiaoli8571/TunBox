use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxStream, BoxWrite, Tasks};
use futures_util::future::BoxFuture;
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod stream;

use self::stream::YamuxStream;
use super::MuxSession;
use super::inbox::Inbox;
use crate::h2io::{StreamGuard, reserve_stream};
use crate::http1::invalid;

const TYPE_DATA: u8 = 0;
const TYPE_WINDOW_UPDATE: u8 = 1;
const TYPE_PING: u8 = 2;
const TYPE_GO_AWAY: u8 = 3;
const FLAG_SYN: u16 = 1;
const FLAG_ACK: u16 = 2;
const FLAG_FIN: u16 = 4;
const FLAG_RST: u16 = 8;
const PEER_ASSUMED_WINDOW: u32 = 256 * 1024;
const RECV_WINDOW: u32 = 256 * 1024;
const MAX_MESSAGE: u32 = 64 * 1024 - 12;
/// hashicorp/yamux's `KeepAliveInterval` and `ConnectionWriteTimeout` (`mux.go:66-67`).
const KEEPALIVE: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const QUEUE: usize = 64;
/// hashicorp/yamux's `AcceptBacklog` (`mux.go:64`): a peer's SYN past it is reset
/// (`session.go:704-714`), and an open of this end's past it waits (`:169-174`).
const ACCEPT_BACKLOG: usize = 256;
/// metacubex/yamux `dd5f17c0` `mux.go:77` `MaxIncomingStreams`, which hashicorp/yamux lacks: a SYN
/// past this many open streams is reset.
pub const MAX_INCOMING_STREAMS: usize = 1000;
const WRITER_SLOTS: (usize, usize) = (QUEUE, MAX_INCOMING_STREAMS);
const GO_AWAY_NORMAL: u32 = 0;
const GO_AWAY_PROTOCOL_ERROR: u32 = 1;
/// sing-mux's `StreamOpenTimeout`, its `TCPTimeout` (`session.go:148`, `protocol.go:30`).
const STREAM_TIMEOUT: Duration = super::DEFAULT_TCP_TIMEOUT;

fn header(kind: u8, flags: u16, sid: u32, length: u32) -> Vec<u8> {
    let [f0, f1] = flags.to_be_bytes();
    let [s0, s1, s2, s3] = sid.to_be_bytes();
    let [l0, l1, l2, l3] = length.to_be_bytes();
    vec![0, kind, f0, f1, s0, s1, s2, s3, l0, l1, l2, l3]
}

fn opening_frame(flag: u16, sid: u32) -> Vec<u8> {
    let delta = RECV_WINDOW - PEER_ASSUMED_WINDOW;
    header(TYPE_WINDOW_UPDATE, flag, sid, delta)
}

/// What the session writer takes from its queue, in order.
enum Outbound {
    Frame(Vec<u8>),
    /// Answered once every frame queued ahead of it is written and flushed.
    Flushed(oneshot::Sender<()>),
}

impl From<Vec<u8>> for Outbound {
    fn from(frame: Vec<u8>) -> Self {
        Outbound::Frame(frame)
    }
}

type Queued = (Outbound, OwnedSemaphorePermit);

async fn write_frames(mut io: BoxWrite, mut rx: mpsc::Receiver<Queued>) -> io::Result<()> {
    while let Some((next, place)) = rx.recv().await {
        drop(place);
        let frame = match next {
            Outbound::Frame(frame) => frame,
            Outbound::Flushed(done) => {
                let _ = done.send(());
                continue;
            }
        };
        io.write_all(&frame).await?;
        io.flush().await?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Half {
    Open,
    Closed,
}

#[derive(Clone, Copy)]
enum End {
    Live {
        local: Half,
        remote_open: bool,
    },
    /// Both halves dropped before the peer finished: in the table to take its FIN or RST,
    /// as hashicorp/yamux's closed stream awaits them, returning no window.
    Dropped,
    /// The error reported to later writes.
    Gone(io::ErrorKind),
}

struct Flow {
    credit: u32,
    buffered: u32,
    end: End,
    /// Held while a stream this end opened is in the table and the peer has not acknowledged it,
    /// or until both its halves drop.
    syn_slot: Option<SynSlot>,
}

impl Flow {
    fn release_syn_slot(&mut self) {
        self.syn_slot = None;
    }

    fn write_error(&self) -> Option<io::ErrorKind> {
        match self.end {
            End::Live {
                local: Half::Open, ..
            } => None,
            End::Live { .. } | End::Dropped => Some(io::ErrorKind::BrokenPipe),
            End::Gone(kind) => Some(kind),
        }
    }
}

struct Entry {
    sid: u32,
    inbox: Inbox,
    send_window: AtomicU32,
    send_waker: AtomicWaker,
    flow: Mutex<Flow>,
}

impl Entry {
    fn new(sid: u32, syn_slot: Option<SynSlot>) -> Self {
        Self {
            sid,
            inbox: Inbox::default(),
            send_window: AtomicU32::new(PEER_ASSUMED_WINDOW),
            send_waker: AtomicWaker::new(),
            flow: Mutex::new(Flow {
                credit: RECV_WINDOW,
                buffered: 0,
                end: End::Live {
                    local: Half::Open,
                    remote_open: true,
                },
                syn_slot,
            }),
        }
    }

    fn after_fin(&self, local: Half, remote_open: bool) -> End {
        if local == Half::Closed && !remote_open && self.inbox.finned() {
            End::Gone(io::ErrorKind::BrokenPipe)
        } else {
            End::Live { local, remote_open }
        }
    }
}

struct Core {
    streams: Mutex<HashMap<u32, Arc<Entry>>>,
    next_id: AtomicU32,
    /// hashicorp/yamux's `synCh` (`session.go:107`, `:169-174`): an open waits for a place.
    syn_slots: Arc<Semaphore>,
    tx: mpsc::Sender<Queued>,
    room: Arc<Semaphore>,
    controls: Arc<Semaphore>,
    /// Ends the session's tasks, and with them the connection.
    stop: CancellationToken,
    /// The peer has said it takes no more streams; those open carry on.
    remote_go_away: AtomicBool,
    /// The keepalive ping awaiting its acknowledgement.
    ping: Mutex<Option<(u32, oneshot::Sender<()>)>>,
    tasks: Tasks,
    /// Where a peer's SYN goes on a session that serves; None on one that only opens.
    accept: Mutex<Option<mpsc::Sender<BoxStream>>>,
}

impl Core {
    /// A closed session takes no more opens, which `syn_slots` records.
    fn is_closed(&self) -> bool {
        self.syn_slots.is_closed()
    }

    fn close(&self) {
        let streams = {
            let mut streams = lock(&self.streams);
            self.syn_slots.close();
            std::mem::take(&mut *streams)
        };
        self.room.close();
        self.stop.cancel();
        lock(&self.accept).take();
        for entry in streams.values() {
            entry
                .inbox
                .fail(io::ErrorKind::BrokenPipe, "yamux session closed");
            let mut flow = lock(&entry.flow);
            if !matches!(flow.end, End::Gone(_)) {
                flow.end = End::Gone(io::ErrorKind::ConnectionReset);
            }
            flow.release_syn_slot();
            drop(flow);
            entry.send_waker.wake();
        }
    }

    /// Enters a stream into the table, unless the session has closed or, for one the peer
    /// opened, already holds [`MAX_INCOMING_STREAMS`].
    fn register(&self, sid: u32, opened: Opened) -> Admission {
        let mut streams = lock(&self.streams);
        let full = streams.len() >= MAX_INCOMING_STREAMS;
        let std::collections::hash_map::Entry::Vacant(place) = streams.entry(sid) else {
            return Admission::Duplicate;
        };
        let syn_slot = match opened {
            _ if self.is_closed() => return Admission::Refused,
            Opened::Here(slot, guard) => {
                drop(guard);
                Some(slot)
            }
            Opened::ByPeer if full => return Admission::Refused,
            Opened::ByPeer => None,
        };
        let entry = Arc::new(Entry::new(sid, syn_slot));
        place.insert(entry.clone());
        Admission::Taken(entry)
    }

    /// Takes a stream out of the table, freeing its place whether or not it was acknowledged
    /// (hashicorp/yamux `closeStream`, `session.go:721-731`). Leaves a stream the peer has
    /// opened since under the same id.
    fn remove(&self, entry: &Arc<Entry>) {
        let mut streams = lock(&self.streams);
        if streams
            .get(&entry.sid)
            .is_some_and(|held| Arc::ptr_eq(held, entry))
        {
            streams.remove(&entry.sid);
            drop(streams);
            lock(&entry.flow).release_syn_slot();
        }
    }

    /// Runs `expired` on the stream at `deadline`, unless `settled` completes or the session
    /// ends first.
    fn after_stream_timeout(
        self: &Arc<Self>,
        entry: &Arc<Entry>,
        deadline: Instant,
        settled: impl Future<Output: Send> + Send + 'static,
        expired: fn(&Arc<Core>, &Arc<Entry>),
    ) {
        let (core, entry) = (self.clone(), Arc::downgrade(entry));
        self.tasks.spawn_detached(async move {
            if tokio::time::timeout_at(deadline, settled).await.is_err()
                && let Some(entry) = entry.upgrade()
            {
                expired(&core, &entry);
            }
        });
    }

    /// Takes the stream out and tells the peer so with a RST.
    fn reset_removed(&self, entry: &Arc<Entry>) {
        self.remove(entry);
        self.require_control(header(TYPE_WINDOW_UPDATE, FLAG_RST, entry.sid, 0));
    }

    fn enqueue(&self, place: OwnedSemaphorePermit, item: impl Into<Outbound>) -> io::Result<()> {
        self.tx
            .try_send((item.into(), place))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn control(&self, item: impl Into<Outbound>) -> io::Result<()> {
        let place = self
            .controls
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        self.enqueue(place, item)
    }

    fn require_control(&self, item: impl Into<Outbound>) {
        if self.control(item).is_err() {
            self.close();
        }
    }
}

enum Role {
    Client(Arc<AtomicUsize>),
    Server(mpsc::Sender<BoxStream>),
}

pub(super) struct YamuxSession {
    reserved: Arc<AtomicUsize>,
    core: Arc<Core>,
    tasks: Vec<JoinHandle<()>>,
}

impl YamuxSession {
    pub fn client(io: BoxStream, tasks: &Tasks, reserved: Arc<AtomicUsize>) -> Self {
        Self::start(io, Role::Client(reserved), tasks)
    }

    /// A session that takes the streams its peer opens, as `yamux.Server`; its own would
    /// be even.
    pub(super) fn server(io: BoxStream, tasks: &Tasks) -> (Self, mpsc::Receiver<BoxStream>) {
        let (accept, accepted) = mpsc::channel(ACCEPT_BACKLOG);
        (Self::start(io, Role::Server(accept), tasks), accepted)
    }

    pub(super) async fn shutdown(mut self) {
        self.core.close();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }

    fn start(io: BoxStream, role: Role, tasks: &Tasks) -> Self {
        let (first_id, accept, reserved) = match role {
            Role::Client(reserved) => (1, None, reserved),
            Role::Server(accept) => (2, Some(accept), Arc::default()),
        };
        let (read, write) = Box::new(io).into_split();
        // ACKs, PING replies, window updates, FINs and RSTs share MAX_INCOMING_STREAMS control slots.
        let (writes, replies) = WRITER_SLOTS;
        let (tx, rx) = mpsc::channel(writes + replies);
        let stop = tasks.child_token();
        let tasks = tasks.with_stop(stop.clone());
        let core = Arc::new(Core {
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(first_id),
            syn_slots: Arc::new(Semaphore::new(ACCEPT_BACKLOG)),
            tx,
            room: Arc::new(Semaphore::new(writes)),
            controls: Arc::new(Semaphore::new(replies)),
            stop,
            remote_go_away: AtomicBool::new(false),
            ping: Mutex::new(None),
            tasks: tasks.clone(),
            accept: Mutex::new(accept),
        });
        let reader = {
            let core = core.clone();
            tasks.spawn(async move {
                let _ = read_loop(&core, read).await;
                core.close();
            })
        };
        let writer = {
            // Made before the spawn: a writer dropped unpolled closes the session too.
            let guard = CloseOnDrop(core.clone());
            tasks.spawn(async move {
                let _ = write_frames(write, rx).await;
                drop(guard);
            })
        };
        let keepalive = {
            let core = core.clone();
            tasks.spawn(async move { keepalive(&core).await })
        };
        YamuxSession {
            reserved,
            core,
            tasks: vec![reader, writer, keepalive],
        }
    }
}

/// A stream's pending frames die with the writer, so the session does too.
struct CloseOnDrop(Arc<Core>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// hashicorp/yamux's `setOpenTimeout` (`session.go:209-228`): a stream this end opened and
/// the peer has not acknowledged in time closes the session. One this end has half-closed
/// is reset alone instead, so that its place comes free.
fn open_expired(core: &Arc<Core>, entry: &Arc<Entry>) {
    let local = {
        let mut flow = lock(&entry.flow);
        let End::Live {
            local,
            remote_open: true,
        } = flow.end
        else {
            return;
        };
        if flow.syn_slot.is_none() {
            return;
        }
        flow.end = End::Gone(io::ErrorKind::ConnectionReset);
        local
    };
    if local == Half::Open {
        core.close();
        return;
    }
    entry.inbox.fin();
    core.reset_removed(entry);
}

/// hashicorp/yamux's `closeTimeout` (`stream.go:383-396`): a stream dropped before the peer
/// finished is reset if the peer still has not by [`STREAM_TIMEOUT`].
fn close_expired(core: &Arc<Core>, entry: &Arc<Entry>) {
    {
        let mut flow = lock(&entry.flow);
        if !matches!(flow.end, End::Dropped) {
            return;
        }
        flow.end = End::Gone(io::ErrorKind::ConnectionReset);
    }
    core.reset_removed(entry);
}

/// hashicorp/yamux's `keepalive` and `Ping` (`session.go:327-380`): a session whose ping
/// cannot be queued, or is not acknowledged by its id, in time is closed.
async fn keepalive(core: &Core) {
    let mut id = 0u32;
    loop {
        tokio::time::sleep(KEEPALIVE).await;
        if !ping(core, id).await {
            core.close();
            return;
        }
        id = id.wrapping_add(1);
    }
}

async fn ping(core: &Core, id: u32) -> bool {
    let (answer, answered) = oneshot::channel();
    *lock(&core.ping) = Some((id, answer));
    let ping = header(TYPE_PING, FLAG_SYN, 0, id);
    let Ok(Ok(place)) =
        tokio::time::timeout(WRITE_TIMEOUT, core.room.clone().acquire_owned()).await
    else {
        return false;
    };
    if core.enqueue(place, ping).is_err() {
        return false;
    }
    matches!(
        tokio::time::timeout(WRITE_TIMEOUT, answered).await,
        Ok(Ok(()))
    )
}

async fn read_loop(core: &Arc<Core>, mut io: BoxRead) -> io::Result<()> {
    loop {
        let mut raw = [0u8; 12];
        io.read_exact(&mut raw).await?;
        let [version, kind, f0, f1, s0, s1, s2, s3, l0, l1, l2, l3] = raw;
        if version != 0 {
            return Err(invalid("yamux: invalid protocol version"));
        }
        let flags = u16::from_be_bytes([f0, f1]);
        let sid = u32::from_be_bytes([s0, s1, s2, s3]);
        let length = u32::from_be_bytes([l0, l1, l2, l3]);
        match kind {
            TYPE_DATA | TYPE_WINDOW_UPDATE => {
                let entry = if flags & FLAG_SYN != 0 {
                    match accept(core, sid)? {
                        Admission::Taken(entry) => Some(entry),
                        Admission::Refused => None,
                        Admission::Duplicate => {
                            let away = header(TYPE_GO_AWAY, 0, 0, GO_AWAY_PROTOCOL_ERROR);
                            core.control(away)?;
                            let (done, flushed) = oneshot::channel();
                            core.control(Outbound::Flushed(done))?;
                            let _ = tokio::time::timeout(WRITE_TIMEOUT, flushed).await;
                            return Ok(());
                        }
                    }
                } else {
                    lock(&core.streams).get(&sid).cloned()
                };
                handle_stream(core, &mut io, kind, flags, entry, length).await?;
            }
            TYPE_PING if flags & FLAG_SYN != 0 => {
                let ack = header(TYPE_PING, FLAG_ACK, 0, length);
                // A ping reply, unlike stream state, may be lost when all control slots are taken.
                let _ = core.control(ack);
            }
            TYPE_PING => {
                let mut ping = lock(&core.ping);
                if ping.as_ref().is_some_and(|(id, _)| *id == length)
                    && let Some((_, answer)) = ping.take()
                {
                    let _ = answer.send(());
                }
            }
            TYPE_GO_AWAY if length == GO_AWAY_NORMAL => {
                core.remote_go_away.store(true, Ordering::Relaxed);
            }
            TYPE_GO_AWAY => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("yamux: remote sent go away, code {length}"),
                ));
            }
            _ => return Err(invalid("yamux: invalid message type")),
        }
    }
}

enum Incoming {
    Discard,
    Reset,
    Deliver,
}

async fn handle_stream(
    core: &Arc<Core>,
    io: &mut BoxRead,
    kind: u8,
    flags: u16,
    entry: Option<Arc<Entry>>,
    length: u32,
) -> io::Result<()> {
    let data_len = if kind == TYPE_DATA { length } else { 0 };
    let Some(entry) = entry else {
        return discard(io, data_len).await;
    };
    let fin = flags & FLAG_FIN != 0;
    let action = {
        let mut flow = lock(&entry.flow);
        if fin && flags & FLAG_RST == 0 && matches!(flow.end, End::Dropped) {
            flow.end = End::Gone(io::ErrorKind::BrokenPipe);
            drop(flow);
            core.remove(&entry);
            Incoming::Deliver
        } else {
            let action = match &mut flow.end {
                End::Live { .. } | End::Dropped if flags & FLAG_RST != 0 => {
                    flow.end = End::Gone(io::ErrorKind::ConnectionReset);
                    Incoming::Reset
                }
                End::Live {
                    remote_open: false, ..
                } if fin => Incoming::Discard,
                End::Live { remote_open, .. } => {
                    if fin {
                        *remote_open = false;
                    }
                    Incoming::Deliver
                }
                End::Dropped => Incoming::Deliver,
                End::Gone(_) => Incoming::Discard,
            };
            if !matches!(action, Incoming::Discard) && flags & FLAG_ACK != 0 {
                flow.release_syn_slot();
            }
            action
        }
    };
    match action {
        Incoming::Discard => return discard(io, data_len).await,
        Incoming::Reset => {
            entry
                .inbox
                .fail(io::ErrorKind::ConnectionReset, "yamux: stream reset");
            entry.send_waker.wake();
            core.remove(&entry);
            return discard(io, data_len).await;
        }
        Incoming::Deliver => {}
    }
    if kind == TYPE_WINDOW_UPDATE {
        entry.send_window.fetch_add(length, Ordering::Relaxed);
        entry.send_waker.wake();
    } else if length > 0 {
        receive(core, io, &entry, length).await?;
    }
    if fin {
        entry.inbox.fin();
        let mut flow = lock(&entry.flow);
        let end = match flow.end {
            End::Live { local, .. } => Some(entry.after_fin(local, false)),
            End::Dropped | End::Gone(_) => None,
        };
        if let Some(end) = end {
            flow.end = end;
            if matches!(flow.end, End::Gone(_)) {
                drop(flow);
                core.remove(&entry);
            }
        }
    }
    Ok(())
}

async fn receive(
    core: &Arc<Core>,
    io: &mut BoxRead,
    entry: &Arc<Entry>,
    length: u32,
) -> io::Result<()> {
    {
        let mut flow = lock(&entry.flow);
        if length > flow.credit {
            return Err(invalid("yamux: receive window exceeded"));
        }
        flow.credit -= length;
        flow.buffered += length;
    }
    let len = usize::try_from(length).map_err(|_| invalid("yamux: length"))?;
    let mut payload = vec![0; len];
    io.read_exact(&mut payload).await?;
    if !entry.inbox.push(Bytes::from(payload)) {
        return_credit(core, entry, len);
    }
    Ok(())
}

/// A session that only opens resets the stream. One that serves takes it as `incomingStream`
/// (hashicorp/yamux `session.go:671-716`): a client's stream is odd, a duplicate ends the
/// session with a go away, and a SYN past [`MAX_INCOMING_STREAMS`] or the backlog is reset
/// without an acknowledgement, which is sent as soon as the backlog takes the stream.
fn accept(core: &Arc<Core>, sid: u32) -> io::Result<Admission> {
    let accept = lock(&core.accept).clone();
    if let Some(accept) = accept {
        if sid.is_multiple_of(2) {
            return Err(invalid("both yamux endpoints are clients"));
        }
        match core.register(sid, Opened::ByPeer) {
            Admission::Duplicate => return Ok(Admission::Duplicate),
            Admission::Refused => {}
            Admission::Taken(entry) => {
                if let Ok(taken) = accept.try_reserve() {
                    core.control(opening_frame(FLAG_ACK, sid))?;
                    taken.send(Box::new(YamuxStream::new(core.clone(), entry.clone())));
                    return Ok(Admission::Taken(entry));
                }
                core.remove(&entry);
            }
        }
    }
    core.control(header(TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0))?;
    Ok(Admission::Refused)
}

/// A place in `synCh`. Dropping it ends the wait for the open deadline, as hashicorp/yamux's
/// `setOpenTimeout` returns on `establishCh` (`session.go:209-228`).
type SynSlot = (OwnedSemaphorePermit, oneshot::Sender<()>);

enum Opened {
    Here(SynSlot, StreamGuard),
    ByPeer,
}

enum Admission {
    Duplicate,
    Refused,
    Taken(Arc<Entry>),
}

/// Gives the peer back the window of `n` bytes the stream no longer holds, once enough is free.
fn return_credit(core: &Arc<Core>, entry: &Arc<Entry>, n: usize) {
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    let delta = {
        let mut flow = lock(&entry.flow);
        flow.buffered = flow.buffered.saturating_sub(n);
        if !matches!(flow.end, End::Live { local, remote_open } if local == Half::Open || remote_open)
        {
            return;
        }
        let window = flow.credit + flow.buffered;
        let delta = RECV_WINDOW.saturating_sub(window);
        if delta < RECV_WINDOW / 2 {
            return;
        }
        flow.credit += delta;
        delta
    };
    core.require_control(header(TYPE_WINDOW_UPDATE, 0, entry.sid, delta));
}

async fn discard(io: &mut BoxRead, mut left: u32) -> io::Result<()> {
    let mut sink = [0u8; 4096];
    while left > 0 {
        let take = usize::try_from(left).unwrap_or(sink.len()).min(sink.len());
        let Some(window) = sink.get_mut(..take) else {
            return Err(invalid("yamux: discard window"));
        };
        io.read_exact(window).await?;
        left -= u32::try_from(take).unwrap_or(left);
    }
    Ok(())
}

impl Drop for YamuxSession {
    fn drop(&mut self) {
        self.core.close();
    }
}

impl YamuxSession {
    async fn open_stream(&self, guard: StreamGuard) -> io::Result<YamuxStream> {
        if self.core.remote_go_away.load(Ordering::Relaxed) {
            return Err(io::Error::other("yamux: remote sent go away"));
        }
        let slot = self
            .core
            .syn_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let deadline = Instant::now() + STREAM_TIMEOUT;
        let place =
            match tokio::time::timeout_at(deadline, self.core.room.clone().acquire_owned()).await {
                Ok(place) => place.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?,
                Err(_) => {
                    self.core.close();
                    return Err(io::ErrorKind::TimedOut.into());
                }
            };
        let id = self
            .core
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, after)
            .map_err(|_| io::Error::other("yamux: streams exhausted"))?;
        let (waiting, given_up) = oneshot::channel();
        let Admission::Taken(entry) = self.core.register(id, Opened::Here((slot, waiting), guard))
        else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        self.core
            .after_stream_timeout(&entry, deadline, given_up, open_expired);
        let stream = YamuxStream::new(self.core.clone(), entry);
        self.core.enqueue(place, opening_frame(FLAG_SYN, id))?;
        Ok(stream)
    }
}

impl MuxSession for YamuxSession {
    fn reserve(&self) -> StreamGuard {
        reserve_stream(&self.reserved)
    }

    fn open_reserved(&self, guard: StreamGuard) -> BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async move { Ok(Box::new(self.open_stream(guard).await?) as BoxStream) })
    }

    fn streams(&self) -> usize {
        lock(&self.core.streams).len() + self.reserved.load(Ordering::Relaxed)
    }

    fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    fn close(&self) {
        self.core.close();
    }

    fn can_take_new_request(&self) -> bool {
        !self.core.remote_go_away.load(Ordering::Relaxed)
            && after(self.core.next_id.load(Ordering::Relaxed)).is_some()
    }
}

/// The id to hand out after `id`; none when `id` is past the last one hashicorp/yamux hands out
/// (`session.go:176-184`).
fn after(id: u32) -> Option<u32> {
    (id < u32::MAX - 1).then(|| id + 2)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};

    use super::*;

    impl YamuxSession {
        fn new(io: BoxStream, tasks: &Tasks) -> Self {
            Self::client(io, tasks, Arc::default())
        }
    }

    async fn next_header(far: &mut (impl AsyncRead + Unpin)) -> (u8, u16, u32, u32) {
        let mut h = [0u8; 12];
        far.read_exact(&mut h).await.unwrap();
        (
            h[1],
            u16::from_be_bytes([h[2], h[3]]),
            u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        )
    }

    #[tokio::test]
    async fn a_dropped_read_half_still_gives_the_peer_its_window_back() {
        for data_first in [true, false] {
            let (near, far) = duplex(64 * 1024);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let stream = session.open().await.unwrap();
            let (kind, flags, sid, _) = next_header(&mut far_read).await;
            assert_eq!((kind, flags), (TYPE_WINDOW_UPDATE, FLAG_SYN));
            let (read, _write) = stream.into_split();
            let mut wire = Vec::new();
            for _ in 0..RECV_WINDOW / (64 * 1024) {
                wire.extend(header(TYPE_DATA, 0, sid, 64 * 1024));
                wire.extend_from_slice(&[7u8; 64 * 1024]);
            }
            tokio::time::timeout(Duration::from_secs(5), async {
                if data_first {
                    far_write.write_all(&wire).await.unwrap();
                    tokio::task::yield_now().await;
                    drop(read);
                } else {
                    drop(read);
                    far_write.write_all(&wire).await.unwrap();
                }
                let (kind, _, id, delta) = next_header(&mut far_read).await;
                assert_eq!((kind, id), (TYPE_WINDOW_UPDATE, sid));
                assert!(delta >= RECV_WINDOW / 2, "{delta}");
            })
            .await
            .expect("the peer's window stayed spent");
        }
    }

    fn syn(sid: u32) -> Vec<u8> {
        header(TYPE_WINDOW_UPDATE, FLAG_SYN, sid, 0)
    }

    #[tokio::test]
    async fn a_serving_session_resets_streams_past_the_incoming_limit() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let held = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn({
            let held = held.clone();
            async move {
                while let Some(stream) = accepted.recv().await {
                    lock(&held).push(stream);
                }
            }
        });
        let ids = (0..).map(|n: u32| 2 * n + 1);
        let mut wire = Vec::new();
        for sid in ids.clone().take(MAX_INCOMING_STREAMS + 1) {
            wire.extend(syn(sid));
        }
        far_write.write_all(&wire).await.unwrap();
        for sid in ids.clone().take(MAX_INCOMING_STREAMS) {
            assert_eq!(
                next_header(&mut far_read).await,
                (TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0)
            );
        }
        let over = 2 * u32::try_from(MAX_INCOMING_STREAMS).unwrap() + 1;
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_WINDOW_UPDATE, FLAG_RST, over, 0)
        );
        drop(lock(&held).pop());
        // A dropped stream gives up its place once the peer has finished it too.
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_FIN, over - 2, 0))
            .await
            .unwrap();
        far_write.write_all(&syn(over + 2)).await.unwrap();
        loop {
            let (kind, flags, sid, _) = next_header(&mut far_read).await;
            if sid == over + 2 {
                assert_eq!((kind, flags), (TYPE_WINDOW_UPDATE, FLAG_ACK));
                break;
            }
        }
    }

    #[tokio::test]
    async fn a_full_backlog_resets_a_stream_without_acknowledging_it() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, _accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let ids = (0..).map(|n: u32| 2 * n + 1);
        for sid in ids.clone().take(ACCEPT_BACKLOG + 1) {
            far_write.write_all(&syn(sid)).await.unwrap();
        }
        for sid in ids.clone().take(ACCEPT_BACKLOG) {
            assert_eq!(
                next_header(&mut far_read).await,
                (TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0)
            );
        }
        let over = 2 * u32::try_from(ACCEPT_BACKLOG).unwrap() + 1;
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_WINDOW_UPDATE, FLAG_RST, over, 0)
        );
    }

    #[tokio::test]
    async fn an_open_waits_while_the_backlog_of_streams_is_unacknowledged() {
        let (near, far) = duplex(1 << 20);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut held = Vec::new();
        for _ in 0..ACCEPT_BACKLOG {
            held.push(session.open().await.unwrap());
        }
        for (flag, sid) in [(FLAG_ACK, 1), (FLAG_RST, 3)] {
            let mut next = session.open();
            assert!(futures_util::poll!(&mut next).is_pending(), "{flag}");
            far_write
                .write_all(&header(TYPE_WINDOW_UPDATE, flag, sid, 0))
                .await
                .unwrap();
            let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
            held.push(opened.expect("no place came free").unwrap());
        }
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        // Ended by both ends and never acknowledged, with its handle still held.
        held[2].shutdown().await.unwrap();
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_FIN, 5, 0))
            .await
            .unwrap();
        let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
        held.push(opened.expect("a finished stream kept its place").unwrap());
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(held.pop());
        let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
        held.push(opened.expect("a dropped stream kept its place").unwrap());
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        session.close();
        let ended = tokio::time::timeout(Duration::from_secs(1), next).await;
        assert!(ended.expect("the close left an open waiting").is_err());
    }

    #[tokio::test]
    async fn both_fins_free_the_place_when_the_write_half_drops_last() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let (mut read, write) = session.open().await.unwrap().into_split();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_FIN, sid, 0))
            .await
            .unwrap();
        assert_eq!(read.read(&mut [0; 1]).await.unwrap(), 0);
        let mut others = Vec::new();
        for _ in 1..ACCEPT_BACKLOG {
            others.push(session.open().await.unwrap());
        }
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        let capacity = session.core.room.available_permits();
        drop(write);
        assert_eq!(session.core.room.available_permits(), capacity - 1);
        let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
        others.push(opened.expect("a finished stream kept its place").unwrap());
        assert_eq!(session.streams(), ACCEPT_BACKLOG);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unacknowledged_stream_ends_the_connection_with_the_session() {
        let (near, mut far) = duplex(1 << 16);
        let mut session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let _stream = session.open().await.unwrap();
        let ended =
            tokio::time::timeout(2 * STREAM_TIMEOUT, far.read_to_end(&mut Vec::new())).await;
        ended.expect("the connection outlived its session").unwrap();
        assert!(session.is_closed());
        for task in session.tasks.drain(..) {
            let ended = tokio::time::timeout(Duration::from_secs(1), task).await;
            ended.expect("a task outlived its session").unwrap();
        }
        assert!(matches!(
            accept(&session.core, 2),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_stream_a_silent_peer_never_acknowledges_is_reset_alone() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, _far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        stream.shutdown().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        let (_, flags, _, _) = next_header(&mut far_read).await;
        assert_eq!(flags, FLAG_FIN);
        let reset = tokio::time::timeout(2 * STREAM_TIMEOUT, next_header(&mut far_read))
            .await
            .expect("the stream kept its place");
        assert_eq!(reset, (TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0));
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(session.streams(), 0);
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        assert!(!session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_data_body_finishing_after_the_deadline_is_discarded() {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        stream.shutdown().await.unwrap();
        assert_eq!(next_header(&mut far_read).await.1, FLAG_FIN);

        far_write
            .write_all(&header(TYPE_DATA, 0, sid, 1))
            .await
            .unwrap();
        far_write.write_all(b"a").await.unwrap();
        let mut got = [0; 1];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"a");

        let entry = lock(&session.core.streams).get(&sid).cloned().unwrap();
        far_write
            .write_all(&header(TYPE_DATA, 0, sid, 1))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        assert_eq!(lock(&entry.flow).buffered, 1);
        assert_eq!(next_header(&mut far_read).await.1, FLAG_RST);
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        // A delivery that started before expiry can reach the inbox after EOF.
        assert!(!entry.inbox.push(Bytes::from_static(b"late")));
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        far_write.write_all(b"b").await.unwrap();
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 10))
            .await
            .unwrap();
        assert_eq!(next_header(&mut far_read).await.0, TYPE_PING);
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_fin_header_stops_the_open_deadline_while_its_body_arrives() {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut sibling = session.open().await.unwrap();
        let (_, _, sibling_id, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_DATA, FLAG_ACK, sibling_id, 1))
            .await
            .unwrap();
        far_write.write_all(b"a").await.unwrap();
        sibling.read_exact(&mut [0; 1]).await.unwrap();

        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_DATA, FLAG_FIN, sid, 3))
            .await
            .unwrap();
        let entry = lock(&session.core.streams).get(&sid).cloned().unwrap();
        tokio::task::yield_now().await;
        assert_eq!(lock(&entry.flow).buffered, 3);
        tokio::time::sleep(2 * STREAM_TIMEOUT).await;
        assert!(!session.is_closed());

        stream.shutdown().await.unwrap();
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_WINDOW_UPDATE, FLAG_FIN, sid, 0)
        );
        assert_eq!(session.streams(), 2);
        sibling.write_all(b"b").await.unwrap();
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_DATA, 0, sibling_id, 1)
        );
        assert_eq!(far_read.read_u8().await.unwrap(), b'b');
        far_write.write_all(b"end").await.unwrap();
        let mut body = [0; 3];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"end");
        assert_eq!(stream.read(&mut body).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_dropped_write_half_retires_a_peer_finished_stream_even_with_a_full_queue() {
        let (near, far) = duplex(12);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let (mut read, write) = session.open().await.unwrap().into_split();
        let mut others = Vec::new();
        // One frame fills the pipe, one waits in the writer and the rest fill the queue.
        for _ in 0..=QUEUE {
            others.push(session.open().await.unwrap());
            tokio::task::yield_now().await;
        }
        assert_eq!(session.core.room.available_permits(), 0);
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_FIN, 1, 0))
            .await
            .unwrap();
        assert_eq!(read.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(session.streams(), QUEUE + 2);
        drop(write);
        assert_eq!(session.streams(), QUEUE + 1);
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_WINDOW_UPDATE, FLAG_SYN, 1, 0)
        );
        assert_eq!(
            frames_of(1, &mut far_read, &mut far_write).await,
            [(FLAG_FIN, 0)]
        );
        assert_eq!(session.streams(), QUEUE + 1);
    }

    /// Opens streams the peer acknowledges until the stalled session's queue is full.
    async fn fill_queue(
        session: &YamuxSession,
        peer: &mut (impl AsyncWrite + Unpin),
    ) -> Vec<BoxStream> {
        let mut held = Vec::new();
        while session.core.room.available_permits() > 0 {
            let sid = session.core.next_id.load(Ordering::Relaxed);
            held.push(session.open().await.unwrap());
            peer.write_all(&header(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0))
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
        held
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_frees_the_stream_before_its_reset_can_be_queued() {
        // Shutdown uses an ordinary place. Dropping behind a full queue uses a control place.
        for shut_down in [true, false] {
            let (near, far) = duplex(12);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let (mut read, mut write) = session.open().await.unwrap().into_split();
            if shut_down {
                // Queues the FIN; the stalled connection never takes it.
                assert!(stays_pending(write.shutdown()).await);
            }
            let held = fill_queue(&session, &mut far_write).await;
            drop(write);
            tokio::time::sleep(2 * STREAM_TIMEOUT).await;
            assert_eq!(read.read(&mut [0; 1]).await.unwrap(), 0);
            drop(read);
            assert_eq!(session.streams(), held.len());
            assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
            let mut closing = Vec::new();
            loop {
                let (_, flags, sid, _) = next_header(&mut far_read).await;
                if sid == 1 && flags != FLAG_SYN {
                    closing.push(flags);
                    if flags == FLAG_RST {
                        break;
                    }
                }
            }
            assert_eq!(closing, [FLAG_FIN, FLAG_RST], "shutdown={shut_down}");
            far_write
                .write_all(&header(TYPE_PING, FLAG_SYN, 0, 1))
                .await
                .unwrap();
            loop {
                let (kind, flags, sid, length) = next_header(&mut far_read).await;
                if kind == TYPE_PING {
                    assert_eq!((flags, sid, length), (FLAG_ACK, 0, 1));
                    break;
                }
                assert_ne!(sid, 1, "extra frame for the retired stream");
            }
            assert_eq!(session.streams(), held.len());
            assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_reset_waiting_for_the_queue_does_not_delay_another_open_deadline() {
        let (near, far) = duplex(12);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut half_closed = session.open().await.unwrap();
        assert!(stays_pending(half_closed.shutdown()).await);
        let _silent = session.open().await.unwrap();
        let _held = fill_queue(&session, &mut far_write).await;
        tokio::time::sleep(2 * STREAM_TIMEOUT).await;
        assert!(session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_syn_does_not_reach_a_local_stream_with_the_same_id() {
        let (near, mut far) = duplex(64);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far).await;

        let mut refused = header(TYPE_DATA, FLAG_SYN | FLAG_ACK, sid, 1);
        refused.push(b'x');
        far.write_all(&refused).await.unwrap();
        far.write_all(&header(TYPE_PING, FLAG_SYN, 0, 1))
            .await
            .unwrap();
        assert_eq!(
            next_header(&mut far).await,
            (TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0)
        );
        assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, 1));
        assert_eq!(
            session.core.syn_slots.available_permits(),
            ACCEPT_BACKLOG - 1
        );
        let mut got = [0; 1];
        assert!(futures_util::poll!(std::pin::pin!(stream.read(&mut got))).is_pending());
    }

    #[tokio::test]
    async fn a_duplicate_syn_ends_the_session_and_the_stream_it_named() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        far_write.write_all(&syn(1)).await.unwrap();
        next_header(&mut far_read).await;
        let mut stream = accepted.recv().await.unwrap();
        let reading = tokio::spawn(async move { stream.read(&mut [0u8; 1]).await });
        far_write.write_all(&syn(1)).await.unwrap();
        let away = tokio::time::timeout(Duration::from_secs(5), next_header(&mut far_read)).await;
        assert_eq!(
            away.expect("no go away"),
            (TYPE_GO_AWAY, 0, 0, GO_AWAY_PROTOCOL_ERROR)
        );
        let read = tokio::time::timeout(Duration::from_secs(5), reading)
            .await
            .expect("the first stream was left open")
            .unwrap();
        assert!(read.is_err(), "{read:?}");
    }

    #[tokio::test]
    async fn an_even_stream_from_the_client_ends_the_session() {
        let (near, far) = duplex(1 << 16);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        far_write.write_all(&syn(2)).await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), accepted.recv()).await;
        assert!(matches!(next, Ok(None)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_final_frame_delivers_its_payload_before_the_end() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_DATA, FLAG_FIN, sid, 3))
            .await
            .unwrap();
        let mut got = [0u8; 8];
        let early = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut got)).await;
        assert!(early.is_err(), "read ended before the payload: {early:?}");
        far_write.write_all(b"end").await.unwrap();
        let n = stream.read(&mut got).await.unwrap();
        assert_eq!(got.get(..n), Some(&b"end"[..]));
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn opening_past_the_last_id_fails_without_reusing_one() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, _far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        session.core.next_id.store(u32::MAX - 2, Ordering::Relaxed);
        let _last = session.open().await.unwrap();
        assert_eq!(next_header(&mut far_read).await.2, u32::MAX - 2);
        for _ in 0..2 {
            assert!(session.open().await.is_err());
        }
        assert_eq!(session.streams(), 1);
        assert!(!session.can_take_new_request());
    }

    #[tokio::test]
    async fn a_normal_go_away_keeps_open_streams_and_refuses_new_ones() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        let mut wire = header(TYPE_GO_AWAY, 0, 0, GO_AWAY_NORMAL);
        wire.extend(header(TYPE_DATA, FLAG_ACK, sid, 1));
        wire.push(b'x');
        far_write.write_all(&wire).await.unwrap();
        let mut got = [0u8; 1];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"x");
        stream.write_all(b"y").await.unwrap();
        assert_eq!(next_header(&mut far_read).await, (TYPE_DATA, 0, sid, 1));
        assert!(!session.can_take_new_request());
        assert!(session.open().await.is_err());
        assert!(!session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_the_peer_never_acknowledges_closes_the_session_unless_either_end_closed_it() {
        for (settle, closes) in [
            (Some(FLAG_ACK), false),
            (Some(FLAG_FIN), false),
            (Some(FLAG_RST), false),
            (None, false),
            (Some(0), true),
        ] {
            let (near, far) = duplex(1 << 16);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let mut stream = session.open().await.unwrap();
            let (_, _, sid, _) = next_header(&mut far_read).await;
            match settle {
                Some(flags) => far_write
                    .write_all(&header(TYPE_WINDOW_UPDATE, flags, sid, 0))
                    .await
                    .unwrap(),
                None => stream.shutdown().await.unwrap(),
            }
            tokio::time::sleep(STREAM_TIMEOUT + Duration::from_secs(1)).await;
            assert_eq!(session.is_closed(), closes, "{settle:?}");
        }
    }

    /// Answers each keepalive ping with an acknowledgement of `id + offset`.
    async fn answer_pings(
        mut far_read: impl AsyncRead + Unpin,
        mut far_write: impl AsyncWrite + Unpin,
        offset: u32,
    ) {
        loop {
            let mut h = [0u8; 12];
            if far_read.read_exact(&mut h).await.is_err() {
                return;
            }
            let id = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
            if h[1] == TYPE_PING {
                let ack = header(TYPE_PING, FLAG_ACK, 0, id.wrapping_add(offset));
                if far_write.write_all(&ack).await.is_err() {
                    return;
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_takes_only_the_acknowledgement_of_its_own_ping() {
        for (offset, closes) in [(0, false), (1, true)] {
            let (near, far) = duplex(1 << 16);
            let (far_read, far_write) = tokio::io::split(far);
            let (session, _accepted) = YamuxSession::server(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            tokio::spawn(answer_pings(far_read, far_write, offset));
            tokio::time::sleep(3 * KEEPALIVE).await;
            assert_eq!(session.core.is_closed(), closes, "{offset}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_numbers_its_pings_from_zero() {
        let (near, mut far) = duplex(1 << 16);
        let _session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_SYN, 0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_closes_a_session_whose_writes_have_stalled() {
        let (near, far) = duplex(64);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let (session, _accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let pings: Vec<u8> = (0..QUEUE as u32 * 4)
            .flat_map(|id| header(TYPE_PING, FLAG_SYN, 0, id))
            .collect();
        tokio::spawn(async move { far_write.write_all(&pings).await });
        tokio::time::sleep(KEEPALIVE + 2 * WRITE_TIMEOUT).await;
        assert!(session.core.is_closed());
    }

    /// A dropped stream takes what the peer's window still allows without granting more, and leaves the table on the peer's FIN or RST,
    /// or else with a RST at the close timeout.
    #[tokio::test(start_paused = true)]
    async fn a_dropped_stream_awaits_the_peer_until_the_close_timeout_resets_it() {
        for answer in [Some(FLAG_FIN), Some(FLAG_RST), None] {
            let (near, far) = duplex(1 << 20);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &Tasks::current(Default::default(), Default::default()),
            );
            let stream = session.open().await.unwrap();
            let (_, _, sid, _) = next_header(&mut far_read).await;
            far_write
                .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0))
                .await
                .unwrap();
            drop(stream);
            assert_eq!(next_header(&mut far_read).await.1, FLAG_FIN);
            let mut data = header(TYPE_DATA, 0, sid, RECV_WINDOW);
            data.resize(data.len() + RECV_WINDOW as usize, 7);
            far_write.write_all(&data).await.unwrap();
            if let Some(flags) = answer {
                let frame = header(TYPE_WINDOW_UPDATE, flags, sid, 0);
                far_write.write_all(&frame).await.unwrap();
            }
            let ping = header(TYPE_PING, FLAG_SYN, 0, 9);
            far_write.write_all(&ping).await.unwrap();
            assert_eq!(
                next_header(&mut far_read).await,
                (TYPE_PING, FLAG_ACK, 0, 9),
                "{answer:?}"
            );
            let kept = usize::from(answer.is_none());
            assert_eq!(lock(&session.core.streams).len(), kept, "{answer:?}");

            tokio::time::sleep(2 * STREAM_TIMEOUT).await;
            assert_eq!(lock(&session.core.streams).len(), 0, "{answer:?}");
            far_write.write_all(&ping).await.unwrap();
            let mut reset = false;
            loop {
                match next_header(&mut far_read).await {
                    (TYPE_PING, FLAG_ACK, 0, 9) => break,
                    (_, flags, id, _) => reset |= flags & FLAG_RST != 0 && id == sid,
                }
            }
            assert_eq!(reset, answer.is_none(), "{answer:?}");
            assert!(!session.is_closed());
        }
    }

    /// The stream's frames up to the answer to a ping sent now, as (flags, length).
    async fn frames_of(
        sid: u32,
        far_read: &mut (impl AsyncRead + Unpin),
        far_write: &mut (impl AsyncWrite + Unpin),
    ) -> Vec<(u16, u32)> {
        let ping = header(TYPE_PING, FLAG_SYN, 0, 9);
        far_write.write_all(&ping).await.unwrap();
        let mut frames = Vec::new();
        loop {
            match next_header(far_read).await {
                (TYPE_PING, FLAG_ACK, 0, 9) => return frames,
                (_, flags, id, length) if id == sid => frames.push((flags, length)),
                _ => {}
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_dropped_behind_a_full_queue_drains_from_the_drop() {
        #[derive(Debug, PartialEq)]
        enum Then {
            Expires,
            PeerFins,
            PeerResets,
            QueueDrains,
        }
        for then in [
            Then::Expires,
            Then::PeerFins,
            Then::PeerResets,
            Then::QueueDrains,
        ] {
            let (near, far) = duplex(64);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &Tasks::current(Default::default(), Default::default()),
            );
            let stream = session.open().await.unwrap();
            let (_, _, sid, _) = next_header(&mut far_read).await;
            let entry = lock(&session.core.streams).get(&sid).unwrap().clone();
            stall_queue(&session).await;

            drop(stream);
            {
                let flow = lock(&entry.flow);
                assert!(matches!(flow.end, End::Dropped), "{then:?}");
                assert!(flow.syn_slot.is_none(), "{then:?}");
            }
            let mut data = header(TYPE_DATA, 0, sid, RECV_WINDOW);
            data.resize(data.len() + RECV_WINDOW as usize, 7);
            far_write.write_all(&data).await.unwrap();
            match then {
                Then::Expires => tokio::time::sleep(2 * STREAM_TIMEOUT).await,
                Then::PeerFins | Then::PeerResets => {
                    let flag = if then == Then::PeerFins {
                        FLAG_FIN
                    } else {
                        FLAG_RST
                    };
                    far_write
                        .write_all(&header(TYPE_WINDOW_UPDATE, flag, sid, 0))
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    assert_eq!(lock(&session.core.streams).len(), 0);
                }
                Then::QueueDrains => {}
            }

            let sent = frames_of(sid, &mut far_read, &mut far_write).await;
            let expected: &[_] = match then {
                Then::Expires => &[(FLAG_FIN, 0), (FLAG_RST, 0)],
                Then::PeerFins | Then::PeerResets | Then::QueueDrains => &[(FLAG_FIN, 0)],
            };
            assert_eq!(sent, expected, "{then:?}");
            assert_eq!(lock(&entry.flow).credit, 0, "{then:?}");
            assert_eq!(session.streams(), usize::from(then == Then::QueueDrains));
            assert!(!session.is_closed());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_stream_ends_on_a_fin_whose_body_is_still_coming() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        drop(stream);
        assert_eq!(next_header(&mut far_read).await.1, FLAG_FIN);
        let last = header(TYPE_DATA, FLAG_FIN | FLAG_ACK, sid, 4);
        far_write.write_all(&last).await.unwrap();
        tokio::time::sleep(2 * STREAM_TIMEOUT).await;
        assert_eq!(lock(&session.core.streams).len(), 0);
        far_write.write_all(b"tail").await.unwrap();
        assert_eq!(frames_of(sid, &mut far_read, &mut far_write).await, []);
        assert!(!session.is_closed());
    }

    /// Queues pings until the writer, held by an unread connection, takes no more.
    async fn stall_queue(session: &YamuxSession) {
        let filler = header(TYPE_PING, FLAG_ACK, 0, 0);
        loop {
            while let Ok(place) = session.core.room.clone().try_acquire_owned() {
                session.core.enqueue(place, filler.clone()).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            if session.core.room.available_permits() == 0 {
                break;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_write_queue_does_not_hide_a_ping_answer_behind_a_peer_request() {
        for reply in [FLAG_ACK, FLAG_RST] {
            let (near, mut far) = duplex(12);
            let tasks = Tasks::current(Default::default(), Default::default());
            let (session, mut accepted) = if reply == FLAG_ACK {
                let (session, accepted) = YamuxSession::server(Box::new(near), &tasks);
                (session, Some(accepted))
            } else {
                (YamuxSession::new(Box::new(near), &tasks), None)
            };
            let mut ping = std::pin::pin!(ping(&session.core, 7));
            assert!(futures_util::poll!(&mut ping).is_pending());
            assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_SYN, 0, 7));
            stall_queue(&session).await;
            let wire = [
                header(TYPE_PING, FLAG_SYN, 0, 1),
                syn(1),
                header(TYPE_PING, FLAG_SYN, 0, 2),
                header(TYPE_PING, FLAG_ACK, 0, 7),
            ]
            .concat();
            tokio::time::timeout(WRITE_TIMEOUT, async {
                far.write_all(&wire).await.unwrap();
                assert!(ping.await);
            })
            .await
            .expect("the reader waited for the stalled writer");

            let mut stream = accepted
                .as_mut()
                .map(|rx| rx.try_recv().expect("the stream was not handed on"));
            for _ in 0..QUEUE + 2 {
                assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, 0));
            }
            if let Some(stream) = &mut stream {
                stream.write_all(b"x").await.unwrap();
            }
            assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, 1));
            assert_eq!(
                next_header(&mut far).await,
                (TYPE_WINDOW_UPDATE, reply, 1, 0)
            );
            assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, 2));
            if stream.is_some() {
                assert_eq!(next_header(&mut far).await, (TYPE_DATA, 0, 1, 1));
                assert_eq!(far.read_u8().await.unwrap(), b'x');
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_control_queue_still_reads_answers_and_bounds_ping_replies() {
        let (near, mut far) = duplex(12);
        let tracker = tokio_util::task::TaskTracker::new();
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(tracker.clone(), Default::default()),
        );
        let mut ping = std::pin::pin!(ping(&session.core, 7));
        assert!(futures_util::poll!(&mut ping).is_pending());
        assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_SYN, 0, 7));
        stall_queue(&session).await;
        let running = tracker.len();
        let limit = u32::try_from(MAX_INCOMING_STREAMS).unwrap();
        let mut wire = (1..=limit + 2)
            .flat_map(|id| header(TYPE_PING, FLAG_SYN, 0, id))
            .collect::<Vec<_>>();
        wire.extend(header(TYPE_PING, FLAG_ACK, 0, 7));
        tokio::time::timeout(WRITE_TIMEOUT, async {
            far.write_all(&wire).await.unwrap();
            assert!(ping.await);
        })
        .await
        .expect("the ping answer behind the overflow was not read");
        assert_eq!(tracker.len(), running);
        for _ in 0..QUEUE + 2 {
            assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, 0));
        }
        for id in 1..=limit {
            assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, id));
        }
        far.write_all(&header(TYPE_PING, FLAG_SYN, 0, limit + 3))
            .await
            .unwrap();
        assert_eq!(
            next_header(&mut far).await,
            (TYPE_PING, FLAG_ACK, 0, limit + 3)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_a_write_half_closes_the_session_when_even_control_slots_are_full() {
        let (near, mut far) = duplex(12);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let (mut read, write) = session.open().await.unwrap().into_split();
        next_header(&mut far).await;
        stall_queue(&session).await;
        for _ in 0..MAX_INCOMING_STREAMS {
            session
                .core
                .control(header(TYPE_PING, FLAG_ACK, 0, 0))
                .unwrap();
        }
        assert_eq!(session.streams(), 1);
        drop(write);
        assert!(session.is_closed());
        assert_eq!(session.streams(), 0);
        assert_eq!(
            read.read(&mut [0; 1]).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_required_stream_reply_cannot_be_silently_lost_on_overflow() {
        let (near, mut far) = duplex(12);
        let (session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        stall_queue(&session).await;
        let mut wire = header(TYPE_PING, FLAG_SYN, 0, 1).repeat(MAX_INCOMING_STREAMS);
        wire.extend(syn(1));
        tokio::time::timeout(WRITE_TIMEOUT, async {
            far.write_all(&wire).await.unwrap();
            assert!(accepted.recv().await.is_none());
        })
        .await
        .expect("the session waited for a place to queue a required ACK");
        assert!(session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_go_away_ends_at_the_write_deadline() {
        let (near, mut far) = duplex(12);
        let (session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&syn(1)).await.unwrap();
        let _stream = accepted.recv().await.unwrap();
        next_header(&mut far).await;
        stall_queue(&session).await;
        far.write_all(&syn(1)).await.unwrap();
        let start = Instant::now();
        tokio::time::timeout(
            WRITE_TIMEOUT + Duration::from_millis(100),
            session.core.stop.cancelled(),
        )
        .await
        .expect("the writer held the session open");
        assert!(start.elapsed() >= WRITE_TIMEOUT);
        assert!(session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_duplicate_syn_behind_a_full_queue_ends_with_go_away() {
        let (near, mut far) = duplex(12);
        let (session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&syn(1)).await.unwrap();
        let _stream = accepted.recv().await.unwrap();
        assert_eq!(
            next_header(&mut far).await,
            (TYPE_WINDOW_UPDATE, FLAG_ACK, 1, 0)
        );
        stall_queue(&session).await;
        far.write_all(&syn(1)).await.unwrap();
        for _ in 0..QUEUE + 2 {
            assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, 0));
        }
        assert_eq!(
            next_header(&mut far).await,
            (TYPE_GO_AWAY, 0, 0, GO_AWAY_PROTOCOL_ERROR)
        );
        assert_eq!(far.read(&mut [0]).await.unwrap(), 0);
    }

    async fn stays_pending(waiting: impl Future) -> bool {
        tokio::time::timeout(Duration::from_millis(10), waiting)
            .await
            .is_err()
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_the_peer_finished_first_leaves_the_table_when_its_last_half_drops() {
        for (acknowledged, write_last) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let case = (acknowledged, write_last);
            let (near, far) = duplex(64);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &Tasks::current(Default::default(), Default::default()),
            );
            let (read, write) = session.open().await.unwrap().into_split();
            let (_, _, sid, _) = next_header(&mut far_read).await;
            let entry = lock(&session.core.streams).get(&sid).unwrap().clone();
            stall_queue(&session).await;

            let flags = FLAG_FIN | if acknowledged { FLAG_ACK } else { 0 };
            far_write
                .write_all(&header(TYPE_WINDOW_UPDATE, flags, sid, 0))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(
                lock(&entry.flow).syn_slot.is_none(),
                acknowledged,
                "{case:?}"
            );
            if write_last {
                drop(read);
                drop(write);
            } else {
                drop(write);
                drop(read);
            }
            assert_eq!(session.streams(), 0, "{case:?}");
            assert!(lock(&entry.flow).syn_slot.is_none(), "{case:?}");

            let sent = frames_of(sid, &mut far_read, &mut far_write).await;
            assert_eq!(sent, [(FLAG_FIN, 0)], "{case:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_stream_whose_header_both_finishes_and_resets_it_is_reset_once() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        let entry = lock(&session.core.streams).get(&sid).unwrap().clone();
        drop(stream);
        assert!(matches!(lock(&entry.flow).end, End::Dropped));

        let both = header(TYPE_WINDOW_UPDATE, FLAG_FIN | FLAG_RST, sid, 0);
        far_write.write_all(&both).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(session.streams(), 0);
        assert!(matches!(
            lock(&entry.flow).end,
            End::Gone(io::ErrorKind::ConnectionReset)
        ));
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        assert!(!session.is_closed());
        let sent = frames_of(sid, &mut far_read, &mut far_write).await;
        assert_eq!(sent, [(FLAG_FIN, 0)]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_cancelled_before_its_syn_is_queued_leaves_nothing_behind() {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        stall_queue(&session).await;
        let mut opening = Box::pin(session.open());
        assert!(futures_util::poll!(&mut opening).is_pending());
        drop(opening);
        assert_eq!(session.streams(), 0);
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        tokio::time::sleep(2 * STREAM_TIMEOUT).await;
        assert!(!session.is_closed());

        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 9))
            .await
            .unwrap();
        loop {
            match next_header(&mut far_read).await {
                (TYPE_PING, FLAG_ACK, 0, 9) => break,
                (TYPE_PING, ..) => {}
                other => panic!("a frame for a stream never opened: {other:?}"),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_waiting_for_the_queue_shares_the_acknowledgement_deadline() {
        let (near, _far) = duplex(64);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        stall_queue(&session).await;
        let started = tokio::time::Instant::now();
        let error = session.open().await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), STREAM_TIMEOUT);
        assert!(session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn flush_and_shutdown_wait_until_the_connection_has_the_frames() {
        for (shutdown, split, closes) in [
            (false, false, false),
            (false, false, true),
            (false, true, false),
            (true, false, false),
            (true, false, true),
            (true, true, false),
        ] {
            let case = (shutdown, split, closes);
            // Smaller than a header, so that each frame waits for its reader.
            let (near, mut far) = duplex(8);
            let session = YamuxSession::new(
                Box::new(near),
                &Tasks::current(Default::default(), Default::default()),
            );
            let stream = session.open().await.unwrap();
            let (_, _, sid, _) = next_header(&mut far).await;
            let (_read, mut write): (_, BoxWrite) = if split {
                let (read, write) = stream.into_split();
                (Some(read), write)
            } else {
                (None, Box::new(stream))
            };
            write.write_all(&[7; 256]).await.unwrap();
            let mut done = Box::pin(async {
                if shutdown {
                    write.shutdown().await
                } else {
                    write.flush().await
                }
            });
            assert!(stays_pending(&mut done).await, "{case:?}");
            if closes {
                session.core.close();
                let err = done.await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "{case:?}");
                continue;
            }
            assert_eq!(next_header(&mut far).await, (TYPE_DATA, 0, sid, 256));
            let mut body = [0; 256];
            if shutdown {
                far.read_exact(&mut body).await.unwrap();
                assert!(stays_pending(&mut done).await, "{case:?}: the FIN is owed");
                assert_eq!(next_header(&mut far).await.1, FLAG_FIN, "{case:?}");
                done.await.unwrap();
            } else {
                let (flushed, read) = tokio::join!(done, far.read_exact(&mut body));
                flushed.unwrap();
                read.unwrap();
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_abandoned_flush_does_not_answer_for_a_later_write() {
        let (near, mut far) = duplex(64);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        next_header(&mut far).await;
        stream.write_all(&[7; 256]).await.unwrap();
        assert!(stays_pending(stream.flush()).await);
        stream.write_all(&[8; 256]).await.unwrap();

        let mut body = [0; 256];
        next_header(&mut far).await;
        far.read_exact(&mut body).await.unwrap();
        let mut flush = Box::pin(stream.flush());
        assert!(stays_pending(&mut flush).await);
        next_header(&mut far).await;
        let (flushed, read) = tokio::join!(flush, far.read_exact(&mut body));
        flushed.unwrap();
        read.unwrap();
    }

    /// The place a flush was waiting for stays with its write half, as one an abandoned
    /// write waits for does.
    #[tokio::test(start_paused = true)]
    async fn a_flush_abandoned_on_a_full_queue_holds_one_place_and_no_other_stream() {
        let (near, mut far) = duplex(64);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let (_read, mut abandoned) = Box::new(session.open().await.unwrap()).into_split();
        let mut other = session.open().await.unwrap();
        abandoned.write_all(b"x").await.unwrap();
        stall_queue(&session).await;
        assert!(stays_pending(abandoned.flush()).await);

        tokio::spawn(async move { tokio::io::copy(&mut far, &mut tokio::io::sink()).await });
        other.write_all(b"y").await.unwrap();
        other.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(session.core.room.available_permits(), QUEUE - 1);

        drop(abandoned);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(session.core.room.available_permits(), QUEUE);
    }

    #[tokio::test(start_paused = true)]
    async fn an_acknowledged_open_leaves_no_task_waiting_for_its_deadline() {
        let (near, mut far) = duplex(1 << 16);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let session = YamuxSession::new(Box::new(near), &tasks);
        let running = tracker.len();
        let _stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far).await;
        let entry = lock(&session.core.streams).get(&sid).unwrap().clone();
        assert_eq!(tracker.len(), running + 1);
        let ack = header(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0);
        far.write_all(&ack).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(tracker.len(), running);

        // A deadline that elapsed as the acknowledgement arrived does nothing.
        open_expired(&session.core, &entry);
        assert!(!session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn the_acknowledgement_deadlines_end_with_a_session_its_peer_closed() {
        let (near, mut far) = duplex(1 << 16);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let session = YamuxSession::new(Box::new(near), &tasks);
        let _stream = session.open().await.unwrap();
        next_header(&mut far).await;
        drop(session.open().await.unwrap());
        next_header(&mut far).await;
        next_header(&mut far).await;
        drop(far);
        tracker.close();
        let ended = tokio::time::timeout(Duration::from_secs(1), tracker.wait()).await;
        ended.expect("a deadline outlived its session");
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn a_stream_reset_and_opened_again_survives_the_old_one_dropping() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let sid = 3;
        far_write.write_all(&syn(sid)).await.unwrap();
        next_header(&mut far_read).await;
        let mut old = accepted.recv().await.unwrap();
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0))
            .await
            .unwrap();
        far_write.write_all(&syn(sid)).await.unwrap();
        let mut new = accepted.recv().await.unwrap();
        next_header(&mut far_read).await;
        old.shutdown().await.unwrap();
        assert_eq!(
            old.write_all(b"late").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        drop(old);
        new.write_all(b"y").await.unwrap();
        assert_eq!(next_header(&mut far_read).await, (TYPE_DATA, 0, sid, 1));
        let mut body = [0; 1];
        far_read.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"y");
        let mut data = header(TYPE_DATA, 0, sid, 1);
        data.push(b'x');
        far_write.write_all(&data).await.unwrap();
        let mut got = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), new.read_exact(&mut got))
            .await
            .expect("the new stream lost its entry to the old one")
            .unwrap();
        assert_eq!(&got, b"x");
    }

    #[tokio::test]
    async fn data_after_peer_fin_does_not_reopen_the_receive_half() {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_ACK | FLAG_FIN, sid, 0))
            .await
            .unwrap();
        let mut got = [0; 1];
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        far_write
            .write_all(&header(TYPE_DATA, 0, sid, 1))
            .await
            .unwrap();
        far_write.write_all(b"x").await.unwrap();
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 9))
            .await
            .unwrap();
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_PING, FLAG_ACK, 0, 9)
        );
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        stream.write_all(b"y").await.unwrap();
        assert_eq!(next_header(&mut far_read).await, (TYPE_DATA, 0, sid, 1));
    }

    #[tokio::test]
    async fn a_second_fin_is_consumed_without_a_second_end() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        for (flags, body) in [(FLAG_FIN, b"a"), (FLAG_FIN | FLAG_ACK, b"b")] {
            let mut frame = header(TYPE_DATA, flags, sid, 1);
            frame.extend_from_slice(body);
            far_write.write_all(&frame).await.unwrap();
        }
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 9))
            .await
            .unwrap();
        assert_eq!(next_header(&mut far_read).await.0, TYPE_PING);
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"a");
        assert_eq!(
            session.core.syn_slots.available_permits(),
            ACCEPT_BACKLOG - 1
        );

        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0))
            .await
            .unwrap();
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 10))
            .await
            .unwrap();
        assert_eq!(next_header(&mut far_read).await.0, TYPE_PING);
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
    }

    #[tokio::test]
    async fn a_writer_cancelled_before_its_first_poll_still_closes_the_session() {
        let (near, _far) = duplex(12);
        let stop = CancellationToken::new();
        let mut session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), stop.clone()),
        );
        let slot = session.core.syn_slots.clone().try_acquire_owned().unwrap();
        let slot = (slot, oneshot::channel().0);
        let Admission::Taken(held) = session
            .core
            .register(1, Opened::Here(slot, session.reserve()))
        else {
            panic!("stream registration failed");
        };
        stop.cancel();
        for task in session.tasks.drain(..) {
            task.await.unwrap();
        }
        assert!(session.is_closed());
        assert_eq!(session.streams(), 0);
        assert!(lock(&held.flow).syn_slot.is_none());
    }

    #[tokio::test]
    async fn a_stopped_owner_closes_the_session_with_frames_still_owed() {
        let (near, far) = duplex(12);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let stop = tokio_util::sync::CancellationToken::new();
        let mut session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), stop.clone()),
        );
        let (read, write) = session.open().await.unwrap().into_split();
        let _held = fill_queue(&session, &mut far_write).await;
        drop(write);
        assert_eq!(
            session.core.syn_slots.available_permits(),
            ACCEPT_BACKLOG - 1
        );
        stop.cancel();
        for task in session.tasks.drain(..) {
            task.await.unwrap();
        }
        assert!(session.is_closed());
        assert_eq!(session.streams(), 0);
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        drop(read);
    }
}
