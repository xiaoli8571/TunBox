use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Wake, Waker, ready};

use concord_common::CoreError;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, PollSender};

use super::pool::Pool;
use super::reader::FrameReader;
use super::session::{CONTROL_WRITE_TIMEOUT, Role, Session};
use super::writer::{ControlEnd, Out, Payload};
use crate::util::lock;

pub(super) struct SessionCloseGuard(Option<Arc<Session>>);

impl SessionCloseGuard {
    pub(super) fn new(session: Arc<Session>) -> Self {
        Self(Some(session))
    }

    pub(super) fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for SessionCloseGuard {
    fn drop(&mut self) {
        if let Some(session) = self.0.take() {
            session.close();
        }
    }
}

#[derive(Default)]
pub(super) struct OpenWatch(Mutex<Option<JoinHandle<()>>>);

impl OpenWatch {
    pub(super) fn replace(&self, watch: Option<JoinHandle<()>>) {
        let old = std::mem::replace(&mut *lock(&self.0), watch);
        if let Some(old) = old {
            old.abort();
        }
    }

    pub(super) fn disarm(&self) {
        self.replace(None);
    }
}

/// Session-owned reader slot carrying the borrower's `Arc<Flow>` identity so a stale reader or
/// shutdown can never read from or return another stream's lent reader.
#[derive(Default)]
pub(super) enum LentReader {
    #[default]
    Home,
    Lent {
        flow: Arc<Flow>,
        reader: Box<FrameReader>,
    },
    Returned(Box<FrameReader>),
}

impl LentReader {
    pub(super) fn give_back(&mut self, flow: &Arc<Flow>) -> bool {
        match std::mem::take(self) {
            Self::Lent { flow: lent, reader } if Arc::ptr_eq(&lent, flow) => {
                *self = Self::Returned(reader);
                true
            }
            other => {
                *self = other;
                false
            }
        }
    }

    pub(super) fn take_returned(&mut self) -> Option<Box<FrameReader>> {
        match std::mem::take(self) {
            Self::Returned(reader) => Some(reader),
            other => {
                *self = other;
                None
            }
        }
    }
}

pub(super) enum Chunk {
    Data(StreamBuffer),
    /// The session's reader is lent to the stream, holding the stream's next frame.
    Lent,
}

pub(super) struct Entry {
    pub(super) tx: mpsc::Sender<Chunk>,
    pub(super) flow: Arc<Flow>,
}

impl Entry {
    pub(super) fn new(tx: mpsc::Sender<Chunk>, flow: Arc<Flow>) -> Self {
        Entry { tx, flow }
    }
}

pub(super) enum RemoteClose {
    Fin,
    Refused(String),
}

pub(super) enum FlowClose {
    Local,
    Remote(RemoteClose),
    SessionAbort,
}

/// The stream's turn for the session's one queue slot, wanted or held.
#[derive(Default)]
struct WriteSide {
    place: Option<PollSender<Out>>,
    /// The write waiting for it: dropping a `PollSender` wakes nobody.
    waiter: Option<Waker>,
}

/// The tasks waiting for a stream's `SYN` to be queued, one per half. A wait for the queue keeps
/// one waker, so it is given this one, which wakes both.
#[derive(Default)]
struct Halves(Mutex<[Option<Waker>; 2]>);

impl Wake for Halves {
    fn wake(self: Arc<Self>) {
        let waiting = std::mem::take(&mut *lock(&self.0));
        waiting.into_iter().flatten().for_each(Waker::wake);
    }
}

#[derive(Clone, Copy)]
pub(super) enum Half {
    Read,
    Write,
}

/// A `SYN` not queued yet and its turn for the queue, which is the stream's: either half takes
/// it up, and only the stream's end gives it back.
struct Opening {
    open: Payload,
    place: Option<PollSender<Out>>,
    halves: Arc<Halves>,
}

enum FlowState {
    Unopened(Box<Opening>),
    Open(WriteSide),
    CleanEnd,
    RemoteRefused(String),
    Aborted,
}

impl Default for FlowState {
    fn default() -> Self {
        Self::Open(WriteSide::default())
    }
}

impl FlowState {
    fn is_open(&self) -> bool {
        matches!(self, Self::Unopened(_) | Self::Open(_))
    }
}

/// Single owner of per-stream close state and RX-enqueue commitment.
#[derive(Default)]
pub(super) struct Flow {
    /// Taken after the stream table's lock where both are held; nothing takes that one under it.
    gate: Mutex<FlowState>,
    cancel: CancellationToken,
    pub(super) reads: OnceLock<ReadBufferOptions>,
    wrote: AtomicBool,
    pub(super) draining: AtomicBool,
}

impl Flow {
    /// A client stream's flow, whose first read or write is to queue `open`.
    pub(super) fn opening(open: Payload) -> Self {
        Flow {
            gate: Mutex::new(FlowState::Unopened(Box::new(Opening {
                open,
                place: None,
                halves: Arc::default(),
            }))),
            ..Flow::default()
        }
    }

    /// Ready once the stream's `SYN` is queued.
    pub(super) fn poll_open(
        &self,
        cx: &mut Context<'_>,
        half: Half,
        queue: impl FnOnce() -> mpsc::Sender<Out>,
    ) -> Poll<io::Result<()>> {
        let mut gate = lock(&self.gate);
        let opening = match &mut *gate {
            FlowState::Open(_) => return Poll::Ready(Ok(())),
            FlowState::Unopened(opening) => opening,
            _ => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        };
        if let Some(slot) = lock(&opening.halves.0).get_mut(half as usize) {
            *slot = Some(cx.waker().clone());
        }
        let waker = Waker::from(opening.halves.clone());
        let place = opening
            .place
            .get_or_insert_with(|| PollSender::new(queue()));
        ready!(place.poll_reserve(&mut Context::from_waker(&waker)))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let mut queued = Ok(());
        if let FlowState::Unopened(opening) = std::mem::take(&mut *gate) {
            let Opening {
                open, mut place, ..
            } = *opening;
            if let Some(place) = &mut place {
                queued = place
                    .send_item(Out::Payload(open))
                    .map_err(|_| io::ErrorKind::BrokenPipe.into());
            }
            *gate = FlowState::Open(WriteSide {
                place,
                waiter: None,
            });
        }
        drop(gate);
        // The other half may be waiting for this.
        waker.wake();
        Poll::Ready(queued)
    }

    pub(super) fn is_closed(&self) -> bool {
        !lock(&self.gate).is_open()
    }

    pub(super) fn cancelled(&self) -> tokio_util::sync::WaitForCancellationFuture<'_> {
        self.cancel.cancelled()
    }

    /// Whether the stream's `SYN` had been queued, so the peer knows of the stream.
    pub(super) fn close(&self, reason: FlowClose) -> bool {
        let next = match reason {
            FlowClose::Local | FlowClose::Remote(RemoteClose::Fin) => FlowState::CleanEnd,
            FlowClose::Remote(RemoteClose::Refused(message)) => FlowState::RemoteRefused(message),
            FlowClose::SessionAbort => FlowState::Aborted,
        };
        let last = std::mem::replace(&mut *lock(&self.gate), next);
        self.cancel.cancel();
        // Outside the gate, as both run other tasks' wakers.
        match last {
            FlowState::Unopened(opening) => {
                let halves = opening.halves.clone();
                drop(opening);
                halves.wake();
                return false;
            }
            FlowState::Open(WriteSide { place, waiter }) => {
                drop(place);
                if let Some(waiter) = waiter {
                    waiter.wake();
                }
            }
            _ => {}
        }
        true
    }

    /// Ready once the queue has a place for this stream's next frame. The place belongs to the
    /// open state, so a stream that ends gives it back whether or not its writer polls again.
    pub(super) fn poll_place(
        &self,
        cx: &mut Context<'_>,
        queue: impl FnOnce() -> mpsc::Sender<Out>,
    ) -> Poll<io::Result<()>> {
        let mut gate = lock(&self.gate);
        let FlowState::Open(side) = &mut *gate else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let place = side.place.get_or_insert_with(|| PollSender::new(queue()));
        let Poll::Ready(reserved) = place.poll_reserve(cx) else {
            side.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        };
        side.waiter = None;
        Poll::Ready(reserved.map_err(|_| io::ErrorKind::BrokenPipe.into()))
    }

    /// Queues `item` in the place `poll_place` got. `item` runs only if the stream is open.
    pub(super) fn send(&self, item: impl FnOnce() -> Out) -> io::Result<()> {
        match &mut *lock(&self.gate) {
            FlowState::Open(WriteSide {
                place: Some(place), ..
            }) => place
                .send_item(item())
                .map_err(|_| io::ErrorKind::BrokenPipe.into()),
            _ => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    /// The write half is gone, and its place and its wait with it.
    pub(super) fn drop_write_side(&self) {
        let side = match &mut *lock(&self.gate) {
            FlowState::Open(side) => Some(std::mem::take(side)),
            _ => None,
        };
        // Outside the gate: giving the place back wakes the next in line.
        drop(side);
    }

    /// Gives back a place the writer ended up not needing.
    pub(super) fn give_up_place(&self) {
        if let FlowState::Open(side) = &mut *lock(&self.gate)
            && let Some(place) = &mut side.place
        {
            place.abort_send();
        }
    }

    pub(super) fn commit_chunk(&self, permit: mpsc::OwnedPermit<Chunk>, chunk: Chunk) -> bool {
        let gate = lock(&self.gate);
        if !gate.is_open() {
            return false;
        }
        permit.send(chunk);
        true
    }

    pub(super) fn read_eof(&self) -> io::Result<()> {
        match &*lock(&self.gate) {
            FlowState::RemoteRefused(message) => {
                Err(CoreError::TargetRefused(message.clone()).into())
            }
            FlowState::CleanEnd => Ok(()),
            FlowState::Unopened(_) | FlowState::Open(_) | FlowState::Aborted => Err(
                io::Error::new(io::ErrorKind::ConnectionReset, "anytls session closed"),
            ),
        }
    }

    pub(super) fn wrote(&self) {
        if !self.wrote.load(Ordering::Relaxed) {
            self.wrote.store(true, Ordering::Relaxed);
        }
    }

    /// Records a data frame the stream took; true when it has not written since the one before.
    pub(super) fn took(&self) -> bool {
        let draining = !self.wrote.swap(false, Ordering::Relaxed);
        self.draining.store(draining, Ordering::Relaxed);
        draining
    }
}

/// Post-close lifecycle obligation produced directly by `StreamTable` removal.
pub(super) enum ReleaseAction {
    None,
    Close,
    Pool(Arc<Pool>, u64),
}

/// Completed stream removal carrying the exact post-unlock obligations owned by `StreamTable`.
pub(super) struct ClosePlan {
    pub(super) entry: Entry,
    pub(super) release: ReleaseAction,
}

#[cfg(feature = "server")]
pub(super) enum AcceptStream<R> {
    Accepted(R),
    Ignored,
    Rejected,
}

pub(super) type FinRequest = (u32, tokio::time::Instant, ControlEnd);

/// A server takes a stream only while the FIN channel has room for the FIN of every live one,
/// so closing its streams never overflows the channel. A client's full channel ends the session.
pub(super) struct StreamTable {
    pub(super) map: HashMap<u32, Entry>,
    /// The highest id a `SYN` of this session has named. A stream's frames may still be queued
    /// after it closes, so no later stream may take its id.
    pub(super) last_sid: u32,
    fin_tx: mpsc::Sender<FinRequest>,
}

impl StreamTable {
    pub(super) fn new(fin_tx: mpsc::Sender<FinRequest>) -> Self {
        StreamTable {
            map: HashMap::new(),
            last_sid: 0,
            fin_tx,
        }
    }

    pub(super) fn open_entry(&self, sid: u32) -> Option<&Entry> {
        self.map.get(&sid)
    }

    pub(super) fn holds(&self, sid: u32, flow: &Arc<Flow>) -> bool {
        self.open_entry(sid)
            .is_some_and(|entry| Arc::ptr_eq(&entry.flow, flow))
    }

    /// A server takes only increasing ids, so `release_action` retires a session that has
    /// issued the last one.
    pub(super) fn alloc_sid(&mut self) -> u32 {
        self.last_sid = self.last_sid.wrapping_add(1);
        self.last_sid
    }

    fn release_action(&self, role: &Role, pool: Option<&Arc<Pool>>) -> ReleaseAction {
        match role {
            Role::Client(side) => match pool {
                Some(pool) if self.last_sid != u32::MAX && !pool.disable_reuse => {
                    ReleaseAction::Pool(pool.clone(), side.seq)
                }
                _ => ReleaseAction::Close,
            },
            #[cfg(feature = "server")]
            Role::Server(_) => ReleaseAction::None,
        }
    }

    #[cfg(feature = "server")]
    pub(super) fn accept_server_stream<R>(
        &mut self,
        sid: u32,
        make: impl FnOnce() -> (Entry, R),
    ) -> AcceptStream<R> {
        if self.map.contains_key(&sid) {
            tracing::debug!(sid, "anytls: ignoring duplicate active SYN");
            return AcceptStream::Ignored;
        }
        if sid <= self.last_sid {
            return AcceptStream::Rejected;
        }
        self.last_sid = sid;
        if self.map.len() >= self.fin_tx.capacity() {
            return AcceptStream::Rejected;
        }
        let (entry, out) = make();
        self.map.insert(sid, entry);
        AcceptStream::Accepted(out)
    }

    /// Removes `sid`, holding `Entry` alive until AFTER `FlowState` is published so no reader
    /// observes an aborted channel before clean EOF, and enqueues any FIN at this same close
    /// commit point.
    fn finish(
        &mut self,
        sid: u32,
        close: FlowClose,
        role: &Role,
        pool: Option<&Arc<Pool>>,
    ) -> Option<ClosePlan> {
        let entry = self.map.remove(&sid)?;
        let local = matches!(close, FlowClose::Local);
        let refused = matches!(close, FlowClose::Remote(RemoteClose::Refused(_)));
        let opened = entry.flow.close(close);
        let send_fin = opened && (local || refused);
        let mut release = self.release_action(role, pool);
        if send_fin {
            let deadline = tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT;
            // Data this side already reported as written is queued ahead of the FIN, so the
            // writer closes a session that ends here, after sending both.
            let retire = local && matches!(release, ReleaseAction::Close);
            let end = if retire {
                ControlEnd::CloseSession
            } else {
                ControlEnd::KeepOpen
            };
            if let Ok(permit) = self.fin_tx.try_reserve() {
                permit.send((sid, deadline, end));
                if retire {
                    release = ReleaseAction::None;
                }
            } else {
                release = ReleaseAction::Close;
            }
        }
        Some(ClosePlan { entry, release })
    }

    pub(super) fn finish_local(
        &mut self,
        sid: u32,
        flow: &Arc<Flow>,
        role: &Role,
        pool: Option<&Arc<Pool>>,
    ) -> Option<ClosePlan> {
        if !self.holds(sid, flow) {
            return None;
        }
        self.finish(sid, FlowClose::Local, role, pool)
    }

    pub(super) fn finish_remote(
        &mut self,
        sid: u32,
        close: RemoteClose,
        role: &Role,
        pool: Option<&Arc<Pool>>,
    ) -> Option<ClosePlan> {
        self.finish(sid, FlowClose::Remote(close), role, pool)
    }

    pub(super) fn close_all(&mut self) -> Vec<Entry> {
        self.map
            .drain()
            .map(|(_, entry)| {
                entry.flow.close(FlowClose::SessionAbort);
                entry
            })
            .collect()
    }
}
