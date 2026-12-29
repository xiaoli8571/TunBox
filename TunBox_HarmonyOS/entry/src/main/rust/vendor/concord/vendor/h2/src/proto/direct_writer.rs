// Concord: shared outbound FramedWrite state for opt-in split-I/O client connections.
// Any in-flight frame in `sink` is owned by `sink` (tracked by `flush_pending` + `flush_seq`)
// and driven through a connection-scoped `IoFanout` waker so abandoned callers never stall
// `SplitConnection` or sibling streams.

use crate::codec::FrameSink;
use crate::proto::streams::{Prioritized, StoreKey};

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

/// Connection-scoped fan-out waker so `SplitConnection` and direct-writing streams sharing one
/// `AsyncWrite` never clobber each other's single readiness waker.
struct IoFanout {
    epoch: AtomicU64,
    has_waiters: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl IoFanout {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            epoch: AtomicU64::new(0),
            has_waiters: AtomicBool::new(false),
            wakers: Mutex::new(Vec::new()),
        })
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn register(&self, waker: &Waker, seen_epoch: u64) {
        let mut guard = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        if self.epoch.load(Ordering::Acquire) != seen_epoch {
            drop(guard);
            waker.wake_by_ref();
            return;
        }
        if !guard.iter().any(|existing| existing.will_wake(waker)) {
            guard.push(waker.clone());
        }
        self.has_waiters.store(true, Ordering::Release);
    }

    fn drain_waiters(&self, out: &mut Vec<Waker>) {
        if self.has_waiters.load(Ordering::Acquire) {
            self.take_registered(out);
        }
    }

    fn take_registered(&self, out: &mut Vec<Waker>) {
        let mut guard = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        self.epoch.fetch_add(1, Ordering::Release);
        self.has_waiters.store(false, Ordering::Release);
        out.append(&mut *guard);
    }

    fn wake_all_registered(&self) {
        let mut wakers = Vec::new();
        self.take_registered(&mut wakers);
        wake_all(wakers);
    }
}

impl Wake for IoFanout {
    fn wake(self: Arc<Self>) {
        self.wake_all_registered();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_all_registered();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Open,
    /// `SplitConnection` is closing; buffered frames still finish.
    Closing,
    /// Streams are shut out; the connection may still send control frames, GOAWAY and shutdown.
    ConnOnly,
}

/// What exists only while the write half does.
struct Live<B> {
    phase: Phase,
    sink: Box<dyn FrameSink<Prioritized<B>>>,
    /// Stays true even after `FramedWrite`'s buffer empties while the inner `AsyncWrite::poll_flush`
    /// is still `Pending`.
    flush_pending: bool,
    /// The `IoFanout` epoch the connection task last left a pending poll under.
    conn_io_epoch: Option<u64>,
    /// Set only while `SplitConnection` is parked waiting for an in-flight flush to drain.
    conn_waker: Option<Waker>,
}

pub(crate) struct DirectWriter<B> {
    state: Mutex<DirectWriterState<B>>,
}

pub(crate) struct DirectWriterState<B> {
    // Concord: `None` once dead, so the outbound write half is released at once instead of when
    // the last SendRequest or SendStream drops its Arc<DirectWriter>.
    live: Option<Live<B>>,
    io_fanout: Arc<IoFanout>,
    io_waker: Waker,
    pub(crate) flush_seq: u64,
    /// `poll_write_direct` callers waiting for the sink to become idle.
    write_waiters: VecDeque<(StoreKey, Waker)>,
    /// `poll_flush_direct` callers waiting for `flush_seq` to reach their target.
    flush_waiters: VecDeque<(StoreKey, (u64, Waker))>,
}

impl<B> fmt::Debug for DirectWriter<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectWriter").finish_non_exhaustive()
    }
}

impl<B> DirectWriter<B> {
    pub(crate) fn new(sink: Box<dyn FrameSink<Prioritized<B>>>) -> Self {
        let io_fanout = IoFanout::new();
        let io_waker = Waker::from(io_fanout.clone());
        DirectWriter {
            state: Mutex::new(DirectWriterState {
                live: Some(Live {
                    phase: Phase::Open,
                    sink,
                    flush_pending: false,
                    conn_io_epoch: None,
                    conn_waker: None,
                }),
                io_fanout,
                io_waker,
                flush_seq: 0,
                write_waiters: VecDeque::new(),
                flush_waiters: VecDeque::new(),
            }),
        }
    }

    /// A panic under the lock leaves the sink unusable, so the first caller to see the
    /// poisoned mutex drops it; later callers find a dead writer.
    pub(crate) fn lock(&self) -> MutexGuard<'_, DirectWriterState<B>> {
        self.state.lock().unwrap_or_else(|poisoned| {
            self.state.clear_poison();
            DirectWriterState::drop_sink(poisoned.into_inner());
            self.lock()
        })
    }

    pub(crate) fn needs_flush(&self) -> bool {
        self.lock().needs_flush()
    }

    /// Removes waiters on stream drop, releases the writer, and reports whether
    /// `SplitConnection` must finish an in-flight flush.
    pub(crate) fn on_stream_drop(&self, key: StoreKey) -> bool {
        let mut state = self.lock();
        state.write_waiters.retain(|(k, _)| *k != key);
        state.flush_waiters.retain(|(k, _)| *k != key);
        let needs_flush = state.needs_flush();
        DirectWriterState::release(state);
        needs_flush
    }
}

pub(crate) fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

fn upsert<V>(queue: &mut VecDeque<(StoreKey, V)>, key: StoreKey, value: V) {
    match queue.iter_mut().find(|(k, _)| *k == key) {
        Some((_, slot)) => *slot = value,
        None => queue.push_back((key, value)),
    }
}

impl<B> DirectWriterState<B> {
    pub(crate) fn sink_mut(
        &mut self,
    ) -> io::Result<&mut (dyn FrameSink<Prioritized<B>> + 'static)> {
        match &mut self.live {
            Some(live) => Ok(&mut *live.sink),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    pub(crate) fn phase(&self) -> Option<Phase> {
        self.live.as_ref().map(|live| live.phase)
    }

    pub(crate) fn streams_shut_out(&self) -> bool {
        matches!(self.phase(), Some(Phase::ConnOnly) | None)
    }

    pub(crate) fn begin_closing(&mut self) {
        if let Some(live) = &mut self.live {
            if live.phase == Phase::Open {
                live.phase = Phase::Closing;
            }
        }
    }

    pub(crate) fn needs_flush(&self) -> bool {
        self.live.as_ref().is_some_and(Live::unflushed)
    }

    pub(crate) fn conn_is_watching_io(&self) -> bool {
        let epoch = Some(self.io_fanout.epoch());
        self.live
            .as_ref()
            .is_some_and(|live| live.conn_io_epoch == epoch)
    }

    pub(crate) fn conn_is_waiting(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.conn_waker.is_some())
    }

    pub(crate) fn register_write_waiter(&mut self, key: StoreKey, waker: &Waker) {
        upsert(&mut self.write_waiters, key, waker.clone());
    }

    pub(crate) fn register_flush_waiter(&mut self, key: StoreKey, target: u64, waker: &Waker) {
        upsert(&mut self.flush_waiters, key, (target, waker.clone()));
    }

    pub(crate) fn poll_with_sink<T>(
        &mut self,
        cx: &mut Context,
        f: impl FnOnce(&mut Context, &mut dyn FrameSink<Prioritized<B>>) -> Poll<T>,
    ) -> io::Result<Poll<T>> {
        let epoch = self.io_fanout.epoch();
        let mut io_cx = Context::from_waker(&self.io_waker);
        let Some(live) = &mut self.live else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let poll = f(&mut io_cx, &mut *live.sink);
        if poll.is_pending() {
            live.conn_io_epoch = Some(epoch);
            live.flush_pending = true;
            self.io_fanout.register(cx.waker(), epoch);
        }
        Ok(poll)
    }

    pub(crate) fn poll_flush_sink_for_conn(
        &mut self,
        cx: &mut Context,
        reclaim: impl FnOnce(&mut dyn FrameSink<Prioritized<B>>),
    ) -> Poll<io::Result<()>> {
        let epoch = self.io_fanout.epoch();
        let poll = self.flush_sink_at(epoch, cx, reclaim);
        if let (true, Some(live)) = (poll.is_pending(), &mut self.live) {
            live.conn_io_epoch = Some(epoch);
        }
        poll
    }

    pub(crate) fn poll_flush_sink(
        &mut self,
        cx: &mut Context,
        reclaim: impl FnOnce(&mut dyn FrameSink<Prioritized<B>>),
    ) -> Poll<io::Result<()>> {
        self.flush_sink_at(self.io_fanout.epoch(), cx, reclaim)
    }

    fn flush_sink_at(
        &mut self,
        epoch: u64,
        cx: &mut Context,
        reclaim: impl FnOnce(&mut dyn FrameSink<Prioritized<B>>),
    ) -> Poll<io::Result<()>> {
        let Some(live) = self.live.as_mut().filter(|live| live.unflushed()) else {
            return Poll::Ready(Ok(()));
        };
        live.flush_pending = true;
        let mut io_cx = Context::from_waker(&self.io_waker);
        match live.sink.flush(&mut io_cx) {
            Poll::Pending => {
                self.io_fanout.register(cx.waker(), epoch);
                Poll::Pending
            }
            Poll::Ready(result) => {
                live.flush_pending = false;
                live.conn_io_epoch = None;
                if result.is_ok() {
                    reclaim(&mut *live.sink);
                    self.flush_seq = self.flush_seq.wrapping_add(1);
                }
                Poll::Ready(result)
            }
        }
    }

    fn drain_flushed_waiters(&mut self, out: &mut Vec<Waker>) {
        let seq = self.flush_seq;
        self.flush_waiters.retain(|(_, (target, waker))| {
            let waiting = *target > seq;
            if !waiting {
                out.push(waker.clone());
            }
            waiting
        });
    }

    pub(crate) fn drain_write_waiters(&mut self) -> Vec<Waker> {
        self.write_waiters.drain(..).map(|(_, w)| w).collect()
    }

    /// Wakes satisfied flush waiters and, once `sink` becomes idle, wakes any parked
    /// `SplitConnection` along with queued write waiters so neither an abandoned write future
    /// ahead in the queue nor an idle early-return on the connection task can strand siblings.
    pub(crate) fn release(mut state: MutexGuard<'_, Self>) {
        let mut wakers = Vec::new();
        state.drain_flushed_waiters(&mut wakers);
        if !state.needs_flush() {
            state.io_fanout.drain_waiters(&mut wakers);
            if let Some(w) = state.live.as_mut().and_then(|live| live.conn_waker.take()) {
                wakers.push(w);
            }
            wakers.append(&mut state.drain_write_waiters());
        }
        drop(state);
        wake_all(wakers);
    }

    pub(crate) fn unlock_pending(mut state: MutexGuard<'_, Self>) {
        let mut wakers = Vec::new();
        state.drain_flushed_waiters(&mut wakers);
        drop(state);
        wake_all(wakers);
    }

    /// Drops the write half, closing it at once.
    pub(crate) fn drop_sink(mut state: MutexGuard<'_, Self>) {
        let (live, waiters) = state.take_live();
        drop(state);
        drop(live);
        wake_all(waiters);
    }

    /// Shuts the streams out while the connection keeps the sink.
    pub(crate) fn shut_out_streams(mut state: MutexGuard<'_, Self>) {
        let waiters = state.shut_out_and_take_wakers();
        drop(state);
        wake_all(waiters);
    }

    pub(crate) fn poll_acquire_for_connection(
        &mut self,
        cx: &mut Context,
        reclaim: impl FnOnce(&mut dyn FrameSink<Prioritized<B>>),
    ) -> Poll<io::Result<()>> {
        let poll = self.poll_flush_sink_for_conn(cx, reclaim);
        if let Some(live) = &mut self.live {
            live.conn_waker = poll.is_pending().then(|| cx.waker().clone());
        }
        match poll {
            Poll::Ready(Ok(())) => Poll::Ready(self.sink_mut().map(|_| ())),
            other => other,
        }
    }

    fn shut_out_and_take_wakers(&mut self) -> Vec<Waker> {
        let mut out = Vec::new();
        if let Some(live) = &mut self.live {
            live.phase = Phase::ConnOnly;
            live.conn_io_epoch = None;
            out.extend(live.conn_waker.take());
        }
        out.append(&mut self.drain_write_waiters());
        out.extend(self.flush_waiters.drain(..).map(|(_, (_, w))| w));
        self.io_fanout.drain_waiters(&mut out);
        out
    }

    fn take_live(&mut self) -> (Option<Live<B>>, Vec<Waker>) {
        let out = self.shut_out_and_take_wakers();
        (self.live.take(), out)
    }
}

impl<B> Live<B> {
    fn unflushed(&self) -> bool {
        self.flush_pending || !self.sink.is_write_empty()
    }
}
