//! A connection's buffers and state, shared by Go's calls and the pump that carries it.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;

use concord_common::sync::lock;
use concord_tsnet::{Io, Waker};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::SLOT;

pub(super) struct Slot {
    pub(super) bytes: Box<[u8]>,
    start: usize,
    pub(super) end: usize,
    pub(super) peer: Option<SocketAddr>,
}

/// One direction: filled buffers in order and the empty ones, never more than were made.
struct Lane {
    filled: VecDeque<Slot>,
    empty: Vec<Box<[u8]>>,
}

impl Lane {
    /// No buffers: a pipe gets them once it opened.
    fn new() -> Lane {
        Lane {
            filled: VecDeque::new(),
            empty: Vec::new(),
        }
    }

    fn with_slots(slots: usize) -> Lane {
        Lane {
            filled: VecDeque::with_capacity(slots),
            empty: (0..slots)
                .map(|_| vec![0; SLOT].into_boxed_slice())
                .collect(),
        }
    }

    fn fill(&mut self, bytes: Box<[u8]>, len: usize, peer: Option<SocketAddr>) {
        self.filled.push_back(Slot {
            bytes,
            start: 0,
            end: len,
            peer,
        });
    }

    fn put_bytes(&mut self, data: &[u8]) -> usize {
        let mut taken = 0;
        while taken < data.len() {
            let Some(mut bytes) = self.empty.pop() else {
                break;
            };
            let n = copy(&mut bytes, data.get(taken..).unwrap_or_default());
            self.fill(bytes, n, None);
            taken += n;
        }
        taken
    }

    /// A packet larger than a buffer is dropped.
    fn put_packet(&mut self, data: &[u8], peer: SocketAddr) {
        if data.len() > SLOT {
            return;
        }
        if let Some(mut bytes) = self.empty.pop() {
            let n = copy(&mut bytes, data);
            self.fill(bytes, n, Some(peer));
        }
    }

    fn take_bytes(&mut self, buf: &mut [u8]) -> usize {
        let mut copied = 0;
        while let Some(slot) = self.filled.front_mut() {
            let n = copy(
                buf.get_mut(copied..).unwrap_or_default(),
                slot.bytes.get(slot.start..slot.end).unwrap_or_default(),
            );
            copied += n;
            slot.start += n;
            if slot.start < slot.end {
                break;
            }
            self.recycle_front();
        }
        copied
    }

    /// The front packet, cut to `buf`, and the length of its sender written to `from`.
    fn take_packet(&mut self, buf: &mut [u8], from: &mut [u8]) -> (usize, usize) {
        let Some(slot) = self.filled.front() else {
            return (0, 0);
        };
        let n = copy(buf, slot.bytes.get(..slot.end).unwrap_or_default());
        let from_len = write_peer(from, slot.peer);
        self.recycle_front();
        (n, from_len)
    }

    fn recycle_front(&mut self) {
        if let Some(slot) = self.filled.pop_front() {
            self.empty.push(slot.bytes);
        }
    }
}

pub(super) fn copy(into: &mut [u8], from: &[u8]) -> usize {
    let n = into.len().min(from.len());
    if let (Some(into), Some(from)) = (into.get_mut(..n), from.get(..n)) {
        into.copy_from_slice(from);
    }
    n
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Dialing,
    Open,
    /// Ended on the network side, or its dial did.
    Failed,
    /// Closed by the node or the host (`Via::close`, `Via::close_all`); nothing turns it back.
    Closed,
}

impl Phase {
    fn ended(self) -> Option<Io> {
        match self {
            Phase::Dialing | Phase::Open => None,
            Phase::Failed => Some(Io::Failed),
            Phase::Closed => Some(Io::Closed),
        }
    }
}

struct State {
    datagram: bool,
    phase: Phase,
    inbound: Lane,
    outbound: Lane,
    /// The stream ended after what `inbound` holds.
    eof: bool,
    /// Go's caller waiting to read, and the one waiting to write or for the dial.
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
    fn fail(&mut self) {
        if self.phase != Phase::Closed {
            self.phase = Phase::Failed;
        }
    }
}

/// The directions a change lets go on, as (read, write).
const READ: (bool, bool) = (true, false);
const WRITE: (bool, bool) = (false, true);
const BOTH: (bool, bool) = (true, true);

pub(super) struct Pipe {
    state: Mutex<State>,
    /// Buffers each way once it opened.
    slots: usize,
    /// The pump waiting for packets to send or for an empty buffer to receive into.
    to_send: Notify,
    to_receive: Notify,
    pub(super) gone: CancellationToken,
}

impl Pipe {
    pub(super) fn new(datagram: bool, slots: usize, gone: CancellationToken) -> Pipe {
        Pipe {
            state: Mutex::new(State {
                datagram,
                phase: Phase::Dialing,
                inbound: Lane::new(),
                outbound: Lane::new(),
                eof: false,
                reader: None,
                writer: None,
            }),
            slots,
            to_send: Notify::new(),
            to_receive: Notify::new(),
            gone,
        }
    }

    /// The one way a change reaches Go: `change` runs under the lock and says which directions
    /// it let go on; the callers waiting there are taken with it and woken once it is free.
    fn change(&self, change: impl FnOnce(&mut State) -> (bool, bool)) {
        let mut state = lock(&self.state);
        let (read, write) = change(&mut state);
        let reader = if read { state.reader.take() } else { None };
        let writer = if write { state.writer.take() } else { None };
        drop(state);
        if let Some(waker) = reader.or(writer) {
            waker.wake(reader.is_some(), writer.is_some());
        }
    }

    /// The dial succeeded: the pipe gets its buffers, on the runtime.
    pub(super) fn opened(&self) {
        let (inbound, outbound) = (Lane::with_slots(self.slots), Lane::with_slots(self.slots));
        self.change(|state| {
            if state.phase == Phase::Dialing {
                state.phase = Phase::Open;
                state.inbound = inbound;
                state.outbound = outbound;
            }
            BOTH
        });
    }

    pub(super) fn status(&self, waker: Waker) -> Io {
        let mut state = lock(&self.state);
        match state.phase {
            Phase::Dialing => {
                state.writer = Some(waker);
                Io::Pending
            }
            Phase::Open => Io::Done(0),
            Phase::Failed => Io::Failed,
            Phase::Closed => Io::Closed,
        }
    }

    /// What arrived is read before the pipe's end is.
    pub(super) fn read(&self, buf: &mut [u8], from: &mut [u8], waker: Waker) -> (Io, usize) {
        let mut state = lock(&self.state);
        let read = if !state.inbound.filled.is_empty() {
            if state.datagram {
                state.inbound.take_packet(buf, from)
            } else {
                (state.inbound.take_bytes(buf), 0)
            }
        } else if state.eof {
            (0, 0)
        } else if let Some(ended) = state.phase.ended() {
            return (ended, 0);
        } else {
            state.reader = Some(waker);
            return (Io::Pending, 0);
        };
        drop(state);
        self.to_receive.notify_one();
        (Io::Done(read.0), read.1)
    }

    pub(super) fn write(&self, data: &[u8], to: &str, waker: Waker) -> Io {
        let mut state = lock(&self.state);
        if let Some(ended) = state.phase.ended() {
            return ended;
        }
        let peer = if state.datagram {
            let Ok(peer) = to.parse() else {
                return Io::Failed;
            };
            Some(peer)
        } else {
            None
        };
        if state.outbound.empty.is_empty() {
            state.writer = Some(waker);
            return Io::Pending;
        }
        let taken = match peer {
            Some(peer) => {
                state.outbound.put_packet(data, peer);
                data.len()
            }
            None => state.outbound.put_bytes(data),
        };
        drop(state);
        self.to_send.notify_one();
        Io::Done(taken)
    }

    pub(super) fn close(&self) {
        self.change(|state| {
            state.phase = Phase::Closed;
            BOTH
        });
        self.stop_pump();
    }

    pub(super) fn finish(&self) {
        self.change(|state| {
            state.fail();
            BOTH
        });
        self.stop_pump();
    }

    pub(super) fn stop_pump(&self) {
        self.gone.cancel();
        self.to_send.notify_one();
        self.to_receive.notify_one();
    }

    /// An empty buffer to receive into, once there is one; `None` once the pipe ended.
    pub(super) async fn empty_inbound(&self) -> Option<Box<[u8]>> {
        loop {
            {
                let mut state = lock(&self.state);
                if state.phase.ended().is_some() {
                    return None;
                }
                if let Some(bytes) = state.inbound.empty.pop() {
                    return Some(bytes);
                }
            }
            self.to_receive.notified().await;
        }
    }

    pub(super) fn received(&self, bytes: Box<[u8]>, len: usize, peer: Option<SocketAddr>) {
        self.change(|state| {
            state.inbound.fill(bytes, len, peer);
            READ
        });
    }

    pub(super) fn unused(&self, bytes: Box<[u8]>) {
        lock(&self.state).inbound.empty.push(bytes);
    }

    /// The stream ended, cleanly or not; a failure also ends writing.
    pub(super) fn ended(&self, failed: bool) {
        self.change(|state| {
            state.eof |= !failed;
            if failed {
                state.fail();
            }
            BOTH
        });
    }

    /// The next filled buffer to send; `None` once the pipe ended and all is sent.
    pub(super) async fn next_outbound(&self) -> Option<Slot> {
        loop {
            {
                let mut state = lock(&self.state);
                if let Some(slot) = state.outbound.filled.pop_front() {
                    return Some(slot);
                }
                if state.phase.ended().is_some() {
                    return None;
                }
            }
            self.to_send.notified().await;
        }
    }

    pub(super) fn sent(&self, bytes: Box<[u8]>) {
        self.change(|state| {
            state.outbound.empty.push(bytes);
            WRITE
        });
    }
}

fn write_peer(out: &mut [u8], peer: Option<SocketAddr>) -> usize {
    use std::io::Write as _;
    let Some(peer) = peer else { return 0 };
    let room = out.len();
    let mut cursor = io::Cursor::new(out);
    match write!(cursor, "{peer}") {
        Ok(()) => usize::try_from(cursor.position()).unwrap_or(room),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use concord_tsnet::{take_wakes, test_waker};

    use super::super::{NEXT_CONN, STREAM_SLOTS, TAILNET_PACKET_SLOTS};
    use super::*;

    fn numbered(datagram: bool, slots: usize) -> (Arc<Pipe>, i64, Waker) {
        let conn = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
        let pipe = Arc::new(Pipe::new(datagram, slots, CancellationToken::new()));
        (pipe, conn, test_waker(conn))
    }

    async fn soon<T>(work: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), work)
            .await
            .expect("the pipe never answered")
    }

    #[tokio::test]
    async fn an_empty_read_answers_at_once_and_arriving_data_wakes_it_once() {
        let (pipe, conn, waker) = numbered(false, STREAM_SLOTS);
        pipe.opened();
        let reader = pipe.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(reader.read(&mut [0; 8], &mut [], waker));
        });
        let first = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("a read on an empty pipe waited");
        assert!(matches!(first, (Io::Pending, 0)));
        assert_eq!(take_wakes(conn), (false, false));

        let mut bytes = soon(pipe.empty_inbound()).await.unwrap();
        let n = copy(&mut bytes, b"hi");
        pipe.received(bytes, n, None);
        assert_eq!(take_wakes(conn), (true, false));
        assert!(matches!(
            pipe.read(&mut [0; 8], &mut [], waker),
            (Io::Done(2), 0)
        ));
        assert_eq!(take_wakes(conn), (false, false));
    }

    #[tokio::test]
    async fn a_full_write_answers_at_once_and_a_sent_buffer_wakes_it() {
        let (pipe, conn, waker) = numbered(false, STREAM_SLOTS);
        pipe.opened();
        assert!(matches!(pipe.write(&[1; SLOT], "", waker), Io::Done(SLOT)));
        assert!(matches!(pipe.write(b"more", "", waker), Io::Pending));
        let slot = soon(pipe.next_outbound()).await.unwrap();
        pipe.sent(slot.bytes);
        assert_eq!(take_wakes(conn), (false, true));
        assert!(matches!(pipe.write(b"more", "", waker), Io::Done(4)));
    }

    #[tokio::test]
    async fn a_dialing_pipe_has_no_buffers_and_its_opening_wakes_the_dial() {
        let (pipe, conn, waker) = numbered(true, TAILNET_PACKET_SLOTS);
        {
            let state = lock(&pipe.state);
            assert!(state.inbound.empty.is_empty() && state.outbound.empty.is_empty());
        }
        assert!(matches!(pipe.status(waker), Io::Pending));
        assert!(matches!(
            pipe.write(b"x", "192.0.2.1:1", waker),
            Io::Pending
        ));
        pipe.opened();
        assert_eq!(take_wakes(conn), (false, true));
        assert!(matches!(pipe.status(waker), Io::Done(0)));
    }

    #[tokio::test]
    async fn closing_wakes_a_waiting_read_and_a_late_failure_keeps_it_closed() {
        let (pipe, conn, waker) = numbered(false, STREAM_SLOTS);
        pipe.opened();
        assert!(matches!(
            pipe.read(&mut [0; 8], &mut [], waker),
            (Io::Pending, 0)
        ));
        pipe.close();
        assert_eq!(take_wakes(conn), (true, false));
        pipe.ended(true);
        pipe.finish();
        assert!(matches!(
            pipe.read(&mut [0; 8], &mut [], waker).0,
            Io::Closed
        ));
        assert!(matches!(pipe.write(b"late", "", waker), Io::Closed));
    }

    #[tokio::test]
    async fn what_arrived_is_read_before_the_failure() {
        let (pipe, conn, waker) = numbered(false, STREAM_SLOTS);
        pipe.opened();
        let mut bytes = soon(pipe.empty_inbound()).await.unwrap();
        let n = copy(&mut bytes, b"last");
        pipe.received(bytes, n, None);
        pipe.ended(true);
        assert!(matches!(
            pipe.read(&mut [0; 8], &mut [], waker),
            (Io::Done(4), 0)
        ));
        assert!(matches!(
            pipe.read(&mut [0; 8], &mut [], waker).0,
            Io::Failed
        ));
        let _ = take_wakes(conn);
    }

    #[tokio::test]
    async fn packets_keep_their_peer_an_empty_one_is_sent_and_an_oversized_one_dropped() {
        let (pipe, conn, waker) = numbered(true, TAILNET_PACKET_SLOTS);
        pipe.opened();
        assert!(matches!(
            pipe.write(b"hello", "192.0.2.1:41641", waker),
            Io::Done(5)
        ));
        assert!(matches!(
            pipe.write(&[0; SLOT + 1], "192.0.2.1:41641", waker),
            Io::Done(n) if n == SLOT + 1
        ));
        assert!(matches!(
            pipe.write(b"", "192.0.2.1:41641", waker),
            Io::Done(0)
        ));
        let slot = soon(pipe.next_outbound()).await.unwrap();
        assert_eq!(
            (&slot.bytes[..slot.end], slot.peer),
            (&b"hello"[..], Some("192.0.2.1:41641".parse().unwrap()))
        );
        pipe.sent(slot.bytes);
        let slot = soon(pipe.next_outbound()).await.unwrap();
        assert_eq!(slot.end, 0, "the empty datagram is sent");
        pipe.sent(slot.bytes);
        assert!(lock(&pipe.state).outbound.filled.is_empty());

        let bytes = soon(pipe.empty_inbound()).await.unwrap();
        let n = {
            let mut bytes = bytes;
            let n = copy(&mut bytes, b"reply");
            pipe.received(bytes, n, Some("[2001:db8::1]:3478".parse().unwrap()));
            n
        };
        let (mut buf, mut from) = ([0; 16], [0; 64]);
        let (io, from_len) = pipe.read(&mut buf, &mut from, waker);
        assert!(matches!(io, Io::Done(len) if len == n));
        assert_eq!(&from[..from_len], b"[2001:db8::1]:3478");
        let _ = take_wakes(conn);
    }
}
