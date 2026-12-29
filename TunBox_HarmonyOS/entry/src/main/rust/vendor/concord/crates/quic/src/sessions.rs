use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use concord_common::Address;
use concord_common::sync::lock;
use tokio::sync::mpsc;
use tokio::time::Instant;

const QUEUE: usize = 64;
const DEFRAG_TTL: Duration = Duration::from_secs(10);
const MAX_SESSIONS: usize = 512;
const MAX_DEFRAG_ENTRIES: usize = 128;
const MAX_DEFRAG_BYTES: usize = 512 * 1024;

type DefragKey = (u32, u16);

/// Connection-level budgets enforced by [`Sessions`].
struct SessionLimits {
    max_sessions: usize,
    max_defrag_entries: usize,
    max_defrag_bytes: usize,
    max_packet_bytes: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        SessionLimits {
            max_sessions: MAX_SESSIONS,
            max_defrag_entries: MAX_DEFRAG_ENTRIES,
            max_defrag_bytes: MAX_DEFRAG_BYTES,
            max_packet_bytes: usize::from(u16::MAX),
        }
    }
}

/// Heap bytes owned by a stored fragment destination address.
pub trait AddrCost {
    fn heap_bytes(&self) -> usize;
}

impl AddrCost for Address {
    fn heap_bytes(&self) -> usize {
        match self {
            Address::Domain(host, _) if host.is_heap_allocated() => host.capacity(),
            Address::Domain(..) | Address::Socket(_) => 0,
        }
    }
}

impl AddrCost for String {
    fn heap_bytes(&self) -> usize {
        self.capacity()
    }
}

/// `addr` counts only on the first piece of a datagram.
pub struct Fragment<A> {
    pub packet: u16,
    pub index: u8,
    pub total: u8,
    pub addr: Option<A>,
    pub data: Bytes,
}

struct Pending<A> {
    total: u8,
    pieces: Vec<(u8, Bytes)>,
    payload_bytes: usize,
    addr: Option<A>,
    touched: Instant,
}

/// What one more piece costs against the byte budget. Each is charged two slots because a growing
/// `Vec` can hold as many spare slots as used ones.
fn piece_cost<A: AddrCost>(part: &Fragment<A>) -> usize {
    let addr = part.addr.as_ref().filter(|_| part.index == 0);
    2 * size_of::<(u8, Bytes)>() + part.data.len() + addr.map_or(0, AddrCost::heap_bytes)
}

impl<A: AddrCost> Pending<A> {
    fn held(&self) -> usize {
        size_of::<Self>()
            + self.pieces.len() * 2 * size_of::<(u8, Bytes)>()
            + self.payload_bytes
            + self.addr.as_ref().map_or(0, AddrCost::heap_bytes)
    }

    fn push(&mut self, part: Fragment<A>) {
        if part.index == 0 {
            self.addr = part.addr;
        }
        self.payload_bytes += part.data.len();
        // A slice would keep the whole receive buffer alive.
        self.pieces
            .push((part.index, Bytes::copy_from_slice(&part.data)));
    }

    fn assemble(mut self) -> Option<(A, Bytes)> {
        if self.payload_bytes == 0 {
            return None;
        }
        self.pieces.sort_unstable_by_key(|(index, _)| *index);
        let mut whole = Vec::with_capacity(self.payload_bytes);
        for (_, piece) in &self.pieces {
            whole.extend_from_slice(piece);
        }
        self.addr.map(|addr| (addr, Bytes::from(whole)))
    }
}

struct Entry {
    generation: u64,
    queue: mpsc::Sender<(Address, Bytes)>,
}

struct State<A> {
    sessions: HashMap<u32, Entry>,
    pending: HashMap<DefragKey, Pending<A>>,
    next_generation: u64,
    closed: bool,
}

impl<A: AddrCost> State<A> {
    fn evict(&mut self, id: u32) {
        if self.sessions.remove(&id).is_some() {
            self.pending.retain(|&(session, _), _| session != id);
        }
    }

    /// Stores one piece and takes out the packet it completes.
    fn reassemble(
        &mut self,
        key: DefragKey,
        part: Fragment<A>,
        limits: &SessionLimits,
    ) -> Option<Pending<A>> {
        let total = part.total;
        if part.index >= total {
            return None;
        }
        let now = Instant::now();
        let mut held = 0;
        self.pending.retain(|&id, entry| {
            let keep = now.duration_since(entry.touched) < DEFRAG_TTL
                && (id != key || entry.total == total);
            if keep {
                held += entry.held();
            }
            keep
        });
        let room = limits.max_defrag_bytes.saturating_sub(held);
        let cost = piece_cost(&part);
        if let Some(entry) = self.pending.get_mut(&key) {
            entry.touched = now;
            if entry.pieces.iter().any(|(index, _)| *index == part.index) {
                return None;
            }
            if entry.payload_bytes + part.data.len() > limits.max_packet_bytes {
                self.pending.remove(&key);
                return None;
            }
            if cost > room {
                return None;
            }
            entry.push(part);
        } else {
            if self.pending.len() >= limits.max_defrag_entries
                || size_of::<Pending<A>>() + cost > room
            {
                return None;
            }
            let mut entry = Pending {
                total,
                pieces: Vec::new(),
                payload_bytes: 0,
                addr: None,
                touched: now,
            };
            entry.push(part);
            self.pending.insert(key, entry);
        }
        if self.pending.get(&key)?.pieces.len() < usize::from(total) {
            return None;
        }
        self.pending.remove(&key)
    }
}

trait SessionOwner: Send + Sync {
    fn remove_instance(&self, id: u32, generation: u64);
}

/// Receives assembled datagrams for one registered session and releases its slot on drop.
pub struct Inbox {
    rx: mpsc::Receiver<(Address, Bytes)>,
    owner: Weak<dyn SessionOwner>,
    id: u32,
    generation: u64,
}

impl Inbox {
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Address, Bytes)>> {
        self.rx.poll_recv(cx)
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.remove_instance(self.id, self.generation);
        }
    }
}

struct SessionsInner<A> {
    state: Mutex<State<A>>,
    limits: SessionLimits,
}

impl<A: AddrCost + Send + 'static> SessionOwner for SessionsInner<A> {
    fn remove_instance(&self, id: u32, generation: u64) {
        let mut state = lock(&self.state);
        if state
            .sessions
            .get(&id)
            .is_some_and(|e| e.generation == generation)
        {
            state.evict(id);
        }
    }
}

pub struct Sessions<A> {
    inner: Arc<SessionsInner<A>>,
}

impl<A: AddrCost + Send + 'static> Default for Sessions<A> {
    fn default() -> Self {
        Self::with_limits(SessionLimits::default())
    }
}

impl<A: AddrCost + Send + 'static> Sessions<A> {
    /// Uses the default connection budgets with a protocol-specific packet limit.
    pub fn new(max_packet_bytes: usize) -> Self {
        Self::with_limits(SessionLimits {
            max_packet_bytes,
            ..SessionLimits::default()
        })
    }

    fn with_limits(limits: SessionLimits) -> Self {
        Sessions {
            inner: Arc::new(SessionsInner {
                state: Mutex::new(State {
                    sessions: HashMap::new(),
                    pending: HashMap::new(),
                    next_generation: 1,
                    closed: false,
                }),
                limits,
            }),
        }
    }

    /// Opens a session under the id `pick` returns; `pick` is told which ids are taken.
    pub fn register(
        &self,
        pick: impl FnOnce(&dyn Fn(u32) -> bool) -> Option<u32>,
    ) -> Option<(u32, Inbox)> {
        let mut state = lock(&self.inner.state);
        if state.closed {
            return None;
        }
        let id = pick(&|id| state.sessions.contains_key(&id))?;
        if state.sessions.contains_key(&id)
            || state.sessions.len() >= self.inner.limits.max_sessions
        {
            return None;
        }
        let generation = state.next_generation;
        state.next_generation += 1;
        let (queue, rx) = mpsc::channel(QUEUE);
        state.sessions.insert(id, Entry { generation, queue });
        let owner: Weak<dyn SessionOwner> =
            Arc::downgrade(&(Arc::clone(&self.inner) as Arc<dyn SessionOwner>));
        Some((
            id,
            Inbox {
                rx,
                owner,
                id,
                generation,
            },
        ))
    }

    /// Removes the current session registered under `id` (protocol-level Dissociate).
    pub fn remove(&self, id: u32) {
        lock(&self.inner.state).evict(id);
    }

    /// Closes admission and clears all active sessions and pending fragments atomically.
    pub fn close(&self) {
        let mut state = lock(&self.inner.state);
        state.closed = true;
        state.sessions.clear();
        state.pending.clear();
    }

    pub fn deliver(&self, id: u32, part: Fragment<A>, resolve: impl FnOnce(A) -> Option<Address>) {
        let limits = &self.inner.limits;
        if part.data.len() > limits.max_packet_bytes {
            return;
        }
        let mut state = lock(&self.inner.state);
        let Some(queue) = state.sessions.get(&id).map(|e| e.queue.clone()) else {
            return;
        };
        let whole = if part.total <= 1 {
            drop(state);
            part.addr.map(|addr| (addr, part.data))
        } else {
            let done = state.reassemble((id, part.packet), part, limits);
            drop(state);
            done.and_then(Pending::assemble)
        };
        if let Some((addr, data)) = whole
            && let Some(addr) = resolve(addr)
        {
            let _ = queue.try_send((addr, data));
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "unit tests"
)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Barrier;

    use super::*;

    impl AddrCost for &'static str {
        fn heap_bytes(&self) -> usize {
            0
        }
    }

    async fn recv(inbox: &mut Inbox) -> Option<(Address, Bytes)> {
        poll_fn(|cx| inbox.poll_recv(cx)).await
    }

    /// Never waits: a datagram that was not reassembled fails the test instead of hanging it.
    fn queued(inbox: &mut Inbox) -> Option<(Address, Bytes)> {
        match inbox.poll_recv(&mut Context::from_waker(std::task::Waker::noop())) {
            Poll::Ready(item) => item,
            Poll::Pending => None,
        }
    }

    fn held<A: AddrCost>(sessions: &Sessions<A>) -> usize {
        lock(&sessions.inner.state)
            .pending
            .values()
            .map(Pending::held)
            .sum()
    }

    fn pending<A>(sessions: &Sessions<A>) -> usize {
        lock(&sessions.inner.state).pending.len()
    }

    fn registered<A>(sessions: &Sessions<A>) -> usize {
        lock(&sessions.inner.state).sessions.len()
    }

    fn piece_id(
        packet: u16,
        index: u8,
        total: u8,
        addr: Option<&'static str>,
        data: &'static [u8],
    ) -> Fragment<&'static str> {
        Fragment {
            packet,
            index,
            total,
            addr,
            data: Bytes::from_static(data),
        }
    }

    fn piece(
        index: u8,
        total: u8,
        addr: Option<&'static str>,
        data: &'static [u8],
    ) -> Fragment<&'static str> {
        piece_id(9, index, total, addr, data)
    }

    fn resolve(host: &'static str) -> Option<Address> {
        Some(Address::new(host, 53))
    }

    #[tokio::test]
    async fn fragments_join_in_any_order_and_the_first_names_the_address() {
        let sessions = Sessions::<&'static str>::default();
        let (id, mut inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(id, piece(2, 3, Some("c"), b"cc"), resolve);
        sessions.deliver(id, piece(1, 3, None, b"bb"), resolve);
        sessions.deliver(id, piece(2, 3, Some("z"), b"zz"), resolve);
        sessions.deliver(id, piece(0, 3, Some("a"), b"aa"), resolve);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, whole) = match inbox.poll_recv(&mut cx) {
            Poll::Ready(Some(pkt)) => pkt,
            other => panic!("expected reassembled datagram immediately, got {other:?}"),
        };
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(&whole[..], b"aabbcc");
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test]
    async fn single_packet_respects_max_packet_bytes_and_stray_index_is_dropped() {
        let sessions = Sessions::<&'static str>::new(4);
        let (id, mut inbox) = sessions.register(|_| Some(1)).unwrap();

        // Single packet within limit passes through zero-copy without touching defrag.
        let backing = Bytes::from(vec![b'x'; 4]);
        let ptr = backing.as_ptr();
        sessions.deliver(
            id,
            Fragment {
                packet: 1,
                index: 0,
                total: 1,
                addr: Some("a"),
                data: backing,
            },
            resolve,
        );
        let (addr, got) = recv(&mut inbox).await.unwrap();
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(got.as_ptr(), ptr);

        // Single packet exceeding max_packet_bytes is rejected on the common path.
        sessions.deliver(id, piece(0, 1, Some("a"), b"12345"), resolve);
        // Stray fragment index >= total is dropped.
        sessions.deliver(id, piece(2, 2, Some("a"), b"x"), resolve);
        // All-empty fragmented datagram is dropped.
        sessions.deliver(id, piece_id(2, 0, 2, Some("a"), b""), resolve);
        sessions.deliver(id, piece_id(2, 1, 2, None, b""), resolve);

        sessions.close();
        assert!(recv(&mut inbox).await.is_none());
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test]
    async fn a_session_gets_its_datagrams_and_a_taken_id_is_skipped() {
        let sessions = Sessions::<&'static str>::default();
        let (first, mut a) = sessions.register(|taken| (!taken(1)).then_some(1)).unwrap();
        let (second, mut b) = sessions
            .register(|taken| (1..).find(|id| !taken(*id)))
            .unwrap();
        assert_eq!((first, second), (1, 2));
        sessions.deliver(second, piece(0, 1, Some("b"), b"hi"), resolve);
        let (addr, data) = recv(&mut b).await.unwrap();
        assert_eq!((addr, &data[..]), (Address::new("b", 53), &b"hi"[..]));
        sessions.close();
        assert!(recv(&mut a).await.is_none());
    }

    #[tokio::test]
    async fn session_quota_enforces_cap_releases_and_readmits() {
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 2,
            ..SessionLimits::default()
        });
        assert_eq!(sessions.inner.limits.max_sessions, 2);
        let (_, inbox1) = sessions.register(|_| Some(1)).unwrap();
        let (_, inbox2) = sessions.register(|_| Some(2)).unwrap();
        assert!(sessions.register(|_| Some(3)).is_none());
        assert_eq!(registered(&sessions), 2);

        // Dropping an Inbox releases its exact slot and returns quota.
        drop(inbox1);
        assert_eq!(registered(&sessions), 1);
        let (_, _inbox3) = sessions.register(|_| Some(3)).unwrap();
        assert_eq!(registered(&sessions), 2);

        drop(inbox2);
        assert_eq!(registered(&sessions), 1);
        sessions.close();
        assert_eq!(registered(&sessions), 0);
    }

    #[tokio::test]
    async fn close_atomically_blocks_concurrent_register_and_zeros_all_quotas() {
        let sessions = Arc::new(Sessions::<&'static str>::default());
        let (id, _inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(id, piece_id(10, 0, 3, Some("a"), b"hello"), resolve);

        let ready = Arc::new(Barrier::new(2));
        let after_close = Arc::new(Barrier::new(2));
        let s_worker = Arc::clone(&sessions);
        let r_worker = Arc::clone(&ready);
        let a_worker = Arc::clone(&after_close);

        let handle = std::thread::spawn(move || {
            r_worker.wait();
            a_worker.wait();
            // Simulate a late handle_uni task arriving at register/deliver right after close().
            let reg = s_worker.register(|_| Some(2));
            s_worker.deliver(1, piece_id(10, 1, 3, None, b"world"), resolve);
            reg.is_none()
        });

        ready.wait();
        sessions.close();
        after_close.wait();
        assert!(handle.join().unwrap(), "register after close must fail");
        assert!(sessions.register(|_| Some(3)).is_none());
        assert_eq!(registered(&sessions), 0);
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test]
    async fn recreated_session_inherits_neither_fragments_nor_inbox_release() {
        let sessions = Sessions::<&'static str>::default();
        let (_, old_inbox) = sessions.register(|_| Some(7)).unwrap();
        sessions.deliver(7, piece(0, 2, Some("old"), b"old"), resolve);
        sessions.remove(7);
        let (_, mut new_inbox) = sessions.register(|_| Some(7)).unwrap();

        drop(old_inbox);
        sessions.deliver(7, piece(1, 2, None, b"live"), resolve);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(new_inbox.poll_recv(&mut cx).is_pending());

        sessions.deliver(7, piece(0, 2, Some("ok"), b"still "), resolve);
        let Poll::Ready(Some((addr, data))) = new_inbox.poll_recv(&mut cx) else {
            panic!("recreated session did not receive its datagram");
        };
        assert_eq!(
            (addr, &data[..]),
            (Address::new("ok", 53), &b"still live"[..])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn defrag_enforces_entry_and_byte_quotas_and_expires_across_sessions() {
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 4,
            max_defrag_entries: 2,
            max_defrag_bytes: 16 * 1024,
            max_packet_bytes: 4096,
        });
        let (s1, mut i1) = sessions.register(|_| Some(1)).unwrap();
        let (s2, _i2) = sessions.register(|_| Some(2)).unwrap();

        // Fill connection-level defrag entry cap (2) across two sessions.
        sessions.deliver(s1, piece_id(1, 0, 2, Some("a"), b"aa"), resolve);
        sessions.deliver(s2, piece_id(1, 0, 2, Some("b"), b"bb"), resolve);
        assert_eq!(pending(&sessions), 2);

        // Third concurrent fragmented packet is rejected by entry cap.
        sessions.deliver(s1, piece_id(2, 0, 2, Some("c"), b"cc"), resolve);
        sessions.deliver(s1, piece_id(2, 1, 2, None, b"dd"), resolve);
        assert_eq!(pending(&sessions), 2);

        // Duplicate fragment at 8s refreshes s1's idle deadline (matching upstream WithUpdateAgeOnGet),
        // while s2 remains untouched since t=0.
        tokio::time::advance(Duration::from_secs(8)).await;
        sessions.deliver(s1, piece_id(1, 0, 2, Some("a"), b"aa"), resolve);

        // At 11s (> DEFRAG_TTL = 10s), untouched s2 expires while s1 stays alive until t=18s,
        // freeing one entry slot for a fresh packet.
        tokio::time::advance(Duration::from_secs(3)).await;
        sessions.deliver(s1, piece_id(3, 0, 2, Some("d"), b"hi"), resolve);
        assert_eq!(pending(&sessions), 2);
        sessions.deliver(s1, piece_id(3, 1, 2, None, b"!"), resolve);
        let (addr, data) = queued(&mut i1).unwrap();
        assert_eq!((addr, &data[..]), (Address::new("d", 53), &b"hi!"[..]));
        assert_eq!(pending(&sessions), 1);

        // At 18s (10s after s1's t=8s refresh), s1's incomplete entry also expires.
        tokio::time::advance(Duration::from_secs(7)).await;
        sessions.deliver(s1, piece_id(4, 0, 2, Some("e"), b"part"), resolve);
        assert_eq!(pending(&sessions), 1);
        assert!(held(&sessions) > 0);
        // Removing a session purges its pending fragments and returns all quotas.
        sessions.remove(s1);
        assert!(recv(&mut i1).await.is_none());
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn fragments_with_per_piece_gap_under_ttl_reassemble_past_total_ttl() {
        let sessions = Sessions::<&'static str>::default();
        let (sid, mut inbox) = sessions.register(|_| Some(1)).unwrap();

        // Each inter-fragment gap (6s) is under DEFRAG_TTL (10s), while total duration (12s) exceeds it.
        sessions.deliver(sid, piece_id(7, 0, 3, Some("slow"), b"aa"), resolve);
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(7, 1, 3, None, b"bb"), resolve);
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(7, 2, 3, None, b"cc"), resolve);

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, whole) = match inbox.poll_recv(&mut cx) {
            Poll::Ready(Some(pkt)) => pkt,
            other => panic!("expected reassembled datagram immediately, got {other:?}"),
        };
        assert_eq!(addr, Address::new("slow", 53));
        assert_eq!(&whole[..], b"aabbcc");
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);

        // A gap reaching DEFRAG_TTL still expires the incomplete packet and releases its quotas.
        sessions.deliver(sid, piece_id(8, 0, 3, Some("late"), b"xx"), resolve);
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(8, 1, 3, None, b"yy"), resolve);
        tokio::time::advance(DEFRAG_TTL).await;
        sessions.deliver(sid, piece_id(8, 2, 3, None, b"zz"), resolve);
        assert_eq!(pending(&sessions), 1);

        sessions.close();
        assert!(recv(&mut inbox).await.is_none());
        assert_eq!(pending(&sessions), 0);
        assert_eq!(held(&sessions), 0);
    }

    #[test]
    fn default_session_limits_match_derived_budgets() {
        let limits = SessionLimits::default();
        assert_eq!(limits.max_sessions, 512);
        assert_eq!(limits.max_defrag_entries, 128);
        assert_eq!(limits.max_defrag_bytes, 524_288);
        assert_eq!(limits.max_packet_bytes, usize::from(u16::MAX));
    }

    #[tokio::test]
    async fn stored_pieces_are_detached_and_charged_with_their_slots_and_address() {
        let sessions = Sessions::<String>::default();
        let (sid, _inbox) = sessions.register(|_| Some(1)).unwrap();
        // A 1-byte slice of a 64 KiB buffer, as Quinn hands datagrams out of its receive slab.
        let slab = Bytes::from(vec![0xAB; 64 * 1024]);
        let range = slab.as_ptr_range();
        let mut addr = String::with_capacity(200);
        addr.push_str("a:53");
        let addr_bytes = addr.capacity();
        sessions.deliver(
            sid,
            Fragment {
                packet: 1,
                index: 0,
                total: 255,
                addr: Some(addr),
                data: slab.slice(0..1),
            },
            |a| Address::parse(&a),
        );
        let stored = lock(&sessions.inner.state).pending[&(sid, 1)].pieces[0]
            .1
            .as_ptr();
        assert!(!range.contains(&stored), "piece retains the receive slab");
        assert_eq!(
            held(&sessions),
            size_of::<Pending<String>>() + 2 * size_of::<(u8, Bytes)>() + 1 + addr_bytes
        );
        // What is allocated stays within the two slots charged per piece, plus two spare slots in
        // the first allocation, however many pieces the peer announces.
        for index in 1..6u8 {
            let state = lock(&sessions.inner.state);
            let pieces = &state.pending[&(sid, 1)].pieces;
            assert!(pieces.capacity() <= 2 * pieces.len() + 2, "{index}");
            drop(state);
            sessions.deliver(
                sid,
                Fragment {
                    packet: 1,
                    index,
                    total: 255,
                    addr: None,
                    data: slab.slice(0..1),
                },
                |a| Address::parse(&a),
            );
        }
        let state = lock(&sessions.inner.state);
        let pieces = &state.pending[&(sid, 1)].pieces;
        assert_eq!(pieces.len(), 6);
        assert!(pieces.capacity() > 4 && pieces.capacity() <= 2 * pieces.len() + 2);
    }

    #[tokio::test]
    async fn a_changed_total_replaces_the_pending_packet() {
        let sessions = Sessions::<&'static str>::default();
        let (sid, mut inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(sid, piece_id(3, 0, 2, Some("old"), b"old"), resolve);
        sessions.deliver(sid, piece_id(3, 0, 3, Some("new"), b"aa"), resolve);
        sessions.deliver(sid, piece_id(3, 1, 3, None, b"bb"), resolve);
        assert!(queued(&mut inbox).is_none());
        sessions.deliver(sid, piece_id(3, 2, 3, None, b"cc"), resolve);
        let (addr, data) = queued(&mut inbox).unwrap();
        assert_eq!((addr, &data[..]), (Address::new("new", 53), &b"aabbcc"[..]));
        assert_eq!(held(&sessions), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn quota_rejected_fragment_still_refreshes_existing_entry_for_retransmit() {
        let one_entry = size_of::<Pending<&'static str>>() + 2 * size_of::<(u8, Bytes)>() + 4;
        // Budget holds two 4-byte pending packets (A and B), but not A's 64-byte second piece while B lives.
        let limit = one_entry * 2 + 16;
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 4,
            max_defrag_entries: 4,
            max_defrag_bytes: limit,
            max_packet_bytes: 256,
        });
        let (sa, mut inbox_a) = sessions.register(|_| Some(1)).unwrap();
        let (sb, _inbox_b) = sessions.register(|_| Some(2)).unwrap();

        sessions.deliver(
            sa,
            Fragment {
                packet: 1,
                index: 0,
                total: 2,
                addr: Some("a"),
                data: Bytes::from_static(b"head"),
            },
            resolve,
        );
        sessions.deliver(
            sb,
            Fragment {
                packet: 1,
                index: 0,
                total: 2,
                addr: Some("b"),
                data: Bytes::from_static(b"hold"),
            },
            resolve,
        );
        let used_before = held(&sessions);
        // A new packet that does not fit the byte budget opens no entry.
        sessions.deliver(sb, piece_id(2, 0, 2, Some("c"), b"c"), resolve);
        assert_eq!(pending(&sessions), 2);

        tokio::time::advance(Duration::from_secs(8)).await;
        // Valid new piece for A exceeds remaining byte quota: dropped without growing A, yet refreshes A's TTL.
        sessions.deliver(
            sa,
            Fragment {
                packet: 1,
                index: 1,
                total: 2,
                addr: None,
                data: Bytes::from(vec![b'x'; 64]),
            },
            resolve,
        );
        assert_eq!(held(&sessions), used_before);
        assert_eq!(pending(&sessions), 2);

        // Release B at t=9s so byte quota becomes available.
        tokio::time::advance(Duration::from_secs(1)).await;
        sessions.remove(sb);

        // At t=11s (> 10s since t=0, only 3s since t=8s rejected arrival), retransmitted piece completes A.
        tokio::time::advance(Duration::from_secs(2)).await;
        sessions.deliver(
            sa,
            Fragment {
                packet: 1,
                index: 1,
                total: 2,
                addr: None,
                data: Bytes::from(vec![b'x'; 64]),
            },
            resolve,
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, payload) = match inbox_a.poll_recv(&mut cx) {
            Poll::Ready(Some(item)) => item,
            other => {
                panic!("expected reassembled packet after quota-rejected refresh, got {other:?}")
            }
        };
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(payload.len(), 68);
        assert_eq!(&payload[..4], b"head");
    }

    #[test]
    fn address_addr_cost_distinguishes_inline_and_heap_domains() {
        let inline = Address::new("a.test", 53);
        let Address::Domain(ref inline_host, _) = inline else {
            panic!("expected domain");
        };
        assert!(!inline_host.is_heap_allocated());
        assert_eq!(inline.heap_bytes(), 0);

        let long = Address::new("a-very-long-domain-name-exceeding-24-bytes.example.com", 53);
        let Address::Domain(ref long_host, _) = long else {
            panic!("expected domain");
        };
        assert!(long_host.is_heap_allocated());
        assert_eq!(long.heap_bytes(), long_host.capacity());
        assert!(long.heap_bytes() >= long_host.len());

        let sock = Address::new("1.1.1.1", 53);
        assert_eq!(sock.heap_bytes(), 0);
    }
}
