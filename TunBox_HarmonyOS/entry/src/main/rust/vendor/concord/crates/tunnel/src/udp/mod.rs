use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::poll_fn;
use std::hash::{BuildHasherDefault, Hasher};
use std::io;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::addr::unmap;
use concord_common::packet::{Datagram, PacketSession, RecvBatch, UdpTarget, is_gone, recv_packet};
use concord_common::sync::{lock, read, write};
use concord_common::task::until_cancelled;
use concord_common::{
    Address, ConnEnd, ConnStep, EndReason, FlowMeta, Outbound, PacketBuf, UdpFlow, UdpPayload,
    UdpReply,
};
use concord_group::Touch;
use dashmap::DashMap;
use tokio::sync::Notify;
#[cfg(test)]
use tokio::time::timeout;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

pub(crate) use self::assoc::open_assoc;
pub(crate) use self::batch::BatchRound;
use self::batch::{flush_batch, forget_round_flow, is_staged, stage, take_round_flow};
#[cfg(test)]
use self::idle::UDP_IDLE;
pub(crate) use self::idle::idle_for;
pub(crate) use self::nat::{UdpNat, handle};
#[cfg(test)]
use self::recv::{adopt, receive_loop};
use self::session::{Overflow, hand_over, poll_inline, send_failed, session_for};
use self::sweep::start_scanner;
use crate::flow::{FlowState, pre_handle};
use crate::route::{Decision, route};
use crate::runtime::{Inner, Runtime};
use crate::sniff::{QUIC_WAIT, QuicPlan, QuicSniffer, SniffOutcome};
use crate::table::{Registration, Tracked};
use crate::target::datagram_target;
use crate::tcp::{failed_record, new_record, server_host};

mod assoc;
mod batch;
mod idle;
mod nat;
pub use nat::ConnectionMemory;
mod recv;
mod session;
mod sweep;

const ASSOCIATE_TIMEOUT: Duration = Duration::from_secs(5);
/// mihomo's per-session sender holds 128 datagrams (`senderCapacity` in tunnel.go); a
/// queued one keeps only its bytes.
pub(crate) const PENDING_CAPACITY: usize = 128;
const OVERFLOW_CAPACITY: usize = 128;
pub(crate) const MAX_FLOWS: usize = 16_384;

/// The source a NAT key holds: the client's address, or none where `conn` names the
/// inbound connection, so the flows of a client whose address changes stay its own.
fn nat_src(src: SocketAddr, conn: u64) -> SocketAddr {
    if conn == 0 {
        src
    } else {
        SocketAddr::from(([0, 0, 0, 0], 0))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FlowId {
    src: SocketAddr,
    conn: u64,
    dst: Address,
}

impl FlowId {
    fn of(flow: &UdpFlow<'_>) -> Self {
        Self {
            src: nat_src(flow.src, flow.conn),
            conn: flow.conn,
            dst: flow.dst.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SessionKey {
    src: SocketAddr,
    conn: u64,
    outbound: usize,
    exit: Exit,
    /// Set only for a protocol whose session is bound to one destination.
    dst: Option<Address>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Exit {
    /// A socket of the device carries one address family.
    Device {
        v6: bool,
    },
    Leaf,
    Tailscale,
}

/// A read buffer is 64 KiB whatever the datagram, so a waiting packet keeps only its bytes.
enum Queued {
    Bytes(Box<[u8]>),
    /// Already polled once, so it is a packet buffer and needs no second copy.
    Polled(PacketBuf),
}

impl Queued {
    fn unsent(payload: &[u8]) -> Self {
        Queued::Bytes(payload.into())
    }

    fn into_packet(self) -> PacketBuf {
        match self {
            Queued::Bytes(bytes) => PacketBuf::from_slice(&bytes),
            Queued::Polled(packet) => packet,
        }
    }
}

pub(super) struct CloseEpoch {
    pub(super) closes: u64,
    pub(super) closing: CancellationToken,
}

impl CloseEpoch {
    pub(super) fn capture(inner: &Inner) -> Self {
        let closes = inner.table.closes();
        let mut closing = inner.table.closing();
        if inner.table.closes() != closes {
            closing = CancellationToken::new();
            closing.cancel();
        }
        CloseEpoch { closes, closing }
    }
}

#[derive(Default)]
enum SniffState {
    #[default]
    Idle,
    Waiting {
        sniffer: Box<QuicSniffer>,
        deadline: Instant,
    },
    Done(SniffOutcome),
}

impl SniffState {
    /// Returns the discarded `SniffState` when sniffing ends so any `Arc<Policy>` drops outside
    /// `flow.pending` and the caller wakes `flow.sniffed`.
    fn feed(&mut self, payload: &[u8]) -> Option<SniffState> {
        let SniffState::Waiting { sniffer, deadline } = self else {
            return None;
        };
        if Instant::now() >= *deadline {
            return Some(std::mem::replace(self, SniffState::Idle));
        }
        sniffer.feed(payload);
        if !sniffer.finished() {
            return None;
        }
        let mut prev = std::mem::replace(self, SniffState::Idle);
        if let SniffState::Waiting { sniffer, deadline } = &mut prev
            && Instant::now() < *deadline
            && let Some(outcome) = sniffer.take_outcome()
        {
            *self = SniffState::Done(outcome);
        }
        Some(prev)
    }
}

struct FlowBinding {
    session: Arc<Session>,
    id: FlowId,
    restore: Option<(IpAddr, IpAddr)>,
}

enum ActiveState {
    Bound,
    Ready(UdpTarget),
}

enum FlowPhase {
    Setting,
    Active(FlowBinding, ActiveState),
    Retired,
}

#[derive(Default)]
struct Pending {
    queue: VecDeque<Queued>,
    sniff: SniffState,
}

struct Flow {
    phase: RwLock<FlowPhase>,
    pending: Mutex<Pending>,
    sniffed: Notify,
    last_active: AtomicU32,
    /// In sweep ticks.
    idle: AtomicU32,
}

impl Flow {
    fn new(now: u32, sniff: SniffState, idle: Duration) -> Arc<Self> {
        Arc::new(Flow {
            phase: RwLock::new(FlowPhase::Setting),
            pending: Mutex::new(Pending {
                sniff,
                ..Pending::default()
            }),
            sniffed: Notify::new(),
            last_active: AtomicU32::new(now),
            idle: AtomicU32::new(idle::ticks(idle)),
        })
    }

    fn check_ready(&self) -> ControlFlow<Option<(Arc<Session>, UdpTarget)>> {
        match &*read(&self.phase) {
            FlowPhase::Active(b, ActiveState::Ready(t)) => {
                ControlFlow::Break(Some((b.session.clone(), *t)))
            }
            FlowPhase::Retired => ControlFlow::Break(None),
            FlowPhase::Setting | FlowPhase::Active(_, ActiveState::Bound) => {
                ControlFlow::Continue(())
            }
        }
    }

    fn ready_or_queue(&self, now: u32, payload: &[u8]) -> Option<(Arc<Session>, UdpTarget)> {
        self.last_active.store(now, Ordering::Relaxed);
        if let ControlFlow::Break(res) = self.check_ready() {
            return res;
        }
        let mut pending = lock(&self.pending);
        if let ControlFlow::Break(res) = self.check_ready() {
            return res;
        }
        let discarded = pending.sniff.feed(payload);
        if pending.queue.len() < PENDING_CAPACITY {
            pending.queue.push_back(Queued::unsent(payload));
        }
        drop(pending);
        if let Some(discarded) = discarded {
            drop(discarded);
            self.sniffed.notify_one();
        }
        None
    }

    fn take_for_retire(&self) -> Option<FlowBinding> {
        match std::mem::replace(&mut *write(&self.phase), FlowPhase::Retired) {
            FlowPhase::Active(binding, _) => Some(binding),
            FlowPhase::Setting | FlowPhase::Retired => None,
        }
    }

    fn finish_retire(&self, binding: Option<FlowBinding>) {
        let prev = std::mem::take(&mut *lock(&self.pending));
        drop(prev);
        self.sniffed.notify_waiters();
        if let Some(FlowBinding {
            session,
            id,
            restore,
        }) = binding
        {
            if let Some(flows) = lock(&session.flows).as_mut()
                && flows
                    .get(&id)
                    .is_some_and(|cur| std::ptr::eq(cur.as_ptr(), self))
            {
                flows.remove(&id);
            }
            if let Some((target, origin)) = restore {
                session.restore.remove(target, origin);
            }
        }
    }
}

enum SessionSlot {
    Connecting(Arc<CancellationToken>),
    Ready(Arc<Session>),
}

impl SessionSlot {
    fn ready(&self) -> Option<&Arc<Session>> {
        match self {
            SessionSlot::Ready(s) => Some(s),
            SessionSlot::Connecting(_) => None,
        }
    }

    fn is_ready_ptr(&self, session: &Session) -> bool {
        self.ready()
            .is_some_and(|cur| std::ptr::eq(Arc::as_ptr(cur), session))
    }
}

enum SessionReply {
    Shared(ArcSwap<Arc<dyn UdpReply>>),
    Dedicated(Arc<dyn UdpReply>),
}

impl SessionReply {
    fn open(reply: &Arc<dyn UdpReply>) -> Self {
        match reply.open_session() {
            Some(dedicated) => Self::Dedicated(dedicated),
            None => Self::Shared(ArcSwap::from_pointee(reply.clone())),
        }
    }

    fn load(&self) -> Arc<dyn UdpReply> {
        match self {
            Self::Shared(slot) => Arc::clone(&slot.load()),
            Self::Dedicated(reply) => reply.clone(),
        }
    }

    fn update(&self, reply: &Arc<dyn UdpReply>) {
        if let Self::Shared(slot) = self
            && !Arc::ptr_eq(&**slot.load(), reply)
        {
            slot.store(Arc::new(reply.clone()));
        }
    }

    fn session_ended(&self) {
        match self {
            Self::Shared(slot) => slot.load().session_ended(),
            Self::Dedicated(reply) => reply.session_ended(),
        }
    }
}

/// The addresses replies are renamed back to, per address they were sent to.
#[derive(Default)]
struct Restores {
    map: RwLock<HashMap<IpAddr, Vec<(IpAddr, usize)>>>,
    /// Written only under `map`; keeps a session without renames off the lock.
    any: AtomicBool,
}

impl Restores {
    fn add(&self, target: IpAddr, origin: IpAddr) {
        let mut map = write(&self.map);
        let list = map.entry(target).or_default();
        if let Some((_, count)) = list.iter_mut().find(|(ip, _)| *ip == origin) {
            *count += 1;
        } else {
            list.push((origin, 1));
        }
        self.any.store(true, Ordering::Release);
    }

    fn remove(&self, target: IpAddr, origin: IpAddr) {
        let mut map = write(&self.map);
        if let Some(list) = map.get_mut(&target)
            && let Some(pos) = list.iter().position(|(ip, _)| *ip == origin)
        {
            if list[pos].1 == 1 {
                list.remove(pos);
            } else {
                list[pos].1 -= 1;
            }
            if list.is_empty() {
                map.remove(&target);
            }
        }
        if map.is_empty() {
            *map = HashMap::new();
            self.any.store(false, Ordering::Release);
        }
    }

    fn origin(&self, ip: IpAddr) -> IpAddr {
        if !self.any.load(Ordering::Acquire) {
            return ip;
        }
        read(&self.map)
            .get(&ip)
            .and_then(|list| list.first())
            .map_or(ip, |(origin, _)| *origin)
    }
}

struct Session {
    /// The association the session was made for, whose close is why it ends.
    scope: Option<CancellationToken>,
    key: SessionKey,
    /// Holds the allocation `key.outbound` is the address of, so no later outbound gets it.
    _leaf: Weak<dyn Outbound>,
    inner: Arc<dyn PacketSession>,
    registration: Registration,
    reply: SessionReply,
    first_target: SocketAddr,
    restore: Restores,
    /// `None` once the session has retired in `UdpNat::end_session`, rejecting late bindings.
    flows: Mutex<Option<HashMap<FlowId, Weak<Flow>>>>,
    last_active: AtomicU32,
    /// The longest `idle` of any flow ever bound to it, so it outlives each of them; until the
    /// first binds, right after the session is made, the shortest any flow has.
    idle: AtomicU32,
    overflow: Overflow,
    ended: AtomicBool,
    /// Woken when an adopted session ends, so its writer polls it once more and drops it.
    replies: Mutex<Option<Waker>>,
}

impl Session {
    fn update_reply(&self, reply: &Arc<dyn UdpReply>) {
        self.reply.update(reply);
    }

    fn map_target(&self, target: IpAddr, origin: IpAddr) -> bool {
        if target == origin {
            return false;
        }
        self.restore.add(target, origin);
        true
    }

    fn restored(&self, from: &Address) -> Address {
        let addr = match from {
            Address::Socket(addr) => *addr,
            Address::Domain(..) => self.first_target,
        };
        let ip = unmap(addr.ip());
        let ip = self.restore.origin(ip);
        Address::Socket(SocketAddr::new(ip, addr.port()))
    }

    fn close(&self) {
        self.registration.tracked().record.close();
    }

    /// Asked before each send or reply write starts. `ConnRecord::close` sets `closed` before it
    /// cancels the token; only an association's close reaches the token alone, and reading
    /// the token takes its lock.
    fn cancelled(&self) -> bool {
        let record = &self.registration.tracked().record;
        record.is_closed() || (self.scope.is_some() && record.cancel.is_cancelled())
    }

    fn claim_end(&self, remove_slot: impl FnOnce()) -> bool {
        let first = !self.ended.swap(true, Ordering::AcqRel);
        if first {
            remove_slot();
        }
        first
    }

    fn end(&self, end: ConnEnd) {
        self.registration.tracked().record.set_end(end);
    }

    fn wake_replies(&self) {
        let waker = lock(&self.replies).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;
    use std::task::Poll;

    use concord_common::{
        ConnRecord, InboundInfo, InboundKind, Network, NullSink, Outbound, Replies, ReplyOut,
        ReplySource,
    };
    use concord_net::LoopbackGuard;
    use tokio::time::sleep;

    use concord_common::packet::RECV_SLOT;

    use super::batch::{BATCH, BATCH_DATAGRAMS};
    use super::nat::deliver;
    use super::session::retire;
    use super::*;
    use crate::runtime::Tunnel;
    use crate::table::ConnTable;

    mod alloc;
    mod assoc;
    pub(crate) mod lifecycle;
    mod quic_block;

    #[tokio::test]
    async fn a_flow_named_by_its_connection_follows_the_client_and_no_other_connection() {
        let (tunnel, inner) = inner();
        tunnel.set_status(crate::runtime::TunnelStatus::Running);
        let session = session(&inner, batching(), Arc::default());
        let id = FlowId {
            src: nat_src(source(), 7),
            conn: 7,
            dst: target(),
        };
        inner.nat.flows.insert(id, ready_flow(&session));
        let inbound = InboundInfo::new(InboundKind::Shadowsocks);
        let flow = |src, conn| UdpFlow {
            inbound: &inbound,
            src,
            conn,
            dst: target(),
            dscp: 0,
        };

        let moved: Arc<dyn UdpReply> = Arc::new(Client::default());
        let elsewhere = "10.0.0.9:2000".parse().unwrap();
        handle(
            &inner,
            flow(elsewhere, 7),
            UdpPayload::Borrowed(b"x"),
            &moved,
        );
        assert!(Arc::ptr_eq(&session.reply.load(), &moved));

        let stranger: Arc<dyn UdpReply> = Arc::new(Client::default());
        handle(
            &inner,
            flow(source(), 8),
            UdpPayload::Borrowed(b"y"),
            &stranger,
        );
        assert!(Arc::ptr_eq(&session.reply.load(), &moved));
    }

    #[derive(Default)]
    struct Wire {
        send_error: Option<io::ErrorKind>,
        incoming: Mutex<VecDeque<Address>>,
        closed: AtomicBool,
        stall_once: AtomicBool,
        sent: Mutex<Vec<(usize, Vec<u8>)>>,
        batches: bool,
        /// How many of each batch call to take; an empty script takes them all, 0 is Pending.
        accepts: Mutex<VecDeque<usize>>,
        batched: Mutex<Vec<Vec<Vec<u8>>>>,
        recv_batches: bool,
        recv_error: Option<io::ErrorKind>,
        arriving: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
        /// Sends take part in Tokio's cooperative budget, as a Tokio socket's do.
        budgeted: bool,
        watched: AtomicUsize,
        probes: AtomicUsize,
        target_sends: AtomicUsize,
    }

    impl Wire {
        fn poll_budget(&self, cx: &mut Context<'_>) -> Poll<()> {
            if self.budgeted {
                std::task::ready!(tokio::task::coop::poll_proceed(cx)).made_progress();
            }
            Poll::Ready(())
        }
    }

    impl PacketSession for Wire {
        fn poll_send_with(
            &self,
            cx: &mut Context<'_>,
            _ticket: Option<&mut concord_common::waiters::Ticket>,
            pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            std::task::ready!(self.poll_budget(cx));
            if self.stall_once.swap(false, Ordering::Relaxed) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if let Some(kind) = self.send_error {
                return Poll::Ready(Err(kind.into()));
            }
            let sent = (pkt.headroom(), pkt.as_slice().to_vec());
            lock(&self.sent).push(sent);
            Poll::Ready(Ok(()))
        }

        fn poll_target_with(
            &self,
            cx: &mut Context<'_>,
            ticket: Option<&mut concord_common::waiters::Ticket>,
            pkt: &mut PacketBuf,
            target: concord_common::packet::UdpTarget,
        ) -> Poll<io::Result<()>> {
            // Only a send future brings a ticket; the inline attempt does not.
            if ticket.is_some() {
                self.target_sends.fetch_add(1, Ordering::Relaxed);
            }
            self.poll_send_with(cx, ticket, pkt, &Address::Socket(target.addr))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            match lock(&self.incoming).pop_front() {
                Some(from) => {
                    buf.extend_from_slice(b"x");
                    Poll::Ready(Ok(from))
                }
                None => Poll::Pending,
            }
        }

        fn close(&self) {
            self.closed.store(true, Ordering::Relaxed);
        }

        fn watch(&self, _watcher: &dyn concord_common::SocketWatcher) {
            self.watched.fetch_add(1, Ordering::Relaxed);
        }

        fn batches(&self) -> bool {
            self.batches
        }

        fn poll_send_batch(
            &self,
            cx: &mut Context<'_>,
            batch: &[Datagram<'_>],
        ) -> Poll<io::Result<usize>> {
            std::task::ready!(self.poll_budget(cx));
            if let Some(kind) = self.send_error {
                return Poll::Ready(Err(kind.into()));
            }
            let take = lock(&self.accepts).pop_front();
            let take = take.unwrap_or(batch.len()).min(batch.len());
            if take == 0 {
                return Poll::Pending;
            }
            let payloads = batch[..take].iter().map(|d| d.payload.to_vec()).collect();
            lock(&self.batched).push(payloads);
            Poll::Ready(Ok(take))
        }

        fn recv_batches(&self) -> bool {
            self.recv_batches
        }

        fn poll_recv_batch(
            &self,
            _cx: &mut Context<'_>,
            batch: &mut RecvBatch,
        ) -> Poll<io::Result<()>> {
            if let Some(kind) = self.recv_error {
                return Poll::Ready(Err(kind.into()));
            }
            let mut arriving = lock(&self.arriving);
            if arriving.is_empty() {
                return Poll::Pending;
            }
            let slots = batch.prepare();
            let taken: Vec<_> = (0..slots.len() / RECV_SLOT)
                .map_while(|_| arriving.pop_front())
                .collect();
            for (index, (payload, _)) in taken.iter().enumerate() {
                slots[index * RECV_SLOT..][..payload.len()].copy_from_slice(payload);
            }
            batch.received(taken.len(), |index| {
                (taken[index].0.len(), Some(taken[index].1))
            });
            Poll::Ready(Ok(()))
        }

        fn next_recv_len(&self) -> io::Result<usize> {
            self.probes.fetch_add(1, Ordering::Relaxed);
            Ok(lock(&self.arriving)
                .front()
                .map_or(0, |(payload, _)| payload.len()))
        }
    }

    #[derive(Default)]
    struct Client {
        failures: Mutex<VecDeque<io::ErrorKind>>,
        written: AtomicUsize,
        session_ended: AtomicBool,
        ends: AtomicUsize,
        /// The write-back call, counting from 0, that is not ready the first time.
        stall_at: Mutex<Option<usize>>,
        payloads: Mutex<Vec<Vec<u8>>>,
    }

    impl UdpReply for Client {
        fn poll_write_back(
            &self,
            cx: &mut Context<'_>,
            payload: &[u8],
            _from: &Address,
        ) -> Poll<io::Result<()>> {
            let call = self.written.fetch_add(1, Ordering::Relaxed);
            let mut stall_at = lock(&self.stall_at);
            if *stall_at == Some(call) {
                *stall_at = None;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match lock(&self.failures).pop_front() {
                Some(kind) => Poll::Ready(Err(kind.into())),
                None => {
                    lock(&self.payloads).push(payload.to_vec());
                    Poll::Ready(Ok(()))
                }
            }
        }

        fn session_ended(&self) {
            self.session_ended.store(true, Ordering::Relaxed);
            self.ends.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Takes the session's receiving, as the TUN's reply handle does.
    #[derive(Default)]
    struct Adopting {
        source: Mutex<Option<Arc<dyn ReplySource>>>,
    }

    impl UdpReply for Adopting {
        fn poll_write_back(
            &self,
            _cx: &mut Context<'_>,
            _payload: &[u8],
            _from: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn adopt(&self, source: Arc<dyn ReplySource>) -> Result<(), Arc<dyn ReplySource>> {
            *lock(&self.source) = Some(source);
            Ok(())
        }
    }

    struct Collect {
        /// Datagrams of any size it still takes.
        room: usize,
        /// The bytes of one more datagram it takes once `room` is spent.
        spare: Option<usize>,
        got: Vec<(Vec<u8>, Address)>,
    }

    impl Collect {
        fn new(room: usize) -> Self {
            Collect {
                room,
                spare: None,
                got: Vec::new(),
            }
        }
    }

    impl ReplyOut for Collect {
        fn room(&mut self) -> usize {
            self.room
        }

        fn fits(&mut self, len: usize) -> bool {
            self.room > 0 || self.spare.is_some_and(|spare| len <= spare)
        }

        fn put(&mut self, payload: &[u8], from: &Address) -> io::Result<()> {
            match self.room.checked_sub(1) {
                Some(room) => self.room = room,
                None => self.spare = None,
            }
            self.got.push((payload.to_vec(), from.clone()));
            Ok(())
        }
    }

    fn source() -> SocketAddr {
        "10.0.0.1:1000".parse().unwrap()
    }

    fn target() -> Address {
        Address::Socket("1.1.1.1:53".parse().unwrap())
    }

    fn socket_of(dst: &Address) -> SocketAddr {
        dst.ip().map(|ip| SocketAddr::new(ip, dst.port())).unwrap()
    }

    pub(crate) fn inner() -> (Tunnel, Arc<Inner>) {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let inner = tunnel.inner().clone();
        (tunnel, inner)
    }

    fn session(inner: &Inner, wire: Arc<Wire>, client: Arc<Client>) -> Arc<Session> {
        session_with(inner, wire, client)
    }

    fn session_with(
        inner: &Inner,
        wire: Arc<dyn PacketSession>,
        client: Arc<dyn UdpReply>,
    ) -> Arc<Session> {
        let leaf: Arc<dyn Outbound> = lifecycle::GateOutbound::arc(false, []);
        session_through(inner, wire, client, &leaf)
    }

    fn session_through(
        inner: &Inner,
        wire: Arc<dyn PacketSession>,
        client: Arc<dyn UdpReply>,
        leaf: &Arc<dyn Outbound>,
    ) -> Arc<Session> {
        let state = FlowState::new(FlowMeta {
            dscp: 0,
            network: Network::Udp,
            inbound: InboundInfo::new(InboundKind::Socks5),
            src: source(),
            dst: target(),
        });
        let record = Arc::new(ConnRecord::new(
            state.conn_meta(String::new()),
            Box::new([]),
            Box::new([]),
            Arc::from(""),
            Arc::from(""),
            false,
            0,
        ));
        let key = SessionKey {
            src: source(),
            conn: 0,
            outbound: Arc::as_ptr(leaf).cast::<()>() as usize,
            exit: Exit::Leaf,
            dst: None,
        };
        let session = Arc::new(Session {
            scope: None,
            key: key.clone(),
            _leaf: Arc::downgrade(leaf),
            inner: wire,
            registration: inner.table.register(record, 0),
            reply: SessionReply::Shared(ArcSwap::from_pointee(client)),
            first_target: "1.1.1.1:53".parse().unwrap(),
            restore: Restores::default(),
            flows: Mutex::new(Some(HashMap::new())),
            last_active: AtomicU32::new(0),
            idle: AtomicU32::new(idle::ticks(UDP_IDLE)),
            overflow: Overflow::default(),
            ended: AtomicBool::new(false),
            replies: Mutex::new(None),
        });
        inner
            .nat
            .slots
            .insert(key, SessionSlot::Ready(session.clone()));
        let id = FlowId {
            src: source(),
            conn: 0,
            dst: target(),
        };
        let flow = pending_flow();
        lock(&session.flows)
            .as_mut()
            .unwrap()
            .insert(id.clone(), Arc::downgrade(&flow));
        inner.nat.flows.insert(id, flow);
        session
    }

    fn pending_flow() -> Arc<Flow> {
        Flow::new(0, SniffState::Idle, UDP_IDLE)
    }

    #[tokio::test]
    async fn a_tunnel_holds_the_udp_flows_it_was_given() {
        let tasks = crate::test_tasks();
        let table = ConnTable::new(Arc::new(concord_common::NullSink), tasks.clone());
        let tunnel = Tunnel::with_udp_flows(
            table,
            LoopbackGuard::new(false),
            tasks,
            std::num::NonZeroUsize::new(2),
        );
        let nat = &tunnel.inner().nat;
        for port in 1..=5 {
            let id = FlowId {
                src: SocketAddr::from(([10, 0, 0, 2], port)),
                conn: 0,
                dst: target(),
            };
            let _ = nat.get_or_create_flow(id, pending_flow);
            assert_eq!(nat.flows.len(), usize::from(port.min(2)));
        }
    }

    #[test]
    fn a_full_table_evicts_the_flow_seen_active_least_recently() {
        let nat = UdpNat::default();
        let flows: Vec<_> = (1..=3)
            .map(|port| {
                let id = FlowId {
                    src: SocketAddr::from(([10, 0, 0, 2], port)),
                    conn: 0,
                    dst: target(),
                };
                let flow = pending_flow();
                let _ = nat.get_or_create_flow(id.clone(), || flow.clone());
                (id, flow)
            })
            .collect();
        flows[0].1.last_active.store(1, Ordering::Relaxed);
        nat.evict_oldest();
        let held = |at: usize| nat.flows.contains_key(&flows[at].0);
        assert!(held(0) && !held(1) && held(2));
        nat.flows.remove(&flows[2].0);
        nat.evict_oldest();
        assert!(nat.flows.is_empty());
    }

    fn ready_flow(session: &Arc<Session>) -> Arc<Flow> {
        let id = FlowId {
            src: source(),
            conn: 0,
            dst: target(),
        };
        Arc::new(Flow {
            phase: RwLock::new(FlowPhase::Active(
                FlowBinding {
                    session: session.clone(),
                    id,
                    restore: None,
                },
                ActiveState::Ready(socket_of(&target()).into()),
            )),
            pending: Mutex::new(Pending {
                queue: VecDeque::new(),
                sniff: SniffState::Idle,
            }),
            sniffed: Notify::new(),
            last_active: AtomicU32::new(0),
            idle: AtomicU32::new(idle::ticks(UDP_IDLE)),
        })
    }

    fn assert_retired(inner: &Inner, session: &Session, wire: &Wire) {
        assert!(inner.nat.slots.is_empty());
        assert!(inner.nat.flows.is_empty());
        assert!(session.registration.tracked().record.is_closed());
        assert!(wire.closed.load(Ordering::Relaxed));
    }

    fn send(inner: &Arc<Inner>, session: &Arc<Session>, payload: UdpPayload<'_>, target: &Address) {
        session::send(inner, session, payload, socket_of(target).into());
    }

    #[tokio::test]
    async fn a_send_into_a_dead_session_removes_it_from_the_table() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            send_error: Some(io::ErrorKind::BrokenPipe),
            ..Wire::default()
        });
        let session = session(&inner, wire.clone(), Arc::default());

        send(&inner, &session, UdpPayload::Borrowed(b"x"), &target());

        assert_retired(&inner, &session, &wire);
    }

    #[tokio::test]
    async fn packets_behind_a_stalled_send_wait_as_bytes_and_leave_in_order() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            stall_once: AtomicBool::new(true),
            ..Wire::default()
        });
        let session = session(&inner, wire.clone(), Arc::default());

        for payload in [b"a", b"b", b"c"] {
            send(&inner, &session, UdpPayload::Borrowed(payload), &target());
        }
        {
            let overflow = lock(&session.overflow.queue);
            assert!(matches!(overflow[0].0, Queued::Polled(_)));
            assert!(
                overflow
                    .iter()
                    .skip(1)
                    .all(|(queued, _)| matches!(queued, Queued::Bytes(bytes) if bytes.len() == 1))
            );
        }
        timeout(Duration::from_secs(5), async {
            while lock(&wire.sent).len() < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let headroom = PacketBuf::DEFAULT_HEADROOM;
        assert_eq!(
            *lock(&wire.sent),
            [
                (headroom, b"a".to_vec()),
                (headroom, b"b".to_vec()),
                (headroom, b"c".to_vec()),
            ]
        );
    }

    #[tokio::test]
    async fn a_queued_send_into_a_dead_session_removes_it_from_the_table() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            send_error: Some(io::ErrorKind::BrokenPipe),
            stall_once: AtomicBool::new(true),
            ..Wire::default()
        });
        let session = session(&inner, wire.clone(), Arc::default());
        send(&inner, &session, UdpPayload::Borrowed(b"x"), &target());
        timeout(Duration::from_secs(5), async {
            while !wire.closed.load(Ordering::Relaxed) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert_retired(&inner, &session, &wire);
    }

    #[tokio::test]
    async fn a_queued_send_without_exit_permission_waits_in_the_sessions_own_future() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            stall_once: AtomicBool::new(true),
            ..Wire::default()
        });
        let session = session(&inner, wire.clone(), Arc::default());
        let target = concord_common::packet::UdpTarget {
            addr: socket_of(&target()),
            exit: false,
        };
        super::session::send(&inner, &session, UdpPayload::Borrowed(b"x"), target);
        timeout(Duration::from_secs(5), async {
            while lock(&wire.sent).is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        assert_eq!(wire.target_sends.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_failed_send_that_is_not_fatal_keeps_the_session() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            send_error: Some(io::ErrorKind::PermissionDenied),
            ..Wire::default()
        });
        let session = session(&inner, wire, Arc::default());

        send(&inner, &session, UdpPayload::Borrowed(b"x"), &target());

        assert_eq!(inner.nat.slots.len(), 1);
        assert_eq!(inner.nat.flows.len(), 1);
    }

    #[tokio::test]
    async fn dropping_a_session_leaves_the_slot_of_its_replacement() {
        let (_tunnel, inner) = inner();
        let leaf: Arc<dyn Outbound> = lifecycle::GateOutbound::arc(false, []);
        let through = || session_through(&inner, batching(), Arc::new(Client::default()), &leaf);
        let (old, new) = (through(), through());

        inner.nat.end_session(&old);

        let slot = inner.nat.slots.get(&new.key).unwrap();
        assert!(Arc::ptr_eq(slot.ready().unwrap(), &new));
    }

    async fn run_replies(failure: io::ErrorKind) -> (Arc<Client>, bool, Arc<Inner>) {
        let (tunnel, inner) = inner();
        let wire = Arc::new(Wire::default());
        lock(&wire.incoming).extend([target(), target()]);
        let client = Arc::new(Client::default());
        lock(&client.failures).push_back(failure);
        let session = session(&inner, wire, client.clone());
        let task = tokio::spawn(receive_loop(inner.clone(), session.clone()));
        let _ = timeout(Duration::from_millis(200), async {
            while client.written.load(Ordering::Relaxed) < 2 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        let ended = task.is_finished() || {
            sleep(Duration::from_millis(20)).await;
            task.is_finished()
        };
        session.close();
        drop(tunnel);
        (client, ended, inner)
    }

    #[tokio::test]
    async fn a_reply_keeps_the_flow_it_answers_alive() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire::default());
        lock(&wire.incoming).push_back(target());
        let client = Arc::new(Client::default());
        let session = session(&inner, wire, client.clone());
        inner.nat.clock.store(42, Ordering::Relaxed);
        let id = FlowId {
            src: source(),
            conn: 0,
            dst: target(),
        };
        let flow = inner.nat.flows.get(&id).unwrap().clone();
        assert_eq!(flow.last_active.load(Ordering::Relaxed), 0);

        let task = tokio::spawn(receive_loop(inner.clone(), session.clone()));
        timeout(Duration::from_secs(5), async {
            while client.written.load(Ordering::Relaxed) < 1 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        session.close();
        let _ = task.await;

        assert_eq!(flow.last_active.load(Ordering::Relaxed), 42);
    }

    #[tokio::test]
    async fn a_transient_write_back_error_drops_one_packet_and_keeps_the_session() {
        let (client, ended, _inner) = run_replies(io::ErrorKind::ConnectionRefused).await;

        assert_eq!(client.written.load(Ordering::Relaxed), 2);
        assert!(!ended);
    }

    #[tokio::test]
    async fn a_closed_reply_ends_the_session() {
        let (client, ended, inner) = run_replies(io::ErrorKind::BrokenPipe).await;

        assert_eq!(client.written.load(Ordering::Relaxed), 1);
        assert!(ended);
        assert!(inner.nat.slots.is_empty());
        assert!(client.session_ended.load(Ordering::Relaxed));
    }

    /// Runs a receive loop over a batching session until the client has `want` payloads.
    async fn receive_batched(
        payloads: &[&[u8]],
        client: Arc<Client>,
        want: usize,
    ) -> (Arc<Session>, bool) {
        let (tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            recv_batches: true,
            ..Wire::default()
        });
        let from = SocketAddr::from(([1, 1, 1, 1], 53));
        lock(&wire.arriving).extend(payloads.iter().map(|payload| (payload.to_vec(), from)));
        let session = session(&inner, wire, client.clone());
        let task = tokio::spawn(receive_loop(inner.clone(), session.clone()));
        let _ = timeout(Duration::from_secs(5), async {
            while lock(&client.payloads).len() < want && !task.is_finished() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        sleep(Duration::from_millis(20)).await;
        let ended = task.is_finished();
        session.close();
        drop(tunnel);
        (session, ended)
    }

    fn numbered(count: u8) -> Vec<Vec<u8>> {
        (0..count).map(|i| vec![i; usize::from(i) + 1]).collect()
    }

    #[tokio::test]
    async fn a_received_batch_is_written_back_in_order_and_counted() {
        let payloads = numbered(20);
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let client = Arc::new(Client::default());

        let (session, ended) = receive_batched(&refs, client.clone(), 20).await;

        assert_eq!(*lock(&client.payloads), payloads);
        let bytes: usize = payloads.iter().map(Vec::len).sum();
        let record = &session.registration.tracked().record;
        assert_eq!(record.download.load(Ordering::Relaxed), bytes as u64);
        assert!(!ended);
    }

    #[tokio::test]
    async fn datagrams_behind_a_reply_that_is_not_ready_follow_in_order() {
        let payloads = numbered(6);
        let refs: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        let client = Arc::new(Client {
            stall_at: Mutex::new(Some(2)),
            ..Client::default()
        });

        let (_session, ended) = receive_batched(&refs, client.clone(), 6).await;

        assert_eq!(*lock(&client.payloads), payloads);
        assert!(!ended);
    }

    #[tokio::test]
    async fn a_closed_reply_in_a_batch_ends_the_session() {
        let client = Arc::new(Client::default());
        lock(&client.failures).push_back(io::ErrorKind::BrokenPipe);

        let (_session, ended) = receive_batched(&[b"a", b"b", b"c"], client.clone(), 1).await;

        assert_eq!(client.written.load(Ordering::Relaxed), 1);
        assert!(lock(&client.payloads).is_empty());
        assert!(ended);
        assert!(client.session_ended.load(Ordering::Relaxed));
    }

    fn batching() -> Arc<Wire> {
        Arc::new(Wire {
            batches: true,
            ..Wire::default()
        })
    }

    fn held() -> (usize, usize, usize) {
        BATCH.with(|batch| {
            let batch = batch.borrow();
            (batch.bytes.len(), batch.staged.len(), batch.sessions.len())
        })
    }

    fn payloads(wire: &Wire) -> Vec<Vec<Vec<u8>>> {
        lock(&wire.batched).clone()
    }

    fn per_packet(wire: &Wire) -> Vec<Vec<u8>> {
        lock(&wire.sent).iter().map(|(_, p)| p.clone()).collect()
    }

    async fn sent_count(wire: &Wire, want: usize) {
        timeout(Duration::from_secs(5), async {
            while lock(&wire.sent).len() < want {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_rounds_datagrams_leave_together_when_the_round_ends() {
        let (_tunnel, inner) = inner();
        let wire = batching();
        let session = session(&inner, wire.clone(), Arc::default());

        let round = BatchRound::begin(&inner);
        for payload in [b"a", b"b", b"c"] {
            send(&inner, &session, UdpPayload::Borrowed(payload), &target());
        }
        assert!(payloads(&wire).is_empty());
        drop(round);

        assert_eq!(
            payloads(&wire),
            [vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]]
        );
        assert!(per_packet(&wire).is_empty());
        assert_eq!(held(), (0, 0, 0));
        assert_eq!(
            session
                .registration
                .tracked()
                .record
                .upload
                .load(Ordering::Relaxed),
            3
        );
    }

    #[tokio::test]
    async fn outside_a_round_each_datagram_leaves_at_once() {
        let (_tunnel, inner) = inner();
        let wire = batching();
        let session = session(&inner, wire.clone(), Arc::default());

        send(&inner, &session, UdpPayload::Borrowed(b"a"), &target());

        assert_eq!(per_packet(&wire), [b"a".to_vec()]);
        assert!(payloads(&wire).is_empty());
    }

    #[tokio::test]
    async fn a_spent_task_budget_does_not_push_sends_to_the_overflow_task() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            batches: true,
            budgeted: true,
            ..Wire::default()
        });
        let session = session(&inner, wire.clone(), Arc::default());

        tokio::spawn(async move {
            poll_fn(|cx| {
                while let Poll::Ready(budget) = tokio::task::coop::poll_proceed(cx) {
                    budget.made_progress();
                }
                Poll::Ready(())
            })
            .await;
            assert!(!tokio::task::coop::has_budget_remaining());

            send(&inner, &session, UdpPayload::Borrowed(b"a"), &target());
            let round = BatchRound::begin(&inner);
            for payload in [b"b", b"c"] {
                send(&inner, &session, UdpPayload::Borrowed(payload), &target());
            }
            drop(round);

            assert_eq!(per_packet(&wire), [b"a".to_vec()]);
            assert_eq!(payloads(&wire), [vec![b"b".to_vec(), b"c".to_vec()]]);
            assert!(session.overflow.idle());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_session_that_does_not_batch_sends_inside_a_round_at_once() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire::default());
        let session = session(&inner, wire.clone(), Arc::default());

        let round = BatchRound::begin(&inner);
        send(&inner, &session, UdpPayload::Borrowed(b"a"), &target());
        assert_eq!(per_packet(&wire), [b"a".to_vec()]);
        drop(round);
    }

    #[tokio::test]
    async fn what_a_full_socket_leaves_waits_as_bytes_and_keeps_its_order() {
        let (_tunnel, inner) = inner();
        let wire = batching();
        lock(&wire.accepts).extend([2, 0]);
        let session = session(&inner, wire.clone(), Arc::default());

        let round = BatchRound::begin(&inner);
        for payload in [b"a", b"b", b"c", b"d"] {
            send(&inner, &session, UdpPayload::Borrowed(payload), &target());
        }
        drop(round);
        assert_eq!(held(), (0, 0, 0));
        {
            let overflow = lock(&session.overflow.queue);
            assert_eq!(overflow.len(), 2);
            assert!(
                overflow
                    .iter()
                    .all(|(queued, _)| matches!(queued, Queued::Bytes(_)))
            );
        }
        let round = BatchRound::begin(&inner);
        send(&inner, &session, UdpPayload::Borrowed(b"e"), &target());
        drop(round);
        sent_count(&wire, 3).await;

        assert_eq!(payloads(&wire), [vec![b"a".to_vec(), b"b".to_vec()]]);
        assert_eq!(
            per_packet(&wire),
            [b"c".to_vec(), b"d".to_vec(), b"e".to_vec()]
        );
    }

    #[tokio::test]
    async fn a_session_past_the_batch_limit_sends_early_in_order() {
        let (_tunnel, inner) = inner();
        let wire = batching();
        let session = session(&inner, wire.clone(), Arc::default());
        let all: Vec<Vec<u8>> = (0..BATCH_DATAGRAMS + 3)
            .map(|i| u16::try_from(i).unwrap().to_be_bytes().to_vec())
            .collect();

        let round = BatchRound::begin(&inner);
        for payload in &all {
            send(&inner, &session, UdpPayload::Borrowed(payload), &target());
        }
        assert_eq!(payloads(&wire).len(), 1);
        drop(round);

        let calls = payloads(&wire);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].len(), BATCH_DATAGRAMS);
        assert_eq!(calls.concat(), all);
    }

    #[tokio::test]
    async fn a_batch_into_a_dead_session_removes_it_from_the_table() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            batches: true,
            send_error: Some(io::ErrorKind::BrokenPipe),
            ..Wire::default()
        });
        let session = session(&inner, wire.clone(), Arc::default());

        let round = BatchRound::begin(&inner);
        send(&inner, &session, UdpPayload::Borrowed(b"x"), &target());
        drop(round);

        assert_retired(&inner, &session, &wire);
    }

    #[tokio::test]
    async fn interleaved_sessions_each_send_their_own_datagrams_in_order() {
        let (_tunnel, inner) = inner();
        let (first, second) = (batching(), batching());
        let one = session(&inner, first.clone(), Arc::default());
        let two = session(&inner, second.clone(), Arc::default());

        let round = BatchRound::begin(&inner);
        for (session, payload) in [(&one, b"a"), (&two, b"x"), (&one, b"b"), (&two, b"y")] {
            send(&inner, session, UdpPayload::Borrowed(payload), &target());
        }
        assert!(is_staged(&one) && is_staged(&two));
        drop(round);

        assert_eq!(payloads(&first), [vec![b"a".to_vec(), b"b".to_vec()]]);
        assert_eq!(payloads(&second), [vec![b"x".to_vec(), b"y".to_vec()]]);
        assert!(!is_staged(&one) && !is_staged(&two));
        assert_eq!(held(), (0, 0, 0));
    }

    #[tokio::test]
    async fn a_closed_session_starts_no_inline_or_staged_send() {
        let (_tunnel, inner) = inner();
        let plain = Arc::new(Wire::default());
        let inline = session_with(&inner, plain.clone(), Arc::new(Client::default()));
        inline.registration.tracked().record.close();

        send(&inner, &inline, UdpPayload::Borrowed(b"x"), &target());

        assert!(lock(&plain.sent).is_empty());

        let wire = batching();
        let staged = session(&inner, wire.clone(), Arc::default());
        let round = BatchRound::begin(&inner);
        send(&inner, &staged, UdpPayload::Borrowed(b"a"), &target());
        staged.registration.tracked().record.close();
        drop(round);

        assert!(payloads(&wire).is_empty());
    }

    #[tokio::test]
    async fn a_datagram_of_a_ready_flow_borrows_the_reply_it_already_holds() {
        let (_tunnel, inner) = inner();
        let client: Arc<dyn UdpReply> = Arc::new(Client::default());
        let wire = batching();
        let session = session(&inner, wire.clone(), Arc::default());
        session.update_reply(&client);
        let owners = Arc::strong_count(&client);
        let flow = ready_flow(&session);

        let round = BatchRound::begin(&inner);
        for payload in [b"a", b"b"] {
            deliver(&inner, &flow, UdpPayload::Borrowed(payload), &client);
        }
        assert_eq!(Arc::strong_count(&client), owners);
        drop(round);

        assert_eq!(payloads(&wire), [vec![b"a".to_vec(), b"b".to_vec()]]);
    }

    #[tokio::test]
    async fn the_round_keeps_its_last_flow_until_it_ends_or_forgets_it() {
        let (_tunnel, inner) = inner();
        let session = session(&inner, batching(), Arc::default());
        let id = FlowId {
            src: source(),
            conn: 0,
            dst: target(),
        };
        let other = Address::Socket("9.9.9.9:53".parse().unwrap());

        let (none, lease) = take_round_flow(source(), 0, &target());
        assert!(none.is_none());
        lease.keep(id.clone(), ready_flow(&session));
        assert!(
            take_round_flow(source(), 0, &target()).0.is_none(),
            "outside a round"
        );

        let round = BatchRound::begin(&inner);
        let (_, lease) = take_round_flow(source(), 0, &target());
        lease.keep(id.clone(), ready_flow(&session));
        assert!(take_round_flow(source(), 0, &other).0.is_none());
        let (kept, lease) = take_round_flow(source(), 0, &target());
        let (kept_id, flow) = kept.expect("the round's flow");
        assert_eq!(kept_id, id);
        lease.keep(kept_id, flow);

        let (taken, stale) = take_round_flow(source(), 0, &target());
        let (taken_id, flow) = taken.unwrap();
        forget_round_flow();
        stale.keep(taken_id, flow);
        assert!(
            take_round_flow(source(), 0, &target()).0.is_none(),
            "a flow forgotten while it was out does not come back"
        );

        let (_, lease) = take_round_flow(source(), 0, &target());
        lease.keep(id, ready_flow(&session));
        drop(round);
        let _round = BatchRound::begin(&inner);
        assert!(
            take_round_flow(source(), 0, &target()).0.is_none(),
            "a new round starts empty"
        );
    }

    #[tokio::test]
    async fn a_retired_session_is_not_reached_through_the_round() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            batches: true,
            send_error: Some(io::ErrorKind::BrokenPipe),
            ..Wire::default()
        });
        let session = session(&inner, wire, Arc::default());
        let id = FlowId {
            src: source(),
            conn: 0,
            dst: target(),
        };

        let _round = BatchRound::begin(&inner);
        let (_, lease) = take_round_flow(source(), 0, &target());
        lease.keep(id, ready_flow(&session));
        retire(&inner, &session);

        assert!(take_round_flow(source(), 0, &target()).0.is_none());
    }

    fn adopted(payloads: &[Vec<u8>]) -> (Tunnel, Arc<Inner>, Arc<Session>, Arc<dyn ReplySource>) {
        let (tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            recv_batches: true,
            ..Wire::default()
        });
        let from = SocketAddr::from(([1, 1, 1, 1], 53));
        lock(&wire.arriving).extend(payloads.iter().map(|payload| (payload.clone(), from)));
        let session = session(&inner, wire, Arc::default());
        let reply = Arc::new(Adopting::default());
        assert!(adopt(
            &inner,
            &session,
            &(reply.clone() as Arc<dyn UdpReply>)
        ));
        let source = lock(&reply.source).take().unwrap();
        (tunnel, inner, session, source)
    }

    #[tokio::test]
    async fn a_holder_poisoned_lock_still_records_restore_entries_and_the_reply_waker() {
        #[derive(Default)]
        struct Wakes(AtomicUsize);

        impl std::task::Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let (_tunnel, _inner, session, source) = adopted(&[]);
        let real: IpAddr = "10.0.0.9".parse().unwrap();
        let fake: IpAddr = "198.18.0.9".parse().unwrap();
        concord_test_support::poison_rwlock(&session.restore.map);
        session.map_target(real, fake);
        assert_eq!(
            session.restored(&Address::Socket(SocketAddr::new(real, 53))),
            Address::Socket(SocketAddr::new(fake, 53))
        );

        concord_test_support::poison(&session.replies);
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let _ = source.poll_replies(&mut Context::from_waker(&waker), &mut Collect::new(32));
        assert!(
            lock(&session.replies)
                .as_ref()
                .is_some_and(|recorded| recorded.will_wake(&waker))
        );
        let before = wakes.0.load(Ordering::SeqCst);
        session.wake_replies();
        assert_eq!(wakes.0.load(Ordering::SeqCst), before + 1);
    }

    #[tokio::test]
    async fn an_adopted_source_passes_its_writer_s_watcher_to_the_session() {
        struct Unused;

        impl concord_common::SocketWatcher for Unused {
            fn watch(
                &self,
                _socket: Arc<std::net::UdpSocket>,
            ) -> io::Result<Arc<dyn concord_common::SocketWatch>> {
                Err(io::Error::other("unused"))
            }
        }

        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            recv_batches: true,
            ..Wire::default()
        });
        let session = session(&inner, Arc::clone(&wire), Arc::default());
        let reply = Arc::new(Adopting::default());
        assert!(adopt(
            &inner,
            &session,
            &(reply.clone() as Arc<dyn UdpReply>)
        ));
        let source = lock(&reply.source).take().unwrap();

        source.watch(&Unused);

        assert_eq!(wire.watched.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn an_adopted_session_hands_its_writer_what_arrives_in_order_and_counts_it() {
        let payloads = numbered(5);
        let (_tunnel, _inner, session, source) = adopted(&payloads);
        let mut cx = Context::from_waker(Waker::noop());

        let mut out = Collect::new(2);
        assert_eq!(
            source.poll_replies(&mut cx, &mut out),
            Poll::Ready(Replies::Received)
        );
        assert_eq!(out.got.len(), 2, "no more than the writer has room for");
        let mut rest = Collect::new(32);
        assert_eq!(
            source.poll_replies(&mut cx, &mut rest),
            Poll::Ready(Replies::Drained),
            "read to the empty socket in the one poll"
        );
        assert!(
            source
                .poll_replies(&mut cx, &mut Collect::new(32))
                .is_pending()
        );

        let got: Vec<_> = out.got.into_iter().chain(rest.got).collect();
        assert_eq!(
            got.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(),
            payloads
        );
        assert!(got.iter().all(|(_, from)| *from == target()));
        let bytes: usize = payloads.iter().map(Vec::len).sum();
        let record = &session.registration.tracked().record;
        assert_eq!(record.download.load(Ordering::Relaxed), bytes as u64);
    }

    #[tokio::test]
    async fn past_its_room_an_adopted_session_reads_only_a_datagram_that_fits() {
        let (_tunnel, inner) = inner();
        let wire = Arc::new(Wire {
            recv_batches: true,
            ..Wire::default()
        });
        let from = SocketAddr::from(([1, 1, 1, 1], 53));
        let payloads = [vec![1; 10], vec![2; 10], vec![3; 500], vec![4; 10]];
        lock(&wire.arriving).extend(payloads.iter().map(|payload| (payload.clone(), from)));
        let session = session(&inner, Arc::clone(&wire), Arc::default());
        let reply = Arc::new(Adopting::default());
        assert!(adopt(
            &inner,
            &session,
            &(reply.clone() as Arc<dyn UdpReply>)
        ));
        let source = lock(&reply.source).take().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut poll = |out: &mut Collect| source.poll_replies(&mut cx, out);

        let mut first = Collect::new(2);
        assert_eq!(poll(&mut first), Poll::Ready(Replies::Received));
        assert_eq!(
            wire.probes.load(Ordering::Relaxed),
            0,
            "no room at all asks nothing of the socket"
        );
        let mut short = Collect {
            spare: Some(100),
            ..Collect::new(0)
        };
        assert_eq!(poll(&mut short), Poll::Ready(Replies::Received));
        assert!(short.got.is_empty(), "the next datagram does not fit");
        assert_eq!(lock(&wire.arriving).len(), 2, "and stays in the socket");
        let mut enough = Collect {
            spare: Some(500),
            ..Collect::new(0)
        };
        assert_eq!(poll(&mut enough), Poll::Ready(Replies::Received));
        let mut rest = Collect::new(32);
        assert_eq!(poll(&mut rest), Poll::Ready(Replies::Drained));

        let got: Vec<_> = [first, enough, rest]
            .into_iter()
            .flat_map(|out| out.got)
            .map(|(payload, _)| payload)
            .collect();
        assert_eq!(got, payloads);
        assert_eq!(wire.probes.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_session_whose_writer_refuses_it_or_that_does_not_batch_keeps_its_own_task() {
        let (_tunnel, inner) = inner();
        let batching = Arc::new(Wire {
            recv_batches: true,
            ..Wire::default()
        });
        let batched = session(&inner, batching, Arc::default());
        let refusing: Arc<dyn UdpReply> = Arc::new(Client::default());
        assert!(!adopt(&inner, &batched, &refusing));
        assert!(!batched.registration.tracked().record.is_closed());

        let single = session(&inner, Arc::new(Wire::default()), Arc::default());
        let adopting = Arc::new(Adopting::default());
        assert!(!adopt(
            &inner,
            &single,
            &(adopting.clone() as Arc<dyn UdpReply>)
        ));
        assert!(lock(&adopting.source).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retiring_an_adopted_session_while_its_source_ends_ends_it_once() {
        for _ in 0..50 {
            let (tunnel, inner) = inner();
            let wire = Arc::new(Wire {
                recv_batches: true,
                ..Wire::default()
            });
            let client = Arc::new(Client::default());
            let session = session(&inner, wire, client.clone());
            let reply = Arc::new(Adopting::default());
            assert!(adopt(
                &inner,
                &session,
                &(reply.clone() as Arc<dyn UdpReply>)
            ));
            let source = lock(&reply.source).take().unwrap();

            let retired = {
                let (inner, session) = (inner.clone(), session.clone());
                tokio::spawn(async move { retire(&inner, &session) })
            };
            let polled = tokio::spawn(async move {
                poll_fn(|cx| match source.poll_replies(cx, &mut Collect::new(32)) {
                    Poll::Ready(Replies::Ended) => Poll::Ready(()),
                    _ => Poll::Pending,
                })
                .await;
            });
            retired.await.unwrap();
            timeout(Duration::from_secs(5), polled)
                .await
                .unwrap()
                .unwrap();
            timeout(Duration::from_secs(5), async {
                while Arc::strong_count(&session) > 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("nothing keeps the ended session");

            assert_eq!(client.ends.load(Ordering::SeqCst), 1);
            assert!(inner.nat.slots.is_empty());
            drop(tunnel);
        }
    }

    #[cfg(debug_assertions)]
    #[tokio::test]
    #[should_panic(expected = "a UDP batch began inside another")]
    async fn rounds_do_not_nest() {
        let (_tunnel, inner) = inner();
        let _outer = BatchRound::begin(&inner);
        let _inner = BatchRound::begin(&inner);
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "loopback test fixture for DIRECT UDP port tracking"
    )]
    #[tokio::test]
    async fn tcp_carried_udp_ignores_direct_udp_port_collision() {
        let guard = LoopbackGuard::new(true);
        let direct = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = direct.local_addr().unwrap().port();
        let _ticket = guard.track_udp(&direct);
        let src: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        for kind in [
            InboundKind::Shadowsocks,
            InboundKind::Vmess,
            InboundKind::Vless,
            InboundKind::Trojan,
            InboundKind::AnyTls,
        ] {
            let meta = FlowMeta {
                dscp: 0,
                network: Network::Udp,
                inbound: InboundInfo::new(kind).over_tcp(),
                src,
                dst: target(),
            };
            assert!(
                session::check_loopback(&guard, |_| false, &meta).is_ok(),
                "{kind:?} over TCP must not match DIRECT udp_ports"
            );
        }

        for kind in [InboundKind::Shadowsocks, InboundKind::Socks5] {
            let native = FlowMeta {
                dscp: 0,
                network: Network::Udp,
                inbound: InboundInfo::new(kind),
                src,
                dst: target(),
            };
            let err = session::check_loopback(&guard, |_| false, &native).unwrap_err();
            assert!(
                matches!(
                    concord_common::CoreError::of(&err),
                    Some(concord_common::CoreError::Loopback(_))
                ),
                "UDP-carried {kind:?} must still match DIRECT udp_ports"
            );
        }
    }

    #[tokio::test]
    async fn tcp_carried_udp_still_rejects_true_tcp_loopback() {
        let guard = LoopbackGuard::new(true);
        let (client, _server) = concord_test_support::tcp_pair().await;
        let src = client.local_addr().unwrap();
        let arrived = client.peer_addr().unwrap();
        let _tracked = guard.track_tcp(client);

        for kind in [
            InboundKind::Shadowsocks,
            InboundKind::Vmess,
            InboundKind::Vless,
            InboundKind::Trojan,
            InboundKind::AnyTls,
        ] {
            let mut inbound = InboundInfo::new(kind).over_tcp();
            inbound.addr = Some(arrived);
            let meta = FlowMeta {
                dscp: 0,
                network: Network::Udp,
                inbound,
                src,
                dst: target(),
            };
            let err = session::check_loopback(&guard, |_| false, &meta).unwrap_err();
            assert!(
                matches!(
                    concord_common::CoreError::of(&err),
                    Some(concord_common::CoreError::Loopback(_))
                ),
                "{kind:?} over TCP must still reject a true TCP loopback"
            );
        }
    }
}
