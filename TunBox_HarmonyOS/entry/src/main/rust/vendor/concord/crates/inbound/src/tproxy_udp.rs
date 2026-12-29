use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::CoreError;
use concord_common::addr::unmap_socket;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::sync::lock;
use concord_common::{Address, InboundKind, PacketBuf, Tasks, UdpFlow, UdpPayload, UdpReply};
use concord_platform::FdPressure;
use tokio::net::UdpSocket;
use tokio::task::coop::consume_budget;
use tokio_util::sync::CancellationToken;

use crate::accept::next_backoff;
use crate::ctx::Slot;
use crate::transparent::Transparent;

const DRAIN_BATCH: usize = 64;
const MAX_FOREIGN: usize = 16_384;

type Pair = (SocketAddr, SocketAddr);

struct Foreign {
    socket: UdpSocket,
    closed: CancellationToken,
    _permit: OwnedQuotaGuard,
}

/// Takes a socket out under `state` and tells its reader once unlocked.
fn retire(
    mut state: MutexGuard<'_, ReplyState>,
    take: impl FnOnce(&mut ReplyState) -> Option<Arc<Foreign>>,
) {
    let retired = take(&mut state);
    drop(state);
    if let Some(foreign) = retired {
        foreign.closed.cancel();
    }
}

struct Table {
    slot: Arc<Slot>,
    transparent: Arc<dyn Transparent>,
    fd_pressure: Arc<FdPressure>,
    cancel: CancellationToken,
    tasks: Tasks,
    quota: Arc<Quota>,
}

impl Table {
    fn new(
        slot: Arc<Slot>,
        transparent: Arc<dyn Transparent>,
        fd_pressure: Arc<FdPressure>,
        cancel: CancellationToken,
        tasks: Tasks,
    ) -> Self {
        Self {
            slot,
            transparent,
            fd_pressure,
            cancel,
            tasks,
            quota: Arc::new(Quota::new(MAX_FOREIGN as u64)),
        }
    }

    fn bind_primary(self: &Arc<Self>, key: Pair, owner: Weak<Reply>) -> io::Result<Arc<Foreign>> {
        if self.fd_pressure.should_block() {
            return Err(CoreError::FdPressure.into());
        }
        let permit = self.quota.try_acquire_owned(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "tproxy reply socket table full")
        })?;
        let socket = UdpSocket::from_std(self.transparent.reply_socket(key.0, key.1)?)?;
        let held = Arc::new(Foreign {
            socket,
            closed: self.cancel.child_token(),
            _permit: permit,
        });
        // `held.closed` ends the reader, which has to run to release the socket.
        self.tasks
            .spawn_to_end(read_back(self.clone(), key, owner, held.clone()));
        Ok(held)
    }

    fn deliver(
        self: &Arc<Self>,
        local: Option<SocketAddr>,
        key: Pair,
        packet: PacketBuf,
        dscp: u8,
    ) {
        let live = self.slot.load();
        let inbound = live.udp.inbound(InboundKind::TProxy, local, None);
        let flow = UdpFlow {
            inbound: &inbound,
            src: key.1,
            conn: 0,
            dst: Address::from(key.0),
            dscp,
        };
        let reply: Arc<dyn UdpReply> = Reply::new(self, key.0, key.1);
        live.udp
            .snapshot
            .handler
            .handle_udp(flow, UdpPayload::Owned(packet), &reply);
    }
}

enum ReplyState {
    Open(Option<Arc<Foreign>>),
    Closed,
}

impl ReplyState {
    fn take_primary(&mut self) -> Option<Arc<Foreign>> {
        match self {
            Self::Closed => None,
            Self::Open(primary) => primary.take(),
        }
    }

    fn close(&mut self) -> Option<Arc<Foreign>> {
        match self {
            Self::Closed => None,
            Self::Open(primary) => {
                let removed = primary.take();
                *self = Self::Closed;
                removed
            }
        }
    }
}

/// Owns one TProxy UDP session's primary reply socket.
struct Reply {
    table: Arc<Table>,
    client: SocketAddr,
    dst: SocketAddr,
    self_weak: Weak<Reply>,
    state: Mutex<ReplyState>,
}

impl Reply {
    fn new(table: &Arc<Table>, dst: SocketAddr, client: SocketAddr) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            table: table.clone(),
            client,
            dst,
            self_weak: weak.clone(),
            state: Mutex::new(ReplyState::Open(None)),
        })
    }

    fn key(&self) -> Pair {
        (self.dst, self.client)
    }

    /// Retires `held` if it is still the primary socket.
    fn retire_socket(&self, held: &Arc<Foreign>) {
        let state = lock(&self.state);
        if let ReplyState::Open(Some(primary)) = &*state
            && Arc::ptr_eq(primary, held)
        {
            retire(state, ReplyState::take_primary);
        }
    }

    fn close(&self) {
        retire(lock(&self.state), ReplyState::close);
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.close();
    }
}

impl UdpReply for Reply {
    fn open_session(&self) -> Option<Arc<dyn UdpReply>> {
        Some(Reply::new(&self.table, self.dst, self.client))
    }

    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let from_addr = match from {
            Address::Socket(addr) => unmap_socket(*addr),
            Address::Domain(..) => self.dst,
        };
        let mut state = lock(&self.state);
        if self.table.cancel.is_cancelled() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let primary = match &mut *state {
            ReplyState::Closed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            ReplyState::Open(primary) => primary,
        };
        if from_addr == self.dst {
            let held = match primary {
                Some(held) => held,
                None => match self.table.bind_primary(self.key(), self.self_weak.clone()) {
                    Ok(held) => primary.insert(held),
                    Err(err) => return Poll::Ready(Err(err)),
                },
            };
            let poll = held.socket.poll_send(cx, payload).map_ok(drop);
            if let Poll::Ready(Err(_)) = &poll {
                retire(state, ReplyState::take_primary);
            }
            return poll;
        }
        if self.table.fd_pressure.should_block() {
            return Poll::Ready(Err(CoreError::FdPressure.into()));
        }
        let socket = match self.table.transparent.reply_socket(from_addr, self.client) {
            Ok(socket) => socket,
            Err(err) => return Poll::Ready(Err(err)),
        };
        Poll::Ready(socket.send(payload).map(drop))
    }

    fn session_ended(&self) {
        self.close();
    }
}

async fn read_back(table: Arc<Table>, key: Pair, owner: Weak<Reply>, held: Arc<Foreign>) {
    let local = held.socket.local_addr().ok();
    let mut delay = Duration::ZERO;
    loop {
        let mut packet = PacketBuf::take();
        let received = tokio::select! {
            biased;
            () = held.closed.cancelled() => break,
            received = held.socket.recv(packet.spare_mut()) => received,
        };
        match received {
            Ok(len) => {
                delay = Duration::ZERO;
                packet.advance(len);
                table.deliver(local, key, packet, 0);
            }
            Err(_) => {
                delay = next_backoff(delay);
                tokio::select! {
                    () = held.closed.cancelled() => break,
                    () = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
    if let Some(reply) = owner.upgrade() {
        reply.retire_socket(&held);
    }
}

pub(crate) async fn run(
    slot: Arc<Slot>,
    socket: UdpSocket,
    transparent: Arc<dyn Transparent>,
    fd_pressure: Arc<FdPressure>,
    cancel: CancellationToken,
    tasks: Tasks,
) {
    let local = socket.local_addr().ok();
    let table = Arc::new(Table::new(
        slot,
        transparent,
        fd_pressure,
        cancel.clone(),
        tasks,
    ));
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            ready = socket.readable() => {
                if ready.is_err() {
                    delay = next_backoff(delay);
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
        }
        for _ in 0..DRAIN_BATCH {
            // Readiness and a `try_` receive take none of tokio's budget, so a socket that
            // keeps reporting ready would hold the worker and any task woken into its slot.
            consume_budget().await;
            let mut packet = PacketBuf::take();
            match table.transparent.recv_udp(&socket, packet.spare_mut()) {
                Ok(datagram) => {
                    packet.advance(datagram.len);
                    let key = (unmap_socket(datagram.dst), unmap_socket(datagram.src));
                    table.deliver(local, key, packet, datagram.dscp);
                    delay = Duration::ZERO;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {}
                Err(_) => {
                    delay = next_backoff(delay);
                    tokio::time::sleep(delay).await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test sockets bind loopback directly and tests unwrap setup"
)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Wake, Waker};

    use socket2::Socket;
    use tokio::io::Interest;
    use tokio::time::Instant;

    use super::*;
    use crate::ctx::{Auth, ListenCtx, Live, Snapshot};
    use crate::listener::Service;
    use crate::socks_udp::AssocGate;
    use crate::spec::{ListenSpec, Policy};
    use concord_common::{BoxStream, FlowHandler, FlowMeta};

    struct Delivered {
        src: SocketAddr,
        dst: Address,
        payload: Vec<u8>,
    }

    struct RecordingHandler {
        delivered: Mutex<Vec<Delivered>>,
    }

    impl FlowHandler for RecordingHandler {
        fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}
        fn handle_udp(
            &self,
            flow: UdpFlow<'_>,
            payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
            lock(&self.delivered).push(Delivered {
                src: flow.src,
                dst: flow.dst,
                payload: payload.as_slice().to_vec(),
            });
        }
    }

    struct CountingTransparent {
        bound: AtomicUsize,
        fail_bind: AtomicBool,
        bound_addrs: Mutex<Vec<SocketAddr>>,
    }

    impl Transparent for CountingTransparent {
        fn original_dst(&self, _conn: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn make_transparent(&self, _socket: &Socket, _is_v6: bool) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn recv_udp(
            &self,
            _socket: &UdpSocket,
            _buf: &mut [u8],
        ) -> io::Result<crate::transparent::TproxyDatagram> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn reply_socket(
            &self,
            _from: SocketAddr,
            to: SocketAddr,
        ) -> io::Result<std::net::UdpSocket> {
            if self.fail_bind.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "injected bind fail",
                ));
            }
            self.bound.fetch_add(1, Ordering::SeqCst);
            let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
            lock(&self.bound_addrs).push(sock.local_addr()?);
            sock.set_nonblocking(true)?;
            sock.connect(to)?;
            Ok(sock)
        }
    }

    fn quota_used(quota: &Arc<Quota>) -> u64 {
        let limit = quota.limit();
        for free in (0..=limit).rev() {
            if let Some(guard) = quota.try_acquire_owned(free) {
                drop(guard);
                return limit - free;
            }
        }
        limit
    }

    fn test_table(
        max_foreign: usize,
    ) -> (Arc<Table>, Arc<CountingTransparent>, Arc<RecordingHandler>) {
        let tasks = Tasks::current(Default::default(), Default::default());
        let handler = Arc::new(RecordingHandler {
            delivered: Mutex::new(Vec::new()),
        });
        let policy = Arc::new(Policy::from_spec(&ListenSpec::default()));
        let snapshot = Arc::new(Snapshot {
            handler: handler.clone(),
            policy: policy.clone(),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("tproxy"),
            special: None,
        });
        let slot = Arc::new(Slot::new(
            Arc::new(Live {
                tcp: ctx.clone(),
                udp: ctx,
                auth: Auth::Open,
                service: Arc::new(Service::TProxy { udp: true }),
                mark: 0,
                assoc_gate: AssocGate::default(),
                cx: Arc::new(concord_common::serve::InboundCx {
                    name: Arc::from("tproxy"),
                    special: None,
                    handler: handler.clone(),
                    tasks: tasks.clone(),
                }),
            }),
            tokio_util::sync::CancellationToken::new(),
        ));
        let transparent = Arc::new(CountingTransparent {
            bound: AtomicUsize::new(0),
            fail_bind: AtomicBool::new(false),
            bound_addrs: Mutex::new(Vec::new()),
        });
        let mut table = Table::new(
            slot,
            transparent.clone(),
            Arc::new(FdPressure::new()),
            CancellationToken::new(),
            tasks,
        );
        table.quota = Arc::new(Quota::new(max_foreign as u64));
        (Arc::new(table), transparent, handler)
    }

    async fn send_reply(reply: &dyn UdpReply, payload: &[u8], from: SocketAddr) -> io::Result<()> {
        let addr = Address::from(from);
        poll_fn(|cx| reply.poll_write_back(cx, payload, &addr)).await
    }

    async fn recv_packet(sock: &UdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf.get(..n).unwrap().to_vec()
    }

    #[tokio::test]
    async fn tproxy_closes_the_sockets_it_answered_from_when_the_session_ends() {
        let (mut table, transparent, _) = test_table(1);
        let (tasks, scope) = table.tasks.child_scope(table.cancel.child_token());
        Arc::get_mut(&mut table).unwrap().tasks = tasks;
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_socket.local_addr().unwrap();
        let destination = "203.0.113.9:5353".parse().unwrap();
        let entry = Reply::new(&table, destination, client);

        let reply = entry.open_session().unwrap();
        send_reply(reply.as_ref(), b"first", destination)
            .await
            .unwrap();
        assert_eq!(recv_packet(&client_socket).await, b"first");
        assert_eq!(quota_used(&table.quota), 1);

        reply.session_ended();
        assert_eq!(
            send_reply(reply.as_ref(), b"late", destination)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        scope.close();
        tokio::time::timeout(Duration::from_secs(2), scope.wait())
            .await
            .expect("session end must join the reply socket reader");
        assert_eq!(quota_used(&table.quota), 0);

        let next_reply = entry.open_session().unwrap();
        send_reply(next_reply.as_ref(), b"second", destination)
            .await
            .unwrap();
        assert_eq!(recv_packet(&client_socket).await, b"second");
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);
        next_reply.session_ended();
        tokio::time::timeout(Duration::from_secs(2), scope.wait())
            .await
            .expect("the second reply reader must also exit");
    }

    #[tokio::test]
    async fn a_dropped_reply_and_a_listener_stop_release_the_reply_socket() {
        let (mut table, _, _) = test_table(2);
        let (tasks, scope) = table.tasks.child_scope(table.cancel.child_token());
        Arc::get_mut(&mut table).unwrap().tasks = tasks;
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_socket.local_addr().unwrap();
        let destination = "203.0.113.10:5353".parse().unwrap();
        let entry = Reply::new(&table, destination, client);
        let released = async |left: u64| {
            let deadline = Instant::now() + Duration::from_secs(2);
            while quota_used(&table.quota) != left {
                assert!(Instant::now() < deadline, "reply socket not released");
                tokio::task::yield_now().await;
            }
        };

        let dropped = entry.open_session().unwrap();
        send_reply(dropped.as_ref(), b"d", destination)
            .await
            .unwrap();
        let stopped = entry.open_session().unwrap();
        send_reply(stopped.as_ref(), b"s", destination)
            .await
            .unwrap();
        assert_eq!(quota_used(&table.quota), 2);

        drop(dropped);
        released(1).await;

        // The session behind `stopped` outlives its listener.
        table.cancel.cancel();
        released(0).await;
        scope.close();
        tokio::time::timeout(Duration::from_secs(2), scope.wait())
            .await
            .expect("both reply readers must exit");
    }

    #[tokio::test]
    async fn an_owner_stop_before_the_reader_first_runs_releases_the_reply_socket() {
        let (mut table, _, _) = test_table(1);
        let owner = CancellationToken::new();
        let (tasks, scope) = table.tasks.child_scope(owner.clone());
        let inner = Arc::get_mut(&mut table).unwrap();
        inner.cancel = tasks.child_token();
        inner.tasks = tasks;
        let client = "127.0.0.1:9".parse().unwrap();
        let destination: SocketAddr = "203.0.113.11:5353".parse().unwrap();
        let reply = Reply::new(&table, destination, client)
            .open_session()
            .unwrap();

        // Binds without yielding, so the reader has not been polled when its owner stops.
        let mut cx = Context::from_waker(Waker::noop());
        let _ = reply.poll_write_back(&mut cx, b"x", &Address::from(destination));
        assert_eq!(quota_used(&table.quota), 1);
        owner.cancel();
        scope.close();
        tokio::time::timeout(Duration::from_secs(2), scope.wait())
            .await
            .expect("the reply reader must exit");
        assert_eq!(quota_used(&table.quota), 0);
    }

    #[tokio::test]
    async fn a_failed_send_releases_the_reply_socket_and_the_next_one_rebinds() {
        let (table, transparent, _) = test_table(1);
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_socket.local_addr().unwrap();
        let destination = "203.0.113.12:5353".parse().unwrap();
        let reply = Reply::new(&table, destination, client)
            .open_session()
            .unwrap();
        send_reply(reply.as_ref(), b"first", destination)
            .await
            .unwrap();

        // No UDP datagram holds 70,000 bytes.
        send_reply(reply.as_ref(), &[0; 70_000], destination)
            .await
            .unwrap_err();
        let deadline = Instant::now() + Duration::from_secs(2);
        while quota_used(&table.quota) != 0 {
            assert!(Instant::now() < deadline, "reply socket not released");
            tokio::task::yield_now().await;
        }
        send_reply(reply.as_ref(), b"again", destination)
            .await
            .unwrap();
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);
        table.cancel.cancel();
    }

    #[tokio::test]
    async fn overlapping_sessions_for_same_pair_own_independent_writers_and_readback_delivers() {
        let (table, transparent, handler) = test_table(16);
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let d1: SocketAddr = "198.51.100.1:53".parse().unwrap();

        let entry = Reply::new(&table, d1, client);
        let w1 = entry.open_session().unwrap();
        let w2 = entry.open_session().unwrap();
        assert!(!Arc::ptr_eq(&w1, &w2));

        send_reply(w1.as_ref(), b"s1", d1).await.unwrap();
        send_reply(w2.as_ref(), b"s2", d1).await.unwrap();
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);
        assert_eq!(quota_used(&table.quota), 2);

        w1.session_ended();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(quota_used(&table.quota), 1);
        assert_eq!(
            send_reply(w1.as_ref(), b"late", d1)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        send_reply(w2.as_ref(), b"s2-again", d1).await.unwrap();
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);

        let w2_addr = *lock(&transparent.bound_addrs).get(1).unwrap();
        client_sock.send_to(b"from-client", w2_addr).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while lock(&handler.delivered).is_empty() {
            assert!(Instant::now() < deadline, "read_back did not deliver");
            tokio::task::yield_now().await;
        }
        {
            let delivered = lock(&handler.delivered);
            let first = delivered.first().unwrap();
            assert_eq!(first.src, client);
            assert_eq!(first.dst, Address::from(d1));
            assert_eq!(first.payload, b"from-client");
        }

        let d3: SocketAddr = "198.51.100.3:53".parse().unwrap();
        send_reply(w2.as_ref(), b"cone", d3).await.unwrap();
        assert_eq!(quota_used(&table.quota), 1);

        w2.session_ended();
        table.cancel.cancel();
    }

    #[tokio::test]
    async fn poll_write_back_holds_state_lock_across_poll_send_without_sleep() {
        struct SendLockProbe {
            reply: Arc<Reply>,
            transparent: Arc<CountingTransparent>,
            ran: Arc<AtomicBool>,
            barrier: Arc<Barrier>,
        }

        #[allow(
            clippy::manual_noop_waker,
            reason = "probe observes Drop inside poll_send waker replacement"
        )]
        impl Wake for SendLockProbe {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for SendLockProbe {
            fn drop(&mut self) {
                assert_eq!(
                    self.transparent.bound.load(Ordering::SeqCst),
                    1,
                    "probe must run after bind_primary has completed"
                );
                assert!(
                    self.reply.state.try_lock().is_err(),
                    "Reply::state must remain locked across held.socket.poll_send"
                );
                self.ran.store(true, Ordering::SeqCst);
                self.barrier.wait();
            }
        }

        let (table, transparent, _) = test_table(16);
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let dst: SocketAddr = "198.51.100.30:53".parse().unwrap();
        let reply = Reply::new(&table, dst, client);

        send_reply(reply.as_ref(), b"prime", dst).await.unwrap();
        assert_eq!(recv_packet(&client_sock).await, b"prime");

        // Clear Tokio's cached WRITABLE readiness on the already-bound primary socket so the next
        // two polls enter `held.socket.poll_send`'s waker registration path deterministically.
        let held = match &*lock(&reply.state) {
            ReplyState::Open(Some(held)) => held.clone(),
            _ => panic!("primary socket must be bound"),
        };
        let _ = held.socket.try_io(Interest::WRITABLE, || {
            Err::<(), io::Error>(io::ErrorKind::WouldBlock.into())
        });

        let ran = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(2));
        let probe_waker = Waker::from(Arc::new(SendLockProbe {
            reply: reply.clone(),
            transparent: transparent.clone(),
            ran: ran.clone(),
            barrier: barrier.clone(),
        }));
        let addr = Address::from(dst);
        let mut cx1 = Context::from_waker(&probe_waker);
        assert!(
            reply
                .poll_write_back(&mut cx1, b"pending-1", &addr)
                .is_pending(),
            "cleared readiness must make first poll_send return Pending"
        );
        drop(probe_waker);

        let closer = std::thread::spawn({
            let reply = reply.clone();
            let barrier = barrier.clone();
            move || {
                barrier.wait();
                reply.session_ended();
            }
        });

        let noop = Waker::noop();
        let mut cx2 = Context::from_waker(noop);
        let poll2 = reply.poll_write_back(&mut cx2, b"pending-2", &addr);
        assert!(poll2.is_pending());
        assert!(
            ran.load(Ordering::SeqCst),
            "replacing the registered waker inside poll_send must run SendLockProbe::drop"
        );
        closer.join().unwrap();

        assert_eq!(
            send_reply(reply.as_ref(), b"after-close", dst)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut buf = [0u8; 32];
        assert_eq!(
            client_sock.try_recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Ready-before-close linearization: a completed send delivers before session_ended closes.
        let reply2 = Reply::new(&table, dst, client);
        send_reply(reply2.as_ref(), b"delivered", dst)
            .await
            .unwrap();
        reply2.session_ended();
        assert_eq!(recv_packet(&client_sock).await, b"delivered");
        assert_eq!(
            send_reply(reply2.as_ref(), b"after-delivered-close", dst)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        table.cancel.cancel();
    }

    #[tokio::test]
    async fn a_listeners_reply_sockets_are_capped() {
        let (test, transparent, _) = test_table(1);
        let table = Table::new(
            test.slot.clone(),
            transparent,
            test.fd_pressure.clone(),
            test.cancel.clone(),
            test.tasks.clone(),
        );
        assert_eq!(table.quota.limit(), 16_384);
    }

    #[tokio::test]
    async fn full_table_preserves_live_sessions_and_bind_failure_does_not_detach_existing() {
        let (table, transparent, _) = test_table(2);
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let d1: SocketAddr = "198.51.100.11:53".parse().unwrap();
        let d2: SocketAddr = "198.51.100.12:53".parse().unwrap();
        let d3: SocketAddr = "198.51.100.13:53".parse().unwrap();

        let r1 = Reply::new(&table, d1, client).open_session().unwrap();
        let r2 = Reply::new(&table, d2, client).open_session().unwrap();
        let r3 = Reply::new(&table, d3, client).open_session().unwrap();

        send_reply(r1.as_ref(), b"1", d1).await.unwrap();
        send_reply(r2.as_ref(), b"2", d2).await.unwrap();
        assert_eq!(quota_used(&table.quota), 2);

        let err = send_reply(r3.as_ref(), b"3", d3).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(quota_used(&table.quota), 2);
        send_reply(r1.as_ref(), b"1b", d1).await.unwrap();
        send_reply(r2.as_ref(), b"2b", d2).await.unwrap();
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);

        r2.session_ended();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(quota_used(&table.quota), 1);
        transparent.fail_bind.store(true, Ordering::SeqCst);
        assert_eq!(
            send_reply(r3.as_ref(), b"3-fail", d3)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(quota_used(&table.quota), 1);
        send_reply(r1.as_ref(), b"1c", d1).await.unwrap();

        transparent.fail_bind.store(false, Ordering::SeqCst);
        send_reply(r3.as_ref(), b"3-ok", d3).await.unwrap();
        assert_eq!(quota_used(&table.quota), 2);

        r1.session_ended();
        r3.session_ended();
        table.cancel.cancel();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn descriptor_pressure_refuses_both_kinds_of_reply_socket() {
        let (mut table, transparent, _) = test_table(4);
        Arc::get_mut(&mut table).unwrap().fd_pressure =
            Arc::new(FdPressure::with_limit_source(Box::new(|| Some(1))));
        let destination = "203.0.113.9:5353".parse().unwrap();
        let other = "203.0.113.10:5353".parse().unwrap();
        let reply = Reply::new(&table, destination, "127.0.0.1:9".parse().unwrap());
        for from in [destination, other] {
            assert!(send_reply(reply.as_ref(), b"x", from).await.is_err());
            assert_eq!(transparent.bound.load(Ordering::SeqCst), 0, "{from}");
        }
    }
}
