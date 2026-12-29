use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::addr::{unmap, unmap_socket};
use concord_common::packet::SendFuture;
use concord_common::sync::lock;
use concord_common::waiters::{Ticket, Waiters, send_future};
use concord_common::{
    Address, FlowHandler, InboundInfo, InboundKind, PacketBuf, UdpAssoc, UdpFlow, UdpPayload,
    UdpReply, next_conn,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::coop::consume_budget;
use tokio::time::Instant;

use crate::accept::next_backoff;
use crate::bind::{bind_udp_ephemeral, ephemeral_addr};
use crate::ctx::{LanCheck, ListenCtx, Peer, Slot};
use crate::listener::Service;
use crate::socks5::{
    MAX_UDP_HEADER, REP_ADDRESS_TYPE_NOT_SUPPORTED, REP_COMMAND_NOT_SUPPORTED, REP_GENERAL_FAILURE,
    REP_NOT_ALLOWED, UdpBindTarget, Writer, addr_len, decode_udp, write_addr,
};
use crate::spec::{Authenticated, Policy};
use crate::udp::{DRAIN_BATCH, poll_try_send};

pub(crate) const ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const MAX_ASSOCS: usize = 16_384;

#[derive(Clone)]
pub(crate) struct AssocGate(Arc<Semaphore>);

impl Default for AssocGate {
    fn default() -> Self {
        AssocGate(Arc::new(Semaphore::new(MAX_ASSOCS)))
    }
}

impl AssocGate {
    fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        self.0.clone().try_acquire_owned().ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

fn ip_family(ip: IpAddr) -> IpFamily {
    if ip.is_ipv4() {
        IpFamily::V4
    } else {
        IpFamily::V6
    }
}

/// Adapter pinning one relay to a single generation of a `FlowHandler` that does not implement
/// [`FlowHandler::open_udp_assoc`]; `close()` is a no-op because that handler has no association
/// teardown hook.
struct BoundHandler(Arc<dyn FlowHandler>);

impl UdpAssoc for BoundHandler {
    fn handle(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        self.0.handle_udp(flow, payload, reply);
    }

    fn close(&self) {}
}

fn open_assoc(handler: Arc<dyn FlowHandler>) -> Arc<dyn UdpAssoc> {
    handler
        .open_udp_assoc()
        .unwrap_or_else(|| Arc::new(BoundHandler(handler)))
}

struct Active {
    deadline: Instant,
    /// The source of the latest admitted datagram, where replies go, as sing's
    /// `serverPacketConn` keeps it (`common/bufio/bind.go:135-151`).
    client: Option<SocketAddr>,
}

struct RelayOut {
    socket: Weak<UdpSocket>,
    active: Mutex<Active>,
    waiters: Waiters,
    want_write: Notify,
    tunnel_assoc: Arc<dyn UdpAssoc>,
}

fn idle_deadline() -> Instant {
    Instant::now() + ASSOC_IDLE_TIMEOUT
}

impl RelayOut {
    fn new(socket: &Arc<UdpSocket>, tunnel_assoc: Arc<dyn UdpAssoc>) -> Arc<Self> {
        Arc::new(Self {
            socket: Arc::downgrade(socket),
            active: Mutex::new(Active {
                deadline: idle_deadline(),
                client: None,
            }),
            waiters: Waiters::default(),
            want_write: Notify::new(),
            tunnel_assoc,
        })
    }

    /// An expired deadline refuses every send and datagram, so it is set before the tunnel side
    /// is closed; taking the lock also waits out a send in progress.
    fn stop(&self) {
        lock(&self.active).deadline = Instant::now();
        self.tunnel_assoc.close();
        self.waiters.wake_all();
    }

    async fn idle_expired(&self) {
        loop {
            let deadline = lock(&self.active).deadline;
            tokio::time::sleep_until(deadline).await;
            if self.active().is_none() {
                return;
            }
        }
    }

    fn try_admit(&self, from: SocketAddr) -> bool {
        self.active().is_some_and(|mut active| {
            active.deadline = idle_deadline();
            active.client = Some(from);
            true
        })
    }

    fn active(&self) -> Option<MutexGuard<'_, Active>> {
        let active = lock(&self.active);
        (Instant::now() < active.deadline).then_some(active)
    }

    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        let Some(mut active) = self.active() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let Some(target) = active.client else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        let Some(socket) = self.socket.upgrade() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let mut notify_writer = false;
        let poll = poll_try_send(socket.try_send_to(data, target), || {
            notify_writer = self.waiters.register(ticket, cx.waker());
        });
        if matches!(poll, Poll::Ready(Ok(()))) {
            active.deadline = idle_deadline();
        }
        drop(socket);
        drop(active);
        if notify_writer {
            self.want_write.notify_one();
        }
        poll
    }

    async fn drive_writable(&self, socket: &UdpSocket) {
        loop {
            while !self.waiters.awaited() {
                self.want_write.notified().await;
            }
            let _ = socket.writable().await;
            self.waiters.wake_all();
            consume_budget().await;
        }
    }
}

struct SocksUdpReply {
    out: Weak<RelayOut>,
}

impl UdpReply for SocksUdpReply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_with(cx, None, payload, from)
    }

    fn write_back<'a>(&'a self, payload: &'a [u8], from: &'a Address) -> SendFuture<'a> {
        send_future(move |cx, ticket| self.poll_with(cx, ticket, payload, from))
    }
}

impl SocksUdpReply {
    fn poll_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let Some(out) = self.out.upgrade() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let header = match addr_len(from) {
            Ok(len) => 3 + len,
            Err(err) => return Poll::Ready(Err(err)),
        };
        let mut packet = PacketBuf::with_headroom(header.min(MAX_UDP_HEADER));
        packet.extend_from_slice(payload);
        let mut writer = Writer::new(packet.prepend(header));
        writer.put(&[0, 0, 0]);
        write_addr(&mut writer, from);
        out.poll_send(cx, ticket, packet.as_slice())
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenAssocError {
    #[error("SOCKS5 UDP associate is disabled")]
    Disabled,
    #[error("unsupported SOCKS5 UDP client endpoint")]
    UnsupportedEndpoint,
    #[error("SOCKS5 UDP client endpoint not allowed")]
    NotAllowed,
    #[error("SOCKS5 UDP association capacity reached")]
    CapacityReached,
    #[error("failed to bind SOCKS5 UDP relay socket: {0}")]
    Bind(#[source] io::Error),
}

impl OpenAssocError {
    pub(crate) fn reply_code(&self) -> u8 {
        match self {
            Self::Disabled => REP_COMMAND_NOT_SUPPORTED,
            Self::UnsupportedEndpoint => REP_ADDRESS_TYPE_NOT_SUPPORTED,
            Self::NotAllowed => REP_NOT_ALLOWED,
            Self::CapacityReached => REP_GENERAL_FAILURE,
            Self::Bind(err) => {
                tracing::debug!("SOCKS5 UDP relay bind failed: {err}");
                REP_GENERAL_FAILURE
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedClient {
    AnyPort(IpAddr),
    Exact { ip: IpAddr, port: u16 },
}

impl ExpectedClient {
    fn matches(self, ip: IpAddr, port: u16) -> bool {
        match self {
            Self::AnyPort(expected) => ip == expected,
            Self::Exact { ip: eip, port: ep } => ip == eip && port == ep,
        }
    }
}

fn resolve_declared_endpoint(
    tcp_src: SocketAddr,
    relay_family: IpFamily,
    declared: &UdpBindTarget,
    auth: &Authenticated,
    lan: LanCheck,
    policy: &Policy,
) -> Result<ExpectedClient, OpenAssocError> {
    let UdpBindTarget::Socket(sock) = declared else {
        return Err(OpenAssocError::UnsupportedEndpoint);
    };
    let (tcp_ip, declared_ip) = (unmap(tcp_src.ip()), unmap(sock.ip()));
    let family_mismatch = ip_family(declared_ip) != relay_family;
    let expected_ip = if declared_ip.is_unspecified()
        || (sock.port() == 0
            && declared_ip.is_loopback()
            && tcp_ip.is_loopback()
            && family_mismatch)
    {
        tcp_ip
    } else if family_mismatch {
        return Err(OpenAssocError::UnsupportedEndpoint);
    } else if declared_ip.is_multicast()
        || matches!(declared_ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(OpenAssocError::NotAllowed);
    } else {
        declared_ip
    };
    if !lan.allows(policy, expected_ip) {
        return Err(OpenAssocError::NotAllowed);
    }
    if expected_ip != tcp_ip {
        let denied = match auth {
            Authenticated::Host => !expected_ip.is_loopback(),
            Authenticated::Unverified(_) => lan.enforces_policy_auth(policy, expected_ip),
            Authenticated::VerifiedUser(_) => false,
        };
        if denied {
            return Err(OpenAssocError::NotAllowed);
        }
    }
    Ok(match sock.port() {
        0 => ExpectedClient::AnyPort(expected_ip),
        port => ExpectedClient::Exact {
            ip: expected_ip,
            port,
        },
    })
}

struct SocksAssoc {
    /// The port the association was opened on: its LAN lists in force admit each datagram, and
    /// none once it is retired, as no datagram reaches a closed mihomo listener.
    port: Arc<Slot>,
    conn: u64,
    ctx: Arc<ListenCtx>,
    inbound: InboundInfo,
    lan: LanCheck,
    expected: ExpectedClient,
    reply: Option<Arc<dyn UdpReply>>,
}

impl SocksAssoc {
    fn admit(&mut self, mut packet: PacketBuf, from: SocketAddr, out: &Arc<RelayOut>) {
        let src = unmap_socket(from);
        let Some(live) = self.port.admitting() else {
            return;
        };
        if !self.lan.allows(&live.udp.snapshot.policy, src.ip()) {
            return;
        }
        if !self.expected.matches(src.ip(), src.port()) {
            return;
        }
        let Some((dst, header)) = decode_udp(packet.as_slice()) else {
            return;
        };
        if !out.try_admit(from) {
            return;
        }
        packet.consume(header);
        let reply = self.reply.get_or_insert_with(|| {
            Arc::new(SocksUdpReply {
                out: Arc::downgrade(out),
            })
        });
        let flow = UdpFlow {
            inbound: &self.inbound,
            src,
            conn: self.conn,
            dst,
            dscp: 0,
        };
        out.tunnel_assoc
            .handle(flow, UdpPayload::Owned(packet), reply);
    }

    async fn receive(&mut self, socket: &UdpSocket, out: &Arc<RelayOut>) {
        let mut delay = Duration::ZERO;
        loop {
            let batch: io::Result<()> = async {
                socket.readable().await?;
                for _ in 0..DRAIN_BATCH {
                    consume_budget().await;
                    let mut packet = PacketBuf::take();
                    match socket.try_recv_from(packet.spare_mut()) {
                        Ok((len, from)) => {
                            delay = Duration::ZERO;
                            packet.advance(len);
                            self.admit(packet, from, out);
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => return Err(err),
                    }
                }
                Ok(())
            }
            .await;
            if batch.is_err() {
                delay = next_backoff(delay);
                tokio::time::sleep(delay).await;
            }
        }
    }
}

async fn watch_control_until_closed(control: &mut TcpStream) {
    let mut sink = [0u8; 512];
    loop {
        match control.read(&mut sink).await {
            Ok(0) | Err(_) => return,
            Ok(_) => consume_budget().await,
        }
    }
}

struct StopOnDrop(Arc<RelayOut>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Dedicated ephemeral-port relay owner for one SOCKS5 UDP association; holds the sole strong
/// socket handle and association permit.
pub(crate) struct DedicatedRelay {
    assoc: SocksAssoc,
    socket: Arc<UdpSocket>,
    pub(crate) relay_local: SocketAddr,
    _permit: OwnedSemaphorePermit,
}

impl DedicatedRelay {
    pub(crate) fn open(
        port: &Arc<Slot>,
        peer: &Peer,
        bind_local: SocketAddr,
        declared: &UdpBindTarget,
        auth: Authenticated,
    ) -> Result<Self, OpenAssocError> {
        let live = port.admitting().ok_or(OpenAssocError::NotAllowed)?;
        if !matches!(
            &*live.service,
            Service::Socks { udp: true, .. } | Service::Mixed { udp: true, .. }
        ) {
            return Err(OpenAssocError::Disabled);
        }
        let lan = live.auth.lan_check();
        let relay_target = ephemeral_addr(bind_local);
        let expected = resolve_declared_endpoint(
            peer.src,
            ip_family(relay_target.ip()),
            declared,
            &auth,
            lan,
            &live.tcp.snapshot.policy,
        )?;
        let permit = live
            .assoc_gate
            .try_acquire()
            .ok_or(OpenAssocError::CapacityReached)?;
        let (socket, relay_local) =
            bind_udp_ephemeral(relay_target, live.mark).map_err(OpenAssocError::Bind)?;
        Ok(DedicatedRelay {
            assoc: SocksAssoc {
                port: port.clone(),
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &auth.into_client(),
                ),
                lan,
                expected,
                reply: None,
            },
            socket: Arc::new(socket),
            relay_local,
            _permit: permit,
        })
    }

    pub(crate) async fn run(mut self, mut control: TcpStream) {
        let tunnel_assoc = open_assoc(self.assoc.ctx.snapshot.handler.clone());
        let guard = StopOnDrop(RelayOut::new(&self.socket, tunnel_assoc));
        let out = &guard.0;
        let closed = async {
            tokio::select! {
                biased;
                () = out.idle_expired() => {}
                () = watch_control_until_closed(&mut control) => {}
            }
            Err::<(), ()>(())
        };
        // `closed` ends the group by failing it. `try_join!` rotates which branch it polls first,
        // so a busy receive cannot keep spending the task's budget ahead of `closed`.
        let _ = tokio::try_join!(
            closed,
            async {
                out.drive_writable(&self.socket).await;
                Ok(())
            },
            async {
                self.assoc.receive(&self.socket, out).await;
                Ok(())
            },
        );
        drop(guard);
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test sockets bind loopback directly"
)]
mod tests {
    use std::error::Error as _;
    use std::future::poll_fn;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Waker;

    use concord_common::Tasks;
    use tokio::io::AsyncWriteExt;
    use tokio::time::{advance, pause, timeout};

    use super::*;
    use crate::ListenSpec;
    use crate::ctx::Auth;
    use crate::listener::ProxyAuth;
    use crate::spec::CredentialPolicy;

    const UPLINK: &[u8] = &[0, 0, 0, 1, 192, 0, 2, 1, 0, 53, b'q'];
    const INVALID: &[u8] = &[0, 0, 1, 1, 192, 0, 2, 1, 0, 53, b'x'];
    const TEST_TIMEOUT: Duration = Duration::from_secs(2);

    impl AssocGate {
        fn new(limit: usize) -> Self {
            AssocGate(Arc::new(Semaphore::new(limit)))
        }
    }

    #[derive(Default)]
    struct Capture {
        packets: AtomicUsize,
        received: Notify,
        reply: Mutex<Option<Arc<dyn UdpReply>>>,
    }

    impl FlowHandler for Capture {
        fn handle_tcp(&self, _: concord_common::FlowMeta, _: concord_common::BoxStream) {}

        fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
            *lock(&self.reply) = Some(reply.clone());
            self.packets.fetch_add(1, Ordering::SeqCst);
            self.received.notify_one();
        }
    }

    fn live_with_gate(
        spec: &ListenSpec,
        handler: Arc<dyn concord_common::FlowHandler>,
        gate: AssocGate,
    ) -> Arc<Slot> {
        let snapshot = Arc::new(crate::ctx::Snapshot {
            handler,
            policy: Arc::new(Policy::from_spec(spec)),
            tls: None,
        });
        let ctx = Arc::new(ListenCtx {
            snapshot: snapshot.clone(),
            name: Arc::from("test"),
            special: None,
        });
        let live = crate::ctx::Live {
            tcp: ctx.clone(),
            udp: ctx,
            auth: Auth::Global,
            service: Arc::new(Service::Socks {
                auth: ProxyAuth::Global,
                udp: true,
            }),
            mark: 0,
            assoc_gate: gate,
            cx: Arc::new(concord_common::serve::InboundCx {
                name: Arc::from("test"),
                special: None,
                handler: snapshot.handler.clone(),
                tasks: Tasks::current(Default::default(), Default::default()),
            }),
        };
        let retired = tokio_util::sync::CancellationToken::new();
        Arc::new(crate::ctx::Slot::new(Arc::new(live), retired))
    }

    fn relay(handler: &Arc<impl FlowHandler + 'static>) -> (DedicatedRelay, AssocGate) {
        let gate = AssocGate::new(1);
        let live = live_with_gate(&ListenSpec::default(), handler.clone(), gate.clone());
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let relay = DedicatedRelay::open(
            &live,
            &peer,
            peer.local,
            &UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap()),
            Authenticated::Unverified(None),
        )
        .unwrap();
        (relay, gate)
    }

    async fn capture_reply(capture: &Capture) -> Arc<dyn UdpReply> {
        timeout(TEST_TIMEOUT, capture.received.notified())
            .await
            .unwrap();
        lock(&capture.reply).clone().unwrap()
    }

    fn reply_source() -> Address {
        Address::Socket("192.0.2.1:53".parse().unwrap())
    }

    async fn write_reply(reply: &dyn UdpReply) -> io::Result<()> {
        let from = reply_source();
        poll_fn(|cx| reply.poll_write_back(cx, b"reply", &from)).await
    }

    async fn receive_packet(socket: &UdpSocket) -> (PacketBuf, SocketAddr) {
        let mut packet = PacketBuf::take();
        let (len, from) = socket.recv_from(packet.spare_mut()).await.unwrap();
        packet.advance(len);
        (packet, from)
    }

    #[tokio::test]
    async fn continuously_readable_control_does_not_starve_deadline_or_udp_progress() {
        let capture = Arc::new(Capture::default());
        let (relay, _) = relay(&capture);
        let (mut control, server) = concord_test_support::tcp_pair().await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(UPLINK, relay.relay_local).await.unwrap();
        relay.socket.readable().await.unwrap();
        let burst = vec![1; 128 * 1024];
        socket2::SockRef::from(&server)
            .set_recv_buffer_size(burst.len())
            .unwrap();
        socket2::SockRef::from(&control)
            .set_send_buffer_size(burst.len())
            .unwrap();
        pause();
        tokio::spawn(async move {
            let run = relay.run(server);
            tokio::pin!(run);
            assert!(futures_util::poll!(&mut run).is_pending());
            capture_reply(&capture).await;
            control.write_all(&burst).await.unwrap();
            tokio::time::sleep(ASSOC_IDLE_TIMEOUT + Duration::from_millis(1)).await;
            assert!(
                futures_util::poll!(&mut run).is_ready(),
                "the expired relay must close before draining control traffic"
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sustained_udp_and_control_traffic_keeps_writeback_live_until_eof() {
        let capture = Arc::new(Capture::default());
        let (relay, gate) = relay(&capture);
        let (mut control, server) = concord_test_support::tcp_pair().await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.relay_local;
        let mut task = tokio::spawn(relay.run(server));
        udp.send_to(UPLINK, addr).await.unwrap();
        let reply = capture_reply(&capture).await;
        for _ in 0..DRAIN_BATCH {
            control.write_all(&[1; 64]).await.unwrap();
            udp.send_to(UPLINK, addr).await.unwrap();
        }
        timeout(TEST_TIMEOUT, write_reply(reply.as_ref()))
            .await
            .unwrap()
            .unwrap();
        let (packet, _) = timeout(TEST_TIMEOUT, receive_packet(&udp)).await.unwrap();
        assert!(packet.as_slice().ends_with(b"reply"));

        drop(control);
        timeout(TEST_TIMEOUT, &mut task).await.unwrap().unwrap();
        assert_eq!(
            write_reply(reply.as_ref()).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(gate.try_acquire().is_some());
    }

    #[tokio::test]
    async fn aborting_running_relay_revokes_reply_and_releases_resources() {
        use std::task::Wake;
        use tokio::io::Interest;

        #[derive(Clone)]
        struct ObservedAssoc {
            capture: Arc<Capture>,
            closed: Arc<AtomicBool>,
        }

        impl FlowHandler for ObservedAssoc {
            fn handle_tcp(&self, _: concord_common::FlowMeta, _: concord_common::BoxStream) {}

            fn handle_udp(
                &self,
                flow: UdpFlow<'_>,
                payload: UdpPayload<'_>,
                reply: &Arc<dyn UdpReply>,
            ) {
                self.capture.handle_udp(flow, payload, reply);
            }

            fn open_udp_assoc(&self) -> Option<Arc<dyn UdpAssoc>> {
                Some(Arc::new(self.clone()))
            }
        }

        impl UdpAssoc for ObservedAssoc {
            fn handle(
                &self,
                flow: UdpFlow<'_>,
                payload: UdpPayload<'_>,
                reply: &Arc<dyn UdpReply>,
            ) {
                self.handle_udp(flow, payload, reply);
            }

            fn close(&self) {
                let reply = lock(&self.capture.reply).clone().unwrap();
                assert!(matches!(
                    reply.poll_write_back(&mut Context::from_waker(Waker::noop()), b"late", &reply_source()),
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::BrokenPipe
                ));
                self.closed.store(true, Ordering::SeqCst);
            }
        }

        #[derive(Default)]
        struct Woken(AtomicBool);
        impl Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let capture = Arc::new(Capture::default());
        let handler = Arc::new(ObservedAssoc {
            capture: capture.clone(),
            closed: Arc::new(AtomicBool::new(false)),
        });
        let (relay, gate) = relay(&handler);
        let (mut control, server) = concord_test_support::tcp_pair().await;
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.relay_local;
        let socket = relay.socket.clone();
        let task = tokio::spawn(relay.run(server));
        udp.send_to(UPLINK, addr).await.unwrap();
        let reply = capture_reply(&capture).await;

        socket.writable().await.unwrap();
        let _ = socket.try_io(Interest::WRITABLE, || {
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        });
        let senders = [Arc::new(Woken::default()), Arc::new(Woken::default())];
        for sender in &senders {
            let waker = Waker::from(sender.clone());
            assert!(
                reply
                    .poll_write_back(&mut Context::from_waker(&waker), b"park", &reply_source())
                    .is_pending()
            );
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(handler.closed.load(Ordering::SeqCst));
        assert!(senders.iter().all(|sender| sender.0.load(Ordering::SeqCst)));
        assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            write_reply(reply.as_ref()).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(socket);
        std::net::UdpSocket::bind(addr).unwrap();
        assert!(gate.try_acquire().is_some());
    }

    #[tokio::test]
    async fn commit_point_expiry_drops_already_read_datagram_without_binding_or_renewing() {
        let capture = Arc::new(Capture::default());
        let (mut relay, _) = relay(&capture);
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let out = RelayOut::new(&relay.socket, open_assoc(capture.clone()));
        udp.send_to(UPLINK, relay.relay_local).await.unwrap();
        let (packet, from) = receive_packet(&relay.socket).await;
        pause();
        advance(ASSOC_IDLE_TIMEOUT).await;
        let original = lock(&out.active).deadline;
        relay.assoc.admit(packet, from, &out);
        assert!(lock(&out.active).client.is_none());
        assert_eq!(lock(&out.active).deadline, original);
        assert_eq!(capture.packets.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn invalid_packets_neither_steer_replies_nor_refresh_while_valid_ones_do_from_any_port() {
        let capture = Arc::new(Capture::default());
        let (mut relay, _) = relay(&capture);
        let out = RelayOut::new(&relay.socket, open_assoc(capture.clone()));
        let bad = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        bad.send_to(INVALID, relay.relay_local).await.unwrap();
        let (invalid, bad_addr) = receive_packet(&relay.socket).await;
        good.send_to(UPLINK, relay.relay_local).await.unwrap();
        let (valid, good_addr) = receive_packet(&relay.socket).await;
        bad.send_to(UPLINK, relay.relay_local).await.unwrap();
        let (other_port, _) = receive_packet(&relay.socket).await;

        pause();
        let initial = lock(&out.active).deadline;
        advance(Duration::from_secs(200)).await;
        relay.assoc.admit(invalid, bad_addr, &out);
        assert_eq!(lock(&out.active).deadline, initial);
        assert!(lock(&out.active).client.is_none());

        relay.assoc.admit(valid, good_addr, &out);
        assert_eq!(
            lock(&out.active).deadline,
            Instant::now() + ASSOC_IDLE_TIMEOUT
        );
        assert_eq!(lock(&out.active).client, Some(good_addr));
        advance(Duration::from_secs(1)).await;
        relay.assoc.admit(other_port, bad_addr, &out);
        assert_eq!(
            lock(&out.active).deadline,
            Instant::now() + ASSOC_IDLE_TIMEOUT
        );
        assert_eq!(lock(&out.active).client, Some(bad_addr));
        assert_eq!(capture.packets.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn downlink_replies_renew_idle_timeout() {
        let capture = Arc::new(Capture::default());
        let (relay, gate) = relay(&capture);
        let (control, server) = concord_test_support::tcp_pair().await;
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
        udp.send_to(UPLINK, relay.relay_local).unwrap();
        relay.socket.readable().await.unwrap();
        relay.socket.writable().await.unwrap();
        pause();

        let mut task = tokio::spawn(relay.run(server));
        let reply = capture_reply(&capture).await;
        advance(Duration::from_secs(200)).await;
        write_reply(reply.as_ref()).await.unwrap();
        let mut buf = [0; 64];
        let (len, _) = udp.recv_from(&mut buf).unwrap();
        assert!(buf[..len].ends_with(b"reply"));

        advance(Duration::from_secs(200)).await;
        assert!(!task.is_finished());
        let payload = vec![0; usize::from(u16::MAX)];
        let from = reply_source();
        let sent = timeout(
            TEST_TIMEOUT,
            poll_fn(|cx| reply.poll_write_back(cx, &payload, &from)),
        )
        .await
        .unwrap();
        assert_ne!(sent.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        advance(Duration::from_secs(101)).await;
        timeout(TEST_TIMEOUT, &mut task).await.unwrap().unwrap();
        assert_eq!(
            write_reply(reply.as_ref()).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(gate.try_acquire().is_some());
        drop(control);
    }

    #[tokio::test]
    async fn a_dropped_write_back_withdraws_its_waiter() {
        struct Unwoken;
        #[allow(
            clippy::manual_noop_waker,
            reason = "the test counts who holds the waker"
        )]
        impl std::task::Wake for Unwoken {
            fn wake(self: Arc<Self>) {}
        }

        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let out = RelayOut::new(&socket, open_assoc(Arc::new(Capture::default())));
        lock(&out.active).client = Some("127.0.0.1:9".parse().unwrap());
        let reply = SocksUdpReply {
            out: Arc::downgrade(&out),
        };
        socket.writable().await.unwrap();
        let _ = socket.try_io(tokio::io::Interest::WRITABLE, || {
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        });
        let waiter = Arc::new(Unwoken);
        let waker = Waker::from(waiter.clone());
        let from = reply_source();
        let mut write = reply.write_back(b"reply", &from);
        let polled = write.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        assert!(Arc::strong_count(&waiter) > 2);
        drop((write, waker));
        assert_eq!(Arc::strong_count(&waiter), 1);
    }

    #[tokio::test]
    async fn relay_out_stop_refuses_sends_before_it_closes_the_tunnel_assoc() {
        struct OrderProbe {
            close_calls: AtomicUsize,
            out: Mutex<Weak<RelayOut>>,
        }

        impl UdpAssoc for OrderProbe {
            fn handle(
                &self,
                _flow: UdpFlow<'_>,
                _payload: UdpPayload<'_>,
                _reply: &Arc<dyn UdpReply>,
            ) {
            }

            fn close(&self) {
                self.close_calls.fetch_add(1, Ordering::SeqCst);
                let out = lock(&self.out).upgrade().unwrap();
                let cx = &mut Context::from_waker(Waker::noop());
                lock(&out.active).client = Some("127.0.0.1:53".parse().unwrap());
                assert!(matches!(
                    out.poll_send(cx, None, b"late"),
                    Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::BrokenPipe
                ));
            }
        }

        let probe = Arc::new(OrderProbe {
            close_calls: AtomicUsize::new(0),
            out: Mutex::new(Weak::new()),
        });
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let out = RelayOut::new(&socket, probe.clone());
        *lock(&probe.out) = Arc::downgrade(&out);

        out.stop();
        assert_eq!(probe.close_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn socks5_udp_associate_returns_0x01_on_cap_and_bind_error_and_recovers() {
        let gate = AssocGate::new(1);
        let live = Arc::new(live_with_gate(
            &ListenSpec::default(),
            Arc::new(Capture::default()),
            gate,
        ));
        let creds = CredentialPolicy::from_parts(None, None);
        let req = [5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0];

        // Typed open error preserves Bind(io::Error) via std::error::Error::source.
        let unbindable = Peer {
            src: "203.0.113.2:40000".parse().unwrap(),
            local: "203.0.113.1:7890".parse().unwrap(),
        };
        let err = DedicatedRelay::open(
            &live,
            &unbindable,
            unbindable.local,
            &UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap()),
            Authenticated::Unverified(None),
        )
        .err()
        .expect("unbindable local address must fail");
        let OpenAssocError::Bind(ref inner) = err else {
            panic!("expected OpenAssocError::Bind, got {err:?}");
        };
        let source = err
            .source()
            .expect("OpenAssocError::Bind must expose io::Error via Error::source")
            .downcast_ref::<io::Error>()
            .expect("source must downcast to io::Error");
        assert_eq!(source.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(source.raw_os_error().is_some());
        assert_eq!(source.kind(), inner.kind());
        assert_eq!(source.raw_os_error(), inner.raw_os_error());
        assert_eq!(err.reply_code(), REP_GENERAL_FAILURE);

        let test_permit = || {
            Arc::new(concord_common::quota::Quota::new(1))
                .try_acquire_owned(1)
                .unwrap()
        };

        // Protocol-level bind failure replies 0x01, closes TCP, and frees its permit.
        let (mut client, server) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(
                    (&live, &live.load()),
                    server,
                    unbindable,
                    unbindable.local,
                    creds,
                    permit,
                )
                .await
            }
        });
        client.write_all(&req).await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        task.await.unwrap();
        assert_eq!(
            reply,
            [5, 0, 5, REP_GENERAL_FAILURE, 0, 1, 0, 0, 0, 0, 0, 0]
        );

        // First association takes the single permit and succeeds.
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let (mut ctrl1, srv1) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task1 = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(
                    (&live, &live.load()),
                    srv1,
                    peer,
                    peer.local,
                    creds,
                    permit,
                )
                .await
            }
        });
        ctrl1.write_all(&req).await.unwrap();
        let mut ok_head = [0u8; 12];
        ctrl1.read_exact(&mut ok_head).await.unwrap();
        assert_eq!(&ok_head[..6], &[5, 0, 5, 0, 0, 1]);

        // Second concurrent association hits CapacityReached -> 0x01 and TCP close.
        assert!(matches!(
            DedicatedRelay::open(
                &live,
                &peer,
                peer.local,
                &UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap()),
                Authenticated::Unverified(None),
            ),
            Err(OpenAssocError::CapacityReached)
        ));
        let (mut ctrl2, srv2) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task2 = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(
                    (&live, &live.load()),
                    srv2,
                    peer,
                    peer.local,
                    creds,
                    permit,
                )
                .await
            }
        });
        ctrl2.write_all(&req).await.unwrap();
        let mut capped = Vec::new();
        ctrl2.read_to_end(&mut capped).await.unwrap();
        task2.await.unwrap();
        assert_eq!(
            capped,
            [5, 0, 5, REP_GENERAL_FAILURE, 0, 1, 0, 0, 0, 0, 0, 0]
        );

        // Closing the first association releases its permit so a new association succeeds.
        drop(ctrl1);
        task1.await.unwrap();
        let (mut ctrl3, srv3) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task3 = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(
                    (&live, &live.load()),
                    srv3,
                    peer,
                    peer.local,
                    creds,
                    permit,
                )
                .await
            }
        });
        ctrl3.write_all(&req).await.unwrap();
        ctrl3.read_exact(&mut ok_head).await.unwrap();
        assert_eq!(&ok_head[..6], &[5, 0, 5, 0, 0, 1]);
        drop(ctrl3);
        task3.await.unwrap();
    }

    #[test]
    fn declared_endpoint_policy_enforces_atyp_multicast_reload_and_lan_rules() {
        let v4_peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let v6_peer: SocketAddr = "[::1]:50000".parse().unwrap();
        let lan_peer: SocketAddr = "192.168.1.10:50000".parse().unwrap();
        let sock = |s: &str| UdpBindTarget::Socket(s.parse().unwrap());
        let unverified = Authenticated::Unverified(None);
        let verified = Authenticated::VerifiedUser(Some(Arc::from("alice")));
        let host = Authenticated::Host;

        let policy_with_skip = Policy::from_spec(&ListenSpec {
            lan_disallowed_ips: vec!["192.168.1.99/32".parse().unwrap()],
            authentication: vec![("alice".into(), "pw".into())],
            skip_auth: vec!["192.168.1.10/32".parse().unwrap()],
            ..Default::default()
        });
        let policy_after_reload = Policy::from_spec(&ListenSpec {
            lan_disallowed_ips: vec!["192.168.1.99/32".parse().unwrap()],
            authentication: vec![("alice".into(), "pw".into())],
            skip_auth: Vec::new(),
            ..Default::default()
        });

        assert!(matches!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &UdpBindTarget::UnsupportedAtyp,
                &unverified,
                LanCheck::Global,
                &policy_with_skip,
            ),
            Err(OpenAssocError::UnsupportedEndpoint)
        ));
        assert_eq!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &sock("[::1]:0"),
                &unverified,
                LanCheck::Global,
                &policy_with_skip,
            )
            .unwrap(),
            ExpectedClient::AnyPort(v4_peer.ip())
        );
        assert_eq!(
            resolve_declared_endpoint(
                v6_peer,
                IpFamily::V6,
                &sock("127.0.0.1:0"),
                &unverified,
                LanCheck::Global,
                &policy_with_skip,
            )
            .unwrap(),
            ExpectedClient::AnyPort(v6_peer.ip())
        );
        for (peer, family, target) in [
            (v4_peer, IpFamily::V4, sock("[2001:db8::1]:0")),
            (v4_peer, IpFamily::V4, sock("[::1]:5353")),
            (lan_peer, IpFamily::V4, sock("[::1]:0")),
        ] {
            assert!(matches!(
                resolve_declared_endpoint(
                    peer,
                    family,
                    &target,
                    &unverified,
                    LanCheck::Global,
                    &policy_with_skip,
                ),
                Err(OpenAssocError::UnsupportedEndpoint)
            ));
        }
        for (peer, family, target) in [
            (v4_peer, IpFamily::V4, sock("224.0.0.1:5353")),
            (v4_peer, IpFamily::V4, sock("255.255.255.255:5353")),
            (v4_peer, IpFamily::V4, sock("[::ffff:224.0.0.1]:5353")),
            (v4_peer, IpFamily::V4, sock("[::ffff:255.255.255.255]:5353")),
            (v6_peer, IpFamily::V6, sock("[ff02::1]:5353")),
        ] {
            assert!(
                matches!(
                    resolve_declared_endpoint(
                        peer,
                        family,
                        &target,
                        &verified,
                        LanCheck::Global,
                        &policy_after_reload,
                    ),
                    Err(OpenAssocError::NotAllowed)
                ),
                "{target:?}"
            );
        }
        assert!(matches!(
            resolve_declared_endpoint(
                lan_peer,
                IpFamily::V4,
                &sock("192.168.1.99:5353"),
                &verified,
                LanCheck::Global,
                &policy_with_skip,
            ),
            Err(OpenAssocError::NotAllowed)
        ));
        assert!(matches!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &sock("192.168.1.20:5353"),
                &host,
                LanCheck::Global,
                &policy_with_skip,
            ),
            Err(OpenAssocError::NotAllowed)
        ));
        assert_eq!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &sock("127.0.0.2:5353"),
                &host,
                LanCheck::Global,
                &policy_with_skip,
            )
            .unwrap(),
            ExpectedClient::Exact {
                ip: "127.0.0.2".parse().unwrap(),
                port: 5353,
            }
        );
        assert!(matches!(
            resolve_declared_endpoint(
                lan_peer,
                IpFamily::V4,
                &sock("192.168.1.20:5353"),
                &unverified,
                LanCheck::Global,
                &policy_after_reload,
            ),
            Err(OpenAssocError::NotAllowed)
        ));
        assert_eq!(
            resolve_declared_endpoint(
                lan_peer,
                IpFamily::V4,
                &sock("192.168.1.20:5353"),
                &verified,
                LanCheck::Global,
                &policy_after_reload,
            )
            .unwrap(),
            ExpectedClient::Exact {
                ip: "192.168.1.20".parse().unwrap(),
                port: 5353,
            }
        );
    }

    #[test]
    fn the_default_association_gate_admits_sixteen_thousand() {
        assert_eq!(AssocGate::default().0.available_permits(), 16_384);
    }
}
