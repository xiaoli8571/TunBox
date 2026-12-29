#![allow(
    clippy::disallowed_methods,
    reason = "tests talk to loopback listeners and sockets directly"
)]

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::PacketSessionExt as _;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, DialEnv, HostResolver, Initiator, IpVersion, LookupIps,
    NodeDialer, NullSink, PacketBuf, PacketSession, SockOpts,
};
use concord_net::Sockets;
use concord_platform::NativePlatform;
use futures_util::task::AtomicWaker;

mod link;
mod relay;

pub(crate) use link::link;
pub(crate) use relay::{outbound, send_round};

pub(crate) struct IpOnly;

#[async_trait]
impl HostResolver for IpOnly {
    async fn lookup(
        &self,
        host: &str,
        _version: IpVersion,
        _initiator: Initiator,
    ) -> io::Result<LookupIps> {
        let ip: IpAddr = if host == "localhost" {
            IpAddr::from([127, 0, 0, 1])
        } else {
            host.parse()
                .map_err(|_| CoreError::IpNotFound(host.into()))?
        };
        let mut found = LookupIps::default();
        if ip.is_ipv4() {
            found.v4.push(ip);
        } else {
            found.v6.push(ip);
        }
        Ok(found)
    }
}

const TEST_WAIT: Duration = Duration::from_secs(10);

pub(crate) fn test_tasks() -> concord_common::Tasks {
    let handle = tokio::runtime::Handle::try_current().unwrap_or_else(|_| {
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RT.get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        })
        .handle()
        .clone()
    });
    concord_common::Tasks::new(Default::default(), Default::default(), handle)
}

/// Tasks registered with a tracker the test can stop and wait on, as the engine's are.
pub(crate) struct Tracked {
    pub(crate) tasks: concord_common::Tasks,
    tracker: tokio_util::task::TaskTracker,
    stop: tokio_util::sync::CancellationToken,
}

impl Tracked {
    pub(crate) fn new() -> Tracked {
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = concord_common::Tasks::new(
            tracker.clone(),
            stop.clone(),
            tokio::runtime::Handle::current(),
        );
        Tracked {
            tasks,
            tracker,
            stop,
        }
    }

    pub(crate) fn ctx(&self) -> crate::ctx::BuildCtx {
        crate::ctx::BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            self.tasks.clone(),
        )
    }

    pub(crate) fn running(&self) -> usize {
        self.tracker.len()
    }

    pub(crate) fn stop(&self) {
        self.stop.cancel();
    }

    pub(crate) async fn ended_within(&self, bound: Duration) -> bool {
        self.tracker.close();
        let ended = tokio::time::timeout(bound, self.tracker.wait())
            .await
            .is_ok();
        self.tracker.reopen();
        ended
    }
}

/// What a spawned task returns; the test fails if it takes longer than ten seconds.
pub(crate) async fn settled<T>(task: tokio::task::JoinHandle<T>) -> T {
    match tokio::time::timeout(TEST_WAIT, task).await {
        Ok(Ok(value)) => value,
        Ok(Err(err)) => panic!("the task failed: {err}"),
        Err(_) => panic!("the task did not finish within ten seconds"),
    }
}

/// Resolves like [`IpOnly`], but holds the first lookup until [`release`](Self::release), so a
/// test can act while a dial is under way.
pub(crate) struct HeldLookup {
    armed: AtomicBool,
    entered: tokio::sync::Notify,
    released: tokio::sync::Notify,
}

impl HeldLookup {
    pub(crate) fn new() -> Arc<HeldLookup> {
        Arc::new(HeldLookup {
            armed: AtomicBool::new(true),
            entered: tokio::sync::Notify::new(),
            released: tokio::sync::Notify::new(),
        })
    }

    pub(crate) async fn entered(&self) {
        let entered = tokio::time::timeout(TEST_WAIT, self.entered.notified()).await;
        assert!(entered.is_ok(), "the dial never looked the server up");
    }

    pub(crate) fn release(&self) {
        self.released.notify_one();
    }

    pub(crate) fn env(self: &Arc<Self>) -> DialEnv {
        DialEnv {
            resolver: self.clone(),
            ..test_env()
        }
    }
}

#[async_trait]
impl HostResolver for HeldLookup {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        if self.armed.swap(false, Ordering::AcqRel) {
            self.entered.notify_one();
            self.released.notified().await;
        }
        IpOnly.lookup(host, version, initiator).await
    }
}

/// A platform that reports the process out of descriptors.
pub(crate) struct Pressured;

#[async_trait]
impl concord_platform::Platform for Pressured {
    fn protect(&self, _socket: concord_common::RawSocket) -> concord_platform::Protection {
        concord_platform::Protection::Protected
    }

    async fn find_owner(
        &self,
        _flow: &concord_common::FlowKey,
    ) -> Option<concord_common::ProcessInfo> {
        None
    }

    fn default_interface(&self) -> Option<concord_platform::InterfaceInfo> {
        None
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(Vec::new())
    }

    fn fd_pressure(&self) -> bool {
        true
    }
}

#[derive(Default)]
pub(crate) struct Nodes {
    pub(crate) dialed: Mutex<Vec<String>>,
}

#[async_trait]
impl NodeDialer for Nodes {
    async fn dial_via(&self, name: &str, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        lock(&self.dialed).push(name.to_string());
        let _ = (cx, dst);
        Err(CoreError::UnknownNode(name.to_string()).into())
    }

    async fn associate_via(
        &self,
        name: &str,
        _cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        lock(&self.dialed).push(format!("{name} udp {hint}"));
        Err(CoreError::UnknownNode(name.to_string()).into())
    }
}

pub(crate) fn joined_env(nodes: Arc<dyn NodeDialer>) -> DialEnv {
    struct Tailnet;

    #[async_trait]
    impl concord_common::mesh::MeshClaims for Tailnet {
        fn name(&self, _host: &str) -> concord_common::mesh::NameClaim {
            concord_common::mesh::NameClaim::No
        }

        fn addr(&self, ip: std::net::IpAddr) -> Option<Arc<str>> {
            let held = matches!(ip, std::net::IpAddr::V4(ip) if ip.octets()[..3] == [100, 64, 0]);
            held.then(|| Arc::from("peer"))
        }

        fn subnet(&self, _ip: std::net::IpAddr) -> Option<Arc<str>> {
            None
        }

        fn has_subnets(&self) -> bool {
            false
        }

        async fn answer(&self, _host: &str, _query: &[u8]) -> io::Result<Vec<u8>> {
            Err(io::ErrorKind::Unsupported.into())
        }

        async fn settled(&self) {}
    }

    DialEnv {
        mesh: Some(Arc::new(Tailnet)),
        ..test_env_with(nodes)
    }
}

/// A `dialer-proxy` named `hop` that connects straight to loopback and counts the datagrams
/// it carries.
#[derive(Default)]
pub(crate) struct LoopbackHop {
    pub(crate) datagrams: Arc<AtomicUsize>,
    pub(crate) cut: Arc<Cut>,
}

/// A loopback `NodeDialer` standing in for `TAILSCALE`, counting dials and datagrams and
/// enforcing `cx.admits(TAILSCALE)` as the real outbounds table does.
#[derive(Default)]
pub(crate) struct TailscaleHop {
    pub(crate) dials: Arc<AtomicUsize>,
    pub(crate) datagrams: Arc<AtomicUsize>,
    pub(crate) cut: Arc<Cut>,
}

#[async_trait]
impl NodeDialer for TailscaleHop {
    async fn dial_via(&self, name: &str, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        cx.admits(name)?;
        if name != concord_common::mesh::TAILSCALE {
            return Err(CoreError::UnknownNode(name.to_string()).into());
        }
        self.dials.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(
            tokio::net::TcpStream::connect(socket_of(dst)?).await?,
        ))
    }

    async fn associate_via(
        &self,
        name: &str,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        cx.admits(name)?;
        if name != concord_common::mesh::TAILSCALE {
            return Err(CoreError::UnknownNode(name.to_string()).into());
        }
        self.dials.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(HopSession {
            socket: tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
            sent: self.datagrams.clone(),
            cut: self.cut.clone(),
        }))
    }
}

/// Once set, the hop's UDP sessions fail both ways, waking a receive parked on one.
#[derive(Default)]
pub(crate) struct Cut {
    set: AtomicBool,
    parked: AtomicWaker,
}

impl Cut {
    pub(crate) fn set(&self) {
        self.set.store(true, Ordering::SeqCst);
        self.parked.wake();
    }

    fn check(&self) -> io::Result<()> {
        if self.set.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

#[async_trait]
impl NodeDialer for LoopbackHop {
    async fn dial_via(&self, name: &str, _cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        if name != "hop" {
            return Err(CoreError::UnknownNode(name.to_string()).into());
        }
        Ok(Box::new(
            tokio::net::TcpStream::connect(socket_of(dst)?).await?,
        ))
    }

    async fn associate_via(
        &self,
        name: &str,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if name != "hop" {
            return Err(CoreError::UnknownNode(name.to_string()).into());
        }
        Ok(Arc::new(HopSession {
            socket: tokio::net::UdpSocket::bind("127.0.0.1:0").await?,
            sent: self.datagrams.clone(),
            cut: self.cut.clone(),
        }))
    }
}

fn socket_of(dst: &Address) -> io::Result<SocketAddr> {
    dst.to_string()
        .parse()
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

struct HopSession {
    socket: tokio::net::UdpSocket,
    sent: Arc<AtomicUsize>,
    cut: Arc<Cut>,
}

impl PacketSession for HopSession {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        _ticket: Option<&mut concord_common::waiters::Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if let Err(err) = self.cut.check() {
            return Poll::Ready(Err(err));
        }
        let to = match socket_of(dst) {
            Ok(to) => to,
            Err(err) => return Poll::Ready(Err(err)),
        };
        self.socket
            .poll_send_to(cx, pkt.as_slice(), to)
            .map(|sent| {
                self.sent.fetch_add(1, Ordering::Relaxed);
                sent.map(|_| ())
            })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        self.cut.parked.register(cx.waker());
        if let Err(err) = self.cut.check() {
            return Poll::Ready(Err(err));
        }
        let mut bytes = vec![0u8; 65535];
        let mut read = tokio::io::ReadBuf::new(&mut bytes);
        match self.socket.poll_recv_from(cx, &mut read) {
            Poll::Ready(Ok(from)) => {
                buf.extend_from_slice(read.filled());
                Poll::Ready(Ok(Address::Socket(from)))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(crate) fn test_env() -> DialEnv {
    test_env_with(Arc::new(Nodes::default()))
}

pub(crate) fn test_env_with(nodes: Arc<dyn NodeDialer>) -> DialEnv {
    DialEnv {
        sockets: Arc::new(Sockets::new(Arc::new(NativePlatform::new()))),
        resolver: Arc::new(IpOnly),
        nodes,
        events: Arc::new(NullSink),
        sock_opts: SockOpts::default(),
        tcp_concurrent: false,
        ipv6: true,
        mesh: None,
    }
}

/// A QUIC server on a loopback port with a throwaway certificate; `wrap` can put
/// something between the UDP socket and quinn.
pub(crate) fn quic_server(
    alpn: &[u8],
    wrap: impl FnOnce(Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket>,
) -> (quinn::Endpoint, u16) {
    quic_server_tuned(alpn, wrap, |_| {})
}

/// `quic_server` with `tune` applied to its transport settings.
pub(crate) fn quic_server_tuned(
    alpn: &[u8],
    wrap: impl FnOnce(Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket>,
    tune: impl FnOnce(&mut quinn::TransportConfig),
) -> (quinn::Endpoint, u16) {
    use quinn::Runtime;

    #[allow(clippy::unwrap_used, reason = "test helper")]
    {
        let std_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = std_socket.local_addr().unwrap().port();
        let socket = wrap(quinn::TokioRuntime.wrap_udp_socket(std_socket).unwrap());
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(quic_server_config(alpn, tune)),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        (endpoint, port)
    }
}

/// The server settings of [`quic_server_tuned`]: a throwaway `localhost` certificate.
#[allow(clippy::unwrap_used, reason = "test helper")]
pub(crate) fn quic_server_config(
    alpn: &[u8],
    tune: impl FnOnce(&mut quinn::TransportConfig),
) -> quinn::ServerConfig {
    let (mut tls, _) = concord_test_support::localhost_tls(&[&rustls::version::TLS13]);
    tls.alpn_protocols = vec![alpn.to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    tune(&mut transport);
    config.transport_config(Arc::new(transport));
    config
}

/// Matching IPv4 (`127.0.0.1`) and IPv6 (`[::1]`) QUIC servers on one port, paired with a
/// [`DialEnv`] whose resolver returns both loopback families for any host.
pub(crate) fn dual_stack_quic_servers(
    alpn: &[u8],
) -> (quinn::Endpoint, quinn::Endpoint, u16, DialEnv) {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use quinn::Runtime;

    struct DualLoopback;

    #[async_trait]
    impl HostResolver for DualLoopback {
        async fn lookup(
            &self,
            _host: &str,
            _version: IpVersion,
            _initiator: Initiator,
        ) -> io::Result<LookupIps> {
            Ok(LookupIps {
                v4: vec![Ipv4Addr::LOCALHOST.into()],
                v6: vec![Ipv6Addr::LOCALHOST.into()],
            })
        }
    }

    #[allow(clippy::unwrap_used, clippy::expect_used, reason = "test helper")]
    {
        let (v4_sock, v6_sock, port) = (0..16)
            .find_map(|_| {
                let v4 = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
                let port = v4.local_addr().ok()?.port();
                let v6 = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).ok()?;
                Some((v4, v6, port))
            })
            .expect("bind matching IPv4 and IPv6 loopback UDP ports");
        let make = |std_sock: std::net::UdpSocket| {
            let (mut tls, _) = concord_test_support::localhost_tls(&[&rustls::version::TLS13]);
            tls.alpn_protocols = vec![alpn.to_vec()];
            let config = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap(),
            ));
            let socket = quinn::TokioRuntime.wrap_udp_socket(std_sock).unwrap();
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(config),
                socket,
                Arc::new(quinn::TokioRuntime),
            )
            .unwrap()
        };
        let env = DialEnv {
            resolver: Arc::new(DualLoopback),
            ..test_env()
        };
        (make(v4_sock), make(v6_sock), port, env)
    }
}

#[derive(Default)]
struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        use std::fmt::Write as _;
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }
}

struct ErrorCapture(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for ErrorCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::ERROR
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() != tracing::Level::ERROR {
            return;
        }
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        lock(&self.0).push(visitor.0);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Captures `ERROR`-level tracing events on the current thread until the guard drops.
pub(crate) fn capture_errors() -> (Arc<Mutex<Vec<String>>>, tracing::subscriber::DefaultGuard) {
    let errors = Arc::new(Mutex::new(Vec::new()));
    let guard = tracing::subscriber::set_default(ErrorCapture(errors.clone()));
    (errors, guard)
}

pub(crate) async fn read_gun_message(
    body: &mut h2::RecvStream,
    buf: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    loop {
        if let Some(head) = buf.get(..5) {
            let msg_len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
            if buf.len() >= 5 + msg_len {
                let msg: Vec<u8> = buf.drain(..5 + msg_len).collect();
                assert_eq!(msg.first().copied(), Some(0));
                assert_eq!(msg.get(5).copied(), Some(0x0A));
                let mut payload_len = 0usize;
                let mut shift = 0u32;
                let mut idx = 6;
                loop {
                    let byte = *msg.get(idx)?;
                    idx += 1;
                    payload_len |= usize::from(byte & 0x7F) << shift;
                    if byte & 0x80 == 0 {
                        break;
                    }
                    shift += 7;
                }
                return Some(msg.get(idx..idx + payload_len)?.to_vec());
            }
        }
        let chunk = body.data().await?.ok()?;
        let n = chunk.len();
        buf.extend_from_slice(&chunk);
        body.flow_control().release_capacity(n).ok()?;
    }
}

pub(crate) fn send_gun_message(send: &mut h2::SendStream<bytes::Bytes>, payload: &[u8]) {
    let mut varint = Vec::new();
    let mut v = payload.len();
    while v >= 0x80 {
        varint.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    varint.push(v as u8);
    let msg_len = (1 + varint.len() + payload.len()) as u32;
    let mut frame = Vec::with_capacity(5 + msg_len as usize);
    frame.push(0);
    frame.extend_from_slice(&msg_len.to_be_bytes());
    frame.push(0x0A);
    frame.extend_from_slice(&varint);
    frame.extend_from_slice(payload);
    let _ = send.send_data(bytes::Bytes::from(frame), false);
}

/// Real `GunClient` paired with an `h2` server advertising `initial_window_size(4)`, after a
/// 1-byte warmup round-trip guarantees the client has applied `SETTINGS` on the pooled link.
pub(crate) async fn gun_window4_client(
    serve: impl Fn(
        h2::RecvStream,
        h2::SendStream<bytes::Bytes>,
    ) -> futures_util::future::BoxFuture<'static, ()>
    + Send
    + Sync
    + 'static,
) -> Arc<concord_transport::GunClient> {
    use concord_transport::{DialFn, GrpcOptions, GunClient};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    let serve = Arc::new(serve);
    let dial: DialFn = Arc::new(move || {
        let serve = serve.clone();
        Box::pin(async move {
            let (client, server) = duplex(1 << 16);
            tokio::spawn(async move {
                let mut builder = h2::server::Builder::new();
                builder.initial_window_size(4);
                let Ok(mut conn) = builder.handshake::<_, bytes::Bytes>(server).await else {
                    return;
                };
                let mut stream_idx = 0usize;
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    let is_warmup = stream_idx == 0;
                    stream_idx += 1;
                    let serve = serve.clone();
                    tokio::spawn(async move {
                        let mut body = request.into_body();
                        let Ok(resp) = http::Response::builder().status(200).body(()) else {
                            return;
                        };
                        let Ok(mut send) = respond.send_response(resp, false) else {
                            return;
                        };
                        if is_warmup {
                            let mut buf = Vec::new();
                            if let Some(msg) = read_gun_message(&mut body, &mut buf).await {
                                send_gun_message(&mut send, &msg);
                                let _ = send.send_data(bytes::Bytes::new(), true);
                            }
                            return;
                        }
                        serve(body, send).await;
                    });
                }
            });
            Ok(Box::new(client) as BoxStream)
        })
    });

    let opts = GrpcOptions {
        service_name: "svc".into(),
        authority: "node.example.com:443".into(),
        ..GrpcOptions::default()
    };
    let gun = GunClient::with_windows(opts, dial, crate::testing::test_tasks(), None);
    let mut warmup = match gun.dial(&Default::default()).await {
        Ok(stream) => stream,
        Err(err) => panic!("gun warmup dial failed: {err}"),
    };
    if let Err(err) = warmup.write_all(&[0xAA]).await {
        panic!("gun warmup write failed: {err}");
    }
    if let Err(err) = warmup.flush().await {
        panic!("gun warmup flush failed: {err}");
    }
    let mut ack = [0u8; 1];
    if let Err(err) = warmup.read_exact(&mut ack).await {
        panic!("gun warmup read failed: {err}");
    }
    assert_eq!(ack, [0xAA]);
    drop(warmup);
    gun
}

/// Fills `session` until it takes no more, then drops a send that waits and checks that
/// nothing still holds its waker. Nothing here yields, so no task drains the session.
#[cfg(test)]
pub(crate) fn assert_a_dropped_send_withdraws(session: &dyn PacketSession, dst: &Address) {
    struct Unwoken;
    #[allow(
        clippy::manual_noop_waker,
        reason = "the test counts who holds the waker"
    )]
    impl std::task::Wake for Unwoken {
        fn wake(self: Arc<Self>) {}
    }

    let cx = &mut Context::from_waker(std::task::Waker::noop());
    let full = (0..4096).any(|_| {
        let mut pkt = PacketBuf::from_slice(&[0; 1024]);
        session.poll_send_with(cx, None, &mut pkt, dst).is_pending()
    });
    assert!(full, "the session never made a send wait");
    for targeted in [false, true] {
        let waiter = Arc::new(Unwoken);
        let waker = std::task::Waker::from(waiter.clone());
        let mut pkt = PacketBuf::from_slice(b"waits");
        let mut send = match dst {
            Address::Socket(addr) if targeted => session.send_target(&mut pkt, (*addr).into()),
            _ => session.send(&mut pkt, dst),
        };
        let polled = send.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        assert!(
            Arc::strong_count(&waiter) > 2,
            "nothing registered the waker"
        );
        drop((send, waker));
        assert_eq!(Arc::strong_count(&waiter), 1);
    }
}
