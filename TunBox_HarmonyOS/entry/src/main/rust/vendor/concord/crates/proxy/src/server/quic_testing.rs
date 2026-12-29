#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "the tests run a loopback endpoint on plain sockets"
)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::packet::UdpPayload;
use concord_common::serve::{InboundCx, ReloadOutcome, RunningUdpEndpoint, UdpEndpointService};
use concord_common::{
    Address, BoxStream, ClockOffset, FlowHandler, FlowMeta, InboundKind, Tasks, UdpFlow, UdpReply,
};
use concord_config::listener::{ClientAuth, ServerTls};
use concord_platform::HomeDir;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::certs::SelfSigned;
use super::{Carried, Keep, ServerEnv, TlsSetup};
use crate::util::lock;

pub(super) fn unnamed_tls() -> ServerTls {
    ServerTls {
        certificate: String::new(),
        private_key: String::new(),
        client_auth: ClientAuth::None,
        client_auth_cert: String::new(),
    }
}

/// A self-signed setup, which reads nothing from the home directory.
pub(super) fn tls_setup() -> TlsSetup {
    let dir = tempfile::tempdir().unwrap();
    let env = ServerEnv {
        home: &Arc::new(HomeDir::new(dir.path())),
        tasks: &crate::testing::test_tasks(),
        keep: &Keep::Named("in".into()),
        installed: &Carried::default(),
        carried: &mut Carried::default(),
        clock: &Arc::new(ClockOffset::default()),
        resolver: None,
        trust: None,
    };
    TlsSetup::new(&unnamed_tls(), &SelfSigned::default(), &env).unwrap()
}

/// Both sides' ChangeCipherSpec and Finished, which a v1 ShadowTLS server relays before
/// it hands the connection on.
pub(super) const SHADOW_TLS_V1_RECORDS: [u8; 18] =
    [22, 3, 3, 0, 1, 1, 20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 1, 20];

/// The TCP flows the endpoint opened, their destination and `IN-USER`, and the connection
/// key of each datagram it handed on. It keeps each reply, as the tunnel's NAT does for its
/// idle time. A flow to an IP is connected there once `forward` is set, and dropped before.
#[derive(Default)]
pub(super) struct Flows {
    opened: Mutex<Vec<(Address, Option<Arc<str>>)>>,
    kinds: Mutex<Vec<InboundKind>>,
    sources: Mutex<Vec<SocketAddr>>,
    forward: AtomicBool,
    datagrams: Mutex<Vec<u64>>,
    udp_users: Mutex<Vec<Option<Arc<str>>>>,
    replies: Mutex<Vec<Arc<dyn UdpReply>>>,
    changed: Notify,
    relays_ended: tokio::sync::watch::Sender<usize>,
}

struct Unmetered;

impl concord_net::Meter for Unmetered {
    fn on_upload(&self, _bytes: u64) {}
    fn on_download(&self, _bytes: u64) {}
}

impl Flows {
    pub(super) fn opened(&self) -> Vec<(Address, Option<Arc<str>>)> {
        lock(&self.opened).clone()
    }

    pub(super) fn kinds(&self) -> Vec<InboundKind> {
        lock(&self.kinds).clone()
    }

    pub(super) fn sources(&self) -> Vec<SocketAddr> {
        lock(&self.sources).clone()
    }

    pub(super) async fn relay_ended(&self) {
        let mut ended = self.relays_ended.subscribe();
        tokio::time::timeout(Duration::from_secs(5), ended.wait_for(|ended| *ended > 0))
            .await
            .expect("the relay to the upstream was still running")
            .unwrap();
    }

    fn carry(&self, meta: FlowMeta, stream: BoxStream, scope: CancellationToken) {
        if let (true, Address::Socket(to)) = (self.forward.load(Ordering::Relaxed), &meta.dst) {
            let to = *to;
            let ended = self.relays_ended.clone();
            tokio::spawn(async move {
                if let Ok(far) = tokio::net::TcpStream::connect(to).await {
                    concord_net::relay(stream, Box::new(far), &Unmetered, &scope).await;
                }
                ended.send_modify(|ended| *ended += 1);
            });
        }
        lock(&self.kinds).push(meta.inbound.kind);
        lock(&self.sources).push(meta.src);
        lock(&self.opened).push((meta.dst, meta.inbound.user));
        self.changed.notify_waiters();
    }

    pub(super) fn forward(&self) {
        self.forward.store(true, Ordering::Relaxed);
    }

    pub(super) async fn wait_for(&self, count: usize) -> Vec<(Address, Option<Arc<str>>)> {
        self.until(|| Some(self.opened()).filter(|opened| opened.len() >= count))
            .await
    }

    pub(super) async fn datagrams(&self, count: usize) -> Vec<u64> {
        self.until(|| Some(lock(&self.datagrams).clone()).filter(|seen| seen.len() >= count))
            .await
    }

    pub(super) fn udp_users(&self) -> Vec<Option<Arc<str>>> {
        lock(&self.udp_users).clone()
    }

    async fn until<T>(&self, done: impl Fn() -> Option<T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = self.changed.notified();
                if let Some(done) = done() {
                    return done;
                }
                changed.await;
            }
        })
        .await
        .unwrap()
    }
}

impl FlowHandler for Flows {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        self.carry(meta, stream, CancellationToken::new());
    }

    fn handle_tcp_scoped(&self, meta: FlowMeta, stream: BoxStream, scope: CancellationToken) {
        self.carry(meta, stream, scope);
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, _payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        lock(&self.replies).push(reply.clone());
        lock(&self.udp_users).push(flow.inbound.user.clone());
        lock(&self.datagrams).push(flow.conn);
        self.changed.notify_waiters();
    }
}

/// A listener named `in` that hands its flows to `handler`.
pub(super) fn inbound_cx(handler: Arc<dyn FlowHandler>) -> Arc<InboundCx> {
    inbound_cx_on(handler, crate::testing::test_tasks())
}

pub(super) fn inbound_cx_on(handler: Arc<dyn FlowHandler>, tasks: Tasks) -> Arc<InboundCx> {
    Arc::new(InboundCx {
        name: "in".into(),
        special: None,
        handler,
        tasks,
    })
}

/// A smux frame of version 1.
pub(super) fn smux_frame(cmd: u8, stream: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![1, cmd];
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&stream.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// An endpoint serving on loopback; dropping `endpoint` stops it.
pub(super) struct Running {
    pub(super) addr: SocketAddr,
    pub(super) endpoint: RunningUdpEndpoint,
    pub(super) flows: Arc<Flows>,
    pub(super) cx: Arc<InboundCx>,
    serving: concord_common::serve::ServeFuture,
}

impl Running {
    pub(super) fn start(service: UdpEndpointService) -> Running {
        Self::start_tracked(service).0
    }

    pub(super) fn start_tracked(
        service: UdpEndpointService,
    ) -> (Running, tokio_util::task::TaskTracker) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let flows = Arc::new(Flows::default());
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let cx = inbound_cx_on(flows.clone(), Tasks::current(tracker.clone(), stop));
        let (endpoint, serve) = service.start(socket, cx.clone()).unwrap();
        let serving = crate::server::spawn_udp(serve, &cx.tasks);
        (
            Running {
                addr,
                endpoint,
                flows,
                cx,
                serving,
            },
            tracker,
        )
    }

    pub(super) fn reload(&self, next: &UdpEndpointService) -> ReloadOutcome {
        self.endpoint.reload(next, self.cx.clone())
    }

    /// Stops the endpoint as a reload does and asserts its port can be bound at once.
    pub(super) async fn stop_and_rebind(self) {
        drop(self.endpoint);
        tokio::time::timeout(Duration::from_secs(5), self.serving)
            .await
            .unwrap();
        std::net::UdpSocket::bind(self.addr).unwrap();
    }

    pub(super) async fn connect(&self, alpn: &[u8]) -> quinn::Connection {
        client_endpoint("127.0.0.1:0".parse().unwrap(), alpn)
            .connect(self.addr, "localhost")
            .unwrap()
            .await
            .unwrap()
    }
}

pub(super) fn client_endpoint(bind: SocketAddr, alpn: &[u8]) -> quinn::Endpoint {
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(Unchecked))
    .with_no_client_auth();
    crypto.alpn_protocols = vec![alpn.to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
    ));
    // `Endpoint::client` makes an IPv6 socket dual-stack, which Windows refuses on a loopback address.
    let socket = std::net::UdpSocket::bind(bind).unwrap();
    let runtime = Arc::new(quinn::TokioRuntime);
    let mut endpoint = quinn::Endpoint::new(Default::default(), None, socket, runtime).unwrap();
    endpoint.set_default_client_config(config);
    endpoint
}

/// Closes `conn` and waits out the server's drain, three PTOs on loopback, so the server's
/// connection has left its endpoint while the handler still holds what it was given.
pub(super) async fn close_and_drain(conn: &quinn::Connection) {
    conn.close(quinn::VarInt::from_u32(0), b"");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

pub(super) async fn close_code(conn: &quinn::Connection) -> u64 {
    match tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .unwrap()
    {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        other => panic!("closed by {other}"),
    }
}

#[derive(Debug)]
struct Unchecked;

impl ServerCertVerifier for Unchecked {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
