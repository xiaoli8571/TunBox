//! What the QUIC servers share: an endpoint on the listener's socket, to which a reload
//! hands the settings of new connections without closing the open ones.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::serve::{
    InboundCx, Peer, ReloadOutcome, ServeFuture, StartedUdp, UdpEndpoint, UdpEndpointService,
    UdpReload, UdpServe,
};
use concord_quic::{ObfsSpec, Released};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{AsyncUdpSocket, Endpoint, Incoming, VarInt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::{ServerError, TlsSetup};

pub(super) use crate::quic::HANDSHAKE_IDLE;

/// quic-go drops a connection whose handshake has not completed within twice the handshake
/// idle timeout (`config.go:17-18`, `connection.go:697`), which mihomo's QUIC servers keep.
pub(super) const HANDSHAKE_LIMIT: Duration = HANDSHAKE_IDLE.saturating_mul(2);

pub(super) trait QuicServer: Send + Sync + Sized + 'static {
    type SocketState: Clone + Send + Sync + 'static;

    fn obfs(&self) -> &ObfsSpec;

    /// Whether a running endpoint started from `self` can stay on the same bound UDP socket
    /// when reloaded with `next`.
    fn same_socket(&self, _next: &Self) -> bool {
        true
    }

    /// Per-socket setup: wraps `raw`, builds the endpoint config, and returns the typed
    /// per-socket state passed to [`Self::server_config`] and accepted connections.
    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        cx: &Arc<InboundCx>,
        stop: CancellationToken,
    ) -> BoundSocket<Self::SocketState>;

    /// Builds the [`quinn::ServerConfig`] for initial bind and reloads on an existing socket.
    fn server_config(&self, state: &Self::SocketState) -> quinn::ServerConfig;

    /// One connection, from the first packet the endpoint took for it.
    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        state: Self::SocketState,
    ) -> ServeFuture;
}

/// The TLS side of a QUIC server, offering `alpn` or, when it names none, `h3`.
pub(super) fn crypto(
    tls: &TlsSetup,
    alpn: &[String],
    early_data: bool,
) -> Result<QuicServerConfig, ServerError> {
    let alpn = if alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        alpn.iter().map(|alpn| alpn.as_bytes().to_vec()).collect()
    };
    let mut crypto = concord_tls::server::TlsServer::quic(&tls.options(alpn))?;
    if early_data {
        crypto.max_early_data_size = u32::MAX;
    }
    QuicServerConfig::try_from(Arc::new(crypto))
        .map_err(|err| ServerError::Invalid(format!("QUIC TLS: {err}")))
}

/// How long a stopped endpoint waits for its connections to let go of the port, so the
/// listener built in its place can bind it.
const RELEASE_WAIT: Duration = Duration::from_secs(5);

pub(super) struct BoundSocket<T> {
    pub(super) socket: Arc<dyn AsyncUdpSocket>,
    pub(super) endpoint_config: quinn::EndpointConfig,
    pub(super) state: T,
}

impl BoundSocket<()> {
    pub(super) fn plain(socket: Arc<dyn AsyncUdpSocket>) -> Self {
        Self {
            socket,
            endpoint_config: quinn::EndpointConfig::default(),
            state: (),
        }
    }
}

pub(super) fn endpoint<S: QuicServer>(server: S) -> UdpEndpointService {
    UdpEndpointService::new(QuicEndpoint(Arc::new(server)))
}

struct QuicEndpoint<S>(Arc<S>);

impl<S: QuicServer> UdpEndpoint for QuicEndpoint<S> {
    fn start(
        self: Arc<Self>,
        socket: std::net::UdpSocket,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<UdpReload<Self>>> {
        let first = self.0.clone();
        let tasks = cx.tasks.clone();
        let stop = CancellationToken::new();
        let stop_guard = stop.clone().drop_guard();
        let (endpoint, released, socket_state) =
            concord_quic::server_endpoint_custom(socket, first.obfs(), &tasks, |raw| {
                let setup = first.bind_socket(raw, &cx, stop.clone());
                let config = first.server_config(&setup.state);
                (setup.socket, setup.endpoint_config, config, setup.state)
            })?;
        let bound = endpoint.local_addr()?;
        let bound_server = first.clone();
        let (tx, current) = watch::channel((first.clone(), cx.clone()));
        let reload: UdpReload<Self> = Box::new(move |next, cx| {
            if !bound_server.same_socket(&next.0) {
                return ReloadOutcome::Rebind;
            }
            match tx.send((next.0.clone(), cx)) {
                Ok(()) => ReloadOutcome::Applied,
                Err(_) => ReloadOutcome::Rebind,
            }
        });
        let fut = Box::pin(async move {
            let _stop_guard = stop_guard;
            let closing = Closing(Some(endpoint.clone()));
            serve((first, cx), &endpoint, bound, socket_state, current).await;
            stop.cancel();
            drop(endpoint);
            closing.release(released).await;
        });
        Ok((reload, UdpServe::in_task(fut)))
    }
}

async fn serve<S: QuicServer>(
    mut serving: (Arc<S>, Arc<InboundCx>),
    endpoint: &Endpoint,
    bound: SocketAddr,
    socket_state: S::SocketState,
    mut current: watch::Receiver<(Arc<S>, Arc<InboundCx>)>,
) {
    loop {
        tokio::select! {
            changed = current.changed() => {
                if changed.is_err() {
                    return;
                }
                serving = current.borrow_and_update().clone();
                endpoint.set_server_config(Some(serving.0.server_config(&socket_state)));
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    return;
                };
                let src = incoming.remote_address();
                let local = incoming.local_ip().unwrap_or(bound.ip());
                let peer = Peer {
                    src: SocketAddr::new(unmap(src.ip()), src.port()),
                    local: SocketAddr::new(unmap(local), bound.port()),
                };
                let (server, cx) = serving.clone();
                cx.tasks.spawn(server.connection(
                    incoming,
                    peer,
                    cx.clone(),
                    socket_state.clone(),
                ));
            }
        }
    }
}

/// Closes the connections with the listener, as mihomo's `Close` does: at once when the
/// listener's task is dropped, and letting go of the port first when it stops.
struct Closing(Option<Endpoint>);

impl Closing {
    async fn release(mut self, released: Released) {
        if let Some(endpoint) = self.0.take() {
            concord_quic::release_endpoint(endpoint, released, RELEASE_WAIT).await;
        }
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        if let Some(endpoint) = &self.0 {
            endpoint.close(VarInt::from_u32(0), b"");
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "unit tests bind loopback UDP sockets directly"
)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Notify;

    use super::*;
    use crate::server::quic_testing::{Flows, client_endpoint, inbound_cx, tls_setup};
    use crate::util::lock;

    type Seen = Arc<Mutex<Vec<(&'static str, Vec<u8>, Arc<str>)>>>;

    struct TestQuic {
        alpn: &'static str,
        config: quinn::ServerConfig,
        config_calls: Arc<AtomicUsize>,
        configured: Arc<Notify>,
        seen: Seen,
        accepted: Arc<Notify>,
    }

    impl TestQuic {
        fn new(alpn: &'static str, seen: Seen, accepted: Arc<Notify>) -> Self {
            let crypto = crypto(&tls_setup(), &[alpn.to_owned()], false).unwrap();
            let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
            Self {
                alpn,
                config,
                config_calls: Arc::new(AtomicUsize::new(0)),
                configured: Arc::new(Notify::new()),
                seen,
                accepted,
            }
        }
    }

    impl QuicServer for TestQuic {
        type SocketState = ();

        fn obfs(&self) -> &ObfsSpec {
            &ObfsSpec::None
        }

        fn bind_socket(
            &self,
            raw: Arc<dyn AsyncUdpSocket>,
            _cx: &Arc<InboundCx>,
            _stop: CancellationToken,
        ) -> BoundSocket<()> {
            BoundSocket::plain(raw)
        }

        fn server_config(&self, _state: &()) -> quinn::ServerConfig {
            self.config_calls.fetch_add(1, Ordering::AcqRel);
            self.configured.notify_waiters();
            self.config.clone()
        }

        fn connection(
            self: Arc<Self>,
            incoming: Incoming,
            _peer: Peer,
            cx: Arc<InboundCx>,
            _state: (),
        ) -> ServeFuture {
            Box::pin(async move {
                let Ok(connecting) = incoming.accept() else {
                    return;
                };
                let Ok(conn) = connecting.await else {
                    return;
                };
                let protocol = conn
                    .handshake_data()
                    .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                    .and_then(|d| d.protocol)
                    .unwrap_or_default();
                lock(&self.seen).push((self.alpn, protocol, cx.name.clone()));
                self.accepted.notify_waiters();
            })
        }
    }

    fn test_cx() -> Arc<InboundCx> {
        inbound_cx(Arc::new(Flows::default()))
    }

    #[tokio::test]
    async fn reload_installs_server_config_and_switches_service_together() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::new(Notify::new());
        let v1 = TestQuic::new("v1", seen.clone(), accepted.clone());
        let v2 = TestQuic::new("v2", seen.clone(), accepted.clone());
        let v2_calls = v2.config_calls.clone();
        let v2_configured = v2.configured.clone();
        let v1_svc = endpoint(v1);
        let v2_svc = endpoint(v2);

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let cx = test_cx();
        let (running, serve) = v1_svc.start(socket, cx.clone()).unwrap();

        // Reload before the serving task polls `changed`: the reload callback must not
        // install v2's ServerConfig into Quinn ahead of `serve` switching `serving`.
        assert_eq!(running.reload(&v2_svc, cx.clone()), ReloadOutcome::Applied);
        assert_eq!(v2_calls.load(Ordering::Acquire), 0);

        let early_client = client_endpoint("127.0.0.1:0".parse().unwrap(), b"v2");
        let early = early_client.connect(addr, "localhost").unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let configured = v2_configured.notified();
        let stopped = crate::server::spawn_udp(serve, &cx.tasks);
        tokio::time::timeout(Duration::from_secs(3), configured)
            .await
            .expect("serving task should install v2 ServerConfig on reload");
        assert!(
            tokio::time::timeout(Duration::from_secs(3), early)
                .await
                .expect("early v2 connection should settle")
                .is_err(),
            "Initial arriving before serve processed reload must not see v2 ServerConfig"
        );

        let after_client = client_endpoint("127.0.0.1:0".parse().unwrap(), b"v2");
        let conn = tokio::time::timeout(
            Duration::from_secs(3),
            after_client.connect(addr, "localhost").unwrap(),
        )
        .await
        .expect("post-reload v2 connection should finish")
        .expect("post-reload v2 connection should succeed");
        tokio::time::timeout(Duration::from_secs(3), async {
            while lock(&seen).is_empty() {
                accepted.notified().await;
            }
        })
        .await
        .expect("v2 service should accept connection");
        assert_eq!(*lock(&seen), vec![("v2", b"v2".to_vec(), "in".into())]);

        conn.close(VarInt::from_u32(0), b"");
        drop(running);
        let _ = tokio::time::timeout(Duration::from_secs(5), stopped).await;
    }

    #[tokio::test]
    async fn a_connection_takes_service_and_context_from_one_generation() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::new(Notify::new());
        let v1 = Arc::new(TestQuic::new("v1", seen.clone(), accepted.clone()));
        let v2 = Arc::new(TestQuic::new("v2", seen.clone(), accepted.clone()));
        let old = test_cx();
        let new = Arc::new(InboundCx {
            name: "new".into(),
            special: None,
            handler: old.handler.clone(),
            tasks: old.tasks.clone(),
        });
        let server = Endpoint::server(v1.config.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, current) = watch::channel((v1.clone(), old.clone()));
        // Published, and not yet seen by `serve`.
        tx.send_if_modified(|pair| {
            *pair = (v2, new);
            false
        });
        let serving =
            tokio::spawn(async move { serve((v1, old), &server, addr, (), current).await });

        let client = client_endpoint("127.0.0.1:0".parse().unwrap(), b"v1");
        let _conn = client.connect(addr, "localhost").unwrap().await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while lock(&seen).is_empty() {
                accepted.notified().await;
            }
        })
        .await
        .expect("the connection should be served");
        assert_eq!(*lock(&seen), vec![("v1", b"v1".to_vec(), "in".into())]);
        serving.abort();
    }

    #[tokio::test]
    async fn cancelled_serving_task_releases_udp_port_while_reload_handle_lives() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let accepted = Arc::new(Notify::new());
        let v1_svc = endpoint(TestQuic::new("v1", seen.clone(), accepted.clone()));
        let v2_svc = endpoint(TestQuic::new("v2", seen, accepted));

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let cx = test_cx();
        let (running, serve) = v1_svc.start(socket, cx.clone()).unwrap();
        let stop_serving = CancellationToken::new();
        let stopped = crate::server::spawn_udp(serve, &cx.tasks.with_stop(stop_serving.clone()));
        tokio::task::yield_now().await;

        stop_serving.cancel();
        stopped.await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let rebound = loop {
            match std::net::UdpSocket::bind(addr) {
                Ok(sock) => break sock,
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(err) => panic!(
                    "UDP port {addr} stayed held after serving task aborted while reload handle lived: {err}"
                ),
            }
        };
        drop(rebound);
        assert_eq!(running.reload(&v2_svc, cx), ReloadOutcome::Rebind);
        drop(running);
    }
}
