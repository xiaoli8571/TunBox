//! The ShadowQUIC server: `mihomo Alpha 3c0d10a5` `listener/shadowquic/server.go` and
//! `transport/shadowquic/server.go` over QUIC JLS (`metacubex/jls-quic-go`, `metacubex/jls-tls`).

mod classify;
mod crypto;
mod forwarder;
mod socket;
mod state;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::{Duration, Instant};

use concord_common::InboundKind;
use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_config::listener::ShadowQuicServer;
use concord_quic::{
    BbrProfile, Brutal, CONN_WINDOW, DatagramHub, ObfsSpec, QuicStream, SERVER_STREAMS,
    STREAM_WINDOW, SwitchFactory, Transport, bbr_factory, bbr_window, or_default,
};
use concord_tls::JlsAuth;
use concord_tls::server::{JlsQuicOptions, JlsQuicServer, JlsReplays};
use quinn::congestion::ControllerFactory;
use quinn::{AsyncUdpSocket, Incoming, RecvStream, SendStream};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

use self::crypto::{JlsQuicHandshakeData, JlsQuicShared};
use self::forwarder::{JlsForwarder, UpstreamTarget};
use self::socket::JlsUdpSocket;
use super::certs::jls_p256;
use super::mux::Mux;
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerError, bounded, flows, packets};
use crate::addr_codec::SOCKS;
use crate::shadowquic::udp::{ShadowPackets, Shared};
use crate::shadowquic::wire::{
    ASSOCIATE_DATAGRAM, ASSOCIATE_STREAM, CONNECT, EXTENSION, EXTENSION_CONN_GET_STATS,
    EXTENSION_ERR_NOT_AVAILABLE, OPCODE_BRUTAL, OPCODE_CONN, OPCODE_USER, brutal_response,
    conn_stats_response, extension_error, read_brutal_response,
};
use crate::shadowquic::{controller, read_uni};
use crate::util::parse_bps;

/// `listener/shadowquic/server.go:88-95`: default 30 s idle timeout, 1400 B datagram frame, 32 cwnd.
const DEFAULT_MAX_IDLE: Duration = Duration::from_millis(30_000);
const DEFAULT_MAX_DATAGRAM_FRAME: u64 = 1400;
const DEFAULT_CWND: u32 = 32;
/// `transport/shadowquic/extension_brutal.go:20`.
const BRUTAL_NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct ShadowQuic {
    shared_crypto: Arc<JlsQuicShared>,
    upstream: UpstreamTarget,
    congestion: String,
    send_bps: u64,
    receive_bps: u64,
    ignore_client_bandwidth: bool,
    idle: Duration,
    datagram_frame: u64,
    stream_window: u64,
    conn_window: u64,
    mtu_discovery: bool,
    cwnd: u32,
    bbr_profile: String,
}

impl ShadowQuic {
    pub(super) fn new(
        server: &ShadowQuicServer,
        replays: Arc<JlsReplays>,
    ) -> Result<Self, ServerError> {
        let (cert_der, cert_key) = jls_p256()?;
        let users = server
            .users
            .iter()
            .map(|u| JlsAuth {
                username: u.username.clone(),
                password: u.password.clone(),
            })
            .collect();
        let jls = JlsQuicServer::new(
            JlsQuicOptions {
                users,
                server_name: server.jls_upstream.sni.clone(),
                alpn: server.alpn.clone(),
                cert_der: cert_der.clone(),
                cert_key: cert_key.clone(),
            },
            replays,
        )
        .map_err(|err| ServerError::Invalid(err.to_string()))?;
        let shared_crypto = Arc::new(JlsQuicShared::new(cert_der, cert_key, jls)?);

        let datagram_frame = or_default(server.max_datagram_frame_size, DEFAULT_MAX_DATAGRAM_FRAME);
        let upstream = UpstreamTarget {
            addr: server.jls_upstream.addr.clone(),
            proxy: (!server.jls_upstream.proxy.is_empty())
                .then(|| Arc::from(server.jls_upstream.proxy.as_str())),
            rate_limit: server.jls_upstream.rate_limit,
        };

        Ok(Self {
            shared_crypto,
            upstream,
            congestion: server.congestion.clone(),
            send_bps: parse_bps(&server.up),
            receive_bps: parse_bps(&server.down),
            ignore_client_bandwidth: server.ignore_client_bandwidth,
            idle: match server.max_idle_ms {
                0 => DEFAULT_MAX_IDLE,
                ms => Duration::from_millis(ms),
            },
            datagram_frame,
            stream_window: or_default(server.recv_window_conn, STREAM_WINDOW),
            conn_window: or_default(server.recv_window, CONN_WINDOW),
            mtu_discovery: !server.disable_mtu_discovery,
            cwnd: if server.cwnd == 0 {
                DEFAULT_CWND
            } else {
                server.cwnd
            },
            bbr_profile: server.bbr_profile.clone(),
        })
    }

    fn initial_controller(&self) -> Arc<dyn ControllerFactory + Send + Sync> {
        controller(
            &self.congestion,
            bbr_window(self.cwnd),
            BbrProfile::parse(&self.bbr_profile),
        )
    }

    fn build_server_config(
        &self,
        crypto: crypto::JlsQuicServerConfig,
        congestion: Arc<dyn ControllerFactory + Send + Sync>,
    ) -> quinn::ServerConfig {
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(
            Transport {
                stream_window: self.stream_window,
                conn_window: self.conn_window,
                peer_bounded_send: false,
                idle: self.idle,
                keep_alive: None,
                datagram_frame: self.datagram_frame,
                streams: Some(SERVER_STREAMS),
                mtu_discovery: self.mtu_discovery,
                congestion: Some(congestion),
                limit: None,
            }
            .build(),
        );
        config
    }

    /// `transport/shadowquic/server.go:119-146`: configures Brutal or falls back to BBR.
    fn apply_brutal(
        &self,
        conn: &quinn::Connection,
        controllers: &SwitchFactory,
        client_rx: u64,
    ) -> BrutalNegotiation {
        match (
            self.receive_bps > 0,
            self.ignore_client_bandwidth,
            client_rx,
        ) {
            (true, true, 0) => BrutalNegotiation::Skipped,
            (false, true, _) | (_, _, 0) => {
                controllers.rebuild(bbr_factory(
                    BbrProfile::parse(&self.bbr_profile),
                    bbr_window(self.cwnd),
                ));
                BrutalNegotiation::Bbr
            }
            (_, _, rx) => {
                let rate = if self.send_bps > 0 {
                    rx.min(self.send_bps)
                } else {
                    rx
                };
                controllers.replace_brutal(Brutal::shadowquic(rate, conn.rtt(), Instant::now()));
                BrutalNegotiation::Brutal
            }
        }
    }
}

enum BrutalNegotiation {
    Skipped,
    Brutal,
    Bbr,
}

impl QuicServer for ShadowQuic {
    type SocketState = Arc<JlsForwarder>;

    fn obfs(&self) -> &ObfsSpec {
        &ObfsSpec::None
    }

    fn same_socket(&self, next: &Self) -> bool {
        self.upstream == next.upstream
    }

    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        cx: &Arc<InboundCx>,
        stop: CancellationToken,
    ) -> BoundSocket<Arc<JlsForwarder>> {
        let fwd = JlsForwarder::new(&raw, self.upstream.clone(), cx.clone(), stop);
        let mut endpoint_config = quinn::EndpointConfig::default();
        let cid_fwd = fwd.clone();
        endpoint_config.cid_generator(move || Box::new(cid_fwd.cid_generator()));
        let socket = Arc::new(JlsUdpSocket::new(raw, fwd.clone()));
        BoundSocket {
            socket,
            endpoint_config,
            state: fwd,
        }
    }

    fn server_config(&self, fwd: &Arc<JlsForwarder>) -> quinn::ServerConfig {
        self.build_server_config(
            self.shared_crypto.endpoint_config(fwd.clone()),
            self.initial_controller(),
        )
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        fwd: Arc<JlsForwarder>,
    ) -> ServeFuture {
        Box::pin(async move {
            let controllers = SwitchFactory::new(self.initial_controller());
            let crypto = self.shared_crypto.incoming_config(
                fwd.clone(),
                incoming.remote_address(),
                incoming.initial_src_cid(),
            );
            let config = Arc::new(self.build_server_config(crypto, controllers.clone()));
            let Ok(connecting) = incoming.accept_with(config) else {
                return;
            };
            let Ok(Ok(conn)) = tokio::time::timeout(quic::HANDSHAKE_LIMIT, connecting).await else {
                return;
            };
            let user = conn
                .handshake_data()
                .and_then(|data| data.downcast::<JlsQuicHandshakeData>().ok())
                .map(|data| data.user);
            let state = Arc::new(Conn {
                server: self,
                conn,
                peer,
                cx,
                user,
                controllers,
                shared: Arc::new(Shared::default()),
            });
            tokio::join!(state.bidi(), state.uni(), state.datagrams());
            state.shared.close_all();
        })
    }
}

struct Conn {
    server: Arc<ShadowQuic>,
    conn: quinn::Connection,
    peer: Peer,
    cx: Arc<InboundCx>,
    user: Option<Arc<str>>,
    controllers: Arc<SwitchFactory>,
    shared: Arc<Shared>,
}

impl Conn {
    async fn bidi(self: &Arc<Self>) {
        while let Ok((send, recv)) = self.conn.accept_bi().await {
            let this = self.clone();
            self.cx.tasks.spawn(async move {
                this.handle_bi(send, recv).await;
            });
        }
    }

    async fn uni(self: &Arc<Self>) {
        while let Ok(mut stream) = self.conn.accept_uni().await {
            let shared = self.shared.clone();
            self.cx.tasks.spawn(async move {
                let _ = read_uni(&mut stream, &shared).await;
            });
        }
    }

    async fn datagrams(&self) {
        while let Ok(bytes) = self.conn.read_datagram().await {
            self.shared.dispatch(&bytes);
        }
    }

    async fn handle_bi(self: Arc<Self>, mut send: SendStream, mut recv: RecvStream) {
        let Some(cmd) = bounded(async { recv.read_u8().await.ok() }).await else {
            let _ = send.finish();
            return;
        };
        match cmd {
            CONNECT => {
                let Some(target) = bounded(async { SOCKS.read(&mut recv).await.ok() }).await else {
                    let _ = send.finish();
                    return;
                };
                let stream = QuicStream::new(send, recv, Box::new(self.conn.clone()));
                let inbound =
                    self.cx
                        .inbound(InboundKind::ShadowQuic, self.peer.local, self.user.clone());
                flows::tcp(
                    Box::new(stream),
                    target,
                    inbound,
                    self.peer,
                    &self.cx,
                    &Mux::None,
                );
            }
            ASSOCIATE_DATAGRAM | ASSOCIATE_STREAM => {
                let Some(_) = bounded(async { SOCKS.read(&mut recv).await.ok() }).await else {
                    let _ = send.finish();
                    return;
                };
                let over_stream = cmd == ASSOCIATE_STREAM;
                let control = QuicStream::new(send, recv, Box::new(self.conn.clone()));
                let session = Arc::new(ShadowPackets::new(
                    self.conn.clone(),
                    self.shared.clone(),
                    control,
                    over_stream,
                    self.clone(),
                    &self.cx.tasks,
                ));
                let inbound =
                    self.cx
                        .inbound(InboundKind::ShadowQuic, self.peer.local, self.user.clone());
                packets::serve_session(session, inbound, self.peer.src, self.cx.clone()).await;
            }
            EXTENSION => {
                self.handle_extension(&mut send, &mut recv).await;
                let _ = send.finish();
            }
            _ => {
                let _ = send.finish();
            }
        }
    }

    async fn handle_extension(&self, send: &mut SendStream, recv: &mut RecvStream) {
        let Some(opcode) = bounded(async { recv.read_u64().await.ok() }).await else {
            return;
        };
        match opcode {
            OPCODE_BRUTAL => {
                let Ok(Ok((client_rx, _))) =
                    tokio::time::timeout(BRUTAL_NEGOTIATION_TIMEOUT, read_brutal_response(recv))
                        .await
                else {
                    return;
                };
                let rx_auto =
                    match self
                        .server
                        .apply_brutal(&self.conn, &self.controllers, client_rx)
                    {
                        BrutalNegotiation::Skipped => return,
                        BrutalNegotiation::Brutal => false,
                        BrutalNegotiation::Bbr => true,
                    };
                let _ = send
                    .write_all(&brutal_response(self.server.receive_bps, rx_auto))
                    .await;
            }
            OPCODE_CONN => {
                let Some(sub) = bounded(async { recv.read_u8().await.ok() }).await else {
                    return;
                };
                if sub != EXTENSION_CONN_GET_STATS {
                    let _ = send
                        .write_all(&extension_error(EXTENSION_ERR_NOT_AVAILABLE))
                        .await;
                    return;
                }
                let stats = self.conn.stats();
                let resp = conn_stats_response(
                    stats.path.lost_packets,
                    stats.path.sent_packets,
                    stats.path.rtt.as_secs_f64() * 1000.0,
                    stats.path.current_mtu,
                );
                let _ = send.write_all(&resp).await;
            }
            OPCODE_USER => {
                if bounded(async { recv.read_u8().await.ok() }).await.is_some() {
                    let _ = send
                        .write_all(&extension_error(EXTENSION_ERR_NOT_AVAILABLE))
                        .await;
                }
            }
            _ => {
                let _ = send
                    .write_all(&extension_error(EXTENSION_ERR_NOT_AVAILABLE))
                    .await;
            }
        }
    }
}
