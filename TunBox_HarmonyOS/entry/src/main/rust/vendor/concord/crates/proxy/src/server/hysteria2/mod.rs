//! The Hysteria 2 server: mihomo's `listener/sing_hysteria2/server.go` over sing-quic's
//! `hysteria2/service.go`. HTTP/3 carries the authentication; TCP requests and UDP
//! datagrams are served once a connection has authenticated.

pub(super) mod dispatch;
mod masquerade;
mod realm;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::{Address, InboundKind, PacketBuf};
use concord_config::listener::{Hysteria2Obfs, Hysteria2Server};
use concord_quic::{BbrProfile, Brutal, ObfsSpec, QuicStream, Sessions, SwitchFactory, bbr_window};
use quinn::congestion::ControllerFactory;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{AsyncUdpSocket, Incoming, VarInt};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use self::dispatch::{Dispatched, ForH3, Route, route};
use self::masquerade::{H3Stream, Masquerade};
use self::realm::RealmConfig;
use super::certs::CertificateWatches;
use super::mux::Mux;
use super::packets::{IdleSession, IdleTimer, UdpSender};
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerEnv, ServerError, TlsSetup, bounded, flows, packets, user};
use crate::hysteria2::udp::{HEADROOM, Sender};
use crate::hysteria2::wire::{
    MAX_UDP, UdpMessage, padding, parse_udp, read_tcp_request, tcp_response,
};
use crate::hysteria2::{
    AUTH_OK, DEFAULT_CONN_WINDOW, DEFAULT_STREAM_WINDOW, DEFAULT_UDP_MTU, Side, transport, window,
};
use crate::lazy::HeadFirst;
use crate::util::parse_bps;

/// quic-go's `http.DefaultMaxHeaderBytes`, which sing-quic's HTTP/3 server keeps
/// (`http3/server.go:582-586`).
const MAX_HEADER_BYTES: u64 = 1 << 20;

pub(super) struct Hysteria2 {
    /// By password, the name `IN-USER` gives (`None` for an unnamed user).
    users: HashMap<String, Option<Arc<str>>>,
    send_bps: u64,
    receive_bps: u64,
    ignore_client_bandwidth: bool,
    udp_mtu: usize,
    bbr: Arc<dyn ControllerFactory + Send + Sync>,
    crypto: Arc<QuicServerConfig>,
    stream_window: u64,
    conn_window: u64,
    obfs: ObfsSpec,
    realm: Option<Arc<RealmConfig>>,
    socket_key: u64,
    masquerade: Masquerade,
    _cert_watches: CertificateWatches,
}

impl Hysteria2 {
    pub(super) fn new(
        server: &Hysteria2Server,
        tls: TlsSetup,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let crypto = quic::crypto(&tls, &server.alpn, false)?;
        let obfs = match &server.obfs {
            Hysteria2Obfs::None => ObfsSpec::None,
            Hysteria2Obfs::Salamander(password) => {
                ObfsSpec::Salamander(password.as_bytes().to_vec())
            }
            Hysteria2Obfs::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => ObfsSpec::Gecko {
                password: password.as_bytes().to_vec(),
                min: *min_packet_size,
                max: *max_packet_size,
            },
        };
        obfs.check()
            .map_err(|err| ServerError::Invalid(err.to_string()))?;
        let realm = server
            .realm
            .as_deref()
            .map(|cfg| RealmConfig::new(cfg, env))
            .transpose()?;
        let mut key = DefaultHasher::new();
        server.obfs.hash(&mut key);
        server.realm.hash(&mut key);
        Ok(Hysteria2 {
            users: server
                .users
                .iter()
                .map(|(name, password)| (password.clone(), user(name)))
                .collect(),
            send_bps: parse_bps(&server.up),
            receive_bps: parse_bps(&server.down),
            ignore_client_bandwidth: server.ignore_client_bandwidth,
            udp_mtu: match server.udp_mtu {
                0 => DEFAULT_UDP_MTU,
                mtu => usize::try_from(mtu).unwrap_or(usize::MAX),
            },
            bbr: BbrProfile::parse(&server.bbr_profile).hysteria2_factory(bbr_window(server.cwnd)),
            crypto: Arc::new(crypto),
            stream_window: window(
                server.initial_stream_window,
                server.max_stream_window,
                DEFAULT_STREAM_WINDOW,
            ),
            conn_window: window(
                server.initial_conn_window,
                server.max_conn_window,
                DEFAULT_CONN_WINDOW,
            ),
            obfs,
            realm,
            socket_key: key.finish(),
            masquerade: Masquerade::new(server.masquerade.as_ref(), env.home)?,
            _cert_watches: tls.watches,
        })
    }

    /// A connection runs on quic-go's default controller until it authenticates, then on
    /// the one its authentication picks.
    fn connection_config(
        &self,
        congestion: Option<Arc<dyn ControllerFactory + Send + Sync>>,
    ) -> quinn::ServerConfig {
        let mut config = quinn::ServerConfig::with_crypto(self.crypto.clone());
        config.transport_config(
            transport(
                self.stream_window,
                self.conn_window,
                Side::Server,
                congestion,
            )
            .build(),
        );
        config
    }

    /// sing-quic's choice for a client that asks to receive at `rx`: `None` when the server
    /// has a rate of its own, ignores the client's, and the client leaves it to the
    /// controller.
    fn pace(&self, rx: u64) -> Option<Pace> {
        if self.receive_bps > 0 && self.ignore_client_bandwidth && rx == 0 {
            return None;
        }
        let leave_to_bbr = self.receive_bps == 0 && self.ignore_client_bandwidth;
        Some(if !leave_to_bbr && rx > 0 {
            Pace::Brutal(match self.send_bps {
                0 => rx,
                send => rx.min(send),
            })
        } else {
            Pace::Bbr
        })
    }

    fn rx_header(&self, rx_auto: bool) -> String {
        if rx_auto {
            "auto".to_owned()
        } else {
            self.receive_bps.to_string()
        }
    }
}

impl QuicServer for Hysteria2 {
    type SocketState = ();

    fn obfs(&self) -> &ObfsSpec {
        &self.obfs
    }

    fn same_socket(&self, next: &Self) -> bool {
        self.socket_key == next.socket_key
    }

    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        cx: &Arc<InboundCx>,
        stop: CancellationToken,
    ) -> BoundSocket<()> {
        let socket = match &self.realm {
            Some(realm) => realm.start(raw, cx, stop),
            None => raw,
        };
        BoundSocket::plain(socket)
    }

    fn server_config(&self, _state: &()) -> quinn::ServerConfig {
        self.connection_config(None)
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        _state: (),
    ) -> ServeFuture {
        Box::pin(async move {
            let controllers = SwitchFactory::new(Arc::new(concord_quic::cubic()));
            let config = Arc::new(self.connection_config(Some(controllers.clone())));
            let Ok(connecting) = incoming.accept_with(config) else {
                return;
            };
            let Ok(Ok(conn)) = tokio::time::timeout(quic::HANDSHAKE_LIMIT, connecting).await else {
                return;
            };
            let (routed, for_h3) = mpsc::channel(1);
            let conn = Arc::new(Conn {
                server: self,
                conn,
                peer,
                cx,
                controllers,
                auth: watch::channel(Auth::Pending).0,
                sessions: Sessions::new(MAX_UDP),
            });
            tokio::join!(conn.http(for_h3), conn.streams(routed), conn.datagrams());
            conn.sessions.close();
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Pace {
    Brutal(u64),
    Bbr,
}

#[derive(Clone)]
enum Auth {
    Pending,
    Authed(Option<Arc<str>>),
}

impl Auth {
    fn user(&self) -> Option<Option<Arc<str>>> {
        match self {
            Self::Pending => None,
            Self::Authed(user) => Some(user.clone()),
        }
    }
}

/// One client connection: sing-quic's `serverSession`.
struct Conn {
    server: Arc<Hysteria2>,
    conn: quinn::Connection,
    peer: Peer,
    cx: Arc<InboundCx>,
    controllers: Arc<SwitchFactory>,
    /// Whether and as whom the connection authenticated; the first stands.
    auth: watch::Sender<Auth>,
    sessions: Sessions<String>,
}

impl Conn {
    fn is_authed(&self) -> bool {
        self.authed_user().is_some()
    }

    fn authed_user(&self) -> Option<Option<Arc<str>>> {
        self.auth.borrow().user()
    }

    /// Serves HTTP/3 until it ends, which ends the connection, as `ServeQUICConn` returning
    /// does in sing-quic. Until the connection authenticates its requests are taken one at a
    /// time, so a stranger holds one header block at most.
    async fn http(self: &Arc<Self>, routed: mpsc::Receiver<ForH3>) {
        let served = Dispatched::new(self.conn.clone(), routed);
        let h3 = h3::server::builder()
            .max_field_section_size(MAX_HEADER_BYTES)
            .build::<_, Bytes>(served)
            .await;
        if let Ok(mut h3) = h3 {
            while let Ok(Some(resolver)) = h3.accept().await {
                let conn = self.clone();
                let request = async move {
                    let resolved = bounded(async { resolver.resolve_request().await.ok() }).await;
                    if let Some((request, stream)) = resolved {
                        conn.answer(request, stream).await;
                    }
                };
                if self.is_authed() {
                    self.cx.tasks.spawn(request);
                } else {
                    request.await;
                }
            }
        }
        self.conn.close(VarInt::from_u32(0), b"");
    }

    /// The masquerade's answer ends with the connection, as quic-go's request context does
    /// (`http3/server_conn.go:191-193`), so what it holds of the tunnel goes with it.
    async fn answer(&self, request: http::Request<()>, mut stream: H3Stream) {
        let asks_auth = request.method() == http::Method::POST
            && request.uri().authority().map(|host| host.as_str()) == Some("hysteria")
            && request.uri().path() == "/auth";
        let rx = if asks_auth {
            self.authenticate(&request)
        } else {
            None
        };
        let Some(rx) = rx else {
            let answer = self
                .server
                .masquerade
                .answer(request, stream, self.cx.clone());
            tokio::select! {
                () = answer => {}
                _ = self.conn.closed() => {}
            }
            return;
        };
        let response = http::Response::builder()
            .status(AUTH_OK)
            .header("Hysteria-UDP", "true")
            .header("Hysteria-CC-RX", rx)
            .header("Hysteria-Padding", padding(256, 2048));
        let Ok(mut response) = response.body(()) else {
            return;
        };
        response
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, http::HeaderValue::from(0));
        masquerade::stamp_date(response.headers_mut());
        if stream.send_response(response).await.is_err() {
            return;
        }
        let _ = stream.finish().await;
    }

    /// sing-quic's `ServeHTTP` for the authentication request: the `Hysteria-CC-RX` to
    /// answer with, or `None` for the masquerade's 404. A server that ignores the client's
    /// bandwidth but has its own refuses a client that leaves it to the controller, yet
    /// counts the connection as authenticated, as sing-quic does.
    fn authenticate(&self, request: &http::Request<()>) -> Option<String> {
        let server = &self.server;
        let leave_to_bbr = server.receive_bps == 0 && server.ignore_client_bandwidth;
        if self.is_authed() {
            return Some(server.rx_header(leave_to_bbr));
        }
        let header = |name: &str| {
            let value = request.headers().get(name)?;
            std::str::from_utf8(value.as_bytes()).ok()
        };
        let user = server.users.get(header("Hysteria-Auth")?)?;
        self.auth.send_replace(Auth::Authed(user.clone()));
        let rx = header("Hysteria-CC-RX")
            .and_then(|rx| rx.parse::<u64>().ok())
            .unwrap_or(0);
        let pace = server.pace(rx)?;
        match pace {
            Pace::Brutal(rate) => {
                self.controllers.replace_brutal(Brutal::hysteria2(
                    rate,
                    self.conn.rtt(),
                    Instant::now(),
                ));
            }
            Pace::Bbr => self.controllers.rebuild(server.bbr.clone()),
        }
        Some(server.rx_header(pace == Pace::Bbr))
    }

    async fn streams(self: &Arc<Self>, routed: mpsc::Sender<ForH3>) {
        while let Ok((send, mut recv)) = self.conn.accept_bi().await {
            let (conn, routed) = (self.clone(), routed.clone());
            self.cx.tasks.spawn(async move {
                match bounded(async { route(&mut recv).await.ok() }).await {
                    Some(Route::Tcp) => conn.tcp(send, recv).await,
                    Some(Route::H3(raw)) => {
                        let _ = routed.send((send, recv, Bytes::from(raw))).await;
                    }
                    Some(Route::Ended) | None => {}
                }
            });
        }
    }

    /// A TCP request, which only an authenticated connection may make. The answer goes out
    /// with the first data back, as sing-quic's `serverConn` writes it.
    async fn tcp(self: Arc<Self>, send: quinn::SendStream, mut recv: quinn::RecvStream) {
        let Some(user) = self.authed_user() else {
            return;
        };
        let request = bounded(async { read_tcp_request(&mut recv).await.ok() });
        let Some(dst) = request.await.as_deref().and_then(Address::parse) else {
            return;
        };
        let inbound = self
            .cx
            .inbound(InboundKind::Hysteria2, self.peer.local, user);
        let stream = HeadFirst::new(QuicStream::new(send, recv, Box::new(())), tcp_response());
        flows::tcp(
            Box::new(stream),
            dst,
            inbound,
            self.peer,
            &self.cx,
            &Mux::None,
        );
    }

    /// Reads datagrams once the connection has authenticated; one that does not parse
    /// closes the connection, as in sing-quic's `loopMessages`.
    async fn datagrams(self: &Arc<Self>) {
        let authed = async {
            let mut auth = self.auth.subscribe();
            let auth = auth.wait_for(|state| state.user().is_some()).await.ok()?;
            auth.user()
        };
        let user = tokio::select! {
            user = authed => user,
            _ = self.conn.closed() => None,
        };
        let Some(user) = user else {
            return;
        };
        while let Ok(datagram) = self.conn.read_datagram().await {
            let Ok(message) = parse_udp(&datagram) else {
                self.conn.close(VarInt::from_u32(0), b"");
                return;
            };
            self.relay(message, &user);
        }
    }

    /// Hands a datagram to its session, which the first datagram of it opens.
    fn relay(self: &Arc<Self>, message: UdpMessage, user: &Option<Arc<str>>) {
        let id = message.session;
        if let Some((_, inbox)) = self.sessions.register(|_| Some(id)) {
            let session = Arc::new(IdleSession::new(inbox, |idle| {
                TimedSender(
                    Sender::new(id, self.conn.clone(), self.server.udp_mtu),
                    idle,
                )
            }));
            let inbound = self
                .cx
                .inbound(InboundKind::Hysteria2, self.peer.local, user.clone());
            self.cx.tasks.spawn(packets::serve_session(
                session,
                inbound,
                self.peer.src,
                self.cx.clone(),
            ));
        }
        self.sessions
            .deliver(id, message.into_fragment(), |addr| Address::parse(&addr));
    }
}

pub(super) struct TimedSender(pub(super) Sender, pub(super) IdleTimer);

impl UdpSender for TimedSender {
    fn poll_send_with(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut concord_common::waiters::Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        let res = Sender::send(&self.0, pkt, dst);
        if res.is_ok() {
            self.1.touch();
        }
        Poll::Ready(res)
    }

    fn headroom(&self) -> usize {
        HEADROOM
    }
}
