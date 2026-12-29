//! The TUIC server: mihomo's `listener/tuic/server.go` and `transport/tuic/{server,v4/server,
//! v5/server}.go`. A connection serves v4 tokens and v5 users at once, each command by its
//! version byte, and nothing but authentication before one of them authenticates.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::{Address, InboundKind, PacketBuf};
use concord_config::listener::TuicServer;
use concord_quic::{CONN_WINDOW, ObfsSpec, SERVER_STREAMS, STREAM_WINDOW, Sessions, Transport};
use quinn::{AsyncUdpSocket, Incoming, VarInt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::certs::CertificateWatches;
use super::mux::Mux;
use super::packets::{IdleSession, UdpSender};
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerError, TlsSetup, bounded, flows, packets};
use crate::tuic::udp::{Relay, Sender, UdpMode};
use crate::tuic::wire::{
    self, CMD_AUTH, CMD_CONNECT, CMD_DISSOCIATE, CMD_PACKET, CMD_RESPONSE, Command, Credential,
    Incoming as Relayed, V4_OVERHEAD, V5_OVERHEAD, Version,
};
use crate::tuic::{MAX_FRAG_V5, controller};

const MAX_IDLE: Duration = Duration::from_millis(15_000);
const AUTH_TIMEOUT: Duration = Duration::from_millis(1_000);
const UDP_PACKET: usize = 1500;
const MAX_FRAME: usize = 1400;
const AUTH_FAILED: u32 = 0xffff_fff1;
const AUTH_TIMED_OUT: u32 = 0xffff_fff2;
const SUCCEEDED: u8 = 0;

pub(super) struct Tuic {
    tokens: Vec<[u8; 32]>,
    /// By UUID, the password and the UUID as `IN-USER` names it.
    users: HashMap<[u8; 16], (String, Arc<str>)>,
    auth_timeout: Duration,
    max_packet: usize,
    config: Arc<quinn::ServerConfig>,
    _cert_watches: CertificateWatches,
}

impl Tuic {
    pub(super) fn new(server: &TuicServer, tls: TlsSetup) -> Result<Self, ServerError> {
        let users: HashMap<[u8; 16], (String, Arc<str>)> = server
            .users
            .iter()
            .map(|(raw, password)| {
                let uuid = uuid::Uuid::parse_str(raw).map_err(|err| {
                    ServerError::Invalid(format!("invalid tuic user uuid {raw:?}: {err}"))
                })?;
                Ok((
                    *uuid.as_bytes(),
                    (password.clone(), Arc::from(uuid.to_string())),
                ))
            })
            .collect::<Result<_, ServerError>>()?;
        let tokens: Vec<[u8; 32]> = server
            .tokens
            .iter()
            .map(|token| *blake3::hash(token.as_bytes()).as_bytes())
            .collect();
        let overhead = if tokens.is_empty() {
            V5_OVERHEAD
        } else {
            V4_OVERHEAD
        };
        let requested = match server.max_udp_relay_packet {
            0 => UDP_PACKET,
            size => usize::try_from(size).unwrap_or(usize::MAX),
        };
        let frame = requested.saturating_add(overhead).min(MAX_FRAME);
        let crypto = quic::crypto(&tls, &server.alpn, true)?;
        let frame_u64 = u64::try_from(frame).unwrap_or(u64::MAX);
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let idle = match server.max_idle_ms {
            0 => MAX_IDLE,
            ms => Duration::from_millis(ms),
        };
        config.transport_config(
            Transport {
                stream_window: STREAM_WINDOW,
                conn_window: CONN_WINDOW,
                peer_bounded_send: false,
                idle,
                keep_alive: None,
                datagram_frame: frame_u64,
                streams: Some(SERVER_STREAMS),
                mtu_discovery: true,
                congestion: controller(&server.congestion, &server.bbr_profile, server.cwnd),
                limit: None,
            }
            .build(),
        );
        Ok(Tuic {
            tokens,
            users,
            auth_timeout: match server.auth_timeout_ms {
                0 => AUTH_TIMEOUT,
                ms => Duration::from_millis(ms),
            },
            max_packet: frame - overhead,
            config: Arc::new(config),
            _cert_watches: tls.watches,
        })
    }

    fn serves(&self, version: Version) -> bool {
        match version {
            Version::V4 => !self.tokens.is_empty(),
            Version::V5 => !self.users.is_empty(),
        }
    }

    fn max_packet(&self, version: Version) -> usize {
        match version {
            Version::V4 => self.max_packet,
            Version::V5 => self.max_packet.min(MAX_FRAG_V5),
        }
    }

    /// The `IN-USER` of a credential that passes: none for a v4 token.
    fn check(&self, credential: &Credential, conn: &quinn::Connection) -> Option<Option<Arc<str>>> {
        match credential {
            Credential::V4 { token } => self.tokens.contains(token).then_some(None),
            Credential::V5 { uuid, token } => {
                let (password, name) = self.users.get(uuid)?;
                let mut expected = [0u8; 32];
                conn.export_keying_material(&mut expected, uuid, password.as_bytes())
                    .ok()?;
                (expected == *token).then(|| Some(name.clone()))
            }
        }
    }
}

impl QuicServer for Tuic {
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
        (*self.config).clone()
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        _state: (),
    ) -> ServeFuture {
        Box::pin(async move {
            let Ok(connecting) = incoming.accept_with(self.config.clone()) else {
                return;
            };
            let Ok((conn, established)) = connecting.into_0rtt() else {
                return;
            };
            let conn = Arc::new(Conn {
                server: self,
                conn,
                peer,
                cx,
                auth: watch::channel(Auth::Pending).0,
                sessions: Sessions::default(),
            });
            let auth_decided = async {
                let _ = conn.auth_settled().await;
            };
            let closed = async {
                conn.conn.closed().await;
                conn.decide(Auth::Failed);
            };
            let timer = deadlines(
                established,
                auth_decided,
                closed,
                conn.server.auth_timeout,
                || {
                    if conn.decide(Auth::Failed) {
                        conn.conn
                            .close(VarInt::from_u32(AUTH_TIMED_OUT), b"AuthenticationTimeout");
                    }
                },
                || conn.conn.close(VarInt::from_u32(0), b""),
            );
            tokio::join!(timer, conn.bidi(), conn.uni(), conn.datagrams());
            conn.sessions.close();
        })
    }
}

/// mihomo's timers (`transport/tuic/server.go:80-110`): the authentication timeout counts
/// from the end of the handshake or from [`quic::HANDSHAKE_IDLE`], whichever comes first,
/// and a handshake not ended by [`quic::HANDSHAKE_LIMIT`] ends the connection, as quic-go's
/// does. Exits as soon as `closed` completes, and ends the auth timer once `auth_decided` does.
async fn deadlines(
    established: impl Future,
    auth_decided: impl Future,
    closed: impl Future,
    auth_timeout: Duration,
    auth_expired: impl FnOnce(),
    handshake_expired: impl FnOnce(),
) {
    let run = async {
        let mut established = std::pin::pin!(established);
        let unfinished = tokio::time::timeout(quic::HANDSHAKE_IDLE, &mut established)
            .await
            .is_err();
        let auth = async {
            tokio::select! {
                _ = auth_decided => {}
                () = tokio::time::sleep(auth_timeout) => auth_expired(),
            }
        };
        let handshake = async {
            let rest = quic::HANDSHAKE_LIMIT.saturating_sub(quic::HANDSHAKE_IDLE);
            if unfinished && tokio::time::timeout(rest, established).await.is_err() {
                handshake_expired();
            }
        };
        tokio::join!(auth, handshake);
    };
    tokio::select! {
        _ = closed => {}
        () = run => {}
    }
}

#[derive(Clone)]
enum Auth {
    Pending,
    Passed(Version, Option<Arc<str>>),
    Failed,
}

/// One client connection: mihomo's `serverHandler`, with its v4 and v5 handlers sharing
/// the outcome of the one authentication a connection makes.
struct Conn {
    server: Arc<Tuic>,
    conn: quinn::Connection,
    peer: Peer,
    cx: Arc<InboundCx>,
    auth: watch::Sender<Auth>,
    sessions: Sessions<Address>,
}

impl Conn {
    /// Whether `outcome` is the first, which stands.
    fn decide(&self, outcome: Auth) -> bool {
        self.auth.send_if_modified(|auth| {
            let pending = matches!(auth, Auth::Pending);
            if pending {
                *auth = outcome;
            }
            pending
        })
    }

    /// Waits for `auth` to leave `Auth::Pending`.
    async fn auth_settled(&self) -> Option<Auth> {
        let mut auth = self.auth.subscribe();
        auth.wait_for(|auth| !matches!(auth, Auth::Pending))
            .await
            .ok()
            .map(|auth| auth.clone())
    }

    /// Waits once for the connection's authentication outcome or close.
    async fn wait_auth(&self) -> Option<(Version, Option<Arc<str>>)> {
        let decided = tokio::select! {
            res = self.auth_settled() => res?,
            _ = self.conn.closed() => return None,
        };
        match decided {
            Auth::Passed(version, user) => Some((version, user)),
            Auth::Pending | Auth::Failed => None,
        }
    }

    /// The `IN-USER` once the connection has authenticated with `version`; `None` when it
    /// failed or authenticated with the other one.
    async fn authed(&self, version: Version) -> Option<Option<Arc<str>>> {
        self.wait_auth()
            .await
            .filter(|(passed, _)| *passed == version)
            .map(|(_, user)| user)
    }

    fn version(&self, byte: Option<&u8>) -> Option<Version> {
        Version::of(*byte?).filter(|version| self.server.serves(*version))
    }

    async fn bidi(self: &Arc<Self>) {
        while let Ok((send, recv)) = self.conn.accept_bi().await {
            self.cx.tasks.spawn(self.clone().connect(send, recv));
        }
    }

    async fn connect(self: Arc<Self>, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
        let head = bounded(async {
            let mut head = [0u8; 2];
            recv.read_exact(&mut head).await.ok()?;
            let version = self.version(head.first())?;
            if head.get(1) != Some(&CMD_CONNECT) {
                return None;
            }
            Some((version, wire::read_addr(&mut recv).await.ok()?))
        });
        let Some((version, dst)) = head.await else {
            return;
        };
        let Some(user) = self.authed(version).await else {
            return;
        };
        if version == Version::V4
            && send
                .write_all(&[version.byte(), CMD_RESPONSE, SUCCEEDED])
                .await
                .is_err()
        {
            return;
        }
        let inbound = self.cx.inbound(InboundKind::Tuic, self.peer.local, user);
        let stream = concord_quic::QuicStream::new(send, recv, Box::new(()));
        flows::tcp(
            Box::new(stream),
            dst,
            inbound,
            self.peer,
            &self.cx,
            &Mux::UotOnly,
        );
    }

    async fn uni(self: &Arc<Self>) {
        while let Ok(recv) = self.conn.accept_uni().await {
            self.cx.tasks.spawn(self.clone().handle_uni(recv));
        }
    }

    async fn handle_uni(self: Arc<Self>, mut recv: quinn::RecvStream) {
        enum UniHead {
            Auth(Version, Credential),
            Command(Version, u8),
        }

        let head = bounded(async {
            let mut head = [0u8; 2];
            recv.read_exact(&mut head).await.ok()?;
            let [ver, cmd] = head;
            let version = self.version(Some(&ver))?;
            if cmd == CMD_AUTH {
                let cred = wire::read_auth_body(version, &mut recv).await.ok()?;
                return Some(UniHead::Auth(version, cred));
            }
            Some(UniHead::Command(version, cmd))
        });
        match head.await {
            Some(UniHead::Auth(version, credential)) => {
                match self.server.check(&credential, &self.conn) {
                    Some(user) => {
                        self.decide(Auth::Passed(version, user));
                    }
                    None => {
                        if self.decide(Auth::Failed) {
                            self.conn
                                .close(VarInt::from_u32(AUTH_FAILED), b"AuthenticationFailed");
                        }
                    }
                }
            }
            Some(UniHead::Command(version, CMD_PACKET)) => {
                if let Some(user) = self.authed(version).await
                    && let Some(packet) =
                        bounded(async { wire::read_packet_body(version, &mut recv).await.ok() })
                            .await
                {
                    self.relay(version, packet, UdpMode::UniStream, user);
                }
            }
            Some(UniHead::Command(version, CMD_DISSOCIATE)) => {
                if self.authed(version).await.is_some()
                    && let Some(assoc) =
                        bounded(async { wire::read_dissociate_body(version, &mut recv).await.ok() })
                            .await
                {
                    self.sessions.remove(assoc);
                }
            }
            _ => {}
        }
        let _ = recv.stop(VarInt::from_u32(0));
    }

    async fn datagrams(self: &Arc<Self>) {
        let Some((version, user)) = self.wait_auth().await else {
            return;
        };
        while let Ok(datagram) = self.conn.read_datagram().await {
            if let Ok(Command::Packet(packet)) = wire::parse_command(version, &datagram) {
                self.relay(version, packet, UdpMode::Datagram, user.clone());
            }
        }
    }

    /// Hands a datagram to its association, which the first datagram of it opens. Replies
    /// go back the way that one came, in pieces no larger than the server's limit.
    fn relay(
        self: &Arc<Self>,
        version: Version,
        packet: Relayed,
        mode: UdpMode,
        user: Option<Arc<str>>,
    ) {
        let assoc = packet.assoc;
        if let Some((_, inbox)) = self.sessions.register(|_| Some(assoc)) {
            let relay = Relay {
                version,
                mode,
                max_packet: self.server.max_packet(version),
            };
            let session = Arc::new(tuic_session(
                assoc,
                relay,
                &self.conn,
                &self.cx.tasks,
                inbox,
            ));
            let inbound = self.cx.inbound(InboundKind::Tuic, self.peer.local, user);
            self.cx.tasks.spawn(packets::serve_session(
                session,
                inbound,
                self.peer.src,
                self.cx.clone(),
            ));
        }
        self.sessions.deliver(assoc, packet.part, Some);
    }
}

fn tuic_session(
    assoc: u32,
    relay: Relay,
    conn: &quinn::Connection,
    tasks: &concord_common::Tasks,
    inbox: concord_quic::Inbox,
) -> IdleSession<Sender> {
    IdleSession::new(inbox, |timer| {
        Sender::with_on_sent(assoc, relay, conn, tasks, move || timer.touch())
    })
}

impl UdpSender for Sender {
    fn poll_send_with(
        &self,
        cx: &mut std::task::Context<'_>,
        ticket: Option<&mut concord_common::waiters::Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> std::task::Poll<io::Result<()>> {
        Sender::poll_send_with(self, cx, ticket, pkt.as_slice(), dst)
    }

    fn close(&self) {
        Sender::close(self);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bytes::Bytes;
    use concord_common::{PacketSession, PacketSessionExt, Tasks};
    use concord_config::listener::TuicServer;
    use indexmap::IndexMap;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::super::packets::UDP_IDLE;
    use super::super::quic_testing::{
        Flows, Running, client_endpoint, close_and_drain, close_code, inbound_cx, tls_setup,
        unnamed_tls,
    };
    use super::*;
    use crate::util::lock;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn config() -> TuicServer {
        TuicServer {
            tokens: vec!["token".to_owned()],
            users: IndexMap::from([(UUID.to_owned(), "pw".to_owned())]),
            tls: unnamed_tls(),
            alpn: Vec::new(),
            congestion: String::new(),
            cwnd: 0,
            bbr_profile: String::new(),
            max_idle_ms: 0,
            auth_timeout_ms: 300,
            max_udp_relay_packet: 0,
            mux: Default::default(),
        }
    }

    fn running() -> Running {
        Running::start(quic::endpoint(Tuic::new(&config(), tls_setup()).unwrap()))
    }

    async fn send_uni(conn: &quinn::Connection, command: &[u8]) {
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(command).await.unwrap();
        send.finish().unwrap();
    }

    fn auth_v5(conn: &quinn::Connection, password: &str) -> Vec<u8> {
        let uuid = *uuid::Uuid::parse_str(UUID).unwrap().as_bytes();
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &uuid, password.as_bytes())
            .unwrap();
        wire::auth_v5(&uuid, &token)
    }

    async fn open_connect(
        conn: &quinn::Connection,
        version: Version,
    ) -> (quinn::SendStream, quinn::RecvStream) {
        let (mut send, recv) = conn.open_bi().await.unwrap();
        let dst = Address::new("1.2.3.4", 80);
        send.write_all(&wire::connect(version, &dst).unwrap())
            .await
            .unwrap();
        (send, recv)
    }

    #[tokio::test]
    async fn a_connection_waits_for_its_version_to_authenticate_and_names_its_user() {
        let running = running();
        let v5 = running.connect(b"h3").await;
        let _early = open_connect(&v5, Version::V5).await;
        send_uni(&v5, &auth_v5(&v5, "pw")).await;
        let opened = running.flows.wait_for(1).await;
        assert_eq!(opened.first().unwrap().1.as_deref(), Some(UUID));
        let _other = open_connect(&v5, Version::V4).await;

        let v4 = running.connect(b"h3").await;
        send_uni(&v4, &wire::auth_v4(blake3::hash(b"token").as_bytes())).await;
        let (_send, mut recv) = open_connect(&v4, Version::V4).await;
        let mut response = [0u8; 3];
        recv.read_exact(&mut response).await.unwrap();
        assert_eq!(response, [4, CMD_RESPONSE, SUCCEEDED]);
        let opened = running.flows.wait_for(2).await;
        assert_eq!(opened.get(1).unwrap().1, None);
        assert_eq!(
            running.flows.opened().len(),
            2,
            "a v4 connect on a v5 connection"
        );
    }

    #[tokio::test]
    async fn a_wrong_token_closes_with_the_failure_code_and_serves_nothing() {
        let running = running();
        let conn = running.connect(b"h3").await;
        let _early = open_connect(&conn, Version::V5).await;
        send_uni(&conn, &auth_v5(&conn, "wrong")).await;
        assert_eq!(close_code(&conn).await, u64::from(AUTH_FAILED));
        assert_eq!(running.flows.opened(), []);
    }

    #[tokio::test]
    async fn only_an_auth_on_a_stream_authenticates_before_the_timeout_closes() {
        let running = running();
        let conn = running.connect(b"h3").await;
        let _early = open_connect(&conn, Version::V5).await;
        conn.send_datagram(Bytes::from(auth_v5(&conn, "pw")))
            .unwrap();
        assert_eq!(close_code(&conn).await, u64::from(AUTH_TIMED_OUT));
        assert_eq!(running.flows.opened(), []);
    }

    #[tokio::test]
    async fn a_stopped_listener_frees_its_port_while_a_udp_reply_is_kept() {
        let running = running();
        let conn = running.connect(b"h3").await;
        send_uni(&conn, &auth_v5(&conn, "pw")).await;
        let dst = Address::new("1.2.3.4", 53);
        let packet = wire::packet(
            Version::V5,
            &wire::Fragment {
                assoc: 7,
                packet: 0,
                total: 1,
                id: 0,
                addr: Some(&dst),
                data: b"query",
            },
        )
        .unwrap();
        conn.send_datagram(Bytes::from(packet)).unwrap();
        running.flows.datagrams(1).await;
        close_and_drain(&conn).await;
        running.stop_and_rebind().await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_auth_timer_starts_when_the_handshake_ends_or_stalls() {
        let auth = Duration::from_secs(1);
        for (handshake, auth_at, ended_at) in [
            (Some(Duration::from_secs(2)), Duration::from_secs(3), None),
            (
                None,
                quic::HANDSHAKE_IDLE + auth,
                Some(quic::HANDSHAKE_LIMIT),
            ),
        ] {
            let start = tokio::time::Instant::now();
            let established = async {
                match handshake {
                    Some(after) => tokio::time::sleep(after).await,
                    None => std::future::pending().await,
                }
            };
            let (expired, ended) = (Mutex::new(None), Mutex::new(None));
            deadlines(
                established,
                std::future::pending::<()>(),
                std::future::pending::<()>(),
                auth,
                || *lock(&expired) = Some(start.elapsed()),
                || *lock(&ended) = Some(start.elapsed()),
            )
            .await;
            assert_eq!(*lock(&expired), Some(auth_at));
            assert_eq!(*lock(&ended), ended_at);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deadlines_stop_promptly_on_auth_or_connection_close() {
        let auth = Duration::from_secs(60);

        // Auth passes early after handshake completes: exits without waiting 60 s or firing auth_expired.
        let start = tokio::time::Instant::now();
        let expired = Mutex::new(false);
        deadlines(
            tokio::time::sleep(Duration::from_millis(5)),
            tokio::time::sleep(Duration::from_millis(10)),
            std::future::pending::<()>(),
            auth,
            || *lock(&expired) = true,
            || panic!("handshake should not expire"),
        )
        .await;
        assert!(!*lock(&expired));
        assert_eq!(start.elapsed(), Duration::from_millis(10));

        // Connection closes early before auth or handshake finishes: exits immediately.
        let start = tokio::time::Instant::now();
        deadlines(
            std::future::pending::<()>(),
            std::future::pending::<()>(),
            tokio::time::sleep(Duration::from_millis(7)),
            auth,
            || panic!("auth should not expire"),
            || panic!("handshake should not expire"),
        )
        .await;
        assert_eq!(start.elapsed(), Duration::from_millis(7));
    }

    fn start_tracked(cfg: &TuicServer) -> (Running, TaskTracker) {
        Running::start_tracked(quic::endpoint(Tuic::new(cfg, tls_setup()).unwrap()))
    }

    fn v5_packet(assoc: u32, payload: &[u8]) -> Vec<u8> {
        let dst = Address::new("1.2.3.4", 53);
        wire::packet(
            Version::V5,
            &wire::Fragment {
                assoc,
                packet: 0,
                total: 1,
                id: 0,
                addr: Some(&dst),
                data: payload,
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn pre_auth_datagrams_do_not_spawn_tasks_and_deliver_after_auth() {
        let mut cfg = config();
        cfg.auth_timeout_ms = 5_000;
        let (running, tracker) = start_tracked(&cfg);
        let conn = running.connect(b"h3").await;
        let baseline = tracker.len();

        for i in 0..80u32 {
            conn.send_datagram(Bytes::from(v5_packet(i + 1, b"early")))
                .unwrap();
        }
        // Deterministic server barrier: server reads unknown uni command and stops it.
        let mut probe = conn.open_uni().await.unwrap();
        probe.write_all(&[5, 99]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), probe.stopped())
            .await
            .unwrap();

        let pre_auth_tasks = tracker.len();
        assert!(
            pre_auth_tasks <= baseline + 4,
            "pre-auth datagrams spawned unbounded tasks: baseline={baseline} now={pre_auth_tasks}"
        );

        send_uni(&conn, &auth_v5(&conn, "pw")).await;
        let seen = running.flows.datagrams(1).await;
        assert!(!seen.is_empty());
        drop(running.endpoint);
    }

    #[tokio::test]
    async fn early_close_releases_sessions_without_waiting_for_auth_timeout() {
        let mut cfg = config();
        cfg.auth_timeout_ms = 60_000;
        let (running, tracker) = start_tracked(&cfg);
        let pre_conn = tracker.len();

        let conn = running.connect(b"h3").await;
        send_uni(&conn, &auth_v5(&conn, "pw")).await;
        // Uni-stream UDP packet spawns both serve_session and Sender's uni-stream writer task.
        send_uni(&conn, &v5_packet(7, b"query")).await;
        running.flows.datagrams(1).await;
        assert!(tracker.len() > pre_conn);

        conn.close(VarInt::from_u32(0), b"");
        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(3), async {
            while tracker.len() > pre_conn + 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("connection and UDP session tasks lingered waiting for auth_timeout");
        assert!(start.elapsed() < Duration::from_secs(3));
        drop(running.endpoint);
    }

    #[tokio::test]
    async fn uni_stream_commands_take_effect_without_fin() {
        let mut cfg = config();
        cfg.auth_timeout_ms = 1_000;
        let running = running_with(&cfg);
        let conn = running.connect(b"h3").await;

        // Write Auth without calling finish() — keep stream open.
        let mut s_auth = conn.open_uni().await.unwrap();
        s_auth.write_all(&auth_v5(&conn, "pw")).await.unwrap();

        // Write Packet without calling finish() — keep stream open.
        let mut s_pkt = conn.open_uni().await.unwrap();
        s_pkt.write_all(&v5_packet(11, b"no-fin")).await.unwrap();
        let first = running.flows.datagrams(1).await;

        // Write Dissociate without calling finish() — server stops stream and removes assoc 11.
        let mut s_dis = conn.open_uni().await.unwrap();
        s_dis
            .write_all(&wire::dissociate(Version::V5, 11))
            .await
            .unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(2), s_dis.stopped())
            .await
            .expect("dissociate stalled waiting for FIN")
            .unwrap();
        assert_eq!(stopped, Some(VarInt::from_u32(0)));

        // Reusing assoc 11 after Dissociate must open a fresh UDP session with a new flow conn id.
        let mut s_pkt2 = conn.open_uni().await.unwrap();
        s_pkt2.write_all(&v5_packet(11, b"reopened")).await.unwrap();
        let seen = running.flows.datagrams(2).await;
        assert_ne!(
            first[0], seen[1],
            "dissociate without FIN did not remove prior association"
        );

        drop((s_auth, s_pkt, s_dis, s_pkt2));
    }

    #[tokio::test]
    async fn late_handle_uni_relay_after_close_is_rejected_without_spawning() {
        let server = Arc::new(Tuic::new(&config(), tls_setup()).unwrap());
        let (running, tracker) = start_tracked(&config());

        let (ep, port) = crate::testing::quic_server_tuned(b"h3", |s| s, |_| {});
        let accept = tokio::spawn(async move { ep.accept().await.unwrap().await.unwrap() });
        let client_conn =
            super::super::quic_testing::client_endpoint("127.0.0.1:0".parse().unwrap(), b"h3")
                .connect(([127, 0, 0, 1], port).into(), "localhost")
                .unwrap()
                .await
                .unwrap();
        let server_conn = accept.await.unwrap();

        let conn = Arc::new(Conn {
            server,
            conn: server_conn,
            peer: Peer {
                src: "127.0.0.1:40000".parse().unwrap(),
                local: "127.0.0.1:443".parse().unwrap(),
            },
            cx: running.cx.clone(),
            auth: watch::channel(Auth::Passed(Version::V5, Some(Arc::from(UUID)))).0,
            sessions: Sessions::default(),
        });

        let raw = v5_packet(77, b"late");
        let split = raw.len() - 1;
        let mut s_pkt = client_conn.open_uni().await.unwrap();
        s_pkt.write_all(&raw[..split]).await.unwrap();

        let server_recv = tokio::time::timeout(Duration::from_secs(2), conn.conn.accept_uni())
            .await
            .expect("server did not accept uni-stream")
            .unwrap();
        let baseline = tracker.len();
        let handle = tokio::spawn(conn.clone().handle_uni(server_recv));
        // Let handle_uni read the header, pass authed(), and pause inside read_packet_body.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // Connection closes its session table while handle_uni is mid-flight.
        conn.sessions.close();

        // Deliver the final byte so handle_uni finishes reading and enters relay().
        s_pkt.write_all(&raw[split..]).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("handle_uni did not complete")
            .unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(2), s_pkt.stopped())
            .await
            .expect("handle_uni did not stop uni-stream")
            .unwrap();
        assert_eq!(stopped, Some(VarInt::from_u32(0)));

        assert_eq!(
            tracker.len(),
            baseline,
            "late handle_uni after close spawned session/writer tasks"
        );
        assert!(conn.sessions.register(|_| Some(78)).is_none());
        drop((s_pkt, client_conn, running.endpoint));
    }

    fn running_with(cfg: &TuicServer) -> Running {
        Running::start(quic::endpoint(Tuic::new(cfg, tls_setup()).unwrap()))
    }

    #[tokio::test]
    async fn stalled_uni_stream_packet_times_out_at_handshake_timeout() {
        let mut cfg = config();
        cfg.max_idle_ms = 60_000;
        let (running, tracker) = start_tracked(&cfg);
        let conn = running.connect(b"h3").await;
        let baseline = tracker.len();

        let mut s_auth = conn.open_uni().await.unwrap();
        s_auth.write_all(&auth_v5(&conn, "pw")).await.unwrap();
        let auth_stopped = tokio::time::timeout(Duration::from_secs(2), s_auth.stopped())
            .await
            .expect("auth stream did not finish")
            .unwrap();
        assert_eq!(auth_stopped, Some(VarInt::from_u32(0)));
        tokio::time::timeout(Duration::from_secs(2), async {
            while tracker.len() > baseline {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("auth uni-stream task did not exit");

        let mut s_head = conn.open_uni().await.unwrap();
        s_head.write_all(&[Version::V5.byte()]).await.unwrap();
        let mut s_body = conn.open_uni().await.unwrap();
        s_body
            .write_all(&[Version::V5.byte(), CMD_PACKET, 0, 1])
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while tracker.len() < baseline + 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("server did not accept both stalled uni-streams");

        tokio::time::pause();
        tokio::time::advance(concord_common::serve::HANDSHAKE_TIMEOUT + Duration::from_millis(100))
            .await;
        tokio::time::resume();

        for (label, stream) in [("header", &mut s_head), ("packet body", &mut s_body)] {
            let stopped = tokio::time::timeout(Duration::from_secs(1), stream.stopped())
                .await
                .unwrap_or_else(|_| panic!("stalled {label} uni-stream did not time out"))
                .unwrap();
            assert_eq!(stopped, Some(VarInt::from_u32(0)));
        }
        drop((s_auth, s_head, s_body, running.endpoint));
    }

    #[tokio::test]
    async fn idle_udp_association_expires_and_frees_slot_and_writer() {
        let running = running();
        let conn = running.connect(b"h3").await;
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(5)).unwrap();
        assert!(sessions.register(|_| Some(5)).is_none());

        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };
        tokio::time::pause();
        let session = tuic_session(5, relay, &conn, &tasks, inbox);
        assert_eq!(tracker.len(), 1);
        let start = tokio::time::Instant::now();
        let mut buf = PacketBuf::take();
        let ended = tokio::time::timeout(
            UDP_IDLE + Duration::from_secs(1),
            std::future::poll_fn(|cx| session.poll_recv(cx, &mut buf)),
        )
        .await
        .expect("idle UDP association did not expire");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), UDP_IDLE);
        assert!(
            sessions
                .register(|taken| (!taken(5)).then_some(5))
                .is_some(),
            "idle TUIC association kept its session slot"
        );
        tracker.close();
        tokio::time::timeout(Duration::from_secs(5), tracker.wait())
            .await
            .expect("uni-stream writer task was not stopped");
    }

    #[tokio::test]
    async fn tuic_datagram_mode_renews_idle_only_on_successful_send() {
        let (client_conn, server_conn, _client_ep, _server_ep) =
            crate::tuic::udp::test_quic_pair(|_| {}).await;
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(9)).unwrap();
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker, CancellationToken::new());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::Datagram,
            max_packet: 1200,
        };
        tokio::time::pause();
        let session = tuic_session(9, relay, &client_conn, &tasks, inbox);

        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(std::future::poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        let poll_pending = std::future::poll_fn(|cx| match recv.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(true),
            std::task::Poll::Ready(_) => std::task::Poll::Ready(false),
        });
        assert!(poll_pending.await);

        // Advance 200 s, send a real QUIC datagram through production tuic_session: extends to t=500 s.
        tokio::time::advance(Duration::from_secs(200)).await;
        let mut pkt = PacketBuf::from_slice(b"ok");
        let dst = Address::new("1.1.1.1", 53);
        session.send(&mut pkt, &dst).await.unwrap();
        let received = server_conn.read_datagram().await.unwrap();
        assert!(!received.is_empty());

        // At t=350 s (past initial 300 s): must still be alive because Datagram send renewed it.
        tokio::time::advance(Duration::from_secs(150)).await;
        let still_alive = std::future::poll_fn(|cx| match recv.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(true),
            std::task::Poll::Ready(_) => std::task::Poll::Ready(false),
        });
        assert!(
            still_alive.await,
            "successful TUIC datagram send did not extend idle deadline"
        );
    }

    #[tokio::test]
    async fn tuic_datagram_empty_reply_too_large_does_not_renew_idle() {
        let (client_conn, _server_conn, _client_ep, _server_ep) =
            crate::tuic::udp::test_quic_pair(|t| {
                // Advertise a 10-byte max_datagram_frame_size (1-byte payload cap, smaller than a TUIC v5 header).
                t.datagram_receive_buffer_size(Some(1024));
                t.max_datagram_frame_size(VarInt::from_u32(10));
            })
            .await;
        assert!(client_conn.max_datagram_size().is_some_and(|n| n < 10));
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(12)).unwrap();
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker, CancellationToken::new());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::Datagram,
            max_packet: 1200,
        };
        tokio::time::pause();
        let session = tuic_session(12, relay, &client_conn, &tasks, inbox);

        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(std::future::poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        let is_pending = std::future::poll_fn(|cx| match recv.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(true),
            std::task::Poll::Ready(_) => std::task::Poll::Ready(false),
        });
        assert!(is_pending.await);

        // At t=200s, empty reply hits TooLarge -> 0 pieces written, writer does not renew.
        tokio::time::advance(Duration::from_secs(200)).await;
        let mut empty = PacketBuf::take();
        let dst = Address::new("1.1.1.1", 53);
        session.send(&mut empty, &dst).await.unwrap();

        // Must still expire at the original t=300s deadline.
        tokio::time::advance(UDP_IDLE - Duration::from_secs(200)).await;
        let ended = std::future::poll_fn(|cx| match recv.as_mut().poll(cx) {
            std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await
        .expect("zero-piece TooLarge TUIC reply extended idle deadline");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn tuic_uni_stream_delayed_write_renews_at_completion_and_stopped_stream_does_not_renew()
    {
        // Case 1: peer stops individual uni-streams -> write fails without renewing and writer survives.
        let (client_conn, server_conn, _client_ep, _server_ep) =
            crate::tuic::udp::test_quic_pair(|t| {
                t.max_concurrent_uni_streams(VarInt::from_u32(1));
                t.stream_receive_window(VarInt::from_u32(512));
            })
            .await;
        let sessions = Sessions::<Address>::default();
        let (_, inbox) = sessions.register(|_| Some(13)).unwrap();
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker, CancellationToken::new());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };
        tokio::time::pause();
        let session = tuic_session(13, relay, &client_conn, &tasks, inbox);
        let mut buf = PacketBuf::take();
        let mut recv = std::pin::pin!(std::future::poll_fn(|cx| session.poll_recv(cx, &mut buf)));
        let pending = std::future::poll_fn(|cx| match recv.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(true),
            std::task::Poll::Ready(_) => std::task::Poll::Ready(false),
        });
        assert!(pending.await);

        tokio::time::advance(Duration::from_secs(200)).await;
        let dst = Address::new("1.1.1.1", 53);
        let big = vec![0xabu8; 4096];
        let mut pkt1 = PacketBuf::from_slice(&big);
        session.send(&mut pkt1, &dst).await.unwrap();
        let mut pkt2 = PacketBuf::from_slice(&big);
        session.send(&mut pkt2, &dst).await.unwrap();

        // Stop stream 1; accepting stream 2 proves writer survived WriteError::Stopped without exiting.
        let mut s1 = server_conn.accept_uni().await.unwrap();
        s1.stop(VarInt::from_u32(7)).unwrap();
        let mut s2 = server_conn.accept_uni().await.unwrap();
        s2.stop(VarInt::from_u32(8)).unwrap();

        // Neither stopped stream renewed the timer -> expires at t=300s.
        tokio::time::advance(UDP_IDLE - Duration::from_secs(200)).await;
        let ended = std::future::poll_fn(|cx| match recv.as_mut().poll(cx) {
            std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await
        .expect("stopped TUIC uni-stream extended idle deadline");
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);

        // Case 2: enqueued at t=200s, flow-control unblocks write_all at t=250s -> expires at t=550s.
        let (client_conn2, server_conn2, _client_ep2, _server_ep2) =
            crate::tuic::udp::test_quic_pair(|t| {
                t.max_concurrent_uni_streams(VarInt::from_u32(1));
                t.stream_receive_window(VarInt::from_u32(512));
            })
            .await;
        let (_, inbox2) = sessions.register(|_| Some(14)).unwrap();
        let relay2 = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };
        let session2 = tuic_session(14, relay2, &client_conn2, &tasks, inbox2);
        let mut buf2 = PacketBuf::take();
        let mut recv2 =
            std::pin::pin!(std::future::poll_fn(|cx| session2.poll_recv(cx, &mut buf2)));
        let pending2 = std::future::poll_fn(|cx| match recv2.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(true),
            std::task::Poll::Ready(_) => std::task::Poll::Ready(false),
        });
        assert!(pending2.await);

        tokio::time::advance(Duration::from_secs(200)).await;
        let mut pkt3 = PacketBuf::from_slice(&big);
        session2.send(&mut pkt3, &dst).await.unwrap();
        let mut s3 = server_conn2.accept_uni().await.unwrap();

        tokio::time::advance(Duration::from_secs(50)).await;
        let data = s3.read_to_end(8192).await.unwrap();
        assert!(data.len() > 4096);

        // t=549s (250 + 299s): still alive.
        tokio::time::advance(UDP_IDLE - Duration::from_secs(1)).await;
        let still_alive2 = std::future::poll_fn(|cx| match recv2.as_mut().poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Ready(true),
            std::task::Poll::Ready(_) => std::task::Poll::Ready(false),
        });
        assert!(still_alive2.await);

        // t=550s (250 + 300s): expires.
        tokio::time::advance(Duration::from_secs(1)).await;
        let ended2 = std::future::poll_fn(|cx| match recv2.as_mut().poll(cx) {
            std::task::Poll::Ready(res) => std::task::Poll::Ready(Some(res)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await
        .expect("delayed TUIC write did not expire at completion + UDP_IDLE");
        assert_eq!(ended2.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_client_may_open_a_bounded_number_of_streams_at_once() {
        let tuic = Tuic::new(&config(), tls_setup()).unwrap();
        let transport = format!("{:?}", tuic.config.transport);
        let bound = VarInt::from_u64(SERVER_STREAMS).unwrap();
        for direction in ["bidi", "uni"] {
            let field = format!("max_concurrent_{direction}_streams: {bound:?},");
            assert!(transport.contains(&field), "{field} not in {transport}");
        }
    }

    #[test]
    fn server_keeps_a_local_send_window_cap() {
        let tuic = Tuic::new(&config(), tls_setup()).unwrap();
        let transport = format!("{:?}", tuic.config.transport);
        let expected = format!("send_window: {},", concord_quic::DEFAULT_SEND_WINDOW);
        assert!(
            transport.contains(&expected),
            "server should retain quinn's local 10 MB send_window cap ({expected}): {transport}"
        );
    }

    #[test]
    fn invalid_user_uuid_is_rejected_at_construction() {
        for bad in [
            "not-a-uuid",
            "",
            "{b831381d63244d53ad4f8cda48b30811}",
            "urn:uuid:{b831381d-6324-4d53-ad4f-8cda48b30811}",
        ] {
            let mut cfg = config();
            cfg.users.insert(bad.into(), "pw".into());
            assert!(
                matches!(Tuic::new(&cfg, tls_setup()), Err(ServerError::Invalid(_))),
                "Tuic::new accepted {bad:?}"
            );
        }

        let mut ok_cfg = config();
        for good in [
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            "B831381D63244D53AD4F8CDA48B30812",
            "urn:uuid:b831381d-6324-4d53-ad4f-8cda48b30813",
            "{b831381d-6324-4d53-ad4f-8cda48b30814}",
        ] {
            ok_cfg.users.insert(good.into(), "pw".into());
        }
        assert!(Tuic::new(&ok_cfg, tls_setup()).is_ok());
    }

    #[tokio::test]
    #[allow(
        clippy::disallowed_methods,
        reason = "unit test binds loopback UDP socket directly"
    )]
    async fn queued_incoming_uses_reloaded_tls_config_on_accept_with() {
        let mut cfg_v1 = config();
        cfg_v1.alpn = vec!["h3-v1".into()];
        let mut cfg_v2 = config();
        cfg_v2.alpn = vec!["h3-v2".into()];

        let v1 = Tuic::new(&cfg_v1, tls_setup()).unwrap();
        let v2 = Arc::new(Tuic::new(&cfg_v2, tls_setup()).unwrap());

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(v1.server_config(&())),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();

        let client = client_endpoint("127.0.0.1:0".parse().unwrap(), b"h3-v2");
        let connecting = client.connect(addr, "localhost").unwrap();

        // Incoming is queued by Quinn before reload while the endpoint still holds v1's config.
        let incoming = tokio::time::timeout(Duration::from_secs(3), endpoint.accept())
            .await
            .expect("endpoint should queue incoming")
            .expect("endpoint should stay open");
        let flows = Arc::new(Flows::default());
        let cx = inbound_cx(flows.clone());
        let peer = Peer {
            src: incoming.remote_address(),
            local: addr,
        };
        let serve = tokio::spawn(v2.connection(incoming, peer, cx, ()));

        let conn = tokio::time::timeout(Duration::from_secs(3), connecting)
            .await
            .expect("handshake should settle")
            .expect("accept_with must apply reloaded v2 TLS config to pre-reload Incoming");
        let protocol = conn
            .handshake_data()
            .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|d| d.protocol);
        assert_eq!(protocol.as_deref(), Some(b"h3-v2".as_slice()));

        send_uni(&conn, &auth_v5(&conn, "pw")).await;
        conn.send_datagram(v5_packet(1, b"ok").into()).unwrap();
        assert_eq!(flows.datagrams(1).await.len(), 1);

        conn.close(VarInt::from_u32(0), b"");
        endpoint.close(VarInt::from_u32(0), b"");
        let _ = tokio::time::timeout(Duration::from_secs(3), serve).await;
    }

    #[tokio::test]
    async fn tuic_rejects_sing_mux_and_allows_uot_over_real_endpoint() {
        let running = running();
        let conn = running.connect(b"h3").await;
        send_uni(&conn, &auth_v5(&conn, "pw")).await;

        // Reserved sing-mux:444 and v1.mux.cool are rejected with EOF (no TCP flow leaked).
        for dst in [
            Address::new(
                concord_transport::SING_MUX_HOST,
                concord_transport::SING_MUX_PORT,
            ),
            Address::new("v1.mux.cool", 0),
        ] {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&wire::connect(Version::V5, &dst).unwrap())
                .await
                .unwrap();
            send.write_all(&[0, 0]).await.unwrap();
            let mut buf = Vec::new();
            let res = tokio::time::timeout(Duration::from_secs(2), recv.read_to_end(128))
                .await
                .expect("rejected stream did not close");
            if let Ok(bytes) = res {
                buf = bytes;
            }
            assert!(buf.is_empty(), "rejected {dst} unexpectedly sent {buf:?}");
        }

        // UoT v2 and UoT legacy are allowed on TUIC and deliver datagrams to the handler.
        let udp_dst = Address::Socket("1.1.1.1:53".parse().unwrap());
        {
            let (mut send, _recv) = conn.open_bi().await.unwrap();
            let mut buf =
                wire::connect(Version::V5, &Address::new("sp.v2.udp-over-tcp.arpa", 0)).unwrap();
            buf.push(1);
            crate::addr_codec::SOCKS.write(&udp_dst, &mut buf).unwrap();
            buf.extend_from_slice(&[0, 2, b'v', b'2']);
            send.write_all(&buf).await.unwrap();
        }
        {
            let (mut send, _recv) = conn.open_bi().await.unwrap();
            let mut buf =
                wire::connect(Version::V5, &Address::new("sp.udp-over-tcp.arpa", 0)).unwrap();
            crate::addr_codec::UOT.write(&udp_dst, &mut buf).unwrap();
            buf.extend_from_slice(&[0, 2, b'v', b'1']);
            send.write_all(&buf).await.unwrap();
        }
        assert_eq!(running.flows.datagrams(2).await.len(), 2);

        // Normal TCP destination still dispatches cleanly; no reserved names leaked.
        let _normal = open_connect(&conn, Version::V5).await;
        let opened = running.flows.wait_for(1).await;
        assert_eq!(
            opened,
            [(Address::new("1.2.3.4", 80), Some(Arc::from(UUID)))]
        );
    }
}
