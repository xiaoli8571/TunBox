pub(crate) mod realm;
mod stream;
pub(crate) mod udp;
pub(crate) mod wire;

use std::io;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, Initiator, Outbound, OutboundInfo, OutboundKind,
    PacketSession, Tasks,
};
use concord_config::proxy::{Hysteria2Opts, ProxyDef};
use concord_quic::{
    BbrProfile, Brutal, Hop, MAX_IDLE, ObfsSpec, QuicStream, SharedConn, Transport, bbr_window,
    io_error, or_default,
};
use quinn::congestion::ControllerFactory;

use self::realm::Realm;
use self::stream::hy2_stream;
use self::udp::{Hub, Hy2Packets};
use crate::ctx::{BuildCtx, BuildError};
use crate::lazy::{HeadFirst, Kick};
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, node_crypto};
use crate::session_slot::{Dial, SessionSlot};
use crate::util::{parse_bps, parse_ports};

/// quic-go's MaxDatagramSize, the `max_datagram_frame_size` a Hysteria2 server sees from
/// sing-box and mihomo; quinn would advertise its receive buffer instead.
const DATAGRAM_FRAME: u64 = 16_383;
pub(crate) const DEFAULT_STREAM_WINDOW: u64 = 8 * 1024 * 1024;
pub(crate) const DEFAULT_CONN_WINDOW: u64 = DEFAULT_STREAM_WINDOW * 5 / 2;
const KEEP_ALIVE: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_UDP_MTU: usize = 1200 - 3;
const MIN_HOP: u64 = 5;
const DEFAULT_HOP: u64 = 30;
pub(crate) const AUTH_OK: u16 = 233;

struct Hy2Conn {
    shared: SharedConn<Hub>,
    udp: bool,
}

impl Hy2Conn {
    fn alive(&self) -> bool {
        self.shared.alive()
    }

    fn close(&self) {
        self.shared.close();
    }
}

struct Hysteria2 {
    me: Weak<Hysteria2>,
    info: OutboundInfo,
    link: QuicLink,
    realm: Option<Realm>,
    password: String,
    up: u64,
    down: u64,
    udp_mtu: usize,
    handshake_timeout: Option<Duration>,
    current: SessionSlot<Hy2Conn>,
}

struct AuthReply {
    udp: bool,
    rx: u64,
    rx_auto: bool,
}

async fn authenticate(
    conn: &quinn::Connection,
    password: &str,
    rx: u64,
    tasks: &Tasks,
) -> io::Result<AuthReply> {
    let (mut driver, mut requests) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(io_error)?;
    tasks.spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("Hysteria-Auth", password)
        .header("Hysteria-CC-RX", rx.to_string())
        .header("Hysteria-Padding", wire::padding(256, 2048))
        .body(())
        .map_err(io_error)?;
    let mut exchange = requests.send_request(request).await.map_err(io_error)?;
    // A server may stop reading the request once it has answered (RFC 9114 section 4.1).
    let _ = exchange.finish().await;
    let response = exchange.recv_response().await.map_err(io_error)?;
    let held = conn.clone();
    tasks.spawn(async move {
        let _requests = requests;
        held.closed().await;
    });
    let status = response.status().as_u16();
    if status != AUTH_OK {
        return Err(io::Error::other(format!(
            "authentication failed, status code: {status}"
        )));
    }
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    let (rx, rx_auto) = match header("Hysteria-CC-RX") {
        Some("auto") => (0, true),
        Some(value) => (value.parse().unwrap_or(0), false),
        None => (0, false),
    };
    Ok(AuthReply {
        udp: header("Hysteria-UDP")
            .is_some_and(|value| matches!(value, "1" | "t" | "T" | "TRUE" | "true" | "True")),
        rx,
        rx_auto,
    })
}

impl Hysteria2 {
    async fn establish(&self, cx: &DialCx<'_>) -> io::Result<Arc<Hy2Conn>> {
        let quic = match &self.realm {
            Some(realm) => {
                let (socket, peer) = realm.punch(cx, &self.link.egress).await?;
                self.link.connect_on(cx, socket.into_std()?, peer).await?
            }
            None => self.link.connect_any(cx).await?,
        };
        let reply = authenticate(&quic.conn, &self.password, self.down, &quic.tasks).await?;
        let mut rate = reply.rx;
        if rate == 0 || rate > self.up {
            rate = self.up;
        }
        if !reply.rx_auto
            && rate > 0
            && let Some(controllers) = quic.congestion()
        {
            controllers.replace_brutal(Brutal::hysteria2(rate, quic.conn.rtt(), Instant::now()));
        }
        Ok(Arc::new(Hy2Conn {
            shared: SharedConn::new(quic, Hub::default()),
            udp: reply.udp,
        }))
    }

    async fn offer(&self, cx: &DialCx<'_>) -> io::Result<Arc<Hy2Conn>> {
        if cx.barred().is_some() {
            let limit = match (self.handshake_timeout, cx.remaining()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            return match limit {
                Some(limit) => tokio::time::timeout(limit, self.establish(cx))
                    .await
                    .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut))),
                None => self.establish(cx).await,
            };
        }
        match self.handshake_timeout {
            None => {
                self.current
                    .offer(
                        cx,
                        Hy2Conn::alive,
                        async |cx| self.establish(cx).await,
                        |conn| conn.close(),
                    )
                    .await
            }
            Some(limit) => {
                self.current
                    .offer_detached(Hy2Conn::alive, cx.remaining(), |dial| {
                        self.start_dial(cx.env.clone(), limit, dial);
                    })
                    .await
            }
        }
    }

    /// sing-quic's offer with a handshake timeout: the handshake runs on its own under that
    /// limit, so a caller that gives up does not cancel a connection later dials can still use.
    fn start_dial(&self, env: DialEnv, limit: Duration, dial: Dial<Hy2Conn>) {
        let me = self.me.clone();
        self.link.tasks.spawn(async move {
            let Some(me) = me.upgrade() else {
                return;
            };
            let cx = DialCx::new(&env, Initiator::Proxy, None);
            let made = tokio::time::timeout(limit, me.establish(&cx))
                .await
                .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut)));
            me.current.settle(dial, made, |conn| conn.close());
        });
    }

    async fn open_stream(
        &self,
        cx: &DialCx<'_>,
    ) -> io::Result<(Arc<Hy2Conn>, quinn::SendStream, quinn::RecvStream)> {
        crate::quic::open_bi(
            &self.current,
            cx,
            || self.offer(cx),
            |conn| &conn.shared.quic.conn,
        )
        .await
    }
}

#[async_trait]
impl Outbound for Hysteria2 {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let (conn, send, recv) = self.open_stream(cx).await?;
        let head = wire::tcp_request(&dst.to_string());
        let stream = HeadFirst::new(QuicStream::new(send, recv, Box::new(conn)), head);
        Ok(Box::new(Kick::new(hy2_stream(stream))))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let conn = self.offer(cx).await?;
        if !conn.udp {
            return Err(io::Error::other("UDP disabled by server"));
        }
        let quic = conn.shared.quic.conn.clone();
        let hub = conn.shared.hub.clone();
        Ok(Arc::new(Hy2Packets::new(quic, &hub, self.udp_mtu, conn)?))
    }

    fn reset_sessions(&self) {
        if let Some(conn) = self.current.reset() {
            conn.close();
        }
    }
}

fn hop_interval(text: &str) -> Result<(Duration, Duration), BuildError> {
    let parse = |value: &str| {
        value
            .trim()
            .parse::<u64>()
            .map_err(|_| BuildError::invalid(format!("invalid hop-interval: {text}")))
    };
    let (mut start, mut end) = match text.trim() {
        "" => (0, 0),
        other => match other.split_once('-') {
            Some((low, high)) => (parse(low)?, parse(high)?),
            None => (parse(other)?, parse(other)?),
        },
    };
    if start > end {
        (start, end) = (end, start);
    }
    start = if start == 0 {
        DEFAULT_HOP
    } else {
        start.max(MIN_HOP)
    };
    end = end.max(start);
    Ok((Duration::from_secs(start), Duration::from_secs(end)))
}

/// quinn holds one receive window where quic-go starts at the initial one and grows it up to the
/// maximum, never below where it started: the window it ends up with is the larger of the two.
pub(crate) fn window(initial: u64, max: u64, fallback: u64) -> u64 {
    or_default(initial, fallback).max(or_default(max, fallback))
}

pub(crate) enum Side {
    Client,
    /// Sends stay within quinn's own window: bounded by the peer's credit alone, a client that
    /// advertises a large window and reads slowly would have the server buffer up to it.
    #[cfg(feature = "server")]
    Server,
}

/// sing-quic's QUIC settings, which its client and server share.
pub(crate) fn transport(
    stream_window: u64,
    conn_window: u64,
    side: Side,
    congestion: Option<Arc<dyn ControllerFactory + Send + Sync>>,
) -> Transport {
    let (peer_bounded_send, streams) = match side {
        Side::Client => (true, None),
        #[cfg(feature = "server")]
        Side::Server => (false, Some(concord_quic::SERVER_STREAMS)),
    };
    Transport {
        stream_window,
        conn_window,
        peer_bounded_send,
        idle: MAX_IDLE,
        keep_alive: Some(KEEP_ALIVE),
        datagram_frame: DATAGRAM_FRAME,
        streams,
        mtu_discovery: true,
        congestion,
        limit: None,
    }
}

fn initial_controller(opts: &Hysteria2Opts) -> Arc<dyn ControllerFactory + Send + Sync> {
    BbrProfile::parse(&opts.bbr_profile).hysteria2_factory(bbr_window(opts.cwnd))
}

fn obfs_spec(opts: &Hysteria2Opts) -> Result<ObfsSpec, BuildError> {
    if opts.obfs.is_empty() {
        return Ok(ObfsSpec::None);
    }
    if opts.obfs_password.is_empty() {
        return Err(BuildError::invalid("missing obfs password"));
    }
    let password = opts.obfs_password.as_bytes().to_vec();
    let spec = match opts.obfs.as_str() {
        "salamander" => ObfsSpec::Salamander(password),
        "gecko" => ObfsSpec::Gecko {
            password,
            min: opts.obfs_min_packet_size as usize,
            max: opts.obfs_max_packet_size as usize,
        },
        other => return Err(BuildError::invalid(format!("unknown obfs type: {other}"))),
    };
    spec.check()
        .map_err(|err| BuildError::invalid(err.to_string()))?;
    Ok(spec)
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &Hysteria2Opts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    Ok(build_hy2(def, opts, ctx)?)
}

fn build_hy2(
    def: &ProxyDef,
    opts: &Hysteria2Opts,
    ctx: &BuildCtx,
) -> Result<Arc<Hysteria2>, BuildError> {
    let ports = parse_ports(&opts.ports)?;
    if opts.port == 0 && ports.is_empty() {
        return Err(BuildError::invalid("invalid port"));
    }
    let realm = match opts.realm.as_ref().filter(|realm| realm.enable) {
        None => None,
        Some(_) if !ports.is_empty() => {
            return Err(BuildError::invalid(
                "realm and port hopping are mutually exclusive",
            ));
        }
        Some(_) if !def.common.dialer_proxy.is_empty() => {
            return Err(BuildError::unsupported(
                "hysteria2 realm-opts cannot be combined with dialer-proxy",
            ));
        }
        Some(realm) => Some(Realm::new(realm, ctx)?),
    };
    let hop = if ports.is_empty() {
        None
    } else {
        let (min, max) = hop_interval(&opts.hop_interval)?;
        Some(Hop { ports, min, max })
    };
    let (server_name, tls) = node_crypto(&opts.tls, &opts.server, "h3", ctx)?;
    let port = if opts.port == 0 {
        hop.as_ref()
            .and_then(|hop| hop.ports.first().copied())
            .unwrap_or(0)
    } else {
        opts.port
    };
    let link = QuicLink {
        egress: Egress::new(&def.name, &def.common),
        server: Address::new(&opts.server, port),
        server_name: Some(server_name),
        crypto: tls,
        transport: LinkTransport::Switchable {
            transport: Transport {
                limit: ctx.quic_windows,
                ..transport(
                    window(
                        opts.initial_stream_receive_window,
                        opts.max_stream_receive_window,
                        DEFAULT_STREAM_WINDOW,
                    ),
                    window(
                        opts.initial_connection_receive_window,
                        opts.max_connection_receive_window,
                        DEFAULT_CONN_WINDOW,
                    ),
                    Side::Client,
                    None,
                )
            },
            initial: initial_controller(opts),
        },
        obfs: obfs_spec(opts)?,
        hop,
        tasks: ctx.tasks.clone(),
    };
    Ok(Arc::new_cyclic(|me| Hysteria2 {
        me: me.clone(),
        info: link
            .egress
            .info(OutboundKind::Hysteria2, &opts.server, opts.port, true),
        link,
        realm,
        password: opts.password.clone(),
        up: parse_bps(&opts.up),
        down: parse_bps(&opts.down),
        udp_mtu: if opts.udp_mtu == 0 {
            DEFAULT_UDP_MTU
        } else {
            opts.udp_mtu as usize
        },
        handshake_timeout: (opts.handshake_timeout > 0)
            .then(|| Duration::from_secs(u64::from(opts.handshake_timeout))),
        current: SessionSlot::default(),
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;

    #[test]
    fn the_hop_interval_is_clamped_like_mihomo() {
        let secs = |a: u64, b: u64| (Duration::from_secs(a), Duration::from_secs(b));
        assert_eq!(hop_interval("").unwrap(), secs(30, 30));
        assert_eq!(hop_interval("2").unwrap(), secs(5, 5));
        assert_eq!(hop_interval("10-20").unwrap(), secs(10, 20));
        assert_eq!(hop_interval("20-10").unwrap(), secs(10, 20));
        assert!(hop_interval("x").is_err());
    }

    fn build_node(extra: serde_json::Value) -> Result<Arc<dyn Outbound>, BuildError> {
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        let mut node = serde_json::json!({
            "name": "n", "type": "hysteria2", "server": "203.0.113.1", "port": 443, "password": "pw",
            "realm-opts": {
                "enable": true, "server-url": "https://realm.test", "realm-id": "r",
                "stun-servers": ["stun.test:3478"],
            },
        });
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("the node should parse");
        };
        crate::build_outbound(
            &def,
            &BuildCtx::new(
                concord_tls::TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            ),
        )
    }

    #[test]
    fn a_realm_node_builds_and_rejects_what_cannot_go_with_it() {
        assert!(build_node(serde_json::json!({})).is_ok());
        let hopping = build_node(serde_json::json!({"ports": "1000-2000"}))
            .err()
            .unwrap();
        assert_eq!(
            hopping.to_string(),
            "realm and port hopping are mutually exclusive"
        );
        let chained = build_node(serde_json::json!({"dialer-proxy": "other"}))
            .err()
            .unwrap();
        assert!(chained.is_unsupported());
        let off = build_node(serde_json::json!({
            "ports": "1000-2000",
            "realm-opts": {"enable": false, "server-url": "https://realm.test"},
        }));
        assert!(off.is_ok());
    }

    #[allow(
        clippy::disallowed_methods,
        reason = "a loopback socket that never answers"
    )]
    #[tokio::test]
    async fn a_caller_that_gives_up_leaves_the_handshake_running() {
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let node = serde_json::json!({
            "name": "n", "type": "hysteria2", "server": "127.0.0.1",
            "port": silent.local_addr().unwrap().port(), "password": "pw",
            "handshake-timeout": 1,
        });
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("does not parse");
        };
        let concord_config::proxy::ProxyKind::Hysteria2(opts) = &def.kind else {
            panic!("not hysteria2");
        };
        let ctx = BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let built = build_hy2(&def, opts, &ctx).unwrap();
        let env = crate::testing::test_env();
        let soon = tokio::time::Instant::now() + Duration::from_millis(100);
        let cx = DialCx::new(&env, Initiator::Other, Some(soon));
        let err = built.offer(&cx).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(built.current.dialing_detached());

        let cx = DialCx::new(&env, Initiator::Other, None);
        let err = built.offer(&cx).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(!built.current.dialing_detached());
    }

    /// A server that lets every client in and counts the connections it accepts.
    fn accepting_server(
        on_auth: impl Fn(quinn::Connection) + Clone + Send + 'static,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>, quinn::Endpoint) {
        accepting_server_tuned(|_| {}, on_auth)
    }

    fn accepting_server_tuned(
        tune: impl FnOnce(&mut quinn::TransportConfig),
        on_auth: impl Fn(quinn::Connection) + Clone + Send + 'static,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>, quinn::Endpoint) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (endpoint, port) = crate::testing::quic_server_tuned(b"h3", |socket| socket, tune);
        let accepted = Arc::new(AtomicUsize::new(0));
        let (listening, counted) = (endpoint.clone(), accepted.clone());
        tokio::spawn(async move {
            while let Some(incoming) = listening.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let on_auth = on_auth.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let Ok(mut server) = h3::server::Connection::<_, bytes::Bytes>::new(
                        h3_quinn::Connection::new(conn.clone()),
                    )
                    .await
                    else {
                        return;
                    };
                    if let Ok(Some(request)) = server.accept().await
                        && let Ok((_, mut stream)) = request.resolve_request().await
                    {
                        let reply = http::Response::builder()
                            .status(AUTH_OK)
                            .header("Hysteria-UDP", "false")
                            .body(())
                            .unwrap();
                        let _ = stream.send_response(reply).await;
                        let _ = stream.finish().await;
                        on_auth(conn.clone());
                    }
                    while let Ok((mut send, _recv)) = conn.accept_bi().await {
                        tokio::spawn(async move {
                            let _ = send.write_all(&[0, 0, 0]).await;
                            let _ = send.write_all(b"pong").await;
                            let _ = send.finish();
                        });
                    }
                    drop(server);
                });
            }
        });
        (port, accepted, endpoint)
    }

    #[tokio::test]
    async fn a_server_that_stops_reading_the_auth_request_once_it_answers_still_admits() {
        let (port, _, _server) = accepting_server_tuned(
            |transport| {
                // One byte of credit past what the server reads holds the GREASE frame
                // `finish` writes until the answered request stream has been stopped.
                transport.stream_receive_window(1u32.into());
            },
            |_| {},
        );
        let built = loopback_hy2(port, serde_json::json!({}));
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        tokio::time::timeout(Duration::from_secs(10), built.offer(&cx))
            .await
            .expect("the authentication stalled")
            .unwrap();
    }

    #[tokio::test]
    async fn server_udp_refusal_keeps_the_datagram_reader_running() {
        let (authenticated, mut peers) = tokio::sync::mpsc::unbounded_channel();
        let (port, _, _server) = accepting_server(move |peer| {
            let _ = authenticated.send(peer);
        });
        let built = loopback_hy2(port, serde_json::json!({}));
        assert!(built.info().udp);
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let from = "127.0.0.1:53";
        let target = Address::parse(from).unwrap();
        let err = built.associate(&cx, &target).await.err().unwrap();
        assert_eq!(err.to_string(), "UDP disabled by server");

        let conn = built.offer(&cx).await.unwrap();
        let (session, mut packets) = conn.shared.hub.register().unwrap();
        let limit = Duration::from_secs(2);
        let peer = tokio::time::timeout(limit, peers.recv())
            .await
            .unwrap()
            .unwrap();
        let mut data = Vec::new();
        wire::put_udp_header(
            &mut data,
            &wire::UdpHeader {
                session,
                packet: 0,
                fragment: 0,
                fragments: 1,
                addr: from,
            },
        );
        data.extend_from_slice(b"reader");
        peer.send_datagram(bytes::Bytes::from(data)).unwrap();

        let (addr, payload) =
            tokio::time::timeout(limit, std::future::poll_fn(|cx| packets.poll_recv(cx)))
                .await
                .expect("the datagram reader did not dispatch")
                .unwrap();
        assert_eq!(addr, target);
        assert_eq!(payload.as_ref(), b"reader");
    }

    #[tokio::test]
    async fn a_connection_made_across_a_reset_is_not_kept() {
        use std::sync::atomic::Ordering;

        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        for extra in [
            serde_json::json!({}),
            serde_json::json!({"handshake-timeout": 5}),
        ] {
            let (port, accepted, _server) = accepting_server(|_| {});
            let mut node = serde_json::json!({
                "name": "n", "type": "hysteria2", "server": "localhost", "port": port,
                "password": "pw", "sni": "localhost", "skip-cert-verify": true,
            });
            node.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let Ok(ProxyParse::Ok(def)) =
                parse_proxy(node.as_object().unwrap(), &Capabilities::full())
            else {
                panic!("does not parse");
            };
            let concord_config::proxy::ProxyKind::Hysteria2(opts) = &def.kind else {
                panic!("not hysteria2");
            };
            let ctx = BuildCtx::new(
                concord_tls::TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            );
            let built = build_hy2(&def, opts, &ctx).unwrap();
            let held = crate::testing::HeldLookup::new();
            let straddling = {
                let (built, env) = (built.clone(), held.env());
                tokio::spawn(async move {
                    let cx = DialCx::new(&env, Initiator::Other, None);
                    built.offer(&cx).await.map(drop)
                })
            };
            held.entered().await;
            built.reset_sessions();
            held.release();
            let outcome = crate::testing::settled(straddling).await;
            let env = crate::testing::test_env();
            built
                .offer(&DialCx::new(&env, Initiator::Other, None))
                .await
                .unwrap();
            assert_eq!(
                accepted.load(Ordering::SeqCst),
                2,
                "{extra}: the next dial took the connection made before the reset"
            );
            assert!(outcome.is_err(), "{extra}");
        }
    }

    fn tracked_hy2(port: u16, tracked: &crate::testing::Tracked) -> Arc<Hysteria2> {
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        let node = serde_json::json!({
            "name": "n", "type": "hysteria2", "server": "localhost", "port": port,
            "password": "pw", "sni": "localhost", "skip-cert-verify": true,
        });
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("does not parse");
        };
        let concord_config::proxy::ProxyKind::Hysteria2(opts) = &def.kind else {
            panic!("not hysteria2");
        };
        build_hy2(&def, opts, &tracked.ctx()).unwrap()
    }

    #[tokio::test]
    async fn a_stop_ends_a_connection_s_tasks_once_the_outbound_is_gone() {
        let (authenticated, mut peers) = tokio::sync::mpsc::unbounded_channel();
        let (port, _, _server) = accepting_server(move |peer| {
            let _ = authenticated.send(peer);
        });
        let tracked = crate::testing::Tracked::new();
        let built = tracked_hy2(port, &tracked);
        let env = crate::testing::test_env();
        built
            .offer(&DialCx::new(&env, Initiator::Other, None))
            .await
            .unwrap();
        let peer = peers.recv().await.unwrap();
        assert!(tracked.running() > 0, "the connection is not tracked");
        tracked.stop();
        tokio::time::timeout(Duration::from_secs(5), peer.closed())
            .await
            .expect("the server never learned the connection closed");
        drop(built);
        assert!(tracked.ended_within(Duration::from_secs(5)).await);
    }

    #[tokio::test]
    async fn a_connection_s_tasks_end_when_its_outbound_is_dropped() {
        let (port, _, _server) = accepting_server(|_| {});
        let tracked = crate::testing::Tracked::new();
        let built = tracked_hy2(port, &tracked);
        let env = crate::testing::test_env();
        built
            .offer(&DialCx::new(&env, Initiator::Other, None))
            .await
            .unwrap();
        assert!(tracked.running() > 0, "the connection is not tracked");
        drop(built);
        assert!(tracked.ended_within(Duration::from_secs(5)).await);
    }

    #[tokio::test]
    async fn running_out_of_descriptors_reaches_the_callers_of_a_shared_handshake() {
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        let node = serde_json::json!({
            "name": "n", "type": "hysteria2", "server": "127.0.0.1", "port": 9,
            "password": "pw", "handshake-timeout": 5,
        });
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("does not parse");
        };
        let concord_config::proxy::ProxyKind::Hysteria2(opts) = &def.kind else {
            panic!("not hysteria2");
        };
        let ctx = BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let built = build_hy2(&def, opts, &ctx).unwrap();
        let env = DialEnv {
            sockets: Arc::new(concord_net::Sockets::new(Arc::new(
                crate::testing::Pressured,
            ))),
            ..crate::testing::test_env()
        };
        let cx = DialCx::new(&env, Initiator::Other, None);
        let err = built.offer(&cx).await.err().unwrap();
        assert!(concord_platform::is_local_exhaustion(&err), "{err}");
    }

    fn loopback_hy2(port: u16, extra: serde_json::Value) -> Arc<Hysteria2> {
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        let mut node = serde_json::json!({
            "name": "n", "type": "hysteria2", "server": "127.0.0.1", "port": port,
            "password": "pw", "sni": "localhost", "skip-cert-verify": true,
        });
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("does not parse");
        };
        let concord_config::proxy::ProxyKind::Hysteria2(opts) = &def.kind else {
            panic!("not hysteria2");
        };
        let ctx = BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        build_hy2(&def, opts, &ctx).unwrap()
    }

    type Opened = (Arc<Hy2Conn>, quinn::SendStream, quinn::RecvStream);

    /// What `open_stream` does, with each of the first `pauses` offered connections held until
    /// the test releases it.
    fn open_pausing(
        built: &Arc<Hysteria2>,
        env: DialEnv,
        deadline: Option<tokio::time::Instant>,
        pauses: usize,
    ) -> (
        tokio::task::JoinHandle<io::Result<Opened>>,
        tokio::sync::mpsc::UnboundedReceiver<Arc<Hy2Conn>>,
        Arc<tokio::sync::Notify>,
    ) {
        let (entered, entered_rx) = tokio::sync::mpsc::unbounded_channel();
        let release = Arc::new(tokio::sync::Notify::new());
        let (built, released) = (built.clone(), release.clone());
        let opening = tokio::spawn(async move {
            let cx = DialCx::new(&env, Initiator::Other, deadline);
            let mut offers = 0;
            crate::quic::open_bi(
                &built.current,
                &cx,
                || {
                    offers += 1;
                    let pause = offers <= pauses;
                    let (built, cx, entered, released) = (&built, &cx, &entered, &released);
                    async move {
                        let conn = built.offer(cx).await?;
                        if pause {
                            let _ = entered.send(conn.clone());
                            released.notified().await;
                        }
                        Ok(conn)
                    }
                },
                |conn| &conn.shared.quic.conn,
            )
            .await
        });
        (opening, entered_rx, release)
    }

    async fn recv_bounded<T>(rx: &mut tokio::sync::mpsc::UnboundedReceiver<T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting on test barrier")
            .expect("test channel closed")
    }

    #[tokio::test]
    async fn connect_retries_once_when_cached_session_closes_before_open_bi() {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for extra in [
            serde_json::json!({}),
            serde_json::json!({"handshake-timeout": 5}),
        ] {
            let (authenticated, mut peers) = tokio::sync::mpsc::unbounded_channel();
            let (port, accepted, _server) = accepting_server_tuned(
                |transport| {
                    transport.max_concurrent_bidi_streams(1u32.into());
                },
                move |peer| {
                    let _ = authenticated.send(peer);
                },
            );
            let built = loopback_hy2(port, extra.clone());
            let env = crate::testing::test_env();
            let cx = DialCx::new(&env, Initiator::Other, None);
            let dst = Address::new("example.com", 443);

            let live = built.offer(&cx).await.unwrap();
            let peer1 = recv_bounded(&mut peers).await;
            // Never written, so the server cannot see it and return the only stream credit.
            let _held = live.shared.quic.conn.open_bi().await.unwrap();

            let mut connecting = built.connect(&cx, &dst);
            assert!(futures_util::poll!(&mut connecting).is_pending());
            peer1.close(quinn::VarInt::from_u32(7), b"stale peer");

            let mut stream = tokio::time::timeout(Duration::from_secs(5), connecting)
                .await
                .expect("the retry never finished")
                .unwrap_or_else(|err| panic!("{extra}: expected retry to succeed: {err}"));
            assert_eq!(accepted.load(Ordering::SeqCst), 2, "{extra}");
            stream.write_all(b"ping").await.unwrap();
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong", "{extra}");
        }
    }

    #[tokio::test]
    async fn connect_retry_does_not_evict_concurrently_replaced_session() {
        use std::sync::atomic::Ordering;

        let (authenticated, mut peers) = tokio::sync::mpsc::unbounded_channel();
        let (port, accepted, _server) = accepting_server(move |peer| {
            let _ = authenticated.send(peer);
        });
        let built = loopback_hy2(port, serde_json::json!({}));
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let dst = Address::new("example.com", 443);

        let _warm = built.connect(&cx, &dst).await.unwrap();
        let peer1 = recv_bounded(&mut peers).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        let (caller_a, mut entered_rx, release) = open_pausing(&built, env.clone(), None, 1);

        let stale = recv_bounded(&mut entered_rx).await;
        peer1.close(quinn::VarInt::from_u32(7), b"stale peer");
        stale.shared.quic.conn.closed().await;

        let fresh = built.offer(&cx).await.unwrap();
        assert!(!Arc::ptr_eq(&stale, &fresh));
        assert_eq!(accepted.load(Ordering::SeqCst), 2);

        release.notify_one();

        let _stream = crate::testing::settled(caller_a).await.unwrap();
        let cached = built.offer(&cx).await.unwrap();
        assert!(
            Arc::ptr_eq(&fresh, &cached),
            "forgetting the stale session must not evict the concurrent replacement"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn connect_preserves_error_when_retry_open_bi_also_fails() {
        use std::sync::atomic::Ordering;

        let (authenticated, mut peers) = tokio::sync::mpsc::unbounded_channel();
        let (port, accepted, _server) = accepting_server(move |peer| {
            let _ = authenticated.send(peer);
        });
        let built = loopback_hy2(port, serde_json::json!({}));
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let dst = Address::new("example.com", 443);

        let _warm = built.connect(&cx, &dst).await.unwrap();
        let peer1 = recv_bounded(&mut peers).await;

        let (failing, mut entered_rx, release) = open_pausing(&built, env.clone(), None, 2);

        let first = recv_bounded(&mut entered_rx).await;
        peer1.close(quinn::VarInt::from_u32(11), b"first gone");
        first.shared.quic.conn.closed().await;
        release.notify_one();

        let second = recv_bounded(&mut entered_rx).await;
        let peer2 = recv_bounded(&mut peers).await;
        peer2.close(quinn::VarInt::from_u32(22), b"second gone");
        second.shared.quic.conn.closed().await;
        release.notify_one();

        let err = crate::testing::settled(failing)
            .await
            .map(drop)
            .unwrap_err();
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        assert!(
            err.to_string().contains("second gone"),
            "expected retry open_bi error to be preserved, got: {err}"
        );
    }

    #[tokio::test]
    async fn connect_respects_dial_deadline_on_open_bi_retry_and_wait() {
        use std::sync::atomic::Ordering;
        use tokio::io::AsyncWriteExt;

        for extra in [
            serde_json::json!({}),
            serde_json::json!({"handshake-timeout": 5}),
        ] {
            let (authenticated, mut peers) = tokio::sync::mpsc::unbounded_channel();
            let (port, accepted, _server) = accepting_server(move |peer| {
                let _ = authenticated.send(peer);
            });
            let built = loopback_hy2(port, extra.clone());
            let env = crate::testing::test_env();
            let cx = DialCx::new(&env, Initiator::Other, None);
            let dst = Address::new("example.com", 443);

            let _warm = built.connect(&cx, &dst).await.unwrap();
            let peer1 = recv_bounded(&mut peers).await;

            let expired = tokio::time::Instant::now();
            let (timed_out, mut entered_rx, release) =
                open_pausing(&built, env.clone(), Some(expired), 1);

            let stale = recv_bounded(&mut entered_rx).await;
            peer1.close(quinn::VarInt::from_u32(7), b"stale peer");
            stale.shared.quic.conn.closed().await;
            release.notify_one();

            let err = crate::testing::settled(timed_out)
                .await
                .map(drop)
                .unwrap_err();
            assert!(
                err.to_string().contains("stale peer"),
                "{extra}: expected first open_bi error to be preserved, got: {err}"
            );
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "{extra}");
            assert!(!built.current.dialing_detached(), "{extra}");
            assert!(built.current.get(|_| true).0.is_none(), "{extra}");
        }

        let (port, accepted, _server) = accepting_server_tuned(
            |transport| {
                transport.max_concurrent_bidi_streams(1u32.into());
            },
            |_| {},
        );
        let built = loopback_hy2(port, serde_json::json!({}));
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let dst = Address::new("example.com", 443);

        let mut held_stream = built.connect(&cx, &dst).await.unwrap();
        held_stream.write_all(b"hold").await.unwrap();
        let live = built.offer(&cx).await.unwrap();

        let expired_cx = DialCx::new(&env, Initiator::Other, Some(tokio::time::Instant::now()));
        let err = built
            .connect(&expired_cx, &dst)
            .await
            .map(drop)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        let still_cached = built.offer(&cx).await.unwrap();
        assert!(
            Arc::ptr_eq(&live, &still_cached),
            "a caller timeout waiting for stream credit must not forget a live session"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn dual_stack_happy_eyeballs_applies_brutal_to_winning_connection() {
        use std::net::{Ipv4Addr, SocketAddr};

        let (v4_ep, v6_ep, port, env) = crate::testing::dual_stack_quic_servers(b"h3");
        let v6_started = Arc::new(tokio::sync::Notify::new());

        let v4_task = {
            let ep = v4_ep.clone();
            let v6_started = v6_started.clone();
            tokio::spawn(async move {
                let incoming = ep.accept().await.unwrap();
                v6_started.notified().await;
                let conn = incoming.await.unwrap();
                let mut server = h3::server::Connection::<_, bytes::Bytes>::new(
                    h3_quinn::Connection::new(conn.clone()),
                )
                .await
                .unwrap();
                let request = server.accept().await.unwrap().unwrap();
                let (_, mut stream) = request.resolve_request().await.unwrap();
                let reply = http::Response::builder()
                    .status(AUTH_OK)
                    .header("Hysteria-UDP", "false")
                    .header("Hysteria-CC-RX", "10000")
                    .body(())
                    .unwrap();
                stream.send_response(reply).await.unwrap();
                stream.finish().await.unwrap();
                conn.closed().await;
                drop(server);
            })
        };

        let v6_task = {
            let ep = v6_ep.clone();
            let v6_started = v6_started.clone();
            tokio::spawn(async move {
                let _held_incoming = ep.accept().await.unwrap();
                v6_started.notify_one();
                std::future::pending::<()>().await;
            })
        };

        let built = loopback_hy2(
            port,
            serde_json::json!({"server": "hy2.test", "up": "10 Mbps", "down": "10 Mbps"}),
        );
        let cx = DialCx::new(&env, Initiator::Other, None);
        let conn = tokio::time::timeout(Duration::from_secs(5), built.offer(&cx))
            .await
            .expect("dual-stack offer timed out")
            .unwrap();
        assert_eq!(
            conn.shared.quic.conn.remote_address(),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
            "IPv4 attempt must win the Happy Eyeballs race"
        );
        let cwnd = conn.shared.quic.conn.stats().path.cwnd;
        assert!(
            cwnd < 20_000,
            "winning IPv4 connection kept initial BBR cwnd ({cwnd}) instead of negotiated Brutal"
        );
        let metrics = conn.shared.quic.conn.congestion_state().metrics(None);
        assert_eq!(metrics.pacing_rate, Some(10_000 * 8));
        assert!(metrics.send_quantum.is_some());

        drop(conn);
        v4_ep.close(0u32.into(), b"");
        v6_ep.close(0u32.into(), b"");
        v4_task.abort();
        v6_task.abort();
    }

    #[test]
    fn hysteria2_client_and_server_send_windows_are_positively_bounded() {
        let client = transport(
            DEFAULT_STREAM_WINDOW,
            DEFAULT_CONN_WINDOW,
            Side::Client,
            None,
        )
        .build();
        let client_debug = format!("{client:?}");
        let expected_client = format!("send_window: {},", 2 * DEFAULT_STREAM_WINDOW);
        assert!(
            client_debug.contains(&expected_client),
            "{expected_client} not in {client_debug}"
        );

        #[cfg(feature = "server")]
        {
            let server = transport(
                DEFAULT_STREAM_WINDOW,
                DEFAULT_CONN_WINDOW,
                Side::Server,
                None,
            )
            .build();
            let server_debug = format!("{server:?}");
            let expected_server = format!("send_window: {},", concord_quic::DEFAULT_SEND_WINDOW);
            assert!(
                server_debug.contains(&expected_server),
                "{expected_server} not in {server_debug}"
            );
        }
    }

    #[tokio::test]
    async fn a_warmed_hysteria2_session_on_tailscale_refuses_barred_flows() {
        use concord_common::CoreError;
        use concord_common::mesh::TAILSCALE;

        use crate::testing::TailscaleHop;

        let dst = Address::new("example.com", 443);
        for extra in [
            serde_json::json!({"dialer-proxy": TAILSCALE}),
            serde_json::json!({"dialer-proxy": TAILSCALE, "handshake-timeout": 5}),
        ] {
            let (port, accepted, _server) = accepting_server(|_| {});
            let built = loopback_hy2(port, extra.clone());
            let hop = Arc::new(TailscaleHop::default());
            let env = crate::testing::test_env_with(hop.clone());
            let open = DialCx::new(&env, Initiator::Other, None);

            let _warm = built.connect(&open, &dst).await.unwrap();
            assert_eq!(hop.dials.load(Ordering::SeqCst), 1, "{extra}");
            assert_eq!(accepted.load(Ordering::SeqCst), 1, "{extra}");

            tokio::time::sleep(Duration::from_millis(50)).await;
            let dials_before = hop.dials.load(Ordering::SeqCst);
            let packets_before = hop.datagrams.load(Ordering::SeqCst);
            let accepted_before = accepted.load(Ordering::SeqCst);

            let barred = DialCx::new(&env, Initiator::Proxy, None).barring(TAILSCALE);
            let tcp_err = built.connect(&barred, &dst).await.err().unwrap();
            assert!(
                matches!(CoreError::of(&tcp_err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
                "{extra}: {tcp_err}"
            );
            let udp_err = built.associate(&barred, &dst).await.err().unwrap();
            assert!(
                matches!(CoreError::of(&udp_err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
                "{extra}: {udp_err}"
            );
            assert_eq!(hop.dials.load(Ordering::SeqCst), dials_before, "{extra}");
            assert_eq!(
                hop.datagrams.load(Ordering::SeqCst),
                packets_before,
                "{extra}"
            );
            assert_eq!(accepted.load(Ordering::SeqCst), accepted_before, "{extra}");
        }

        let (port, accepted, _server) = accepting_server(|_| {});
        let cold = loopback_hy2(
            port,
            serde_json::json!({"dialer-proxy": TAILSCALE, "handshake-timeout": 5}),
        );
        let hop = Arc::new(TailscaleHop::default());
        let env = crate::testing::test_env_with(hop.clone());
        let barred = DialCx::new(&env, Initiator::Proxy, None).barring(TAILSCALE);
        let err = cold.connect(&barred, &dst).await.err().unwrap();
        assert!(
            matches!(CoreError::of(&err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
            "detached cold start must preserve BarredNode: {err}"
        );
        assert_eq!(hop.dials.load(Ordering::SeqCst), 0);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        let (port, _accepted, _server) = accepting_server(|_| {});
        let plain = loopback_hy2(port, serde_json::json!({"handshake-timeout": 5}));
        let plain_env = crate::testing::test_env();
        let open = DialCx::new(&plain_env, Initiator::Other, None);
        let _warm = plain.connect(&open, &dst).await.unwrap();
        let barred = DialCx::new(&plain_env, Initiator::Proxy, None).barring(TAILSCALE);
        assert!(plain.connect(&barred, &dst).await.is_ok());
    }
}
