use std::sync::Arc;
use std::time::Duration;

use concord_common::QuicWindowLimit;
use quinn::congestion::ControllerFactory;
use quinn::{IdleTimeout, TransportConfig, VarInt};

use crate::{INITIAL_PACKET_SIZE, configure_datagrams, transport_config};

pub const MAX_IDLE: Duration = Duration::from_secs(30);
pub const STREAM_WINDOW: u64 = 15_728_640;
pub const CONN_WINDOW: u64 = 67_108_864;
pub const DEFAULT_SEND_WINDOW: u64 = 10_000_000;
const QUINN_STREAM_WINDOW: u64 = 1_250_000;
pub const DEFAULT_CWND: u64 = 32;
/// The streams of each direction a client may hold open on a server at once. quinn
/// preallocates an entry for every one it allows, so the unbounded count Go servers give
/// quic-go is not available here.
pub const SERVER_STREAMS: u64 = 1024;

/// Applies `limit` to a config that otherwise keeps quinn's own windows.
pub fn limit_windows(config: &mut TransportConfig, limit: Option<QuicWindowLimit>) {
    let Some(limit) = limit else { return };
    let varint = |value: u64| VarInt::from_u64(value).unwrap_or(VarInt::MAX);
    let connection = u64::from(limit.connection.get());
    config
        .stream_receive_window(varint(QUINN_STREAM_WINDOW.min(limit.stream.get().into())))
        .receive_window(varint(connection))
        .send_window(DEFAULT_SEND_WINDOW.min(connection));
}

pub fn or_default(value: impl Into<u64>, fallback: u64) -> u64 {
    match value.into() {
        0 => fallback,
        value => value,
    }
}

/// The BBR initial window in bytes for a node's `cwnd` in packets.
pub fn bbr_window(cwnd: u32) -> u64 {
    or_default(cwnd, DEFAULT_CWND) * INITIAL_PACKET_SIZE
}

#[derive(Clone)]
pub struct Transport {
    pub stream_window: u64,
    pub conn_window: u64,
    /// Raises quinn's local `send_window` from its 10 MB default to a bounded per-connection
    /// backpressure cap derived from `stream_window` and `conn_window`.
    pub peer_bounded_send: bool,
    pub idle: Duration,
    pub keep_alive: Option<Duration>,
    /// The `max_datagram_frame_size` the connection advertises and enforces, and which sizes its
    /// receive buffer.
    pub datagram_frame: u64,
    /// The concurrent bidirectional and unidirectional streams the peer may open.
    pub streams: Option<u64>,
    pub mtu_discovery: bool,
    pub congestion: Option<Arc<dyn ControllerFactory + Send + Sync>>,
    /// Bounds both receive windows and the send window.
    pub limit: Option<QuicWindowLimit>,
}

impl Transport {
    fn peer_bounded_send_window(&self) -> u64 {
        // Coupled to BBR ProbeBw cwnd_gain (2.0) and Brutal's 2x BDP window (BRUTAL_WINDOW_FACTOR).
        self.stream_window
            .saturating_mul(2)
            .min(self.conn_window)
            .clamp(DEFAULT_SEND_WINDOW, CONN_WINDOW)
    }

    pub fn build(mut self) -> Arc<TransportConfig> {
        let varint = |value: u64| VarInt::from_u64(value).unwrap_or(VarInt::MAX);
        let mut send_window = self
            .peer_bounded_send
            .then(|| self.peer_bounded_send_window());
        if let Some(limit) = self.limit {
            let connection = u64::from(limit.connection.get());
            self.stream_window = self.stream_window.min(limit.stream.get().into());
            self.conn_window = self.conn_window.min(connection);
            send_window = Some(send_window.unwrap_or(DEFAULT_SEND_WINDOW).min(connection));
        }
        let conn_window = varint(self.conn_window);
        let mut config = transport_config();
        config
            .max_idle_timeout(IdleTimeout::try_from(self.idle).ok())
            .keep_alive_interval(self.keep_alive)
            .stream_receive_window(varint(self.stream_window))
            .receive_window(conn_window);
        configure_datagrams(&mut config, self.datagram_frame);
        if let Some(send_window) = send_window {
            config.send_window(send_window);
        }
        if let Some(streams) = self.streams {
            config
                .max_concurrent_bidi_streams(varint(streams))
                .max_concurrent_uni_streams(varint(streams));
        }
        if !self.mtu_discovery {
            config.mtu_discovery_config(None);
        }
        if let Some(factory) = self.congestion {
            config.congestion_controller_factory(factory);
        }
        Arc::new(config)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test harness"
)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::time::Instant;

    use bytes::{Bytes, BytesMut};
    use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use quinn_proto::{
        ClientConfig, Connection, DatagramEvent, Dir, Endpoint, ServerConfig, WriteError,
    };

    use super::*;

    fn sample_transport(
        stream_window: u64,
        conn_window: u64,
        peer_bounded_send: bool,
    ) -> Transport {
        Transport {
            stream_window,
            conn_window,
            peer_bounded_send,
            idle: MAX_IDLE,
            keep_alive: None,
            datagram_frame: 1400,
            streams: None,
            mtu_discovery: false,
            congestion: None,
            limit: None,
        }
    }

    fn assert_windows(config: &TransportConfig, stream: u64, connection: u64, send: u64) {
        let debug = format!("{config:?}");
        for expected in [
            format!("stream_receive_window: {stream},"),
            format!(" receive_window: {connection},"),
            format!("send_window: {send},"),
        ] {
            assert!(debug.contains(&expected), "{expected} not in {debug}");
        }
    }

    fn quic_limit(stream: u32, connection: u32) -> Option<QuicWindowLimit> {
        Some(QuicWindowLimit {
            stream: std::num::NonZeroU32::new(stream)?,
            connection: std::num::NonZeroU32::new(connection)?,
        })
    }

    #[test]
    fn a_limit_bounds_the_receive_and_send_windows() {
        let limit = quic_limit(1 << 20, 4 << 20);
        for peer_bounded in [false, true] {
            let config = Transport {
                limit,
                ..sample_transport(STREAM_WINDOW, CONN_WINDOW, peer_bounded)
            }
            .build();
            assert_windows(&config, 1 << 20, 4 << 20, 4 << 20);
        }
        let below = Transport {
            limit,
            ..sample_transport(512 << 10, 2 << 20, false)
        }
        .build();
        assert_windows(&below, 512 << 10, 2 << 20, 4 << 20);
    }

    #[test]
    fn a_limit_on_quinns_own_windows_only_lowers_them() {
        let mut config = TransportConfig::default();
        let untouched = format!("{config:?}");
        limit_windows(&mut config, None);
        assert_eq!(format!("{config:?}"), untouched);
        assert!(untouched.contains(&format!("stream_receive_window: {QUINN_STREAM_WINDOW},")));

        let limit = quic_limit;
        limit_windows(&mut config, limit(512 << 10, 4 << 20));
        assert_windows(&config, 512 << 10, 4 << 20, 4 << 20);
        limit_windows(&mut config, limit(8 << 20, 64 << 20));
        assert_windows(&config, QUINN_STREAM_WINDOW, 64 << 20, DEFAULT_SEND_WINDOW);
    }

    #[test]
    fn quinn_default_send_window_matches_constant() {
        let expected = format!("send_window: {DEFAULT_SEND_WINDOW},");
        let upstream = TransportConfig::default();
        let built = sample_transport(STREAM_WINDOW, CONN_WINDOW, false).build();
        for debug in [format!("{upstream:?}"), format!("{built:?}")] {
            assert!(debug.contains(&expected), "{expected} not in {debug}");
        }
    }

    #[test]
    fn send_window_formula_covers_protocol_defaults_and_clamps() {
        assert_eq!(
            sample_transport(STREAM_WINDOW, CONN_WINDOW, true).peer_bounded_send_window(),
            2 * STREAM_WINDOW
        );
        assert_eq!(
            sample_transport(8 * 1024 * 1024, 20 * 1024 * 1024, true).peer_bounded_send_window(),
            16 * 1024 * 1024
        );
        assert_eq!(
            sample_transport(6 * 1024 * 1024, CONN_WINDOW, true).peer_bounded_send_window(),
            12 * 1024 * 1024
        );
        assert_eq!(
            sample_transport(STREAM_WINDOW, 16 * 1024 * 1024, true).peer_bounded_send_window(),
            16 * 1024 * 1024
        );
        assert_eq!(
            sample_transport(6 * 1024 * 1024, 8 * 1024 * 1024, true).peer_bounded_send_window(),
            DEFAULT_SEND_WINDOW
        );
        assert_eq!(
            sample_transport(2 * 1024 * 1024, 4 * 1024 * 1024, true).peer_bounded_send_window(),
            DEFAULT_SEND_WINDOW
        );
        assert_eq!(
            sample_transport(128 * 1024 * 1024, 256 * 1024 * 1024, true).peer_bounded_send_window(),
            CONN_WINDOW
        );
    }

    fn tls_configs() -> (Arc<QuicServerConfig>, Arc<QuicClientConfig>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h3".to_vec()];
        (
            Arc::new(QuicServerConfig::try_from(server).unwrap()),
            Arc::new(QuicClientConfig::try_from(client).unwrap()),
        )
    }

    fn assert_bounded_under_large_peer_credit(stream_window: u64, conn_window: u64) {
        let transport = sample_transport(stream_window, conn_window, true);
        let expected_cap = transport.peer_bounded_send_window();
        let peer_credit: u32 = 1 << 30;
        assert!(u64::from(peer_credit) > expected_cap * 16);

        let (server_tls, client_tls) = tls_configs();
        let mut server_transport = TransportConfig::default();
        server_transport
            .max_idle_timeout(None)
            .mtu_discovery_config(None)
            .stream_receive_window(peer_credit.into())
            .receive_window(peer_credit.into());
        let mut server_cfg = ServerConfig::with_crypto(server_tls);
        server_cfg.transport_config(Arc::new(server_transport));

        let mut client_cfg = ClientConfig::new(client_tls);
        client_cfg.transport_config(transport.build());

        let now = Instant::now();
        let client_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
        let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 4434));
        let mut client_ep = Endpoint::new(Default::default(), None, true, Some([1; 32]));
        let mut server_ep = Endpoint::new(
            Default::default(),
            Some(Arc::new(server_cfg)),
            true,
            Some([2; 32]),
        );

        let (ch, mut client_conn) = client_ep
            .connect(now, client_cfg, server_addr, "localhost")
            .unwrap();
        let mut server_conn: Option<(quinn_proto::ConnectionHandle, Connection)> = None;
        let mut buf = Vec::new();
        let mut resp = Vec::new();

        for _ in 0..32 {
            while let Some(ev) = client_conn.poll_endpoint_events() {
                if let Some(ce) = client_ep.handle_event(ch, ev) {
                    client_conn.handle_event(ce);
                }
            }
            while let Some(tx) = client_conn.poll_transmit(now, 1, &mut buf) {
                let pkt = BytesMut::from(&buf[..tx.size]);
                buf.clear();
                match server_ep.handle(now, client_addr, None, tx.ecn, pkt, &mut resp) {
                    Some(DatagramEvent::NewConnection(inc)) => {
                        let (sh, sc) = server_ep.accept(inc, now, &mut resp, None).unwrap();
                        server_conn = Some((sh, sc));
                    }
                    Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                        server_conn.as_mut().unwrap().1.handle_event(ev);
                    }
                    _ => {}
                }
            }
            if let Some((sh, sc)) = server_conn.as_mut() {
                while let Some(ev) = sc.poll_endpoint_events() {
                    if let Some(ce) = server_ep.handle_event(*sh, ev) {
                        sc.handle_event(ce);
                    }
                }
                while let Some(tx) = sc.poll_transmit(now, 1, &mut buf) {
                    let pkt = BytesMut::from(&buf[..tx.size]);
                    buf.clear();
                    if let Some(DatagramEvent::ConnectionEvent(_, ev)) =
                        client_ep.handle(now, server_addr, None, tx.ecn, pkt, &mut resp)
                    {
                        client_conn.handle_event(ev);
                    }
                }
            }
            if !client_conn.is_handshaking()
                && server_conn
                    .as_ref()
                    .is_some_and(|(_, sc)| !sc.is_handshaking())
            {
                break;
            }
        }
        assert!(!client_conn.is_handshaking());

        // Stop delivering ACKs from the peer; peer still advertises 1 GiB credit.
        static CHUNK: [u8; 64 * 1024] = [0u8; 64 * 1024];
        let s1 = client_conn.streams().open(Dir::Bi).unwrap();
        let mut total: u64 = 0;
        loop {
            let mut chunks = [Bytes::from_static(&CHUNK)];
            match client_conn.send_stream(s1).write_chunks(&mut chunks) {
                Ok(written) => {
                    total += written.bytes as u64;
                    assert!(
                        total <= expected_cap,
                        "buffered {total} exceeded cap {expected_cap}"
                    );
                }
                Err(WriteError::Blocked) => break,
                Err(err) => panic!("unexpected write error: {err:?}"),
            }
        }
        assert_eq!(total, expected_cap);

        let s2 = client_conn.streams().open(Dir::Bi).unwrap();
        let mut probe = [Bytes::from_static(&CHUNK[..1024])];
        assert_eq!(
            client_conn.send_stream(s2).write_chunks(&mut probe),
            Err(WriteError::Blocked)
        );
    }

    #[test]
    fn large_peer_credit_blocks_at_local_send_window_for_tuic_and_hysteria2() {
        assert_bounded_under_large_peer_credit(8 * 1024 * 1024, 20 * 1024 * 1024);
        assert_bounded_under_large_peer_credit(STREAM_WINDOW, CONN_WINDOW);
    }
}
