use std::io;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{Address, DialCx, Tasks};
use concord_quic::{Inbox, QuicConn, Sessions, io_error};
use tokio::task::JoinHandle;

use super::Shared;
use super::udp::UdpMode;
use super::wire::{self, CMD_PACKET, Command, Incoming, Version};
use crate::util::lock;

const IDLE_CLOSE: Duration = Duration::from_secs(30 * 60);

/// Hands the relayed datagrams of one connection to the association they name.
#[derive(Default)]
pub(super) struct Hub {
    sessions: Sessions<Address>,
}

impl Hub {
    pub(super) fn register(&self, version: Version) -> Option<(u32, Inbox)> {
        self.sessions.register(|taken| {
            (0..16).find_map(|_| {
                let id = match version {
                    Version::V5 => u32::from(rand::random::<u16>().max(1)),
                    Version::V4 => rand::random::<u32>().max(1),
                };
                (!taken(id)).then_some(id)
            })
        })
    }

    fn close_all(&self) {
        self.sessions.close();
    }

    fn deliver(&self, incoming: Incoming) {
        self.sessions.deliver(incoming.assoc, incoming.part, Some);
    }
}

/// One QUIC connection to the server, authenticated, with the tasks that feed
/// relayed packets to their associations.
pub(super) struct Live {
    pub(super) quic: QuicConn,
    pub(super) hub: Arc<Hub>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Live {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.hub.close_all();
    }
}

impl Live {
    pub(super) fn alive(&self) -> bool {
        self.quic.conn.close_reason().is_none()
    }

    #[cfg(test)]
    pub(super) fn from_quic(quic: QuicConn) -> Self {
        Live {
            quic,
            hub: Arc::new(Hub::default()),
            tasks: Vec::new(),
        }
    }
}

async fn authenticate(shared: &Shared, conn: &quinn::Connection) -> io::Result<()> {
    let frame = match shared.version {
        Version::V5 => {
            let mut token = [0u8; 32];
            conn.export_keying_material(&mut token, &shared.uuid, shared.password.as_bytes())
                .map_err(|_| io::Error::other("tuic: exporting the keying material failed"))?;
            wire::auth_v5(&shared.uuid, &token)
        }
        Version::V4 => wire::auth_v4(&shared.token),
    };
    let mut stream = conn.open_uni().await.map_err(io_error)?;
    stream.write_all(&frame).await.map_err(io_error)?;
    stream.finish().map_err(io_error)
}

async fn read_datagrams(version: Version, conn: quinn::Connection, hub: Arc<Hub>) {
    while let Ok(datagram) = conn.read_datagram().await {
        match wire::parse_command(version, &datagram) {
            Ok(Command::Packet(part)) => hub.deliver(part),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    hub.close_all();
    conn.close(quinn::VarInt::from_u32(0), b"");
}

async fn read_streams(version: Version, conn: quinn::Connection, hub: Arc<Hub>, tasks: Tasks) {
    while let Ok(mut stream) = conn.accept_uni().await {
        let hub = hub.clone();
        tasks.spawn(async move {
            let parsed = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let mut head = [0u8; 2];
                stream.read_exact(&mut head).await.ok()?;
                let [ver, cmd] = head;
                if ver != version.byte() || cmd != CMD_PACKET {
                    return None;
                }
                wire::read_packet_body(version, &mut stream).await.ok()
            })
            .await
            .ok()
            .flatten();
            if let Some(part) = parsed {
                hub.deliver(part);
            }
            let _ = stream.stop(quinn::VarInt::from_u32(0));
        });
    }
    hub.close_all();
}

impl Live {
    async fn establish(shared: &Shared, cx: &DialCx<'_>, udp: bool) -> io::Result<Live> {
        let quic = shared.link.connect_any(cx).await?;
        authenticate(shared, &quic.conn).await?;
        let hub = Arc::new(Hub::default());
        let mut tasks = Vec::new();
        if udp {
            match shared.udp_mode {
                UdpMode::Datagram => tasks.push(quic.tasks.spawn(read_datagrams(
                    shared.version,
                    quic.conn.clone(),
                    hub.clone(),
                ))),
                UdpMode::UniStream => tasks.push(quic.tasks.spawn(read_streams(
                    shared.version,
                    quic.conn.clone(),
                    hub.clone(),
                    quic.tasks.clone(),
                ))),
            }
        }
        Ok(Live { quic, hub, tasks })
    }
}

/// One connection slot of a pool. It reconnects when its connection is gone.
pub(super) struct Slot {
    udp: bool,
    live: tokio::sync::Mutex<Option<Arc<Live>>>,
    open: AtomicI64,
    visited: Mutex<Instant>,
}

/// Counts a stream or association against its slot while it exists.
pub(super) struct Counted(Arc<Slot>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Slot {
    pub(super) fn new(udp: bool) -> Arc<Slot> {
        Arc::new(Slot {
            udp,
            live: tokio::sync::Mutex::new(None),
            open: AtomicI64::new(0),
            visited: Mutex::new(Instant::now()),
        })
    }

    pub(super) fn count(self: &Arc<Self>) -> Counted {
        self.open.fetch_add(1, Ordering::AcqRel);
        Counted(self.clone())
    }

    pub(super) async fn live(&self, shared: &Shared, cx: &DialCx<'_>) -> io::Result<Arc<Live>> {
        let mut live = self.live.lock().await;
        if let Some(current) = live.as_ref().filter(|current| current.alive()) {
            return Ok(current.clone());
        }
        let fresh = Arc::new(Live::establish(shared, cx, self.udp).await?);
        *live = Some(fresh.clone());
        Ok(fresh)
    }

    fn close(&self) {
        if let Ok(mut live) = self.live.try_lock()
            && let Some(live) = live.take()
        {
            live.quic.conn.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

/// TCP and UDP use separate pools, as in mihomo, and each grows by one
/// connection when its least busy one is full.
#[derive(Default)]
pub(super) struct Pool {
    slots: Mutex<Vec<Arc<Slot>>>,
}

impl Pool {
    pub(super) fn pick(&self, udp: bool, max_open: i64) -> Arc<Slot> {
        let mut slots = lock(&self.slots);
        let best = slots
            .iter()
            .min_by_key(|slot| slot.open.load(Ordering::Acquire))
            .cloned();
        let chosen = match best {
            Some(best) if best.open.load(Ordering::Acquire) + 1 < max_open => best,
            _ => {
                let fresh = Slot::new(udp);
                slots.push(fresh.clone());
                fresh
            }
        };
        let now = Instant::now();
        slots.retain(|slot| {
            let idle = slot.open.load(Ordering::Acquire) == 0
                && now.duration_since(*lock(&slot.visited)) > IDLE_CLOSE;
            let keep = Arc::ptr_eq(slot, &chosen) || !idle;
            if !keep {
                slot.close();
            }
            keep
        });
        *lock(&chosen.visited) = now;
        chosen
    }

    pub(super) fn close(&self) {
        for slot in lock(&self.slots).drain(..) {
            slot.close();
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "loopback QUIC test for uni-stream packet reading without FIN"
)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_streams_delivers_packet_without_fin() {
        let (server_ep, port) = crate::testing::quic_server_tuned(b"h3", |s| s, |_| {});
        let accept = tokio::spawn(async move { server_ep.accept().await.unwrap().await.unwrap() });

        let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
        ));
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(cfg);
        let client_conn = client_ep
            .connect(
                std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                "localhost",
            )
            .unwrap()
            .await
            .unwrap();
        let server_conn = accept.await.unwrap();

        let hub = Arc::new(Hub::default());
        let (assoc, mut inbox) = hub.register(Version::V5).unwrap();
        let tasks = crate::testing::test_tasks();
        let reader = tasks.spawn(read_streams(
            Version::V5,
            client_conn.clone(),
            hub.clone(),
            tasks.clone(),
        ));

        let dst = Address::new("1.2.3.4", 53);
        let frame = wire::packet(
            Version::V5,
            &wire::Fragment {
                assoc,
                packet: 1,
                total: 1,
                id: 0,
                addr: Some(&dst),
                data: b"pong",
            },
        )
        .unwrap();
        // Send complete packet without calling finish() — stream stays open.
        let mut send = server_conn.open_uni().await.unwrap();
        send.write_all(&frame).await.unwrap();

        let (addr, payload) = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| inbox.poll_recv(cx)),
        )
        .await
        .expect("client read_streams blocked waiting for FIN")
        .unwrap();
        assert_eq!(addr, dst);
        assert_eq!(&payload[..], b"pong");

        let stopped = tokio::time::timeout(Duration::from_secs(2), send.stopped())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stopped, Some(quinn::VarInt::from_u32(0)));

        reader.abort();
        client_conn.close(quinn::VarInt::from_u32(0), b"");
    }

    #[tokio::test]
    async fn reader_exit_closes_hub_even_while_live_is_held() {
        for mode in [UdpMode::Datagram, UdpMode::UniStream] {
            let (server_ep, port) = crate::testing::quic_server_tuned(b"h3", |s| s, |_| {});
            let accept =
                tokio::spawn(async move { server_ep.accept().await.unwrap().await.unwrap() });

            let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
            crypto.alpn_protocols = vec![b"h3".to_vec()];
            let mut client_cfg = quinn::ClientConfig::new(Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
            ));
            let mut transport = quinn::TransportConfig::default();
            transport.datagram_receive_buffer_size(Some(65_536));
            client_cfg.transport_config(Arc::new(transport));
            let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client_ep.set_default_client_config(client_cfg);

            let client_conn = client_ep
                .connect(([127, 0, 0, 1], port).into(), "localhost")
                .unwrap()
                .await
                .unwrap();
            let server_conn = accept.await.unwrap();

            let hub = Arc::new(Hub::default());
            let tasks = crate::testing::test_tasks();
            let reader = match mode {
                UdpMode::Datagram => tasks.spawn(read_datagrams(
                    Version::V5,
                    client_conn.clone(),
                    hub.clone(),
                )),
                UdpMode::UniStream => tasks.spawn(read_streams(
                    Version::V5,
                    client_conn.clone(),
                    hub.clone(),
                    tasks.clone(),
                )),
            };
            let live = Arc::new(Live {
                quic: QuicConn::new(client_conn, client_ep, tasks),
                hub,
                tasks: vec![reader],
            });

            let (assoc, mut inbox) = live.hub.register(Version::V5).unwrap();
            // Seed an incomplete fragment to ensure pending defrag is cleared too.
            live.hub.deliver(Incoming {
                assoc,
                part: concord_quic::Fragment {
                    packet: 1,
                    index: 0,
                    total: 2,
                    addr: Some(Address::new("1.2.3.4", 53)),
                    data: bytes::Bytes::from_static(b"frag"),
                },
            });

            // Close peer connection while `live` and `inbox` remain held.
            server_conn.close(quinn::VarInt::from_u32(0), b"");
            let ended = tokio::time::timeout(
                Duration::from_secs(2),
                std::future::poll_fn(|cx| inbox.poll_recv(cx)),
            )
            .await
            .unwrap_or_else(|_| panic!("{mode:?}: reader exit did not close hub while Live held"));
            assert!(ended.is_none());
            assert!(
                live.hub.register(Version::V5).is_none(),
                "{mode:?}: hub still accepted registration after reader exited"
            );
            drop((inbox, live));
        }
    }

    #[derive(Debug)]
    struct NoVerify;

    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}
