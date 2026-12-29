use std::io;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use concord_common::waiters::Ticket;
use concord_common::{Address, PacketBuf, PacketSession, Tasks};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;
use tokio_util::sync::PollSender;

use super::conn::{Counted, Live};
use super::wire::{self, Fragment, Version};
use crate::quic::InboxSlot;

const WRITER_QUEUE: usize = 64;

type Outbound = (Vec<u8>, Address);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum UdpMode {
    Datagram,
    UniStream,
}

#[derive(Clone, Copy)]
pub(crate) struct Relay {
    pub(crate) version: Version,
    pub(crate) mode: UdpMode,
    pub(crate) max_packet: usize,
}

fn closed_pipe() -> io::Error {
    io::Error::from(io::ErrorKind::BrokenPipe)
}

/// How one association sends, for a client and a server alike: a single bounded writer
/// task owns the unique channel receiver and writes either QUIC datagrams (via
/// `send_datagram_wait`) or one unidirectional stream per packet.
pub(crate) struct Sender {
    relay: Relay,
    queue: mpsc::Sender<Outbound>,
    task: JoinHandle<()>,
}

impl Sender {
    pub(crate) fn new(assoc: u32, relay: Relay, conn: &quinn::Connection, tasks: &Tasks) -> Self {
        Self::with_on_sent(assoc, relay, conn, tasks, || {})
    }

    pub(crate) fn with_on_sent<F: Fn() + Send + 'static>(
        assoc: u32,
        relay: Relay,
        conn: &quinn::Connection,
        tasks: &Tasks,
        on_sent: F,
    ) -> Self {
        let (queue, mut jobs) = mpsc::channel::<Outbound>(WRITER_QUEUE);
        let conn = conn.clone();
        let task = tasks.spawn(async move {
            let mut packet_id: u16 = rand::random();
            while let Some((data, dst)) = jobs.recv().await {
                let packet = packet_id;
                packet_id = packet_id.wrapping_add(1);
                let wrote = match relay.mode {
                    UdpMode::Datagram => {
                        match send_native(&conn, assoc, relay, packet, &data, &dst).await {
                            Ok(n) => n,
                            Err(()) => break,
                        }
                    }
                    UdpMode::UniStream => {
                        let Ok(frame) = wire::packet(
                            relay.version,
                            &Fragment {
                                assoc,
                                packet,
                                total: 1,
                                id: 0,
                                addr: Some(&dst),
                                data: &data,
                            },
                        ) else {
                            continue;
                        };
                        let Ok(mut stream) = conn.open_uni().await else {
                            break;
                        };
                        match stream.write_all(&frame).await {
                            Ok(()) => {
                                let _ = stream.finish();
                                frame.len()
                            }
                            Err(
                                quinn::WriteError::Stopped(_) | quinn::WriteError::ClosedStream,
                            ) => 0,
                            Err(
                                quinn::WriteError::ConnectionLost(_)
                                | quinn::WriteError::ZeroRttRejected,
                            ) => break,
                        }
                    }
                };
                if wrote > 0 {
                    on_sent();
                }
            }
        });
        Sender { relay, queue, task }
    }

    pub(crate) fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        data: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.relay.mode == UdpMode::Datagram
            && self.relay.version == Version::V4
            && data.len() > self.relay.max_packet
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram larger than max-udp-relay-packet-size",
            )));
        }
        if let Some(ticket) = ticket {
            return ticket.with_held(
                || PollSender::new(self.queue.clone()),
                |place| {
                    ready!(place.poll_reserve(cx)).map_err(|_| closed_pipe())?;
                    let job = (data.to_vec(), dst.clone());
                    Poll::Ready(place.send_item(job).map_err(|_| closed_pipe()))
                },
            );
        }
        match self.queue.try_reserve() {
            Ok(place) => {
                place.send((data.to_vec(), dst.clone()));
                Poll::Ready(Ok(()))
            }
            Err(TrySendError::Full(())) => {
                // By its null data: `will_wake` misses a no-op waker another crate made.
                debug_assert!(
                    cx.waker().data().is_null(),
                    "a send that waits for a place holds a ticket"
                );
                Poll::Pending
            }
            Err(TrySendError::Closed(())) => Poll::Ready(Err(closed_pipe())),
        }
    }

    /// Aborts the writer task, dropping its unique receiver and waking parked senders.
    pub(crate) fn close(&self) {
        self.task.abort();
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.close();
    }
}

async fn send_native(
    conn: &quinn::Connection,
    assoc: u32,
    relay: Relay,
    packet: u16,
    data: &[u8],
    dst: &Address,
) -> Result<usize, ()> {
    let whole = |addr: Option<&Address>| {
        wire::packet(
            relay.version,
            &Fragment {
                assoc,
                packet,
                total: 1,
                id: 0,
                addr,
                data,
            },
        )
    };
    if relay.version == Version::V4 {
        let Ok(frame) = whole(Some(dst)) else {
            return Ok(0);
        };
        let len = frame.len();
        return match conn.send_datagram_wait(Bytes::from(frame)).await {
            Ok(()) => Ok(len),
            Err(quinn::SendDatagramError::TooLarge) => Ok(0),
            Err(_) => Err(()),
        };
    }
    if data.len() <= relay.max_packet {
        let Ok(frame) = whole(Some(dst)) else {
            return Ok(0);
        };
        let len = frame.len();
        match conn.send_datagram_wait(Bytes::from(frame)).await {
            Ok(()) => return Ok(len),
            Err(quinn::SendDatagramError::TooLarge) => {}
            Err(_) => return Err(()),
        }
    }
    let overhead = wire::v5_first_overhead(dst);
    let room = conn
        .max_datagram_size()
        .map_or(relay.max_packet, |size| size.saturating_sub(overhead))
        .min(relay.max_packet);
    if room == 0 {
        return Ok(0);
    }
    let pieces: Vec<&[u8]> = data.chunks(room).collect();
    let Ok(total) = u8::try_from(pieces.len()) else {
        return Ok(0);
    };
    let mut wrote = 0;
    for (index, piece) in pieces.into_iter().enumerate() {
        let Ok(frame) = wire::packet(
            relay.version,
            &Fragment {
                assoc,
                packet,
                total,
                id: index as u8,
                addr: (index == 0).then_some(dst),
                data: piece,
            },
        ) else {
            return Ok(wrote);
        };
        let len = frame.len();
        match conn.send_datagram_wait(Bytes::from(frame)).await {
            Ok(()) => wrote += len,
            Err(quinn::SendDatagramError::TooLarge) => return Ok(wrote),
            Err(_) => return Err(()),
        }
    }
    Ok(wrote)
}

/// One UDP association of the client.
pub(super) struct TuicPackets {
    id: u32,
    version: Version,
    sender: Sender,
    live: Arc<Live>,
    incoming: InboxSlot,
    _count: Counted,
}

impl TuicPackets {
    pub(super) fn new(live: Arc<Live>, relay: Relay, count: Counted) -> io::Result<Self> {
        let (id, incoming) = live
            .hub
            .register(relay.version)
            .ok_or_else(|| io::Error::other("tuic: no free association id"))?;
        Ok(TuicPackets {
            id,
            version: relay.version,
            sender: Sender::new(id, relay, &live.quic.conn, &live.quic.tasks),
            live,
            incoming: InboxSlot::new(incoming),
            _count: count,
        })
    }

    fn dissociate(&self) {
        if !self.incoming.close() {
            return;
        }
        self.sender.close();
        let frame = wire::dissociate(self.version, self.id);
        let conn = self.live.quic.conn.clone();
        self.live.quic.tasks.spawn_detached(async move {
            if let Ok(mut stream) = conn.open_uni().await
                && stream.write_all(&frame).await.is_ok()
            {
                let _ = stream.finish();
            }
        });
    }
}

impl PacketSession for TuicPackets {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.incoming.is_closed() {
            return Poll::Ready(Err(closed_pipe()));
        }
        self.sender.poll_send_with(cx, ticket, pkt.as_slice(), dst)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        self.incoming.poll_recv(cx, buf)
    }

    fn close(&self) {
        self.dissociate();
    }
}

impl Drop for TuicPackets {
    fn drop(&mut self) {
        self.dissociate();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::disallowed_methods, reason = "unit tests")]
pub(crate) fn test_packets(quic: concord_quic::QuicConn, relay: Relay) -> Arc<dyn PacketSession> {
    let slot = super::conn::Slot::new(true);
    let live = Arc::new(Live::from_quic(quic));
    Arc::new(TuicPackets::new(live, relay, slot.count()).unwrap())
}

#[cfg(test)]
pub(crate) async fn test_quic_pair(
    tune_server: impl FnOnce(&mut quinn::TransportConfig),
) -> (
    quinn::Connection,
    quinn::Connection,
    quinn::Endpoint,
    quinn::Endpoint,
) {
    test_quic_pair_tuned(|_| {}, tune_server).await
}

/// A client and a server connection over an in-process [`link`](crate::testing::link), which a
/// test may run under a paused clock.
#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "QUIC test helper")]
pub(crate) async fn test_quic_pair_tuned(
    tune_client: impl FnOnce(&mut quinn::TransportConfig),
    tune_server: impl FnOnce(&mut quinn::TransportConfig),
) -> (
    quinn::Connection,
    quinn::Connection,
    quinn::Endpoint,
    quinn::Endpoint,
) {
    #[derive(Debug)]
    struct Unchecked;
    impl rustls::client::danger::ServerCertVerifier for Unchecked {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let server_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 2));
    let (client_end, server_end) =
        crate::testing::link(std::net::SocketAddr::from(([127, 0, 0, 1], 1)), server_addr);
    let server_ep = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(crate::testing::quic_server_config(b"h3", |t| {
            t.max_idle_timeout(None);
            tune_server(t);
        })),
        server_end,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let accept_ep = server_ep.clone();
    let accept = tokio::spawn(async move { accept_ep.accept().await.unwrap().await.unwrap() });

    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(Unchecked))
    .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
    ));
    let mut client_transport = quinn::TransportConfig::default();
    client_transport.max_idle_timeout(None);
    client_transport.datagram_receive_buffer_size(Some(1 << 20));
    tune_client(&mut client_transport);
    client_cfg.transport_config(Arc::new(client_transport));

    let mut client_ep = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        client_end,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    client_ep.set_default_client_config(client_cfg);
    let client_conn = client_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let server_conn = accept.await.unwrap();
    (client_conn, server_conn, client_ep, server_ep)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit tests")]
mod tests {
    use std::future::Future;
    use std::task::Waker;
    use std::time::Duration;

    use quinn::VarInt;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::tuic::wire::Command;

    impl Sender {
        fn send_boxed<'a>(
            &'a self,
            data: &'a [u8],
            dst: &'a Address,
        ) -> concord_common::SendFuture<'a> {
            concord_common::waiters::send_future(move |cx, ticket| {
                self.poll_send_with(cx, ticket, data, dst)
            })
        }

        async fn send(&self, data: &[u8], dst: &Address) -> io::Result<()> {
            concord_common::waiters::send_future(move |cx, ticket| {
                self.poll_send_with(cx, ticket, data, dst)
            })
            .await
        }
    }

    fn on_queue(queue: mpsc::Sender<Outbound>) -> Sender {
        Sender {
            relay: Relay {
                version: Version::V5,
                mode: UdpMode::UniStream,
                max_packet: 1200,
            },
            queue,
            task: tokio::spawn(std::future::pending()),
        }
    }

    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicBool);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn a_place_goes_to_the_sender_that_waited_first() {
        let (queue, mut jobs) = mpsc::channel(1);
        let sender = on_queue(queue);
        let dst = Address::new("1.1.1.1", 53);
        sender.send(b"fills", &dst).await.unwrap();
        let cx = &mut Context::from_waker(Waker::noop());
        let waker = Waker::from(Arc::new(Woken::default()));
        let waits = &mut Context::from_waker(&waker);
        let mut first = std::pin::pin!(sender.send(b"first", &dst));
        let mut second = std::pin::pin!(sender.send(b"second", &dst));
        assert!(first.as_mut().poll(waits).is_pending());
        assert!(second.as_mut().poll(waits).is_pending());

        assert_eq!(jobs.try_recv().unwrap().0, b"fills");
        assert!(
            second.as_mut().poll(waits).is_pending(),
            "the later sender took the place"
        );
        assert!(
            sender.poll_send_with(cx, None, b"probe", &dst).is_pending(),
            "a single attempt took the place"
        );
        assert!(matches!(first.as_mut().poll(waits), Poll::Ready(Ok(()))));
        assert_eq!(jobs.try_recv().unwrap().0, b"first");
        assert!(matches!(second.as_mut().poll(waits), Poll::Ready(Ok(()))));
        assert_eq!(jobs.try_recv().unwrap().0, b"second");
    }

    #[tokio::test]
    async fn a_dropped_sender_passes_the_place_it_was_granted_on() {
        let (queue, mut jobs) = mpsc::channel(1);
        let sender = on_queue(queue);
        let dst = Address::new("1.1.1.1", 53);
        sender.send(b"fills", &dst).await.unwrap();
        let woken = Arc::new(Woken::default());
        let waker = Waker::from(woken.clone());
        let waits = &mut Context::from_waker(&waker);
        let mut first = sender.send_boxed(b"first", &dst);
        let mut second = sender.send_boxed(b"second", &dst);
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(&Waker::from(Arc::new(
                    Woken::default()
                ))))
                .is_pending()
        );
        assert!(second.as_mut().poll(waits).is_pending());

        assert_eq!(jobs.try_recv().unwrap().0, b"fills");
        woken.0.store(false, std::sync::atomic::Ordering::Relaxed);
        drop(first);
        assert!(
            woken.0.load(std::sync::atomic::Ordering::Relaxed),
            "the place stayed with the dropped sender"
        );
        assert!(matches!(second.as_mut().poll(waits), Poll::Ready(Ok(()))));
        assert_eq!(jobs.try_recv().unwrap().0, b"second");
    }

    #[tokio::test]
    async fn repeated_cancelled_senders_do_not_starve_live_senders() {
        let (client_conn, server_conn, _client_ep, _server_ep) = test_quic_pair(|t| {
            t.max_concurrent_uni_streams(VarInt::from_u32(1));
            t.stream_receive_window(VarInt::from_u32(512));
        })
        .await;
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };
        let sender = Arc::new(Sender::new(1, relay, &client_conn, &tasks));
        let dst = Address::new("1.1.1.1", 53);

        // Saturate the single stream + 64-slot mpsc channel.
        let big = vec![0x55u8; 4096];
        sender.send(&big, &dst).await.unwrap();
        let mut s1 = tokio::time::timeout(Duration::from_secs(5), server_conn.accept_uni())
            .await
            .unwrap()
            .unwrap();
        for i in 0..WRITER_QUEUE {
            sender.send(&[i as u8], &dst).await.unwrap();
        }

        // Park 2 live senders on the full mpsc channel.
        let s_a = Arc::clone(&sender);
        let s_b = Arc::clone(&sender);
        let d_a = dst.clone();
        let d_b = dst.clone();
        let live_a = tokio::spawn(async move { s_a.send(b"live-a", &d_a).await });
        let live_b = tokio::spawn(async move { s_b.send(b"live-b", &d_b).await });

        // Repeatedly park and cancel 50 concurrent senders while flow control stays blocked.
        for _ in 0..50 {
            let mut fut = std::pin::pin!(sender.send(b"cancelled", &dst));
            let pending = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
                Poll::Pending => Poll::Ready(true),
                Poll::Ready(res) => panic!("expected Pending on full queue, got {res:?}"),
            })
            .await;
            assert!(pending);
        }

        // Drain stream 1 + 64 queued + 2 live frames; both live senders must wake and finish.
        let drain_server = server_conn.clone();
        let drain = tokio::spawn(async move {
            let _ = s1.read_to_end(8192).await.unwrap();
            let mut seen = Vec::new();
            for _ in 0..(WRITER_QUEUE + 2) {
                let mut stream = drain_server.accept_uni().await.unwrap();
                seen.push(stream.read_to_end(1024).await.unwrap());
            }
            seen
        });
        tokio::time::timeout(Duration::from_secs(5), live_a)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), live_b)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), drain)
            .await
            .unwrap()
            .unwrap();
        assert!(seen.iter().any(|f| f.ends_with(b"live-a")));
        assert!(seen.iter().any(|f| f.ends_with(b"live-b")));
    }

    #[tokio::test]
    async fn tasks_stop_token_closes_queue_even_before_first_poll_while_sender_alive() {
        let (client_conn, server_conn, _client_ep, _server_ep) = test_quic_pair(|t| {
            t.max_concurrent_uni_streams(VarInt::from_u32(1));
            t.stream_receive_window(VarInt::from_u32(512));
        })
        .await;
        let dst = Address::new("1.1.1.1", 53);
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };

        // Case A: stop token cancelled while writer is blocked on flow control and Sender is kept alive.
        let stop_a = CancellationToken::new();
        let tracker_a = TaskTracker::new();
        let tasks_a = Tasks::current(tracker_a.clone(), stop_a.clone());
        let sender_a = Arc::new(Sender::new(1, relay, &client_conn, &tasks_a));
        sender_a.send(&vec![0x11u8; 4096], &dst).await.unwrap();
        let _s1 = tokio::time::timeout(Duration::from_secs(5), server_conn.accept_uni())
            .await
            .unwrap()
            .unwrap();
        for i in 0..WRITER_QUEUE {
            sender_a.send(&[i as u8], &dst).await.unwrap();
        }
        let sa = Arc::clone(&sender_a);
        let da = dst.clone();
        let parked = tokio::spawn(async move { sa.send(b"parked", &da).await });
        tokio::task::yield_now().await;
        stop_a.cancel();
        tracker_a.close();
        tokio::time::timeout(Duration::from_secs(5), tracker_a.wait())
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), parked)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            sender_a.send(b"after-stop", &dst).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        // Case B: stop token cancelled BEFORE writer's first poll while Sender is kept alive.
        let stop_b = CancellationToken::new();
        let tracker_b = TaskTracker::new();
        let tasks_b = Tasks::current(tracker_b.clone(), stop_b.clone());
        let sender_b = Sender::new(2, relay, &client_conn, &tasks_b);
        stop_b.cancel();
        tracker_b.close();
        tokio::time::timeout(Duration::from_secs(5), tracker_b.wait())
            .await
            .unwrap();
        assert_eq!(
            sender_b
                .send(b"before-first-poll", &dst)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn a_fragmented_native_packet_leaves_room_for_its_domain() {
        let (client_conn, server_conn, _client_ep, _server_ep) = test_quic_pair_tuned(
            |_| {},
            |s| {
                s.datagram_receive_buffer_size(Some(1 << 20));
                s.max_datagram_frame_size(VarInt::from_u32(160));
            },
        )
        .await;
        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::Datagram,
            max_packet: 1200,
        };
        let sender = Sender::new(1, relay, &client_conn, &tasks);
        let host = "a".repeat(80);
        let data: Vec<u8> = (0..200u8).collect();
        sender
            .send(&data, &Address::new(host.as_str(), 53))
            .await
            .unwrap();

        let mut pieces = Vec::new();
        loop {
            let dgram = tokio::time::timeout(Duration::from_secs(5), server_conn.read_datagram())
                .await
                .expect("a piece of the packet was not sent")
                .unwrap();
            let Command::Packet(relayed) = wire::parse_command(Version::V5, &dgram).unwrap() else {
                panic!("unexpected command");
            };
            pieces.push((relayed.part.index, relayed.part.data.to_vec()));
            if pieces.len() == usize::from(relayed.part.total) {
                break;
            }
        }
        pieces.sort_by_key(|(index, _)| *index);
        let whole: Vec<u8> = pieces.into_iter().flat_map(|(_, piece)| piece).collect();
        assert_eq!(whole, data);

        let no_room = Address::new("a".repeat(200).as_str(), 53);
        sender.send(&data, &no_room).await.unwrap();
        sender.send(b"next", &Address::new("b", 53)).await.unwrap();
        let dgram = tokio::time::timeout(Duration::from_secs(5), server_conn.read_datagram())
            .await
            .expect("the packet after a refused one was not sent")
            .unwrap();
        let Command::Packet(relayed) = wire::parse_command(Version::V5, &dgram).unwrap() else {
            panic!("unexpected command");
        };
        assert_eq!(&relayed.part.data[..], b"next");
    }

    #[tokio::test]
    async fn native_send_datagram_wait_preserves_old_packets_fragments_and_wakes_on_close() {
        // 96-byte send buffer fits at most 1 datagram (32B Datagram + <=64B payload), and 64-byte
        // max_datagram_frame_size forces an 80-byte payload into 4 fragments; send_datagram(drop=true)
        // would evict older queued packets/fragments, whereas send_datagram_wait preserves all of them.
        let (client_conn, server_conn, _client_ep, _server_ep) = test_quic_pair_tuned(
            |c| {
                c.datagram_send_buffer_size(96);
            },
            |s| {
                s.datagram_receive_buffer_size(Some(1 << 20));
                s.max_datagram_frame_size(VarInt::from_u32(64));
            },
        )
        .await;
        assert!(client_conn.max_datagram_size().is_some_and(|n| n <= 64));

        let tasks = Tasks::current(TaskTracker::new(), CancellationToken::new());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::Datagram,
            max_packet: 1200,
        };
        let sender = Arc::new(Sender::new(7, relay, &client_conn, &tasks));
        let dst = Address::new("1.1.1.1", 53);

        // Burst 8 small older datagrams followed by a multi-fragment payload.
        let expected_frag: Vec<u8> = (0..80u8).collect();
        for i in 0..8u8 {
            sender.send(&[0xaa, i], &dst).await.unwrap();
        }
        sender.send(&expected_frag, &dst).await.unwrap();

        let mut seen_small = Vec::new();
        let mut frag_packet_id: Option<u16> = None;
        let mut frag_total: Option<u8> = None;
        let mut frag_pieces: Vec<(u8, Vec<u8>)> = Vec::new();
        while seen_small.len() < 8 || frag_total.is_none_or(|t| frag_pieces.len() < usize::from(t))
        {
            let dgram = tokio::time::timeout(Duration::from_secs(5), server_conn.read_datagram())
                .await
                .expect("timed out waiting for TUIC native datagrams")
                .unwrap();
            let Command::Packet(relayed) = wire::parse_command(Version::V5, &dgram).unwrap() else {
                panic!("unexpected command");
            };
            if relayed.part.total == 1 {
                assert_eq!(relayed.part.data.len(), 2);
                assert_eq!(relayed.part.data[0], 0xaa);
                seen_small.push(relayed.part.data[1]);
            } else {
                match frag_packet_id {
                    None => {
                        frag_packet_id = Some(relayed.part.packet);
                        frag_total = Some(relayed.part.total);
                    }
                    Some(id) => assert_eq!(relayed.part.packet, id),
                }
                frag_pieces.push((relayed.part.index, relayed.part.data.to_vec()));
            }
        }
        seen_small.sort_unstable();
        assert_eq!(seen_small, (0..8u8).collect::<Vec<_>>());
        assert!(frag_total.unwrap() >= 3);
        frag_pieces.sort_by_key(|(idx, _)| *idx);
        let reassembled: Vec<u8> = frag_pieces.into_iter().flat_map(|(_, b)| b).collect();
        assert_eq!(reassembled, expected_frag);

        // Closing the QUIC connection breaks send_datagram_wait, drops the receiver, and wakes sends.
        server_conn.close(VarInt::from_u32(0), b"bye");
        client_conn.closed().await;
        let _ = sender.send(b"trigger-close", &dst).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match sender.send(b"after-close", &dst).await {
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => break,
                    Ok(()) => tokio::task::yield_now().await,
                    Err(other) => panic!("unexpected error: {other:?}"),
                }
            }
        })
        .await
        .expect("native sender did not report BrokenPipe after connection close");
    }
}
