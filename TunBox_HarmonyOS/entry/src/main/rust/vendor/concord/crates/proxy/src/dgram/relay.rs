use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use concord_common::waiters::Ticket;
use concord_common::{Address, Datagram, DialCx, PacketBuf, PacketSession};
use concord_platform::{SplitDatagram, UDP_BATCH, UdpBatch};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{Encoder, Opener, ReadHeader};
use crate::node::Egress;

pub(crate) struct Watch {
    pub(crate) closed: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Watch {
    pub(crate) fn new(closed: Arc<AtomicBool>, task: JoinHandle<()>) -> Self {
        Watch { closed, task }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Carrier {
    Socket(UdpSocket, UdpBatch),
    /// The UDP of a `dialer-proxy`, as mihomo's `ListenPacket` through a proxy dialer.
    Session(Arc<dyn PacketSession>),
}

/// A connected socket keeps its source address. When a send reports it gone (Linux over IPv6
/// does not), `BrokenPipe` has the tunnel retire the session for a new one.
fn retiring(err: io::Error) -> io::Error {
    if concord_platform::is_source_gone(&err) {
        io::Error::new(io::ErrorKind::BrokenPipe, err)
    } else {
        err
    }
}

fn poll_send_connected(
    cx: &mut Context<'_>,
    socket: &UdpSocket,
    wire: &[u8],
) -> Poll<io::Result<()>> {
    let mut sent = ready!(socket.poll_send(cx, wire));
    // A pending ICMP error fails the next send, which sends nothing and clears it.
    if matches!(&sent, Err(err) if concord_platform::is_icmp_report(err)) {
        sent = ready!(socket.poll_send(cx, wire));
    }
    Poll::Ready(sent.map(drop).map_err(retiring))
}

/// Talks to one relay, whose packets carry the real destination, over a connected socket.
pub(crate) struct UdpRelay<C> {
    carrier: Carrier,
    relay_addr: Address,
    codec: C,
    closed: Arc<AtomicBool>,
    _watch: Option<Watch>,
}

impl<C: Encoder + Opener> UdpRelay<C> {
    /// Fails when the `dialer-proxy` cannot carry UDP, rather than sending from this host.
    pub(crate) async fn open(
        egress: &Egress,
        cx: &DialCx<'_>,
        relay: SocketAddr,
        codec: C,
        watch: Option<Watch>,
    ) -> io::Result<Self> {
        let carrier = match egress.carrier(cx, relay).await? {
            Some(session) => Carrier::Session(session),
            None => {
                let socket = cx
                    .env
                    .sockets
                    .bind_udp(relay.ip(), &egress.sock_opts(cx.env))?;
                socket.connect(relay).await?;
                Carrier::Socket(socket, UdpBatch::default())
            }
        };
        Ok(Self::with_carrier(carrier, relay, codec, watch))
    }

    fn with_carrier(carrier: Carrier, relay: SocketAddr, codec: C, watch: Option<Watch>) -> Self {
        UdpRelay {
            carrier,
            relay_addr: Address::Socket(relay),
            codec,
            closed: watch
                .as_ref()
                .map_or_else(|| Arc::new(AtomicBool::new(false)), |w| w.closed.clone()),
            _watch: watch,
        }
    }

    fn batch_receiver(&self) -> Option<(&UdpSocket, ReadHeader)> {
        match &self.carrier {
            Carrier::Socket(socket, _) if UdpBatch::RELAY_RECEIVES => {
                Some((socket, self.codec.header_reader()?))
            }
            _ => None,
        }
    }

    /// `payload` as it goes on the wire, with `below` bytes of front room for a carrier that
    /// frames it again.
    fn frame(&self, payload: &[u8], dst: &Address, below: usize) -> io::Result<PacketBuf> {
        // More front room than the default would leave less than a whole datagram's.
        let front = (self.codec.headroom() + below).min(PacketBuf::DEFAULT_HEADROOM);
        let mut wire = PacketBuf::with_headroom(front);
        wire.extend_from_slice(payload);
        self.codec.encode(&mut wire, dst)?;
        Ok(wire)
    }

    /// Frames `batch` and sends it with one call. A payload the codec leaves unchanged is sent
    /// from where the caller holds it.
    fn poll_send_framed(
        &self,
        cx: &mut Context<'_>,
        socket: &UdpSocket,
        gso: &UdpBatch,
        batch: &[Datagram<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(socket.poll_send_ready(cx))?;
        let mut heads = PacketBuf::with_headroom(0);
        let mut ends = [0usize; UDP_BATCH];
        let mut sealed = [const { None::<PacketBuf> }; UDP_BATCH];
        let mut count = 0;
        for ((datagram, end), whole) in batch.iter().zip(&mut ends).zip(&mut sealed) {
            let dst = Address::Socket(datagram.dst);
            let framed = match self.codec.prefix(&dst, heads.spare_mut()) {
                Some(written) => written.map(|len| heads.advance(len)),
                None => self
                    .frame(datagram.payload, &dst, 0)
                    .map(|wire| *whole = Some(wire)),
            };
            match framed {
                Ok(()) => *end = heads.len(),
                Err(err) if count == 0 => return Poll::Ready(Err(err)),
                // Its error is returned once it is the first.
                Err(_) => break,
            }
            count += 1;
        }
        let unfilled = SplitDatagram {
            head: &[],
            body: &[],
        };
        let mut wire = [unfilled; UDP_BATCH];
        let mut start = 0;
        for (((slot, datagram), &end), whole) in wire.iter_mut().zip(batch).zip(&ends).zip(&sealed)
        {
            slot.head = heads.as_slice().get(start..end).unwrap_or_default();
            slot.body = whole.as_ref().map_or(datagram.payload, PacketBuf::as_slice);
            start = end;
        }
        let wire = wire.get(..count).unwrap_or_default();
        let mut cleared = false;
        loop {
            match gso.send_connected(socket, wire) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) if !cleared && concord_platform::is_icmp_report(&err) => {
                    cleared = true;
                    continue;
                }
                sent => return Poll::Ready(sent.map_err(retiring)),
            }
            ready!(socket.poll_send_ready(cx))?;
        }
    }
}

impl<C: Encoder + Opener> PacketSession for UdpRelay<C> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let below = match &self.carrier {
            Carrier::Socket(..) => 0,
            Carrier::Session(session) => session.headroom(),
        };
        let mut wire = self.frame(pkt.as_slice(), dst, below)?;
        match &self.carrier {
            Carrier::Socket(socket, _) => poll_send_connected(cx, socket, wire.as_slice()),
            Carrier::Session(session) => {
                session.poll_send_with(cx, ticket, &mut wire, &self.relay_addr)
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            match &self.carrier {
                Carrier::Socket(socket, _) => {
                    let mut read = ReadBuf::new(buf.spare_mut());
                    match ready!(socket.poll_recv(cx, &mut read)) {
                        // An ICMP message about an earlier datagram fails one receive.
                        Err(err) if concord_platform::is_icmp_report(&err) => {
                            tracing::debug!("udp relay unreachable: {err}");
                            continue;
                        }
                        received => received?,
                    }
                    let n = read.filled().len();
                    buf.advance(n);
                }
                Carrier::Session(session) => {
                    ready!(session.poll_recv(cx, buf))?;
                }
            }
            match self.codec.open(buf) {
                Ok(from) => return Poll::Ready(Ok(from)),
                Err(err) => {
                    tracing::debug!("dropped a malformed udp packet: {err}");
                    buf.clear();
                }
            }
        }
    }

    fn recv_batches(&self) -> bool {
        self.batch_receiver().is_some()
    }

    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &mut concord_common::RecvBatch,
    ) -> Poll<io::Result<()>> {
        let Some((socket, header)) = self.batch_receiver() else {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(socket.poll_recv_ready(cx))?;
        match UdpBatch::recv(socket, batch) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                ready!(socket.poll_recv_ready(cx))?;
            }
            Err(err) if concord_platform::is_icmp_report(&err) => {
                tracing::debug!("udp relay unreachable: {err}");
            }
            Err(err) => return Poll::Ready(Err(err)),
            Ok(()) => {
                batch.strip(|datagram| {
                    header(datagram)
                        .inspect_err(|err| tracing::debug!("dropped a malformed udp packet: {err}"))
                        .ok()
                });
                if batch.iter().next().is_some() {
                    return Poll::Ready(Ok(()));
                }
            }
        }
        // The receive consumed the limit. The caller must admit the next datagram anew.
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn next_recv_len(&self) -> io::Result<usize> {
        let Some((socket, _)) = self.batch_receiver() else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        // The header is counted too, so a reply is given at least the room it needs.
        UdpBatch::next_len(socket)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Carrier::Session(session) = &self.carrier {
            session.close();
        }
    }

    fn batches(&self) -> bool {
        UdpBatch::SENDS_CONNECTED && matches!(self.carrier, Carrier::Socket(..))
    }

    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &[Datagram<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Carrier::Socket(socket, gso) = &self.carrier else {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        if let [one] = batch {
            let wire = self.frame(one.payload, &Address::Socket(one.dst), 0)?;
            return poll_send_connected(cx, socket, wire.as_slice()).map_ok(|()| 1);
        }
        self.poll_send_framed(cx, socket, gso, batch)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU8;
    use std::task::Waker;

    use super::*;
    use crate::testing::{outbound, test_env};
    use crate::util::lock;
    use concord_common::PacketSessionExt as _;
    use concord_common::{Initiator, recv_packet};

    /// Frames with one byte, and reports the room it is given.
    struct Marked(usize);

    impl Encoder for Marked {
        fn headroom(&self) -> usize {
            self.0
        }

        fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            pkt.prepend(1).copy_from_slice(b"+");
            Ok(())
        }
    }

    impl Opener for Marked {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[derive(Default)]
    struct Gate {
        blocked: AtomicBool,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl PacketSession for Gate {
        fn poll_send_with(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut concord_common::waiters::Ticket>,
            pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if self.blocked.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            lock(&self.sent).push(pkt.as_slice().to_vec());
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter_through_nested_relays() {
        let (mut session, _far) = super::super::stream::tests::unread();
        for port in [1, 2] {
            session = Arc::new(UdpRelay::with_carrier(
                Carrier::Session(session),
                SocketAddr::from(([127, 0, 0, 1], port)),
                Marked(1),
                None,
            ));
        }
        crate::testing::assert_a_dropped_send_withdraws(
            &*session,
            &Address::new("203.0.113.9", 53),
        );
    }

    #[tokio::test]
    async fn every_sender_waiting_on_a_tuic_dialer_proxy_is_woken() {
        use concord_common::Tasks;
        use concord_common::waiters::Ticket;
        use concord_quic::QuicConn;
        use quinn::VarInt;

        use crate::tuic::udp::{Relay, UdpMode, test_packets, test_quic_pair};
        use crate::tuic::wire::Version;

        struct Woken(usize, tokio::sync::mpsc::UnboundedSender<usize>);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                let _ = self.1.send(self.0);
            }
        }

        let (client, server, client_ep, _server_ep) = test_quic_pair(|t| {
            t.max_concurrent_uni_streams(VarInt::from_u32(1));
            t.stream_receive_window(VarInt::from_u32(512));
        })
        .await;
        let tasks = Tasks::current(Default::default(), Default::default());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };
        let carrier = test_packets(QuicConn::new(client, client_ep, tasks), relay);
        let session = UdpRelay::with_carrier(
            Carrier::Session(carrier),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            None,
        );
        let dst = Address::Socket(SocketAddr::from(([127, 0, 0, 1], 53)));
        let cx = &mut Context::from_waker(Waker::noop());
        let mut big = PacketBuf::from_slice(&[0; 4096]);
        assert!(matches!(
            session.poll_send_with(cx, None, &mut big, &dst),
            Poll::Ready(Ok(()))
        ));
        // The writer holds this one against the stream's flow control, so the queue behind it
        // stays full once filled.
        let mut first = server.accept_uni().await.unwrap();
        loop {
            let mut pkt = PacketBuf::from_slice(b"fills");
            match session.poll_send_with(cx, None, &mut pkt, &dst) {
                Poll::Ready(sent) => sent.unwrap(),
                Poll::Pending => break,
            }
        }

        let (woken, mut wakes) = tokio::sync::mpsc::unbounded_channel();
        let mut tickets = [Ticket::default(), Ticket::default()];
        for (id, ticket) in tickets.iter_mut().enumerate() {
            let waker = Waker::from(Arc::new(Woken(id, woken.clone())));
            let mut pkt = PacketBuf::from_slice(b"waits");
            let cx = &mut Context::from_waker(&waker);
            assert!(
                session
                    .poll_send_with(cx, Some(ticket), &mut pkt, &dst)
                    .is_pending()
            );
        }

        let drain = tokio::spawn(async move {
            let _ = first.read_to_end(8192).await;
            while let Ok(mut stream) = server.accept_uni().await {
                let _ = stream.read_to_end(1024).await;
            }
        });
        let mut seen = [false; 2];
        let both = async {
            while seen != [true; 2] {
                if let Some(id) = wakes.recv().await
                    && let Some(one) = seen.get_mut(id)
                {
                    *one = true;
                }
            }
        };
        let timed = tokio::time::timeout(std::time::Duration::from_secs(5), both).await;
        assert!(timed.is_ok(), "woken: {seen:?}");
        drain.abort();
    }

    /// Frames with the time it is called at, as a Shadowsocks 2022 header does.
    struct Stamped(Arc<AtomicU8>);

    impl Encoder for Stamped {
        fn headroom(&self) -> usize {
            1
        }

        fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            pkt.prepend(1).fill(self.0.load(Ordering::Relaxed));
            Ok(())
        }
    }

    impl Opener for Stamped {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn a_datagram_waiting_on_its_carrier_is_framed_when_it_leaves() {
        for targeted in [false, true] {
            let clock = Arc::new(AtomicU8::new(1));
            let gate = Arc::new(Gate::default());
            gate.blocked.store(true, Ordering::Relaxed);
            let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
            let inner: Arc<dyn PacketSession> = Arc::new(UdpRelay::with_carrier(
                Carrier::Session(gate.clone()),
                at(1),
                Marked(1),
                None,
            ));
            let relay = UdpRelay::with_carrier(
                Carrier::Session(inner),
                at(2),
                Stamped(clock.clone()),
                None,
            );
            let dst = Address::Socket(at(53));
            let mut pkt = PacketBuf::from_slice(b"waits");
            let mut send = if targeted {
                relay.send_target(&mut pkt, at(53).into())
            } else {
                relay.send(&mut pkt, &dst)
            };
            let cx = &mut Context::from_waker(Waker::noop());
            assert!(send.as_mut().poll(cx).is_pending());
            clock.store(40, Ordering::Relaxed);
            gate.blocked.store(false, Ordering::Relaxed);
            assert!(matches!(send.as_mut().poll(cx), Poll::Ready(Ok(()))));
            assert_eq!(*lock(&gate.sent), [b"+\x28waits".to_vec()]);
        }
    }

    #[test]
    fn a_blocked_datagram_stays_the_callers_while_another_one_is_sent() {
        let gate = Arc::new(Gate::default());
        let relay = UdpRelay::with_carrier(
            Carrier::Session(gate.clone()),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            None,
        );
        let dst = Address::new("example.com", 53);
        let cx = &mut Context::from_waker(Waker::noop());
        let mut first = PacketBuf::from_slice(b"aaaa");
        // As long as `first` is once framed.
        let mut second = PacketBuf::from_slice(b"bbbbb");

        gate.blocked.store(true, Ordering::Relaxed);
        assert!(
            relay
                .poll_send_with(cx, None, &mut first, &dst)
                .is_pending()
        );
        assert_eq!(first.as_slice(), b"aaaa");

        gate.blocked.store(false, Ordering::Relaxed);
        assert!(relay.poll_send_with(cx, None, &mut second, &dst).is_ready());
        assert!(relay.poll_send_with(cx, None, &mut first, &dst).is_ready());
        assert_eq!(*lock(&gate.sent), [b"+bbbbb".to_vec(), b"+aaaa".to_vec()]);
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn only_a_socket_of_its_own_batches() {
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let owned = UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            at,
            Marked(1),
            None,
        );
        let carried = UdpRelay::with_carrier(
            Carrier::Session(Arc::new(Gate::default())),
            at,
            Marked(1),
            None,
        );

        assert_eq!(owned.batches(), UdpBatch::SENDS_CONNECTED);
        assert!(!carried.batches());
    }

    struct Plain;

    impl Encoder for Plain {
        fn headroom(&self) -> usize {
            0
        }

        fn encode(&self, _pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            Ok(())
        }
    }

    impl Opener for Plain {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }

        fn header_reader(&self) -> Option<ReadHeader> {
            Some(|data| match data.first() {
                Some(b'+') => Ok((1, Address::new("192.0.2.1", 53))),
                _ => Err(io::ErrorKind::InvalidData.into()),
            })
        }
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn only_a_socket_of_its_own_with_a_plain_header_receives_in_batches() {
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        let socket = || async {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            Carrier::Socket(socket, UdpBatch::default())
        };
        let owned = UdpRelay::with_carrier(socket().await, at, Plain, None);
        let sealed = UdpRelay::with_carrier(socket().await, at, Marked(1), None);
        let carried = Carrier::Session(Arc::new(Gate::default()));
        let carried = UdpRelay::with_carrier(carried, at, Plain, None);

        assert_eq!(owned.recv_batches(), cfg!(target_os = "macos"));
        assert!(!sealed.recv_batches());
        assert!(!carried.recv_batches());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a preloaded loopback socket")]
    async fn a_filtered_batch_returns_for_admission_before_the_next_receive() {
        #[derive(Default)]
        struct Wake(AtomicBool);
        impl std::task::Wake for Wake {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = connected_relay(&peer, Plain).await;
        let (socket, _) = relay.batch_receiver().unwrap();
        let to = socket.local_addr().unwrap();
        for data in [b"bad".as_slice(), &[b'+'; 2000], b"+last"] {
            peer.send_to(data, to).await.unwrap();
        }
        socket.readable().await.unwrap();

        let wake = Arc::new(Wake::default());
        let waker = Waker::from(wake.clone());
        let cx = &mut Context::from_waker(&waker);
        let mut batch = concord_common::RecvBatch::default();
        assert_eq!(relay.next_recv_len().unwrap(), 3);
        batch.limit(1);
        assert!(relay.poll_recv_batch(cx, &mut batch).is_pending());
        assert!(wake.0.load(Ordering::Relaxed));
        assert_eq!(relay.next_recv_len().unwrap(), 2000);
        batch.limit(1);
        assert!(matches!(
            relay.poll_recv_batch(cx, &mut batch),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(batch.iter().next().unwrap().0.len(), 1999);
        assert_eq!(relay.next_recv_len().unwrap(), 5);
    }

    #[test]
    fn only_a_gone_source_address_retires_the_session() {
        let retired = retiring(io::ErrorKind::AddrNotAvailable.into());
        assert_eq!(retired.kind(), io::ErrorKind::BrokenPipe);
        let kept = retiring(io::ErrorKind::ConnectionRefused.into());
        assert_eq!(kept.kind(), io::ErrorKind::ConnectionRefused);
    }

    /// The node's cipher must frame both directions alike, to make the client's packet a reply.
    #[allow(clippy::disallowed_methods, reason = "loopback sockets")]
    async fn hears_only_its_server(mut node: serde_json::Value) {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        node["name"] = "n".into();
        node["password"] = "p".into();
        node["udp"] = true.into();
        node["server"] = "127.0.0.1".into();
        node["port"] = server.local_addr().unwrap().port().into();
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let dst = Address::new("203.0.113.9", 53);
        let session = outbound(&node).associate(&cx, &dst).await.unwrap();
        assert!(!session.recv_batches(), "{node}");

        let exchange = async {
            let mut replies = Vec::new();
            let mut wire = [0u8; 2048];
            for payload in [b"stranger", b"fromnode"] {
                let mut packet = PacketBuf::from_slice(payload);
                session.send(&mut packet, &dst).await.unwrap();
                let (n, client) = server.recv_from(&mut wire).await.unwrap();
                replies.push((wire[..n].to_vec(), client.port()));
            }
            let client = |port| SocketAddr::from(([127, 0, 0, 1], port));
            let (reply, port) = &replies[0];
            stranger.send_to(reply, client(*port)).await.unwrap();
            let (reply, port) = &replies[1];
            server.send_to(reply, client(*port)).await.unwrap();
            recv_packet(&*session).await.unwrap().0
        };
        let reply = tokio::time::timeout(std::time::Duration::from_secs(10), exchange);
        assert_eq!(
            reply.await.expect("timed out").as_slice(),
            b"fromnode",
            "{node}"
        );
    }

    #[tokio::test]
    async fn a_shadowsocks_session_hears_only_its_server() {
        for cipher in ["aes-128-gcm", "aes-128-cfb"] {
            hears_only_its_server(serde_json::json!({"type": "ss", "cipher": cipher})).await;
        }
    }

    #[tokio::test]
    async fn an_ssr_session_hears_only_its_server() {
        hears_only_its_server(serde_json::json!({
            "type": "ssr", "cipher": "aes-128-cfb", "protocol": "origin", "obfs": "plain",
        }))
        .await;
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn connected_relay<C: Encoder + Opener>(peer: &UdpSocket, codec: C) -> UdpRelay<C> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = peer.local_addr().unwrap();
        socket.connect(at).await.unwrap();
        UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            at,
            codec,
            None,
        )
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    async fn arrival(peer: &UdpSocket) -> Vec<u8> {
        let mut got = [0u8; 16];
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(10), peer.recv(&mut got));
        let n = received.await.expect("nothing arrived").unwrap();
        got[..n].to_vec()
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket pair")]
    async fn a_datagram_that_cannot_be_framed_fails_only_once_it_is_first() {
        /// Refuses to frame for port 9.
        struct Refusing;

        impl Encoder for Refusing {
            fn headroom(&self) -> usize {
                1
            }

            fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
                if dst.port() == 9 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                pkt.prepend(1).copy_from_slice(b"+");
                Ok(())
            }
        }

        impl Opener for Refusing {
            fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = connected_relay(&peer, Refusing).await;
        let to = |port| SocketAddr::from(([10, 0, 0, 1], port));
        let batch = [(b"a", 1), (b"b", 9), (b"c", 1)].map(|(payload, port)| Datagram {
            payload,
            dst: to(port),
        });
        let send = |from: usize| {
            let rest = &batch[from..];
            let relay = &relay;
            std::future::poll_fn(move |cx| relay.poll_send_batch(cx, rest))
        };

        assert_eq!(send(0).await.unwrap(), 1);
        assert_eq!(
            send(1).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(arrival(&peer).await, b"+a");
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket pair")]
    async fn only_a_round_of_several_is_framed_beside_its_payloads() {
        /// Marks which of the two framings a datagram took.
        struct Tagged;

        impl Encoder for Tagged {
            fn headroom(&self) -> usize {
                1
            }

            fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
                pkt.prepend(1).copy_from_slice(b"e");
                Ok(())
            }

            fn prefix(&self, _dst: &Address, head: &mut [u8]) -> Option<io::Result<usize>> {
                head[0] = b'p';
                Some(Ok(1))
            }
        }

        impl Opener for Tagged {
            fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = connected_relay(&peer, Tagged).await;
        let dst = SocketAddr::from(([10, 0, 0, 1], 1));
        let batch = [b"x", b"y", b"z"].map(|payload| Datagram { payload, dst });
        let send = |round| {
            let relay = &relay;
            std::future::poll_fn(move |cx| relay.poll_send_batch(cx, round))
        };

        assert_eq!(send(&batch[..2]).await.unwrap(), 2);
        assert_eq!(send(&batch[2..]).await.unwrap(), 1);
        for expected in [b"px", b"py", b"ez"] {
            assert_eq!(arrival(&peer).await, expected);
        }
        relay.close();
        assert_eq!(
            send(&batch[..]).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn a_datagram_near_the_udp_limit_passes_two_relays_whole() {
        let gate = Arc::new(Gate::default());
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        // The room a SOCKS5 relay asks for.
        let relay = |carrier| UdpRelay::with_carrier(carrier, at, Marked(262), None);
        let inner = Arc::new(relay(Carrier::Session(gate.clone())));
        let outer = relay(Carrier::Session(inner));
        let payload = vec![7u8; 65_400];
        let mut packet = PacketBuf::with_headroom(outer.headroom());
        packet.extend_from_slice(&payload);

        let cx = &mut Context::from_waker(Waker::noop());
        let dst = Address::new("example.com", 53);
        assert!(outer.poll_send_with(cx, None, &mut packet, &dst).is_ready());
        assert_eq!(lock(&gate.sent)[0].len(), payload.len() + 2);
    }
}
