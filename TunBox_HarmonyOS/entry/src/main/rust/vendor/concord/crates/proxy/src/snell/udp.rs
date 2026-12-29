use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use bytes::BytesMut;
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxRead, BoxStream, PacketBuf, PacketSession, Tasks};
use tokio::io::{AsyncRead, ReadBuf};

use super::codec::{Decode, Encode};
use super::frame::{Chunk, MAX_CHUNK, Opener, Scheme, Sealer};
use super::stream::Reply;
use crate::dgram::StreamOutbox;
use crate::util::{invalid_data, lock};

const FORWARD: u8 = 1;
const READ_CHUNK: usize = 17 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    #[cfg(feature = "server")]
    Server,
}

struct SnellWriter<E> {
    sealer: E,
    scratch: Vec<u8>,
}

struct Reader<D> {
    io: BoxRead,
    opener: D,
    input: BytesMut,
    plain: BytesMut,
    reply: Reply,
}

pub(crate) struct SnellPackets<E = Sealer, D = Opener> {
    outbox: StreamOutbox<SnellWriter<E>>,
    reader: Mutex<Reader<D>>,
    closed: AtomicBool,
    role: Role,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "session closed")
}

impl SnellPackets {
    pub(crate) fn new(
        io: BoxStream,
        scheme: Scheme,
        psk: &[u8],
        sealer: Sealer,
        tasks: &Tasks,
    ) -> Self {
        Self::with_codecs(io, sealer, Opener::new(scheme, psk), tasks)
    }
}

impl<E: Encode, D: Decode> SnellPackets<E, D> {
    pub(super) fn with_codecs(io: BoxStream, sealer: E, opener: D, tasks: &Tasks) -> Self {
        Self::build(
            io,
            sealer,
            opener,
            BytesMut::new(),
            BytesMut::new(),
            Role::Client,
            tasks,
        )
    }

    #[cfg(feature = "server")]
    pub(crate) fn server(
        io: BoxStream,
        sealer: E,
        opener: D,
        input: BytesMut,
        plain: BytesMut,
        tasks: &Tasks,
    ) -> Self {
        Self::build(io, sealer, opener, input, plain, Role::Server, tasks)
    }

    fn build(
        io: BoxStream,
        sealer: E,
        opener: D,
        input: BytesMut,
        plain: BytesMut,
        role: Role,
        tasks: &Tasks,
    ) -> Self {
        let (read, write) = io.into_split();
        SnellPackets {
            outbox: StreamOutbox::new(
                write,
                SnellWriter {
                    sealer,
                    scratch: Vec::new(),
                },
                tasks,
            ),
            reader: Mutex::new(Reader {
                io: read,
                opener,
                input,
                plain,
                reply: match role {
                    #[cfg(feature = "server")]
                    Role::Server => Reply::Done,
                    Role::Client => Reply::Start,
                },
            }),
            closed: AtomicBool::new(false),
            role,
        }
    }

    /// Reads the server's reply to the UDP request; v4 servers answer before any packet flows.
    pub(crate) async fn read_reply(&self) -> io::Result<()> {
        std::future::poll_fn(|cx| {
            let mut guard = lock(&self.reader);
            let reader = &mut *guard;
            loop {
                if reader.reply.feed(&mut reader.plain)? {
                    return Poll::Ready(Ok(()));
                }
                ready!(fill(reader, cx))?;
            }
        })
        .await
    }
}

fn fill<D: Decode>(reader: &mut Reader<D>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    loop {
        match reader.opener.open(&mut reader.input, &mut reader.plain)? {
            Some(Chunk::Data) => return Poll::Ready(Ok(())),
            Some(Chunk::Zero) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            None => {}
        }
        let mut chunk = [0u8; READ_CHUNK];
        let mut read = ReadBuf::new(&mut chunk);
        ready!(Pin::new(&mut reader.io).poll_read(cx, &mut read))?;
        if read.filled().is_empty() {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        }
        reader.input.extend_from_slice(read.filled());
    }
}

fn put_destination(out: &mut Vec<u8>, dst: &Address) -> io::Result<()> {
    out.push(FORWARD);
    match dst {
        Address::Domain(host, port) => {
            out.push(
                u8::try_from(host.len())
                    .map_err(|_| invalid_data("snell UDP address too large"))?,
            );
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Address::Socket(addr) => {
            out.push(0);
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(0x04);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(0x06);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    Ok(())
}

fn parse_source(packet: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
    let (ip, rest): (IpAddr, &[u8]) = match packet.first() {
        Some(0x04) => {
            let octets: [u8; 4] = packet
                .get(1..5)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| invalid_data("insufficient UDP length"))?;
            (
                Ipv4Addr::from(octets).into(),
                packet.get(5..).unwrap_or_default(),
            )
        }
        Some(0x06) => {
            let octets: [u8; 16] = packet
                .get(1..17)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| invalid_data("insufficient UDP length"))?;
            (
                Ipv6Addr::from(octets).into(),
                packet.get(17..).unwrap_or_default(),
            )
        }
        _ => return Err(invalid_data("ip version invalid")),
    };
    let port = rest
        .get(..2)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map(u16::from_be_bytes)
        .ok_or_else(|| invalid_data("insufficient UDP length"))?;
    Ok((SocketAddr::new(ip, port), rest.get(2..).unwrap_or_default()))
}

#[cfg(any(test, feature = "server"))]
fn put_udp_response(out: &mut Vec<u8>, from: &Address, payload: &[u8]) -> io::Result<()> {
    let Address::Socket(addr) = from else {
        return Err(invalid_data("snell UDP response address invalid"));
    };
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x06);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

#[cfg(any(test, feature = "server"))]
fn parse_udp_request(packet: &[u8]) -> io::Result<(Address, &[u8])> {
    let Some(&[FORWARD, host_len, ..]) = packet.get(..2) else {
        return Err(invalid_data("snell invalid UDP request"));
    };
    let host_len = usize::from(host_len);
    if host_len != 0 {
        let offset = 2 + host_len;
        if packet.len() <= offset + 2 {
            return Err(invalid_data("snell invalid UDP domain request"));
        }
        let host = std::str::from_utf8(packet.get(2..offset).unwrap_or_default())
            .map_err(|_| invalid_data("snell invalid UDP domain"))?;
        let port = u16::from_be_bytes(
            packet
                .get(offset..offset + 2)
                .and_then(|b| b.try_into().ok())
                .unwrap_or_default(),
        );
        let dst = match host.parse::<IpAddr>() {
            Ok(ip) => Address::Socket(SocketAddr::new(ip.to_canonical(), port)),
            Err(_) => Address::new(host, port),
        };
        return Ok((dst, packet.get(offset + 2..).unwrap_or_default()));
    }
    let (ip, rest): (IpAddr, &[u8]) = match packet.get(2) {
        Some(0x04) => {
            let octets: [u8; 4] = packet
                .get(3..7)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| invalid_data("snell invalid UDP IPv4 request"))?;
            (
                Ipv4Addr::from(octets).into(),
                packet.get(7..).unwrap_or_default(),
            )
        }
        Some(0x06) => {
            let octets: [u8; 16] = packet
                .get(3..19)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| invalid_data("snell invalid UDP IPv6 request"))?;
            (
                Ipv6Addr::from(octets).to_canonical(),
                packet.get(19..).unwrap_or_default(),
            )
        }
        _ => return Err(invalid_data("snell invalid UDP address type")),
    };
    let port = rest
        .get(..2)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map(u16::from_be_bytes)
        .ok_or_else(|| invalid_data("snell invalid UDP IP request"))?;
    Ok((
        Address::Socket(SocketAddr::new(ip, port)),
        rest.get(2..).unwrap_or_default(),
    ))
}

impl<E: Encode, D: Decode> PacketSession for SnellPackets<E, D> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.outbox.poll_enqueue(cx, ticket, |writer, frames| {
            writer.scratch.clear();
            match self.role {
                #[cfg(feature = "server")]
                Role::Server => put_udp_response(&mut writer.scratch, dst, pkt.as_slice())?,
                Role::Client => {
                    put_destination(&mut writer.scratch, dst)?;
                    if writer.scratch.len() + pkt.len() > MAX_CHUNK {
                        return Err(invalid_data("snell UDP payload too large"));
                    }
                    writer.scratch.extend_from_slice(pkt.as_slice());
                }
            }
            writer.sealer.seal_chunk(frames, &writer.scratch)
        })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, out: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(closed()));
        }
        let mut guard = lock(&self.reader);
        let reader = &mut *guard;
        loop {
            if !reader.reply.feed(&mut reader.plain)? {
                ready!(fill(reader, cx))?;
                continue;
            }
            if reader.plain.is_empty() {
                ready!(fill(reader, cx))?;
            }
            let addr = match self.role {
                #[cfg(feature = "server")]
                Role::Server => {
                    let (dst, payload) = parse_udp_request(&reader.plain)?;
                    out.extend_from_slice(payload);
                    dst
                }
                Role::Client => {
                    let (from, payload) = parse_source(&reader.plain)?;
                    out.extend_from_slice(payload);
                    Address::from(from)
                }
            };
            reader.plain.clear();
            return Poll::Ready(Ok(addr));
        }
    }

    fn headroom(&self) -> usize {
        0
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.outbox.close();
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Arc;
    use std::task::Waker;
    use std::time::Duration;

    use concord_common::Stream;
    use tokio::io::AsyncWrite;

    use super::*;
    use crate::testing::{gun_window4_client, read_gun_message, send_gun_message};

    struct WriteGateState {
        open: bool,
        fail: bool,
        written: Vec<u8>,
        waker: Option<Waker>,
        exited: Option<tokio::sync::oneshot::Sender<()>>,
    }

    struct WriteGate(Arc<Mutex<WriteGateState>>);

    impl Drop for WriteGate {
        fn drop(&mut self) {
            if let Some(tx) = lock(&self.0).exited.take() {
                let _ = tx.send(());
            }
        }
    }

    impl AsyncRead for WriteGate {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for WriteGate {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut state = lock(&self.0);
            if state.fail {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "snell-writer-reset-marker",
                )));
            }
            if !state.open {
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            state.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut state = lock(&self.0);
            if state.fail {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "snell-writer-reset-marker",
                )));
            }
            if !state.open {
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct PendingRead;

    impl AsyncRead for PendingRead {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl Stream for WriteGate {
        concord_common::stream_policy!(own: into_split;
            default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

        fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
            (Box::new(PendingRead), self)
        }
    }

    fn decode_snell_packets(wire: &[u8]) -> Vec<Vec<u8>> {
        let mut opener = Opener::new(Scheme::V4, b"psk");
        let mut input = BytesMut::from(wire);
        let mut plain = BytesMut::new();
        let mut out = Vec::new();
        while matches!(
            opener.open(&mut input, &mut plain).unwrap(),
            Some(Chunk::Data)
        ) {
            let (_dst, payload) = parse_udp_request(&plain).unwrap();
            out.push(payload.to_vec());
            plain.clear();
        }
        out
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter() {
        let state = Arc::new(Mutex::new(WriteGateState {
            open: false,
            fail: false,
            written: Vec::new(),
            waker: None,
            exited: None,
        }));
        let session = SnellPackets::new(
            Box::new(WriteGate(state)),
            Scheme::V4,
            b"psk",
            Sealer::new(Scheme::V4, b"psk"),
            &crate::testing::test_tasks(),
        );
        crate::testing::assert_a_dropped_send_withdraws(&session, &Address::new("1.1.1.1", 53));
    }

    #[tokio::test]
    async fn snell_udp_outbox_handles_pending_retry_cancel_and_writer_error() {
        let (exited_tx, exited_rx) = tokio::sync::oneshot::channel();
        let state = Arc::new(Mutex::new(WriteGateState {
            open: false,
            fail: false,
            written: Vec::new(),
            waker: None,
            exited: Some(exited_tx),
        }));
        let tasks = crate::testing::test_tasks();
        let session = SnellPackets::new(
            Box::new(WriteGate(state.clone())),
            Scheme::V4,
            b"psk",
            Sealer::new(Scheme::V4, b"psk"),
            &tasks,
        );
        let dst = Address::new("1.1.1.1", 53);
        let mut noop = Context::from_waker(Waker::noop());

        let fill_until_pending = |tag: u8| {
            let mut cx = Context::from_waker(Waker::noop());
            let mut count = 0usize;
            // First packet wakes the writer task which blocks at WriteGate; further sends fill MAX_QUEUED.
            loop {
                let mut pkt = PacketBuf::from_slice(&[tag; 8192]);
                match session.poll_send_with(&mut cx, None, &mut pkt, &dst) {
                    Poll::Ready(Ok(())) => count += 1,
                    Poll::Pending => break count,
                    Poll::Ready(Err(err)) => panic!("unexpected error while filling: {err}"),
                }
            }
        };

        // (a) Pending retry of the same packet does not duplicate it.
        let mut first = PacketBuf::from_slice(b"probe");
        assert!(matches!(
            session.poll_send_with(&mut noop, None, &mut first, &dst),
            Poll::Ready(Ok(()))
        ));
        tokio::task::yield_now().await;
        let filler_a = fill_until_pending(b'F');
        let mut pkt_a = PacketBuf::from_slice(b"packet-A");
        assert!(
            session
                .poll_send_with(&mut noop, None, &mut pkt_a, &dst)
                .is_pending()
        );

        {
            let mut g = lock(&state);
            g.open = true;
            if let Some(w) = g.waker.take() {
                w.wake();
            }
        }
        poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt_a, &dst))
            .await
            .unwrap();
        // Wait until writer drains pkt_a as well.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let packets = decode_snell_packets(&lock(&state).written);
                if packets.len() > 1 + filler_a {
                    assert_eq!(packets.len(), 1 + filler_a + 1);
                    assert_eq!(packets.last().unwrap().as_slice(), b"packet-A");
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("packet-A did not drain");

        // (b) A dropped while Pending; B only gets Ok after its own enqueue and arrives in order.
        lock(&state).open = false;
        let mut gate_pkt = PacketBuf::from_slice(b"gate-B");
        assert!(matches!(
            session.poll_send_with(&mut noop, None, &mut gate_pkt, &dst),
            Poll::Ready(Ok(()))
        ));
        tokio::task::yield_now().await;
        let filler_b = fill_until_pending(b'G');

        let mut dropped_a = PacketBuf::from_slice(b"dropped-A");
        assert!(
            session
                .poll_send_with(&mut noop, None, &mut dropped_a, &dst)
                .is_pending()
        );
        drop(dropped_a);

        let mut pkt_b = PacketBuf::from_slice(b"packet-B");
        assert!(
            session
                .poll_send_with(&mut noop, None, &mut pkt_b, &dst)
                .is_pending()
        );

        {
            let mut g = lock(&state);
            g.open = true;
            if let Some(w) = g.waker.take() {
                w.wake();
            }
        }
        poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt_b, &dst))
            .await
            .unwrap();
        let expected_total = (1 + filler_a + 1) + (1 + filler_b + 1);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let packets = decode_snell_packets(&lock(&state).written);
                if packets.len() >= expected_total {
                    assert_eq!(packets.len(), expected_total);
                    assert!(packets.iter().all(|p| p.as_slice() != b"dropped-A"));
                    assert_eq!(packets.last().unwrap().as_slice(), b"packet-B");
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("packet-B did not drain");

        // (c) Writer error is reported on the very first poll_send after the writer exits.
        lock(&state).fail = true;
        let mut trigger = PacketBuf::from_slice(b"trigger-err");
        assert!(matches!(
            session.poll_send_with(&mut noop, None, &mut trigger, &dst),
            Poll::Ready(Ok(()))
        ));
        tokio::time::timeout(Duration::from_secs(2), exited_rx)
            .await
            .expect("writer task did not exit after error")
            .expect("writer exit signal dropped");
        let mut probe = PacketBuf::from_slice(b"after-err");
        let err = match session.poll_send_with(&mut noop, None, &mut probe, &dst) {
            Poll::Ready(Err(err)) => err,
            other => {
                panic!("first send after writer error must return original error, got {other:?}")
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(
            err.to_string().contains("snell-writer-reset-marker"),
            "unexpected error message: {err}"
        );
    }

    #[tokio::test]
    async fn snell_udp_single_packet_completes_over_gun_with_backpressured_h2_window() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let gun = gun_window4_client(|mut body, mut send| {
                Box::pin(async move {
                    let mut buf = Vec::new();
                    let mut opener = Opener::new(Scheme::V4, b"psk");
                    let mut input = BytesMut::new();
                    let mut plain = BytesMut::new();
                    loop {
                        let Some(chunk) = read_gun_message(&mut body, &mut buf).await else {
                            return;
                        };
                        input.extend_from_slice(&chunk);
                        if matches!(
                            opener.open(&mut input, &mut plain).unwrap(),
                            Some(Chunk::Data)
                        ) {
                            break;
                        }
                    }
                    let (dst, payload) = parse_udp_request(&plain).unwrap();
                    assert_eq!(dst, Address::new("1.1.1.1", 53));
                    assert_eq!(payload, b"dns-query");

                    let mut reply_plain = vec![0x00]; // Reply::Tunnel
                    put_udp_response(&mut reply_plain, &dst, b"dns-answer").unwrap();
                    let mut sealer = Sealer::new(Scheme::V4, b"psk");
                    let mut wire = Vec::new();
                    sealer.seal_chunk(&mut wire, &reply_plain).unwrap();
                    send_gun_message(&mut send, &wire);
                    let _ = send.send_data(bytes::Bytes::new(), true);
                })
            })
            .await;

            let tasks = crate::testing::test_tasks();
            let stream = gun.dial(&Default::default()).await.unwrap();
            let session = SnellPackets::new(
                stream,
                Scheme::V4,
                b"psk",
                Sealer::new(Scheme::V4, b"psk"),
                &tasks,
            );
            let mut pkt = PacketBuf::from_slice(b"dns-query");
            let dst = Address::new("1.1.1.1", 53);
            poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt, &dst))
                .await
                .unwrap();

            let mut out = PacketBuf::take();
            let from = poll_fn(|cx| session.poll_recv(cx, &mut out)).await.unwrap();
            assert_eq!(from, dst);
            assert_eq!(out.as_slice(), b"dns-answer");
        })
        .await
        .expect("snell udp over gun timed out");
    }
}
