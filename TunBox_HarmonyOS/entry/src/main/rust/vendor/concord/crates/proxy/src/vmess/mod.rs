mod cfb;
pub(crate) mod crypto;
pub(crate) mod header;
mod one_shot;
pub(crate) mod stream;

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use concord_common::waiters::Ticket;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketBuf, PacketSession,
    Tasks,
};
use concord_config::proxy::{ProxyDef, VmessOpts};

use self::crypto::{CHUNK, Security};
use self::header::{RequestOptions, RequestTarget, VmessCfg};
use self::stream::{BoxedVmess, ReadHalf, VmessStream, Writer};
use crate::addr_codec::{MAX_ADDR_LEN, PACKET_ADDR};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{StreamOutbox, StreamSession};
use crate::lazy::Kick;
use crate::link::{Flavor, LinkSpec, build_link};
use crate::node::Link;
use crate::util::{invalid_data, lock};
use crate::v2ray::{
    PACKET_ADDR_MAGIC, PacketEncoding, XudpReceiver, XudpSender, parse_packet_encoding,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VmessUdpMode {
    Plain,
    PacketAddr,
    Xudp,
}

fn udp_mode(opts: &VmessOpts) -> VmessUdpMode {
    let parsed = parse_packet_encoding(&opts.packet_encoding);
    if opts.xudp || parsed == Some(PacketEncoding::Xudp) {
        VmessUdpMode::Xudp
    } else if opts.packet_addr || parsed == Some(PacketEncoding::PacketAddr) {
        VmessUdpMode::PacketAddr
    } else {
        VmessUdpMode::Plain
    }
}

struct Vmess {
    info: OutboundInfo,
    link: Link,
    cfg: Arc<VmessCfg>,
    mode: VmessUdpMode,
}

impl Vmess {
    fn stream(&self, io: BoxStream, target: RequestTarget) -> io::Result<BoxedVmess> {
        VmessStream::new(io, self.cfg.clone(), target)
    }
}

#[async_trait]
impl Outbound for Vmess {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    fn reset_sessions(&self) {
        self.link.stack.reset_sessions();
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let io = self.link.open(cx).await?;
        Ok(Box::new(Kick::new(
            self.stream(io, RequestTarget::Tcp(dst.clone()))?,
        )))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let io = self.link.open(cx).await?;
        match self.mode {
            VmessUdpMode::Xudp => {
                let stream = self.stream(io, RequestTarget::Mux)?;
                Ok(Arc::new(StreamSession::new(
                    Box::new(stream),
                    XudpSender::new(cx.source()),
                    XudpReceiver,
                    hint.clone(),
                    self.link.tasks(),
                )))
            }
            VmessUdpMode::PacketAddr => {
                let magic = Address::new(PACKET_ADDR_MAGIC, 443);
                Ok(Arc::new(VmessPackets::new(
                    self.stream(io, RequestTarget::Udp(magic))?,
                    VmessPacketMode::PacketAddr,
                    self.link.tasks(),
                )))
            }
            VmessUdpMode::Plain => Ok(Arc::new(VmessPackets::new(
                self.stream(io, RequestTarget::Udp(hint.clone()))?,
                VmessPacketMode::Fixed(hint.clone()),
                self.link.tasks(),
            ))),
        }
    }

    fn multi_destination_udp(&self) -> bool {
        self.mode != VmessUdpMode::Plain
    }
}

/// Addressing mode for one-chunk-per-datagram VMess UDP sessions.
pub(crate) enum VmessPacketMode {
    Fixed(Address),
    PacketAddr,
}

/// Datagrams that are one VMess chunk each.
pub(crate) struct VmessPackets {
    outbox: StreamOutbox<Writer>,
    reader: Mutex<ReadHalf>,
    mode: VmessPacketMode,
    closed: AtomicBool,
}

impl VmessPackets {
    pub(crate) fn new(stream: BoxedVmess, mode: VmessPacketMode, tasks: &Tasks) -> Self {
        let (reader, io_write, writer) = stream.into_packet_parts();
        VmessPackets {
            outbox: StreamOutbox::new(io_write, writer, tasks),
            reader: Mutex::new(reader),
            mode,
            closed: AtomicBool::new(false),
        }
    }
}

impl PacketSession for VmessPackets {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.outbox.poll_enqueue(cx, ticket, |writer, frames| {
            let addr_len = match &self.mode {
                VmessPacketMode::PacketAddr => PACKET_ADDR.len(dst),
                VmessPacketMode::Fixed(remote) if dst != remote => {
                    return Err(io::Error::other(
                        "udp packet dropped due to mismatched remote address",
                    ));
                }
                VmessPacketMode::Fixed(_) => 0,
            };
            if pkt.len() + addr_len > CHUNK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "datagram larger than a vmess chunk",
                ));
            }
            if addr_len > 0 {
                PACKET_ADDR.write_into(dst, pkt.prepend(addr_len))?;
            }
            writer.seal_datagram(pkt.as_slice(), frames)
        })
    }

    fn poll_recv(&self, cx: &mut Context<'_>, out: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut reader = lock(&self.reader);
        let data = match reader.poll_chunk(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(None)) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
            Poll::Ready(Ok(Some(data))) => data,
        };
        match &self.mode {
            VmessPacketMode::Fixed(remote) => {
                out.extend_from_slice(data);
                Poll::Ready(Ok(remote.clone()))
            }
            VmessPacketMode::PacketAddr => {
                let Some((addr, used)) = PACKET_ADDR.parse(data)? else {
                    return Poll::Ready(Err(invalid_data("short packet-addr packet")));
                };
                out.extend_from_slice(data.get(used..).unwrap_or_default());
                Poll::Ready(Ok(addr))
            }
        }
    }

    fn headroom(&self) -> usize {
        MAX_ADDR_LEN
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.outbox.close();
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &VmessOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let security = Security::parse(&opts.cipher.to_lowercase()).ok_or_else(|| {
        BuildError::invalid(format!("vmess: unsupported security type {}", opts.cipher))
    })?;
    let link = build_link(
        LinkSpec {
            def,
            server: &opts.server,
            port: opts.port,
            tls: &opts.tls,
            transport: &opts.transport,
            flavor: Flavor::Vmess,
        },
        ctx,
    )?;
    let cfg = VmessCfg::new(
        &opts.uuid,
        opts.alter_id,
        security,
        RequestOptions {
            global_padding: opts.global_padding,
            authenticated_length: opts.authenticated_length,
        },
        ctx.clock.clone(),
    );
    Ok(Arc::new(Vmess {
        info: link
            .egress
            .info(OutboundKind::Vmess, &opts.server, opts.port, def.common.udp),
        link,
        cfg: Arc::new(cfg),
        mode: udp_mode(opts),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xudp_wins_over_packet_addr() {
        let mode_for = |packet_addr, xudp, packet_encoding: &str| {
            udp_mode(&VmessOpts {
                packet_addr,
                xudp,
                packet_encoding: packet_encoding.into(),
                ..VmessOpts::default()
            })
        };
        for encoding in ["", "unknown"] {
            assert_eq!(mode_for(false, false, encoding), VmessUdpMode::Plain);
            assert_eq!(mode_for(true, false, encoding), VmessUdpMode::PacketAddr);
            assert_eq!(mode_for(false, true, encoding), VmessUdpMode::Xudp);
            assert_eq!(mode_for(true, true, encoding), VmessUdpMode::Xudp);
        }
        for encoding in ["packetaddr", "packet"] {
            assert_eq!(mode_for(false, false, encoding), VmessUdpMode::PacketAddr);
            assert_eq!(mode_for(true, false, encoding), VmessUdpMode::PacketAddr);
            assert_eq!(mode_for(false, true, encoding), VmessUdpMode::Xudp);
            assert_eq!(mode_for(true, true, encoding), VmessUdpMode::Xudp);
        }
        for packet_addr in [false, true] {
            for xudp in [false, true] {
                assert_eq!(mode_for(packet_addr, xudp, "xudp"), VmessUdpMode::Xudp);
            }
        }
    }

    struct WriteGateState {
        open: bool,
        fail: bool,
        written: Vec<u8>,
        waker: Option<std::task::Waker>,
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

    impl tokio::io::AsyncRead for WriteGate {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for WriteGate {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut state = lock(&self.0);
            if state.fail {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "vmess-writer-reset-marker",
                )));
            }
            if !state.open {
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            state.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let mut state = lock(&self.0);
            if state.fail {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "vmess-writer-reset-marker",
                )));
            }
            if !state.open {
                state.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct PendingRead;

    impl tokio::io::AsyncRead for PendingRead {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl concord_common::Stream for WriteGate {
        concord_common::stream_policy!(own: into_split;
            default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

        fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
            (Box::new(PendingRead), self)
        }
    }

    /// Parses VMess `Security::None` UDP chunks (`[u16 len][PacketAddr + payload]`) after `head_len`.
    fn decode_vmess_packet_addr_chunks(wire: &[u8], head_len: usize) -> Vec<(Address, Vec<u8>)> {
        let mut cursor = head_len;
        let mut out = Vec::new();
        while cursor + 2 <= wire.len() {
            let len = usize::from(u16::from_be_bytes([wire[cursor], wire[cursor + 1]]));
            cursor += 2;
            if cursor + len > wire.len() {
                break;
            }
            let chunk = &wire[cursor..cursor + len];
            cursor += len;
            let (addr, used) = PACKET_ADDR.parse(chunk).unwrap().unwrap();
            out.push((addr, chunk[used..].to_vec()));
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
        let cfg = Arc::new(VmessCfg::new(
            "00000000-0000-0000-0000-000000000001",
            0,
            Security::None,
            RequestOptions::default(),
            Arc::new(std::time::SystemTime::now),
        ));
        let dst = Address::new("1.1.1.1", 53);
        let stream = BoxedVmess::new(
            Box::new(WriteGate(state)),
            cfg,
            RequestTarget::Udp(dst.clone()),
        )
        .unwrap();
        let tasks = crate::testing::test_tasks();
        let session = VmessPackets::new(stream, VmessPacketMode::PacketAddr, &tasks);
        crate::testing::assert_a_dropped_send_withdraws(&session, &dst);
    }

    #[tokio::test]
    async fn vmess_udp_packet_addr_outbox_handles_pending_retry_cancel_and_writer_error() {
        use std::future::poll_fn;
        use std::task::Waker;
        use std::time::{Duration, SystemTime};

        let (exited_tx, exited_rx) = tokio::sync::oneshot::channel();
        let state = Arc::new(Mutex::new(WriteGateState {
            open: true,
            fail: false,
            written: Vec::new(),
            waker: None,
            exited: Some(exited_tx),
        }));
        let cfg = Arc::new(VmessCfg::new(
            "00000000-0000-0000-0000-000000000001",
            0,
            Security::None,
            RequestOptions::default(),
            Arc::new(SystemTime::now),
        ));
        let dst = Address::new("1.1.1.1", 53);
        let stream = BoxedVmess::new(
            Box::new(WriteGate(state.clone())),
            cfg,
            RequestTarget::Udp(dst.clone()),
        )
        .unwrap();
        let tasks = crate::testing::test_tasks();
        let session = VmessPackets::new(stream, VmessPacketMode::PacketAddr, &tasks);
        let mut noop = Context::from_waker(Waker::noop());

        // Send one small packet first so we know exact AEAD request header length on wire.
        let mut init = PacketBuf::with_headroom(session.headroom());
        init.extend_from_slice(b"init");
        assert!(matches!(
            session.poll_send_with(&mut noop, None, &mut init, &dst),
            Poll::Ready(Ok(()))
        ));
        let first_chunk_wire_len = 2 + PACKET_ADDR.len(&dst) + 4;
        let head_len = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let len = lock(&state).written.len();
                if len >= first_chunk_wire_len {
                    break len - first_chunk_wire_len;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("init packet did not drain");

        let fill_until_pending = |tag: u8| {
            let mut cx = Context::from_waker(Waker::noop());
            let mut count = 0usize;
            loop {
                let mut pkt = PacketBuf::with_headroom(session.headroom());
                pkt.extend_from_slice(&[tag; 4096]);
                match session.poll_send_with(&mut cx, None, &mut pkt, &dst) {
                    Poll::Ready(Ok(())) => count += 1,
                    Poll::Pending => break count,
                    Poll::Ready(Err(err)) => panic!("unexpected error while filling: {err}"),
                }
            }
        };

        // (a) Pending retry of the same packet does not double-prepend PACKET_ADDR or duplicate it.
        lock(&state).open = false;
        let mut gate_a = PacketBuf::with_headroom(session.headroom());
        gate_a.extend_from_slice(b"gate-A");
        assert!(matches!(
            session.poll_send_with(&mut noop, None, &mut gate_a, &dst),
            Poll::Ready(Ok(()))
        ));
        tokio::task::yield_now().await;
        let filler_a = fill_until_pending(b'F');

        let mut pkt_a = PacketBuf::with_headroom(session.headroom());
        pkt_a.extend_from_slice(b"packet-A");
        let raw_len = pkt_a.len();
        assert!(
            session
                .poll_send_with(&mut noop, None, &mut pkt_a, &dst)
                .is_pending()
        );
        assert_eq!(
            pkt_a.len(),
            raw_len,
            "Pending must not mutate or prepend PACKET_ADDR onto pkt"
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
        let expected_after_a = 1 + 1 + filler_a + 1;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let packets = decode_vmess_packet_addr_chunks(&lock(&state).written, head_len);
                if packets.len() >= expected_after_a {
                    assert_eq!(packets.len(), expected_after_a);
                    let (addr, body) = packets.last().unwrap();
                    assert_eq!(addr, &dst);
                    assert_eq!(body.as_slice(), b"packet-A");
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("packet-A did not drain");

        // (b) A dropped while Pending; B only gets Ok after its own enqueue and arrives cleanly.
        lock(&state).open = false;
        let mut gate_b = PacketBuf::with_headroom(session.headroom());
        gate_b.extend_from_slice(b"gate-B");
        assert!(matches!(
            session.poll_send_with(&mut noop, None, &mut gate_b, &dst),
            Poll::Ready(Ok(()))
        ));
        tokio::task::yield_now().await;
        let filler_b = fill_until_pending(b'G');

        let mut dropped_a = PacketBuf::with_headroom(session.headroom());
        dropped_a.extend_from_slice(b"dropped-A");
        assert!(
            session
                .poll_send_with(&mut noop, None, &mut dropped_a, &dst)
                .is_pending()
        );
        drop(dropped_a);

        let dst_b = Address::new("8.8.8.8", 53);
        let mut pkt_b = PacketBuf::with_headroom(session.headroom());
        pkt_b.extend_from_slice(b"packet-B");
        assert!(
            session
                .poll_send_with(&mut noop, None, &mut pkt_b, &dst_b)
                .is_pending()
        );

        {
            let mut g = lock(&state);
            g.open = true;
            if let Some(w) = g.waker.take() {
                w.wake();
            }
        }
        poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt_b, &dst_b))
            .await
            .unwrap();
        let expected_after_b = expected_after_a + 1 + filler_b + 1;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let packets = decode_vmess_packet_addr_chunks(&lock(&state).written, head_len);
                if packets.len() >= expected_after_b {
                    assert_eq!(packets.len(), expected_after_b);
                    assert!(packets.iter().all(|(_, b)| b.as_slice() != b"dropped-A"));
                    let (addr, body) = packets.last().unwrap();
                    assert_eq!(addr, &dst_b);
                    assert_eq!(body.as_slice(), b"packet-B");
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("packet-B did not drain");

        // (c) Writer error is reported on the very first poll_send after the writer exits.
        lock(&state).fail = true;
        let mut trigger = PacketBuf::with_headroom(session.headroom());
        trigger.extend_from_slice(b"trigger-err");
        assert!(matches!(
            session.poll_send_with(&mut noop, None, &mut trigger, &dst),
            Poll::Ready(Ok(()))
        ));
        tokio::time::timeout(Duration::from_secs(2), exited_rx)
            .await
            .expect("writer task did not exit after error")
            .expect("writer exit signal dropped");
        let mut probe = PacketBuf::with_headroom(session.headroom());
        probe.extend_from_slice(b"after-err");
        let err = match session.poll_send_with(&mut noop, None, &mut probe, &dst) {
            Poll::Ready(Err(err)) => err,
            other => {
                panic!("first send after writer error must return original error, got {other:?}")
            }
        };
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(
            err.to_string().contains("vmess-writer-reset-marker"),
            "unexpected error message: {err}"
        );
    }

    #[tokio::test]
    async fn vmess_fixed_empty_datagram_does_not_end_session() {
        use std::future::poll_fn;
        use std::time::{Duration, SystemTime};

        use tokio::io::AsyncReadExt;

        use super::crypto::{BodyDecoder, Chunk, legacy_response_decryptor};

        let cases = [
            ("none", RequestOptions::default()),
            ("zero", RequestOptions::default()),
            ("aes-128-cfb", RequestOptions::default()),
            ("aes-128-gcm", RequestOptions::default()),
            ("chacha20-poly1305", RequestOptions::default()),
            (
                "aes-128-gcm",
                RequestOptions {
                    global_padding: true,
                    authenticated_length: true,
                },
            ),
            (
                "chacha20-poly1305",
                RequestOptions {
                    global_padding: true,
                    authenticated_length: true,
                },
            ),
        ];

        for (cipher, options) in cases {
            let security = Security::parse(cipher).expect("valid vmess cipher");
            let (near, mut far) = tokio::io::duplex(64 * 1024);
            let cfg = Arc::new(VmessCfg::new(
                "00000000-0000-0000-0000-000000000001",
                0,
                security,
                options,
                Arc::new(SystemTime::now),
            ));
            let cmd_key = cfg.user;
            let dst = Address::new("1.1.1.1", 53);
            let stream =
                BoxedVmess::new(Box::new(near), cfg, RequestTarget::Udp(dst.clone())).unwrap();
            let request = stream.test_request();
            let tasks = crate::testing::test_tasks();
            let session = VmessPackets::new(stream, VmessPacketMode::Fixed(dst.clone()), &tasks);

            // Empty Fixed datagram first: must emit the complete AEAD handshake header with zero
            // body bytes before the second datagram is even submitted, then B must arrive intact.
            let mut empty = PacketBuf::take();
            poll_fn(|cx| session.poll_send_with(cx, None, &mut empty, &dst))
                .await
                .unwrap();
            let mut first_buf = vec![0u8; 512];
            let first_len = tokio::time::timeout(Duration::from_secs(2), far.read(&mut first_buf))
                .await
                .expect("empty fixed datagram must flush the handshake header")
                .unwrap();
            let first_wire = &first_buf[..first_len];
            assert!(
                !first_wire.is_empty(),
                "handshake header must be emitted on the initial empty datagram for {cipher}"
            );
            assert!(
                stream::tests::strip_aead_handshake(&cmd_key, first_wire).is_empty(),
                "initial empty fixed datagram must emit only the handshake header for {cipher}"
            );

            let mut pkt_b = PacketBuf::from_slice(b"after-empty");
            poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt_b, &dst))
                .await
                .unwrap();
            drop(session);

            let mut body = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), far.read_to_end(&mut body))
                .await
                .expect("wire read timed out")
                .unwrap();
            if security == Security::Legacy {
                legacy_response_decryptor(&request.key, &request.nonce)
                    .unwrap()
                    .decrypt(&mut body)
                    .unwrap();
            }
            let mut decoder = BodyDecoder::new(&request, &request.key, &request.nonce).unwrap();
            let mut cursor = 0;
            let mut received = Vec::new();
            while cursor < body.len() {
                let len_bytes = decoder.length_bytes();
                let mut len_field = body[cursor..cursor + len_bytes].to_vec();
                cursor += len_bytes;
                let frame = decoder.parse_length(&mut len_field).unwrap();
                let mut sealed = body[cursor..cursor + frame.sealed].to_vec();
                cursor += frame.sealed + frame.padding;
                match decoder.open(&mut sealed).unwrap() {
                    Chunk::End => break,
                    Chunk::Data(range) => received.push(sealed[range].to_vec()),
                }
            }
            assert_eq!(
                received,
                vec![b"after-empty".to_vec()],
                "unexpected packets for cipher={cipher} options={options:?}"
            );
        }
    }

    #[tokio::test]
    async fn vmess_native_udp_single_packet_completes_over_gun_with_backpressured_h2_window() {
        use std::future::poll_fn;
        use std::time::{Duration, SystemTime};

        use crate::testing::{gun_window4_client, read_gun_message, send_gun_message};

        tokio::time::timeout(Duration::from_secs(10), async {
            let reply_head = Arc::new(Mutex::new(Vec::<u8>::new()));
            let reply_body = Arc::new(Mutex::new(Vec::<u8>::new()));
            let head_slot = reply_head.clone();
            let body_slot = reply_body.clone();

            let gun = gun_window4_client(move |mut body, mut send| {
                let head_slot = head_slot.clone();
                let body_slot = body_slot.clone();
                Box::pin(async move {
                    let mut buf = Vec::new();
                    let Some(wire) = read_gun_message(&mut body, &mut buf).await else {
                        return;
                    };
                    assert!(wire.len() > 64);
                    let mut resp = concord_common::sync::lock(&head_slot).clone();
                    let chunk = concord_common::sync::lock(&body_slot).clone();
                    resp.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&chunk);
                    send_gun_message(&mut send, &resp);
                    let _ = send.send_data(bytes::Bytes::new(), true);
                })
            })
            .await;

            let dst = Address::new("1.1.1.1", 53);
            let tasks = crate::testing::test_tasks();
            for packet_addr in [false, true] {
                let cfg = Arc::new(VmessCfg::new(
                    "00000000-0000-0000-0000-000000000001",
                    0,
                    Security::None,
                    RequestOptions::default(),
                    Arc::new(SystemTime::now),
                ));
                let raw = gun.dial(&Default::default()).await.unwrap();
                let stream = BoxedVmess::new(raw, cfg, RequestTarget::Udp(dst.clone())).unwrap();
                *concord_common::sync::lock(&reply_head) = stream.test_response_head();
                let mut answer = Vec::new();
                if packet_addr {
                    let len = PACKET_ADDR.len(&dst);
                    answer.resize(len, 0);
                    PACKET_ADDR.write_into(&dst, &mut answer).unwrap();
                }
                answer.extend_from_slice(b"dns-answer");
                *concord_common::sync::lock(&reply_body) = answer;

                let mode = if packet_addr {
                    VmessPacketMode::PacketAddr
                } else {
                    VmessPacketMode::Fixed(dst.clone())
                };
                let session = VmessPackets::new(stream, mode, &tasks);
                let mut pkt = PacketBuf::with_headroom(session.headroom());
                pkt.extend_from_slice(b"dns-query");
                poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt, &dst))
                    .await
                    .unwrap();

                let mut out = PacketBuf::take();
                let from = poll_fn(|cx| session.poll_recv(cx, &mut out)).await.unwrap();
                assert_eq!(from, dst, "packet_addr={packet_addr}");
                assert_eq!(out.as_slice(), b"dns-answer", "packet_addr={packet_addr}");
            }
        })
        .await
        .expect("vmess native udp over gun timed out");
    }
}
