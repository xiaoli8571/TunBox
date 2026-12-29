use std::io::{self, IoSlice};

use crate::attach::{Gather, INLINE_WRITE_SUPPORTED, Socket, try_write};
use crate::seq::Seq;
use crate::stream::ConnId;
use crate::tcp::{Egress, RecvPayload};
use crate::wire::{
    FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN, L4Kind, Parsed, TcpOptions, TcpSegment, parse_packet,
};

use super::TcpStack;

pub(super) struct InlineDone {
    id: ConnId,
    now: u64,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: TcpOptions,
    written: usize,
    tail_len: usize,
    buf: Box<[u8]>,
}

#[derive(Default)]
pub(super) enum InlineSlot {
    #[default]
    Disabled,
    Ready(Box<[u8]>),
    Pending(InlineDone),
}

impl InlineSlot {
    pub(super) fn enable(&mut self, mtu: usize) {
        if matches!(self, InlineSlot::Disabled) {
            *self = InlineSlot::Ready(vec![0u8; mtu].into_boxed_slice());
        }
    }

    pub(super) fn take_pending(&mut self) -> Option<InlineDone> {
        match std::mem::take(self) {
            InlineSlot::Pending(done) => Some(done),
            other => {
                *self = other;
                None
            }
        }
    }

    pub(super) fn disable(&mut self) {
        *self = InlineSlot::Disabled;
    }
}

fn seg_inline_eligible(
    seg: &TcpSegment<'_>,
    expected_seq: Seq,
    room: usize,
    buf_cap: usize,
) -> bool {
    seg.has(FLAG_ACK)
        && !seg.has(FLAG_SYN)
        && !seg.has(FLAG_FIN)
        && !seg.has(FLAG_RST)
        && !seg.payload.is_empty()
        && seg.payload.len() <= room
        && seg.payload.len() <= buf_cap
        && Seq(seg.seq) == expected_seq
}

impl TcpStack {
    /// Writes one in-order TCP payload packet straight to its attached socket using `try_lock`
    /// and a non-blocking write, staging segment facts in the pre-allocated slot for the driver
    /// to commit via the normal receive state machine.
    pub fn try_inline_packet(&mut self, packet: &[u8]) -> bool {
        self.try_inline_packet_with(packet, |socket, payload| {
            try_write(socket, &[IoSlice::new(payload)])
        })
    }

    /// Pre-allocates the single inline RX staging slot on the driver thread when the current
    /// target supports lock-free foreign-thread nonblocking writes.
    pub fn enable_inline_rx(&mut self) {
        if INLINE_WRITE_SUPPORTED {
            self.inline.enable(self.config.tcp.mtu);
        }
    }

    fn commit_inline(&mut self, done: InlineDone, egress: &mut dyn Egress) {
        if let Some(mut conn) = self.take(done.id) {
            let tail = done.buf.get(..done.tail_len).unwrap_or_default();
            let seg = TcpSegment {
                src_port: done.src_port,
                dst_port: done.dst_port,
                seq: done.seq,
                ack: done.ack,
                flags: done.flags,
                window: done.window,
                options: done.options,
                payload: tail,
            };
            let payload = RecvPayload {
                pre_delivered: done.written,
                tail,
            };
            let mut gather = Gather::default();
            gather.bind(&conn.shared);
            self.segment_with(&mut conn, &seg, payload, done.now, &mut gather);
            self.flush(&mut gather);
            self.settle(done.id, conn, egress);
        }
        self.inline = InlineSlot::Ready(done.buf);
    }

    pub(super) fn flush_inline(&mut self, egress: &mut dyn Egress) -> bool {
        let Some(done) = self.inline.take_pending() else {
            return false;
        };
        self.commit_inline(done, egress);
        true
    }

    pub(super) fn flush_inline_with_gather(
        &mut self,
        gather: &mut Gather<'_>,
        egress: &mut dyn Egress,
    ) -> bool {
        if !matches!(self.inline, InlineSlot::Pending(_)) {
            return false;
        }
        self.flush(gather);
        self.flush_inline(egress)
    }

    pub(super) fn claim_pending_inline_for_shutdown(&mut self) {
        let Some(done) = self.inline.take_pending() else {
            return;
        };
        if let Some(slot) = self.slots.get_mut(done.id.index as usize)
            && slot.generation == done.id.generation
            && let Some(conn) = slot.conn.as_deref_mut()
        {
            let mut state = conn.shared.lock();
            conn.tcb
                .commit_received(done.written, done.written, &mut state);
        }
    }

    fn try_inline_packet_with(
        &mut self,
        packet: &[u8],
        write_fn: impl FnOnce(&Socket, &[u8]) -> io::Result<usize>,
    ) -> bool {
        let InlineSlot::Ready(buf) = &self.inline else {
            return false;
        };
        let buf_cap = buf.len();
        let Ok(Parsed::Packet(view)) = parse_packet(packet) else {
            return false;
        };
        if view.kind != L4Kind::Tcp {
            return false;
        }
        let Ok((_, _, seg, Some(index))) = self.lookup_tcp(view.src, view.dst, view.l4) else {
            return false;
        };
        let now = self.now();
        let Some(slot) = self.slots.get(index as usize) else {
            return false;
        };
        let id = ConnId {
            index,
            generation: slot.generation,
        };
        let Some(conn) = slot.conn.as_deref() else {
            return false;
        };
        if !conn.tcb.can_inline_receive()
            || conn.tcb.acks_unsent(seg.ack)
            || conn.tcb.stale_timestamp(&seg)
        {
            return false;
        }
        let expected_seq = conn.tcb.rcv_nxt();
        if !seg_inline_eligible(
            &seg,
            expected_seq,
            conn.tcb.receive_window_room(expected_seq),
            buf_cap,
        ) {
            return false;
        }
        let Some(state) = conn.shared.try_lock() else {
            return false;
        };
        if state.dropped
            || state.error.is_some()
            || state.recv_eof
            || state.attach.is_some()
            || !state.recv.is_empty()
        {
            return false;
        }
        let Some(socket) = state.passthrough.as_deref() else {
            return false;
        };
        if !self.checksum_admits(view.src, view.dst, view.l4) {
            return false;
        }
        let written = match write_fn(socket, seg.payload) {
            Ok(n) if n > 0 => n.min(seg.payload.len()),
            Ok(_) | Err(_) => return false,
        };
        drop(state);

        let InlineSlot::Ready(mut buf) = std::mem::replace(&mut self.inline, InlineSlot::Disabled)
        else {
            unreachable!();
        };
        let rest = seg.payload.get(written..).unwrap_or_default();
        if let Some(dst) = buf.get_mut(..rest.len()) {
            dst.copy_from_slice(rest);
        }
        self.inline = InlineSlot::Pending(InlineDone {
            id,
            now,
            src_port: seg.src_port,
            dst_port: seg.dst_port,
            seq: seg.seq,
            ack: seg.ack,
            flags: seg.flags,
            window: seg.window,
            options: seg.options,
            written,
            tail_len: rest.len(),
            buf,
        });
        true
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "loopback sockets in inline RX unit tests"
)]
mod tests {
    use std::io::{self, ErrorKind, Read};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream as StdTcpStream};
    use std::sync::mpsc;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use concord_common::{Attached, DirectIo, OwnedTcp};
    use tokio::net::TcpStream;

    use super::InlineSlot;
    use crate::wire::{
        DropReason, FLAG_ACK, FLAG_RST, FLAG_SYN, L4Checksum, TcpHeader, TcpOptions, emit_tcp,
        parse_ip, parse_tcp,
    };
    use crate::{Admit, Congestion, Egress, NetStream, StackConfig, TcpInput, TcpStack};

    #[derive(Default)]
    struct Sink(Vec<Vec<u8>>);

    impl Egress for Sink {
        fn send(&mut self, write: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
            let mut buf = vec![0u8; 2048];
            if let Some(n) = write(&mut buf) {
                buf.truncate(n);
                self.0.push(buf);
            }
            true
        }
    }

    struct Harness {
        rt: tokio::runtime::Runtime,
        tcp: TcpStack,
        stream: Option<NetStream>,
        handle: Option<Box<dyn Attached>>,
        peer_sock: StdTcpStream,
        local: SocketAddr,
        remote: SocketAddr,
        client_seq: u32,
        peer_seq: u32,
    }

    fn make_pkt(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        make_stamped_pkt(src, dst, seq, ack, flags, None, payload)
    }

    fn make_stamped_pkt(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        timestamp: Option<u32>,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut raw = vec![0u8; 64 + payload.len()];
        let n = emit_tcp(
            &mut raw,
            &TcpHeader {
                src,
                dst,
                seq,
                ack,
                flags,
                window: 65_535,
            },
            &TcpOptions {
                timestamp: timestamp.map(|value| (value, 0)),
                ..TcpOptions::default()
            },
            payload.len(),
            L4Checksum::Full,
            |body| {
                body.copy_from_slice(payload);
                Some(())
            },
        )
        .unwrap();
        raw.truncate(n);
        raw
    }

    #[test]
    fn a_segment_acknowledging_unsent_data_is_not_written_inline() {
        let mut h = setup(true);
        let payload = b"only-once";
        let bad = make_pkt(
            h.remote,
            h.local,
            h.peer_seq,
            h.client_seq.wrapping_add(1_000),
            FLAG_ACK,
            payload,
        );
        let mut wrote = 0;
        assert!(!h.tcp.try_inline_packet_with(&bad, |_, data| {
            wrote += data.len();
            Ok(data.len())
        }));
        assert_eq!(wrote, 0);
        let mut sink = Sink::default();
        let view = parse_ip(&bad).unwrap();
        {
            let _g = h.rt.enter();
            h.tcp
                .input(view.src, view.dst, view.l4, &mut sink, |_, _| Admit::Reject);
        }
        let conn = h.tcp.slots[0].conn.as_deref().unwrap();
        assert_eq!(conn.tcb.rcv_nxt().0, h.peer_seq);

        let good = make_pkt(
            h.remote,
            h.local,
            h.peer_seq,
            h.client_seq,
            FLAG_ACK,
            payload,
        );
        assert!(h.tcp.try_inline_packet_with(&good, |socket, data| {
            crate::attach::try_write(socket, &[io::IoSlice::new(data)])
        }));
        {
            let _g = h.rt.enter();
            h.tcp.poll(&mut sink);
        }
        let mut got = [0u8; 9];
        h.peer_sock.read_exact(&mut got).unwrap();
        assert_eq!(&got, payload);
        assert_eq!(h.handle.as_ref().unwrap().moved().0, payload.len() as u64);
    }

    #[test]
    fn a_segment_with_a_bad_checksum_is_not_written_inline() {
        for at in [20 + 16, 40] {
            let mut h = setup(true);
            h.tcp.config.verify_tcp_checksum = true;
            let payload = b"only-once";
            let good = make_pkt(
                h.remote,
                h.local,
                h.peer_seq,
                h.client_seq,
                FLAG_ACK,
                payload,
            );
            let mut bad = good.clone();
            bad[at] ^= 1;
            let mut writes = 0;
            assert!(!h.tcp.try_inline_packet_with(&bad, |_, data| {
                writes += 1;
                Ok(data.len())
            }));
            assert_eq!(writes, 0);
            let mut sink = Sink::default();
            let view = parse_ip(&bad).unwrap();
            let result = {
                let _g = h.rt.enter();
                h.tcp
                    .input(view.src, view.dst, view.l4, &mut sink, |_, _| Admit::Reject)
            };
            assert_eq!(result, TcpInput::Dropped(DropReason::Checksum));
            let conn = h.tcp.slots[0].conn.as_deref().unwrap();
            assert_eq!(conn.tcb.rcv_nxt().0, h.peer_seq);

            assert!(h.tcp.try_inline_packet_with(&good, |socket, data| {
                crate::attach::try_write(socket, &[io::IoSlice::new(data)])
            }));
            {
                let _g = h.rt.enter();
                h.tcp.poll(&mut sink);
            }
            let mut got = [0u8; 9];
            h.peer_sock.read_exact(&mut got).unwrap();
            assert_eq!(&got, payload);
        }
    }

    #[test]
    fn a_segment_with_an_older_timestamp_is_not_written_inline() {
        let mut h = setup_stamped(true, Some(100));
        let stale = make_stamped_pkt(
            h.remote,
            h.local,
            h.peer_seq,
            h.client_seq,
            FLAG_ACK,
            Some(50),
            b"stale",
        );
        assert!(
            !h.tcp
                .try_inline_packet_with(&stale, |_, data| Ok(data.len()))
        );
    }

    fn setup(enable_inline: bool) -> Harness {
        setup_stamped(enable_inline, None)
    }

    fn setup_stamped(enable_inline: bool, timestamp: Option<u32>) -> Harness {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let app_std = StdTcpStream::connect(addr).unwrap();
        let (peer_sock, _) = listener.accept().unwrap();
        app_std.set_nonblocking(true).unwrap();
        peer_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 41_000);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 8080);

        let mut tcp = TcpStack::new(StackConfig::default());
        if enable_inline {
            tcp.inline.enable(tcp.config.tcp.mtu);
        }
        let mut stream = tcp.connect(local, remote, Congestion::Cubic).unwrap();
        let mut sink = Sink::default();
        tcp.poll(&mut sink);
        let syn_seq = parse_tcp(parse_ip(&sink.0[0]).unwrap().l4).unwrap().seq;
        let client_seq = syn_seq.wrapping_add(1);
        let peer_iss = 5_000u32;

        let syn_ack = make_stamped_pkt(
            remote,
            local,
            peer_iss,
            client_seq,
            FLAG_SYN | FLAG_ACK,
            timestamp,
            &[],
        );
        let sa_view = parse_ip(&syn_ack).unwrap();
        tcp.input(sa_view.src, sa_view.dst, sa_view.l4, &mut sink, |_, _| {
            Admit::Reject
        });
        let handle = rt.block_on(async {
            let app_tokio = TcpStream::from_std(app_std).unwrap();
            app_tokio.writable().await.unwrap();
            let mut owned = Some(OwnedTcp::new(app_tokio, None));
            let h = stream.attach_owned(&mut owned).unwrap();
            tcp.poll(&mut sink);
            h
        });
        Harness {
            rt,
            tcp,
            stream: Some(stream),
            handle: Some(handle),
            peer_sock,
            local,
            remote,
            client_seq,
            peer_seq: peer_iss.wrapping_add(1),
        }
    }

    fn poll_done_now(handle: &mut Box<dyn Attached>) -> Poll<io::Result<()>> {
        let mut cx = Context::from_waker(Waker::noop());
        handle.poll_done(&mut cx)
    }

    fn ack_and_window(sink: &Sink, expected_ack: u32) -> Option<(u32, u16)> {
        sink.0.iter().find_map(|raw| {
            let seg = parse_tcp(parse_ip(raw).ok()?.l4).ok()?;
            (seg.has(FLAG_ACK) && !seg.has(FLAG_RST) && seg.ack == expected_ack)
                .then_some((seg.ack, seg.window))
        })
    }

    fn find_rst_ack(sink: &Sink) -> Option<u32> {
        sink.0.iter().find_map(|raw| {
            let seg = parse_tcp(parse_ip(raw).ok()?.l4).ok()?;
            seg.has(FLAG_RST).then_some(seg.ack)
        })
    }

    #[test]
    fn try_inline_packet_does_not_block_when_conn_state_is_locked() {
        let h = setup(true);
        let pkt = make_pkt(
            h.remote,
            h.local,
            h.peer_seq,
            h.client_seq,
            FLAG_ACK,
            b"contend!",
        );
        let index = *h.tcp.by_addr.get(&(h.local, h.remote)).unwrap();
        let shared = h.tcp.slots[index as usize]
            .conn
            .as_ref()
            .unwrap()
            .shared
            .clone();
        let _held = shared.lock();

        let (tx, rx) = mpsc::sync_channel(1);
        let mut tcp = h.tcp;
        let worker = std::thread::spawn(move || {
            let consumed = tcp.try_inline_packet_with(&pkt, |_, data| Ok(data.len()));
            let pending = matches!(tcp.inline, InlineSlot::Pending(_));
            let _ = tx.send((consumed, pending));
        });
        let (consumed, pending) = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("try_inline_packet blocked while connection SharedState was locked");
        assert!(!consumed);
        assert!(!pending);
        drop(_held);
        worker.join().unwrap();
    }

    #[test]
    fn repeated_enable_inline_rx_preserves_pending_delivery() {
        let mut h = setup(true);
        let payload = b"keep-pending";
        let pkt = make_pkt(
            h.remote,
            h.local,
            h.peer_seq,
            h.client_seq,
            FLAG_ACK,
            payload,
        );
        // Repeated enable while Ready must keep Ready intact.
        let mtu = h.tcp.config.tcp.mtu;
        h.tcp.enable_inline_rx();
        h.tcp.inline.enable(mtu);
        assert!(matches!(h.tcp.inline, InlineSlot::Ready(_)));

        // Stage a partial inline write into Pending, then call both public and internal enable.
        assert!(h.tcp.try_inline_packet_with(&pkt, |socket, data| {
            crate::attach::try_write(socket, &[io::IoSlice::new(&data[..4])])
        }));
        assert!(matches!(h.tcp.inline, InlineSlot::Pending(_)));
        h.tcp.enable_inline_rx();
        h.tcp.inline.enable(mtu);
        assert!(
            matches!(h.tcp.inline, InlineSlot::Pending(_)),
            "repeated enable must never overwrite Pending"
        );

        let mut sink = Sink::default();
        {
            let _g = h.rt.enter();
            h.tcp.poll(&mut sink);
        }
        assert!(matches!(h.tcp.inline, InlineSlot::Ready(_)));
        let mut got = [0u8; 12];
        h.peer_sock.read_exact(&mut got).unwrap();
        assert_eq!(&got, payload);
        let expected_ack = h.peer_seq.wrapping_add(payload.len() as u32);
        let (_, win) = ack_and_window(&sink, expected_ack).expect("ACK missing after enable");
        assert!(win > 0);
        assert_eq!(h.handle.as_ref().unwrap().moved().0, 12);
    }

    #[test]
    fn inline_write_results_zero_wouldblock_err_and_partial_match_normal_ack_and_window() {
        let payload = b"hello-world!";

        // Idle poll when InlineSlot::Ready must not disable the slot.
        {
            let mut h = setup(true);
            let mut sink = Sink::default();
            {
                let _g = h.rt.enter();
                h.tcp.poll(&mut sink);
            }
            assert!(matches!(h.tcp.inline, InlineSlot::Ready(_)));
        }

        // Each negative write outcome gets its own independent connection: verify no bytes or
        // protocol progress on decline, then deliver via normal input() and match reference.
        type InlineWriteFn = fn(&crate::attach::Socket, &[u8]) -> io::Result<usize>;
        let negative_cases: [InlineWriteFn; 3] = [
            |_, _| Ok(0),
            |_, _| Err(ErrorKind::WouldBlock.into()),
            |_, _| Err(ErrorKind::BrokenPipe.into()),
        ];
        for write_fn in negative_cases {
            let mut h = setup(true);
            let mut ref_h = setup(false);
            let pkt = make_pkt(
                h.remote,
                h.local,
                h.peer_seq,
                h.client_seq,
                FLAG_ACK,
                payload,
            );
            assert!(!h.tcp.try_inline_packet_with(&pkt, write_fn));
            assert!(matches!(h.tcp.inline, InlineSlot::Ready(_)));
            h.peer_sock.set_nonblocking(true).unwrap();
            let mut probe = [0u8; 16];
            assert_eq!(
                h.peer_sock.read(&mut probe).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            h.peer_sock.set_nonblocking(false).unwrap();
            let conn = h.tcp.slots[0].conn.as_deref().unwrap();
            assert_eq!(conn.tcb.rcv_nxt().0, h.peer_seq);

            let mut sink = Sink::default();
            let v = parse_ip(&pkt).unwrap();
            {
                let _g = h.rt.enter();
                h.tcp
                    .input(v.src, v.dst, v.l4, &mut sink, |_, _| Admit::Reject);
                h.tcp.poll(&mut sink);
            }
            let mut got = [0u8; 12];
            h.peer_sock.read_exact(&mut got).unwrap();
            assert_eq!(&got, payload);

            let mut ref_sink = Sink::default();
            let ref_pkt = make_pkt(
                ref_h.remote,
                ref_h.local,
                ref_h.peer_seq,
                ref_h.client_seq,
                FLAG_ACK,
                payload,
            );
            let rv = parse_ip(&ref_pkt).unwrap();
            {
                let _g = ref_h.rt.enter();
                ref_h
                    .tcp
                    .input(rv.src, rv.dst, rv.l4, &mut ref_sink, |_, _| Admit::Reject);
                ref_h.tcp.poll(&mut ref_sink);
            }
            let mut ref_got = [0u8; 12];
            ref_h.peer_sock.read_exact(&mut ref_got).unwrap();
            assert_eq!(&ref_got, payload);

            let expected_ack = h.peer_seq.wrapping_add(payload.len() as u32);
            let got_aw = ack_and_window(&sink, expected_ack).expect("fallback ACK missing");
            let ref_aw = ack_and_window(&ref_sink, expected_ack).expect("normal ACK missing");
            assert_eq!(got_aw, ref_aw, "fallback ACK/window must match normal path");
            assert!(got_aw.1 > 0, "fallback ACK must advertise positive window");
            h.tcp.shutdown(&mut Sink::default());
            ref_h.tcp.shutdown(&mut Sink::default());
            assert_eq!(h.handle.as_ref().unwrap().moved().0, 12);
            assert_eq!(ref_h.handle.as_ref().unwrap().moved().0, 12);
        }

        // Controlled positive partial write of 5/12 bytes on an independent connection.
        let mut h = setup(true);
        let mut ref_h = setup(false);
        let pkt = make_pkt(
            h.remote,
            h.local,
            h.peer_seq,
            h.client_seq,
            FLAG_ACK,
            payload,
        );
        let consumed = h.tcp.try_inline_packet_with(&pkt, |socket, data| {
            crate::attach::try_write(socket, &[io::IoSlice::new(&data[..5])])
        });
        assert!(consumed);
        assert!(matches!(h.tcp.inline, InlineSlot::Pending(_)));

        let mut prefix = [0u8; 5];
        h.peer_sock.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"hello");

        let mut sink = Sink::default();
        {
            let _g = h.rt.enter();
            h.tcp.poll(&mut sink);
        }
        let mut tail = [0u8; 7];
        h.peer_sock.read_exact(&mut tail).unwrap();
        assert_eq!(&tail, b"-world!");

        let mut ref_sink = Sink::default();
        let ref_pkt = make_pkt(
            ref_h.remote,
            ref_h.local,
            ref_h.peer_seq,
            ref_h.client_seq,
            FLAG_ACK,
            payload,
        );
        let rv = parse_ip(&ref_pkt).unwrap();
        {
            let _g = ref_h.rt.enter();
            ref_h
                .tcp
                .input(rv.src, rv.dst, rv.l4, &mut ref_sink, |_, _| Admit::Reject);
            ref_h.tcp.poll(&mut ref_sink);
        }
        let mut ref_got = [0u8; 12];
        ref_h.peer_sock.read_exact(&mut ref_got).unwrap();
        assert_eq!(&ref_got, payload);

        let expected_ack = h.peer_seq.wrapping_add(payload.len() as u32);
        let got_aw = ack_and_window(&sink, expected_ack).expect("inline ACK missing");
        let ref_aw = ack_and_window(&ref_sink, expected_ack).expect("normal ACK missing");
        assert_eq!(got_aw, ref_aw, "inline ACK/window must match normal path");
        assert_eq!(h.handle.as_ref().unwrap().moved().0, 12);
        ref_h.tcp.shutdown(&mut Sink::default());
        assert_eq!(ref_h.handle.as_ref().unwrap().moved().0, 12);
    }

    #[test]
    fn pending_inline_commits_before_same_connection_next_segment() {
        let mut h = setup(true);
        let p1 = b"hello-world!";
        let p2 = b"next-seg";
        let pkt1 = make_pkt(h.remote, h.local, h.peer_seq, h.client_seq, FLAG_ACK, p1);
        let pkt2 = make_pkt(
            h.remote,
            h.local,
            h.peer_seq.wrapping_add(p1.len() as u32),
            h.client_seq,
            FLAG_ACK,
            p2,
        );

        assert!(h.tcp.try_inline_packet_with(&pkt1, |socket, data| {
            crate::attach::try_write(socket, &[io::IoSlice::new(&data[..5])])
        }));
        assert!(matches!(h.tcp.inline, InlineSlot::Pending(_)));

        // Deliver next segment directly BEFORE poll(): Pending must flush first inside input().
        let mut sink = Sink::default();
        let v2 = parse_ip(&pkt2).unwrap();
        {
            let _g = h.rt.enter();
            h.tcp
                .input(v2.src, v2.dst, v2.l4, &mut sink, |_, _| Admit::Reject);
        }
        // Assert BEFORE the first poll() that Pending was already claimed and rcv_nxt crossed
        // both segments without falling into OOO buffering.
        assert!(
            matches!(h.tcp.inline, InlineSlot::Ready(_)),
            "Pending must be claimed during input() before poll()"
        );
        let expected_ack = h.peer_seq.wrapping_add(20);
        let conn = h.tcp.slots[0].conn.as_deref().unwrap();
        assert_eq!(
            conn.tcb.rcv_nxt().0,
            expected_ack,
            "rcv_nxt must already cover both segments before poll()"
        );
        let mut got = [0u8; 20];
        h.peer_sock.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello-world!next-seg");

        {
            let _g = h.rt.enter();
            h.tcp.poll(&mut sink);
        }
        let (_, win) = ack_and_window(&sink, expected_ack).expect("combined ACK missing");
        assert!(win > 0);
        h.tcp.shutdown(&mut Sink::default());
        assert_eq!(h.handle.as_ref().unwrap().moved().0, 20);
    }

    #[test]
    fn pending_inline_stream_drop_only_accounts_prefix_and_matches_normal_path() {
        // Subcase A: full inline write, then drop ONLY stream (keep attachment handle alive).
        let mut full_h = setup(true);
        let mut norm_full = setup(false);
        let payload = b"full-segment";
        let pkt = make_pkt(
            full_h.remote,
            full_h.local,
            full_h.peer_seq,
            full_h.client_seq,
            FLAG_ACK,
            payload,
        );
        assert!(full_h.tcp.try_inline_packet_with(&pkt, |socket, data| {
            crate::attach::try_write(socket, &[io::IoSlice::new(data)])
        }));
        full_h.stream.take();

        let mut full_sink = Sink::default();
        {
            let _g = full_h.rt.enter();
            full_h.tcp.poll(&mut full_sink);
        }

        // Normal reference: full segment delivered, then ONLY stream dropped, then poll.
        let norm_pkt = make_pkt(
            norm_full.remote,
            norm_full.local,
            norm_full.peer_seq,
            norm_full.client_seq,
            FLAG_ACK,
            payload,
        );
        let nv = parse_ip(&norm_pkt).unwrap();
        let mut norm_sink = Sink::default();
        {
            let _g = norm_full.rt.enter();
            norm_full
                .tcp
                .input(nv.src, nv.dst, nv.l4, &mut norm_sink, |_, _| Admit::Reject);
            norm_full.stream.take();
            norm_full.tcp.poll(&mut norm_sink);
        }

        assert_eq!(find_rst_ack(&norm_sink), None);
        assert_eq!(
            find_rst_ack(&full_sink),
            None,
            "full inline write + stream drop must not emit spurious RST"
        );
        assert_eq!(
            full_h.handle.as_ref().unwrap().moved().0,
            payload.len() as u64
        );
        assert_eq!(
            norm_full.handle.as_ref().unwrap().moved().0,
            payload.len() as u64
        );
        let expected_ack = full_h.peer_seq.wrapping_add(payload.len() as u32);
        assert!(ack_and_window(&full_sink, expected_ack).is_some());

        // Subcase B: positive partial inline write (5/12 bytes), then drop ONLY stream.
        let mut part_h = setup(true);
        let pkt_p = make_pkt(
            part_h.remote,
            part_h.local,
            part_h.peer_seq,
            part_h.client_seq,
            FLAG_ACK,
            payload,
        );
        assert!(part_h.tcp.try_inline_packet_with(&pkt_p, |socket, data| {
            crate::attach::try_write(socket, &[io::IoSlice::new(&data[..5])])
        }));
        part_h.stream.take();

        let mut part_sink = Sink::default();
        {
            let _g = part_h.rt.enter();
            part_h.tcp.poll(&mut part_sink);
        }
        let rst_ack = find_rst_ack(&part_sink).expect("partial write + stream drop must RST");
        assert_eq!(
            rst_ack,
            part_h.peer_seq.wrapping_add(5),
            "RST ack must include the 5 already-written prefix bytes"
        );
        assert_eq!(
            part_h.handle.as_ref().unwrap().moved().0,
            5,
            "attachment moved() must count the 5 already-written prefix bytes"
        );
        assert!(matches!(
            poll_done_now(part_h.handle.as_mut().unwrap()),
            Poll::Ready(Err(err)) if err.kind() == ErrorKind::ConnectionAborted
        ));
    }

    #[test]
    fn pending_inline_stack_shutdown_accounts_prefix_for_full_and_partial() {
        let payload = b"shutdown-12!";
        for write_len in [payload.len(), 5usize] {
            let mut h = setup(true);
            let pkt = make_pkt(
                h.remote,
                h.local,
                h.peer_seq,
                h.client_seq,
                FLAG_ACK,
                payload,
            );
            assert!(h.tcp.try_inline_packet_with(&pkt, |socket, data| {
                crate::attach::try_write(socket, &[io::IoSlice::new(&data[..write_len])])
            }));
            // Shut down stack BEFORE next poll(): already-written prefix must not be lost.
            h.tcp.shutdown(&mut Sink::default());
            let mut got = vec![0u8; write_len];
            h.peer_sock.read_exact(&mut got).unwrap();
            assert_eq!(&got, &payload[..write_len]);
            assert_eq!(
                h.handle.as_ref().unwrap().moved().0,
                write_len as u64,
                "shutdown must credit {write_len} already-written prefix bytes to attachment handle"
            );
            assert!(matches!(
                poll_done_now(h.handle.as_mut().unwrap()),
                Poll::Ready(Err(err)) if err.kind() == ErrorKind::ConnectionReset
            ));
        }
    }
}
