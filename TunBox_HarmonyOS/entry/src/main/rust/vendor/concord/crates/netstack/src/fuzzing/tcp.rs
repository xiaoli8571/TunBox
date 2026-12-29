use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Weak;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{Input, STEPS, pick};
use crate::seq::Seq;
use crate::stream::{ConnId, Shared};
use crate::wire::{
    FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN, L4Checksum, Parsed, TcpHeader, TcpOptions, TcpSegment,
    emit_tcp, parse_packet, parse_tcp, tcp_checksum_ok,
};
use crate::{Admit, Congestion, Egress, NetStream, StackConfig, TcpStack};

const TUPLES: usize = 4;
/// Payload sizes a peer segment takes: empty, odd, the IPv4 default MSS (RFC 9293 §3.7.1),
/// one Ethernet MSS with and without timestamps, and two of them.
const SEGMENT_LENS: [usize; 8] = [0, 1, 7, 100, 536, 1448, 1460, 2920];
/// Application write sizes, from one byte to past the stack's unsent limit.
const WRITE_LENS: [usize; 8] = [1, 7, 100, 1460, 4096, 16_384, 65_536, 600_000];
const READ_LENS: [usize; 4] = [1, 100, 1460, 65_536];
/// The receive buffer the acceptance tests use to reach a full window in a few segments.
const SMALL_RECV_BUFFER: usize = 4 * 1460;
/// The connection limit the eviction tests use.
const SMALL_MAX_CONNECTIONS: usize = 3;
/// The device segment size the GSO transfer tests use.
const SEGMENT_LIMIT: usize = 16 << 10;
/// Turns given to a silent peer before every connection must have given up. Each way out
/// takes at most a few dozen timer firings (`RETRANSMIT_LIMIT`, `SYN_ATTEMPTS`,
/// `KEEPALIVE_PROBES`, then `TIME_WAIT`); a connection still there after this many keeps a
/// timer that never gives up.
const DRAIN_STEPS: usize = 10_000;

/// What a run reached, so a seed can be checked to reach what it was written for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Summary {
    pub accepted: usize,
    pub connected: usize,
    pub read: u64,
    pub written: u64,
}

/// Feeds the stack segments, clock steps and application calls read from `data`, checking
/// after every step what any TCP endpoint keeps whatever its peer sends: acknowledgments and
/// the offered window never go back, it sends only what its application wrote, it delivers
/// each byte in order, its buffers stay within their caps, and once the application lets go
/// and the peer falls silent every connection ends and frees its state. Fails only when the
/// clock the run needs cannot be built.
pub fn segments(data: &[u8]) -> io::Result<()> {
    run(data).map(drop)
}

pub(super) fn run(data: &[u8]) -> io::Result<Summary> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?;
    let mut input = Input(data);
    let run = Run::new(&mut input);
    Ok(runtime.block_on(run.go(input)))
}

/// The peer and stack ends of each connection the fuzzer can address.
fn tuple(index: usize) -> (SocketAddr, SocketAddr) {
    let v4 = |a, b, c, d, port| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), port);
    let v6 = |last, port| {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
            port,
        )
    };
    match index % TUPLES {
        0 => (v4(198, 51, 100, 2, 40_000), v4(192, 0, 2, 1, 80)),
        1 => (v4(198, 51, 100, 2, 40_001), v4(192, 0, 2, 1, 80)),
        2 => (v6(2, 40_000), v6(1, 443)),
        _ => (v4(198, 51, 100, 3, 40_002), v4(192, 0, 2, 1, 443)),
    }
}

fn tuple_of(peer: SocketAddr, stack: SocketAddr) -> Option<usize> {
    (0..TUPLES).find(|&index| tuple(index) == (peer, stack))
}

fn peer_byte(seq: u32) -> u8 {
    let [a, b, c, d] = seq.to_le_bytes();
    a ^ b ^ c ^ d
}

fn app_byte(offset: u64) -> u8 {
    let [a, b, c, ..] = offset.to_le_bytes();
    a ^ b ^ c ^ 0x5a
}

#[derive(Default)]
struct Wire {
    packets: Vec<Vec<u8>>,
    room: Option<usize>,
    mtu: usize,
    segment_limit: usize,
}

impl Wire {
    fn push(&mut self, room: usize, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        if self.room.is_some_and(|room| self.packets.len() >= room) {
            return false;
        }
        let mut buf = vec![0u8; room];
        let Some(len) = build(&mut buf) else {
            panic!("the stack could not build a packet in {room} bytes");
        };
        buf.truncate(len);
        self.packets.push(buf);
        true
    }
}

impl Egress for Wire {
    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        self.push(self.mtu, build)
    }

    fn segment_limit(&self) -> usize {
        self.segment_limit
    }

    fn send_segmented(
        &mut self,
        _segment: u16,
        build: &mut dyn FnMut(&mut [u8]) -> Option<usize>,
    ) -> bool {
        self.push(usize::from(u16::MAX), build)
    }
}

#[derive(Clone, Copy, Default)]
struct Peer {
    isn: u32,
    next: u32,
    ts: u32,
    echo: u32,
}

/// One connection of the stack, as its segments and the peer's show it.
#[derive(Default)]
struct Record {
    iss: Option<u32>,
    irs: Option<u32>,
    /// The window scale the stack offered in its SYN, once a SYN was seen.
    offered_scale: Option<Option<u8>>,
    /// Whether the peer's SYN offered a window scale.
    peer_scaled: Option<bool>,
    max_ack: Option<u32>,
    edge: Option<u32>,
    /// The end of the furthest sequence the stack has sent.
    sent: Option<u32>,
    app: Option<usize>,
    /// Payload that does not follow `peer_byte` reached the connection, so what it delivers
    /// is no longer known.
    foreign: bool,
}

struct App {
    io: Option<NetStream>,
    conn: ConnId,
    read: u64,
    written: u64,
    closed: bool,
}

struct Run {
    stack: TcpStack,
    wire: Wire,
    congestion: Congestion,
    peer_scale: [bool; TUPLES],
    peer_ts: [bool; TUPLES],
    peers: [Peer; TUPLES],
    records: HashMap<ConnId, Record>,
    /// The connection last seen on each tuple, which keeps its packets after it is gone.
    last: [Option<ConnId>; TUPLES],
    /// The initial sequence and sent end the stack last showed on each tuple, which the
    /// peer acknowledges until a new connection there has sent anything seen.
    shown: [(Option<u32>, Option<u32>); TUPLES],
    apps: Vec<App>,
    admit: Admit,
    deadline: Option<u64>,
    owned: Vec<Weak<Shared>>,
    summary: Summary,
}

impl Run {
    fn new(input: &mut Input<'_>) -> Self {
        let setup = input.u8();
        let features = input.u8();
        let mut config = StackConfig::default();
        if setup & 1 != 0 {
            config.tcp.recv_buffer = SMALL_RECV_BUFFER;
        }
        if setup & 2 != 0 {
            config.max_connections = SMALL_MAX_CONNECTIONS;
        }
        let wire = Wire {
            mtu: config.tcp.mtu,
            segment_limit: if setup & 4 != 0 { SEGMENT_LIMIT } else { 0 },
            ..Wire::default()
        };
        let congestion = match setup >> 3 & 3 {
            1 => Congestion::Reno,
            2 => Congestion::Bbr,
            _ => Congestion::Cubic,
        };
        let mut peers = [Peer::default(); TUPLES];
        for (index, peer) in peers.iter_mut().enumerate() {
            peer.isn = (index as u32).wrapping_mul(0x4000_0000).wrapping_sub(1000);
            peer.next = peer.isn.wrapping_add(1);
        }
        Run {
            stack: TcpStack::new(config),
            wire,
            congestion,
            peer_scale: std::array::from_fn(|index| features >> index & 1 != 0),
            peer_ts: std::array::from_fn(|index| features >> (index + 4) & 1 != 0),
            peers,
            records: HashMap::new(),
            last: [None; TUPLES],
            shown: [(None, None); TUPLES],
            apps: Vec::new(),
            admit: Admit::Accept(0),
            deadline: None,
            owned: Vec::new(),
            summary: Summary::default(),
        }
    }

    async fn go(mut self, mut input: Input<'_>) -> Summary {
        while !input.is_empty() {
            let op = input.u8();
            let arg = usize::from(op >> 4);
            match op & 0x0f {
                0 => self.segment(arg % TUPLES, &mut input),
                1 => {
                    advance(pick(&STEPS, arg)).await;
                    self.poll();
                }
                2 => {
                    if let Some(at) = self.deadline {
                        advance(at.saturating_sub(self.stack.now())).await;
                    }
                    self.poll();
                }
                4 => self.read(arg, pick(&READ_LENS, input.u8())),
                5 => self.write(arg, pick(&WRITE_LENS, input.u8())),
                6 => self.shutdown(arg),
                7 => self.release(arg),
                8 => self.connect(arg % TUPLES),
                9 => self.wire.room = (arg != 15).then_some(arg),
                10 => {
                    self.admit = match arg % 3 {
                        0 => Admit::Accept(arg as u32),
                        1 => Admit::Reject,
                        _ => Admit::Drop,
                    }
                }
                11 => self.raw(arg % TUPLES, &mut input),
                _ => self.poll(),
            }
            self.settle();
        }
        self.drain().await
    }

    fn poll(&mut self) {
        self.deadline = self.stack.poll(&mut self.wire);
    }

    fn conn_at(&self, index: usize) -> Option<ConnId> {
        let (peer, local) = tuple(index);
        self.stack.conn_at(local, peer)
    }

    fn settle(&mut self) {
        for packet in std::mem::take(&mut self.wire.packets) {
            self.observe(&packet);
        }
        while let Some(accepted) = self.stack.take_accepted() {
            self.summary.accepted += 1;
            let conn = accepted.stream.conn_id();
            self.records.entry(conn).or_default().app = Some(self.apps.len());
            self.apps.push(App {
                io: Some(accepted.stream),
                conn,
                read: 0,
                written: 0,
                closed: false,
            });
        }
        self.stack.audit(&mut self.owned);
    }

    /// Hands the stack a segment from the peer of `index` and learns what it opened: a
    /// connection that appears on a SYN starts at that SYN, and an active one opens on the
    /// first SYN-ACK to acknowledge the SYN it was seen to send.
    fn deliver(&mut self, index: usize, l4: &[u8], seg: Option<&TcpSegment<'_>>) {
        let before = self.conn_at(index);
        if let Some(seg) = seg
            && seg.flags & (FLAG_SYN | FLAG_ACK | FLAG_RST) == FLAG_SYN | FLAG_ACK
            && let Some(record) = before.and_then(|conn| self.records.get_mut(&conn))
            && record.irs.is_none()
            && record.iss.is_some_and(|iss| iss.wrapping_add(1) == seg.ack)
        {
            record.irs = Some(seg.seq);
            record.peer_scaled = Some(seg.options.window_scale.is_some());
        }
        let (peer, stack) = tuple(index);
        let admit = self.admit;
        self.stack
            .input(peer.ip(), stack.ip(), l4, &mut self.wire, |_, _| admit);
        let after = self.conn_at(index);
        let Some(conn) = after else {
            return;
        };
        if let Some(slot) = self.last.get_mut(index) {
            *slot = Some(conn);
        }
        if after != before
            && let Some(seg) = seg
            && seg.flags & (FLAG_SYN | FLAG_ACK | FLAG_RST) == FLAG_SYN
        {
            let record = self.records.entry(conn).or_default();
            record.irs = Some(seg.seq);
            record.peer_scaled = Some(seg.options.window_scale.is_some());
        }
        if let Some(seg) = seg {
            let foreign = (0u32..)
                .zip(seg.payload)
                .any(|(at, &byte)| byte != peer_byte(seg.seq.wrapping_add(at)));
            if foreign {
                for conn in [before, after].into_iter().flatten() {
                    self.records.entry(conn).or_default().foreign = true;
                }
            }
        }
    }

    fn segment(&mut self, index: usize, input: &mut Input<'_>) {
        let mut flags = input.u8() & 0x3f;
        let delta = input.u16() as i16 as u32;
        let ack_mode = input.u8();
        let window = input.u16();
        let len = pick(&SEGMENT_LENS, input.u8());
        let opts = input.u8();
        let syn = flags & FLAG_SYN != 0;
        let (iss, sent) = self.ack_base(index);
        let base = sent.unwrap_or_default();
        let ack = match ack_mode & 3 {
            0 => base,
            1 => base.wrapping_sub(u32::from(input.u16())),
            2 => iss.map_or(0, |iss| iss.wrapping_add(1)),
            _ => input.u32(),
        };
        let scale = self.peer_scale.get(index).copied().unwrap_or_default();
        let stamps = self.peer_ts.get(index).copied().unwrap_or_default();
        let Some(peer) = self.peers.get_mut(index) else {
            return;
        };
        let mut options = TcpOptions::default();
        let (seq, len) = if syn {
            flags &= !FLAG_FIN;
            if opts & 1 != 0 {
                peer.isn = peer.isn.wrapping_add(0x1000_0000).wrapping_add(delta);
            }
            if opts & 2 != 0 {
                options.mss = Some(if opts & 4 != 0 { 536 } else { 1460 });
            }
            options.sack_permitted = opts & 8 != 0;
            if scale {
                options.window_scale = Some(input.u8() % 15);
            }
            (peer.isn, 0)
        } else {
            let blocks = opts >> 4 & 3;
            for slot in options.sack.iter_mut().take(usize::from(blocks)) {
                let left = base.wrapping_sub(u32::from(input.u16()));
                *slot = (left, left.wrapping_add(u32::from(input.u16())));
            }
            options.sack_len = blocks;
            (peer.next.wrapping_add(delta), len)
        };
        if stamps {
            let value = if opts & 0x40 != 0 {
                peer.ts.wrapping_sub(u32::from(input.u16()))
            } else {
                peer.ts = peer.ts.wrapping_add(1);
                peer.ts
            };
            options.timestamp = Some((value, peer.echo));
        }
        let end = seq
            .wrapping_add(len as u32)
            .wrapping_add(u32::from(flags & (FLAG_SYN | FLAG_FIN) != 0));
        if syn || Seq(end).gt(Seq(peer.next)) {
            peer.next = end;
        }
        let (peer_addr, stack_addr) = tuple(index);
        let header = TcpHeader {
            src: peer_addr,
            dst: stack_addr,
            seq,
            ack,
            flags,
            window,
        };
        let mut packet = vec![0u8; 128 + len];
        let fill = |body: &mut [u8]| {
            for (offset, byte) in body.get_mut(..len)?.iter_mut().enumerate() {
                *byte = peer_byte(seq.wrapping_add(offset as u32));
            }
            Some(())
        };
        let Some(packet) = emit_tcp(&mut packet, &header, &options, len, L4Checksum::Full, fill)
            .and_then(|packet_len| packet.get(..packet_len))
        else {
            panic!("the harness could not build its segment");
        };
        let Ok(Parsed::Packet(view)) = parse_packet(packet) else {
            panic!("the harness built a packet it cannot parse");
        };
        let Ok(seg) = parse_tcp(view.l4) else {
            panic!("the harness built a TCP header it cannot parse");
        };
        self.deliver(index, view.l4, Some(&seg));
    }

    /// Where the peer's acknowledgments point: the stack's current connection on the tuple,
    /// or what the stack last showed there while that connection has sent nothing seen.
    fn ack_base(&self, index: usize) -> (Option<u32>, Option<u32>) {
        let current = self.conn_at(index).and_then(|conn| self.records.get(&conn));
        let (iss, sent) = self.shown.get(index).copied().unwrap_or_default();
        (
            current.and_then(|record| record.iss).or(iss),
            current.and_then(|record| record.sent).or(sent),
        )
    }

    /// Bytes the fuzzer chose, sent to the stack as the TCP segment of a tuple's peer. What
    /// they parse to decides which expectations they touch.
    fn raw(&mut self, index: usize, input: &mut Input<'_>) {
        let len = usize::from(input.u8());
        let l4 = input.take(len);
        let (peer, stack) = tuple(index);
        let seg = parse_tcp(l4).ok();
        let target = seg.as_ref().and_then(|seg| {
            tuple_of(
                SocketAddr::new(peer.ip(), seg.src_port),
                SocketAddr::new(stack.ip(), seg.dst_port),
            )
        });
        match target {
            Some(target) => self.deliver(target, l4, seg.as_ref()),
            None => {
                let admit = self.admit;
                self.stack
                    .input(peer.ip(), stack.ip(), l4, &mut self.wire, |_, _| admit);
            }
        }
    }

    fn observe(&mut self, packet: &[u8]) {
        let Ok(Parsed::Packet(view)) = parse_packet(packet) else {
            panic!("the stack sent a packet it cannot parse back");
        };
        assert!(
            tcp_checksum_ok(view.src, view.dst, view.l4),
            "the stack sent a bad checksum"
        );
        let Ok(seg) = parse_tcp(view.l4) else {
            panic!("the stack sent a TCP header it cannot parse back");
        };
        let from = SocketAddr::new(view.src, seg.src_port);
        let to = SocketAddr::new(view.dst, seg.dst_port);
        let Some(index) = tuple_of(to, from) else {
            return;
        };
        if let (Some(peer), Some((value, _))) = (self.peers.get_mut(index), seg.options.timestamp) {
            peer.echo = value;
        }
        if seg.has(FLAG_RST) {
            return;
        }
        let now = self.conn_at(index);
        let Some(conn) = now.or(self.last.get(index).copied().flatten()) else {
            return;
        };
        if let Some(slot) = self.last.get_mut(index) {
            *slot = Some(conn);
        }
        if seg.has(FLAG_SYN) {
            self.stack_syn(conn, &seg);
        } else {
            self.stack_segment(conn, &seg);
        }
        if let (Some(record), Some(shown)) = (self.records.get(&conn), self.shown.get_mut(index)) {
            *shown = (record.iss, record.sent);
        }
    }

    fn stack_syn(&mut self, conn: ConnId, seg: &TcpSegment<'_>) {
        let record = self.records.entry(conn).or_default();
        if let Some(iss) = record.iss {
            assert_eq!(iss, seg.seq, "a connection changed its initial sequence");
        }
        record.iss = Some(seg.seq);
        let end = seg.seq.wrapping_add(1);
        record.sent = Some(record.sent.map_or(end, |sent| Seq(sent).max(Seq(end)).0));
        record.offered_scale = Some(seg.options.window_scale);
        if seg.has(FLAG_ACK) {
            check_ack(record, seg.ack);
            check_edge(record, seg.ack, seg.window, 0);
        }
    }

    fn stack_segment(&mut self, conn: ConnId, seg: &TcpSegment<'_>) {
        let record = self.records.entry(conn).or_default();
        if seg.has(FLAG_ACK) {
            check_ack(record, seg.ack);
            if let (Some(offered), Some(scaled)) = (record.offered_scale, record.peer_scaled) {
                let shift = match offered {
                    Some(shift) if scaled => u32::from(shift),
                    _ => 0,
                };
                check_edge(record, seg.ack, seg.window, shift);
            }
        }
        let fin = seg.has(FLAG_FIN);
        let end = seg
            .seq
            .wrapping_add(seg.payload.len() as u32)
            .wrapping_add(u32::from(fin));
        if !seg.payload.is_empty() || fin {
            record.sent = Some(record.sent.map_or(end, |sent| Seq(sent).max(Seq(end)).0));
        }
        let Some(iss) = record.iss else {
            return;
        };
        let (written, closed) = record
            .app
            .and_then(|app| self.apps.get(app))
            .map_or((0, false), |app| (app.written, app.closed));
        let offset = u64::from(seg.seq.wrapping_sub(iss.wrapping_add(1)));
        let len = seg.payload.len() as u64;
        if len > 0 {
            assert!(
                offset + len <= written,
                "sent bytes {offset}..{} of {written} the application wrote",
                offset + len
            );
            for (at, &byte) in (offset..).zip(seg.payload) {
                assert_eq!(
                    byte,
                    app_byte(at),
                    "sent byte {at} differs from what was written"
                );
            }
        }
        if fin {
            assert!(
                closed && offset + len == written,
                "a FIN at {} of {written} bytes written, application closed: {closed}",
                offset + len
            );
        }
    }

    fn connect(&mut self, index: usize) {
        let (peer, local) = tuple(index);
        let Ok(io) = self.stack.connect(local, peer, self.congestion) else {
            return;
        };
        self.summary.connected += 1;
        let conn = io.conn_id();
        self.records.entry(conn).or_default().app = Some(self.apps.len());
        if let Some(slot) = self.last.get_mut(index) {
            *slot = Some(conn);
        }
        self.apps.push(App {
            io: Some(io),
            conn,
            read: 0,
            written: 0,
            closed: false,
        });
    }

    fn app(&mut self, index: usize) -> Option<usize> {
        let count = self.apps.len();
        (count > 0).then(|| index % count)
    }

    fn read(&mut self, index: usize, len: usize) {
        let Some(index) = self.app(index) else {
            return;
        };
        let Some(app) = self.apps.get_mut(index) else {
            return;
        };
        let irs = self
            .records
            .get(&app.conn)
            .and_then(|record| record.irs.filter(|_| !record.foreign));
        let Some(io) = app.io.as_mut() else {
            return;
        };
        let mut buf = vec![0u8; len];
        let mut filled = ReadBuf::new(&mut buf);
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(Ok(())) = Pin::new(io).poll_read(&mut cx, &mut filled) {
            let got = filled.filled();
            if let Some(irs) = irs {
                let first = irs.wrapping_add(1).wrapping_add(app.read as u32);
                for (at, &byte) in got.iter().enumerate() {
                    assert_eq!(
                        byte,
                        peer_byte(first.wrapping_add(at as u32)),
                        "byte {} delivered out of order",
                        app.read + at as u64
                    );
                }
            }
            app.read += got.len() as u64;
            self.summary.read += got.len() as u64;
        }
    }

    fn write(&mut self, index: usize, len: usize) {
        let Some(app) = self.app(index).and_then(|index| self.apps.get_mut(index)) else {
            return;
        };
        let Some(io) = app.io.as_mut() else {
            return;
        };
        let data: Vec<u8> = (app.written..app.written + len as u64)
            .map(app_byte)
            .collect();
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(Ok(n)) = Pin::new(io).poll_write(&mut cx, &data) {
            assert!(n <= len);
            app.written += n as u64;
            self.summary.written += n as u64;
        }
    }

    fn shutdown(&mut self, index: usize) {
        let Some(app) = self.app(index).and_then(|index| self.apps.get_mut(index)) else {
            return;
        };
        let Some(io) = app.io.as_mut() else {
            return;
        };
        let mut cx = Context::from_waker(Waker::noop());
        let _ = Pin::new(io).poll_shutdown(&mut cx);
        app.closed = true;
    }

    fn release(&mut self, index: usize) {
        if let Some(app) = self.app(index).and_then(|index| self.apps.get_mut(index)) {
            app.io = None;
            app.closed = true;
        }
    }

    async fn drain(mut self) -> Summary {
        for app in &mut self.apps {
            app.io = None;
            app.closed = true;
        }
        self.wire.room = None;
        let mut quiet = false;
        for _ in 0..DRAIN_STEPS {
            self.poll();
            self.settle();
            let Some(at) = self.deadline else {
                quiet = true;
                break;
            };
            advance(at.saturating_sub(self.stack.now())).await;
        }
        assert!(
            quiet && self.stack.is_empty(),
            "{} connections outlived their applications and a silent peer",
            self.stack.len()
        );
        assert!(
            self.owned.iter().all(|shared| shared.strong_count() == 0),
            "a closed connection's state is still held while the stack runs"
        );
        let (pool, notifier) = self.stack.owned_parts();
        let summary = self.summary;
        drop(self);
        assert_eq!(pool.strong_count(), 0, "the chunk pool outlived the stack");
        assert_eq!(
            notifier.strong_count(),
            0,
            "the notifier outlived the stack"
        );
        summary
    }
}

async fn advance(micros: u64) {
    tokio::time::advance(Duration::from_micros(micros)).await;
}

fn check_ack(record: &mut Record, ack: u32) {
    if let Some(max) = record.max_ack {
        assert!(Seq(ack).ge(Seq(max)), "ACK went back from {max} to {ack}");
    }
    record.max_ack = Some(record.max_ack.map_or(ack, |max| Seq(max).max(Seq(ack)).0));
}

/// A scaled window cannot say its right edge to the byte, so it may round below an edge
/// offered before by less than one unit of the scale (`tcp/send.rs` encodes it rounded down).
/// A full window field says only that the edge is at least that far: a SYN-ACK sent again
/// after a scaled ACK carries its window unscaled (RFC 7323 §2.2) and capped at 65,535.
fn check_edge(record: &mut Record, ack: u32, window: u16, shift: u32) {
    let edge = ack.wrapping_add(u32::from(window) << shift);
    if let Some(max) = record.edge
        && window < u16::MAX
    {
        let slack = (1u32 << shift) - 1;
        assert!(
            Seq(edge.wrapping_add(slack)).ge(Seq(max)),
            "the offered window shrank from {max} to {edge}"
        );
    }
    record.edge = Some(record.edge.map_or(edge, |max| Seq(max).max(Seq(edge)).0));
}
