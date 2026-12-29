//! The seed corpora in `fuzz/seeds/`, written from the scripts below. `CONCORD_BLESS=1`
//! rewrites them after a change to the input format.

use super::reassembly;
use super::tcp::{Summary, run};
use crate::wire::{FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN};

const SEGMENT: u8 = 0;
const ADVANCE: u8 = 1;
const TO_DEADLINE: u8 = 2;
const POLL: u8 = 3;
const READ: u8 = 4;
const WRITE: u8 = 5;
const SHUTDOWN: u8 = 6;
const RELEASE: u8 = 7;
const CONNECT: u8 = 8;
const ROOM: u8 = 9;
const ADMIT: u8 = 10;
const RAW: u8 = 11;

/// Indexes into the harness's size tables.
const LEN_536: u8 = 4;
const LEN_1460: u8 = 6;
const WRITE_1460: u8 = 3;
const WRITE_4096: u8 = 4;
const WRITE_16K: u8 = 5;
const WRITE_64K: u8 = 6;
const READ_ALL: u8 = 3;

const SCALE: u8 = 7;

struct Tcp {
    bytes: Vec<u8>,
    features: u8,
}

impl Tcp {
    fn new(setup: u8, features: u8) -> Self {
        Tcp {
            bytes: vec![setup, features],
            features,
        }
    }

    fn op(mut self, kind: u8, arg: u8, fields: &[u8]) -> Self {
        self.bytes.push(arg << 4 | kind);
        self.bytes.extend_from_slice(fields);
        self
    }

    /// A segment acknowledging everything the stack has sent, at `delta` from the peer's next
    /// sequence.
    fn segment(self, tuple: u8, flags: u8, delta: i16, window: u16, len: u8, opts: u8) -> Self {
        let mut fields = vec![flags];
        fields.extend_from_slice(&delta.to_be_bytes());
        fields.push(0);
        fields.extend_from_slice(&window.to_be_bytes());
        fields.extend_from_slice(&[len, opts]);
        if flags & FLAG_SYN != 0 && self.features >> tuple & 1 != 0 {
            fields.push(SCALE);
        }
        self.op(SEGMENT, tuple, &fields)
    }

    /// A SYN offering the MSS and SACK, from a new initial sequence when `fresh`.
    fn syn(self, tuple: u8, fresh: bool) -> Self {
        self.segment(tuple, FLAG_SYN, 0, u16::MAX, 0, 2 | 8 | u8::from(fresh))
    }

    fn syn_ack(self, tuple: u8) -> Self {
        self.segment(tuple, FLAG_SYN | FLAG_ACK, 0, u16::MAX, 0, 2 | 8)
    }

    fn ack(self, tuple: u8, window: u16) -> Self {
        self.segment(tuple, FLAG_ACK, 0, window, 0, 0)
    }

    fn data(self, tuple: u8, delta: i16, len: u8) -> Self {
        self.segment(tuple, FLAG_ACK | FLAG_PSH, delta, u16::MAX, len, 0)
    }

    fn sack(self, tuple: u8, blocks: &[(u16, u16)]) -> Self {
        let mut fields = vec![FLAG_ACK, 0, 0, 0, 0xff, 0xff, 0, (blocks.len() as u8) << 4];
        for (behind, len) in blocks {
            fields.extend_from_slice(&behind.to_be_bytes());
            fields.extend_from_slice(&len.to_be_bytes());
        }
        self.op(SEGMENT, tuple, &fields)
    }

    fn fin(self, tuple: u8) -> Self {
        self.segment(tuple, FLAG_ACK | FLAG_FIN, 0, u16::MAX, 0, 0)
    }

    /// A FIN that acknowledges everything the stack sent but its own FIN.
    fn fin_before_ours(self, tuple: u8) -> Self {
        let fields = [FLAG_ACK | FLAG_FIN, 0, 0, 1, 0xff, 0xff, 0, 0, 0, 1];
        self.op(SEGMENT, tuple, &fields)
    }

    fn rst(self, tuple: u8) -> Self {
        self.segment(tuple, FLAG_RST | FLAG_ACK, 0, 0, 0, 0)
    }

    fn handshake(self, tuple: u8) -> Self {
        self.syn(tuple, false).poll().ack(tuple, u16::MAX)
    }

    fn advance(self, step: u8) -> Self {
        self.op(ADVANCE, step, &[]).poll()
    }

    fn until_deadline(self) -> Self {
        self.op(TO_DEADLINE, 0, &[])
    }

    fn poll(self) -> Self {
        self.op(POLL, 0, &[])
    }

    fn read(self, app: u8) -> Self {
        self.op(READ, app, &[READ_ALL])
    }

    fn write(self, app: u8, len: u8) -> Self {
        self.op(WRITE, app, &[len]).poll()
    }

    fn shutdown(self, app: u8) -> Self {
        self.op(SHUTDOWN, app, &[]).poll()
    }

    fn release(self, app: u8) -> Self {
        self.op(RELEASE, app, &[]).poll()
    }

    fn connect(self, tuple: u8) -> Self {
        self.op(CONNECT, tuple, &[]).poll()
    }

    fn room(self, packets: u8) -> Self {
        self.op(ROOM, packets, &[])
    }

    fn admit(self, choice: u8) -> Self {
        self.op(ADMIT, choice, &[])
    }

    fn raw(self, tuple: u8, l4: &[u8]) -> Self {
        let mut fields = vec![l4.len() as u8];
        fields.extend_from_slice(l4);
        self.op(RAW, tuple, &fields)
    }
}

type Seed = (&'static str, Vec<u8>, Summary);

fn done(accepted: usize, connected: usize, read: u64, written: u64) -> Summary {
    Summary {
        accepted,
        connected,
        read,
        written,
    }
}

/// Each TCP seed with what a run of it must reach.
fn tcp_seeds() -> Vec<Seed> {
    [
        opening_and_transfer(),
        reopening(),
        interference(),
        closing_and_limits(),
    ]
    .concat()
}

fn opening_and_transfer() -> Vec<Seed> {
    vec![
        (
            "handshake_data_close",
            Tcp::new(0, 0x11)
                .handshake(0)
                .data(0, 0, LEN_1460)
                .data(0, 0, LEN_1460)
                .read(0)
                .write(0, WRITE_4096)
                .ack(0, u16::MAX)
                .fin(0)
                .read(0)
                .shutdown(0)
                .ack(0, u16::MAX)
                .advance(4)
                .bytes,
            done(1, 0, 2920, 4096),
        ),
        (
            "active_open_v6",
            Tcp::new(0, 0x04)
                .connect(2)
                .syn_ack(2)
                .poll()
                .write(0, WRITE_1460)
                .ack(2, u16::MAX)
                .data(2, 0, LEN_536)
                .read(0)
                .release(0)
                .ack(2, u16::MAX)
                .bytes,
            done(0, 1, 536, 1460),
        ),
        (
            "out_of_order_sack",
            Tcp::new(0, 0x22)
                .handshake(1)
                .data(1, 1460, LEN_1460)
                .data(1, 0, LEN_1460)
                .poll()
                .data(1, -4380, LEN_1460)
                .read(0)
                .write(0, WRITE_16K)
                .sack(1, &[(8192, 4096)])
                .until_deadline()
                .ack(1, u16::MAX)
                .bytes,
            done(1, 0, 4380, 16_384),
        ),
        (
            "retransmit_backoff",
            Tcp::new(8, 0)
                .handshake(0)
                .write(0, WRITE_16K)
                .until_deadline()
                .until_deadline()
                .until_deadline()
                .until_deadline()
                .until_deadline()
                .ack(0, u16::MAX)
                .poll()
                .bytes,
            done(1, 0, 0, 16_384),
        ),
        (
            "zero_window_probe",
            Tcp::new(0, 0x01)
                .handshake(0)
                .write(0, WRITE_64K)
                .ack(0, 0)
                .until_deadline()
                .until_deadline()
                .until_deadline()
                .ack(0, u16::MAX)
                .poll()
                .bytes,
            done(1, 0, 0, 65_536),
        ),
        (
            "reset_and_new_isn",
            Tcp::new(0, 0)
                .handshake(0)
                .data(0, 0, 3)
                .rst(0)
                .syn(0, true)
                .poll()
                .ack(0, u16::MAX)
                .data(0, 0, LEN_536)
                .read(1)
                .bytes,
            done(2, 0, 536, 0),
        ),
    ]
}

fn reopening() -> Vec<Seed> {
    vec![
        (
            "reopen_without_room",
            Tcp::new(0, 0)
                .handshake(0)
                .data(0, 0, 3)
                .room(0)
                .rst(0)
                .syn(0, true)
                .poll()
                .ack(0, u16::MAX)
                .data(0, 0, 4)
                .read(1)
                .bytes,
            done(2, 0, 536, 0),
        ),
        (
            "syn_before_opening_syn",
            Tcp::new(0, 0)
                .op(CONNECT, 0, &[])
                .syn(0, false)
                .poll()
                .syn_ack(0)
                .write(0, 3)
                .bytes,
            done(0, 1, 0, 1460),
        ),
    ]
}

/// Input that leaves a connection as it was: what the stack makes of it must not cost the
/// checks on that connection or on others.
fn interference() -> Vec<Seed> {
    vec![
        (
            "raw_before_handshake",
            Tcp::new(0, 0)
                .raw(1, &[])
                .handshake(0)
                .data(0, 0, 3)
                .until_deadline()
                .read(0)
                .until_deadline()
                .bytes,
            done(1, 0, 100, 0),
        ),
        (
            "syn_on_established",
            Tcp::new(0, 0)
                .handshake(0)
                .syn(0, false)
                .poll()
                .data(0, 0, 3)
                .until_deadline()
                .read(0)
                .until_deadline()
                .bytes,
            done(1, 0, 100, 0),
        ),
        (
            "syn_ack_twice",
            Tcp::new(0, 0x01)
                .connect(0)
                .syn_ack(0)
                .segment(0, FLAG_SYN | FLAG_ACK, 0, u16::MAX, 0, 2 | 8 | 1)
                .poll()
                .write(0, WRITE_4096)
                .until_deadline()
                .bytes,
            done(0, 1, 0, 4096),
        ),
        (
            "rst_in_syn_received",
            Tcp::new(0, 0x11)
                .syn(0, false)
                .segment(0, FLAG_RST | FLAG_FIN, 1539, 4360, 0, 0)
                .poll()
                .segment(0, FLAG_RST | FLAG_FIN | FLAG_PSH, 0, 512, 0, 0)
                .poll()
                .until_deadline()
                .until_deadline()
                .segment(0, FLAG_ACK, -1541, u16::MAX, 0, 0)
                .data(0, -1541, 3)
                .until_deadline()
                .read(0)
                .until_deadline()
                .bytes,
            done(1, 0, 100, 0),
        ),
    ]
}

fn closing_and_limits() -> Vec<Seed> {
    vec![
        (
            "time_wait_new_syn",
            Tcp::new(0, 0x10)
                .handshake(0)
                .shutdown(0)
                .ack(0, u16::MAX)
                .fin(0)
                .release(0)
                .syn(0, true)
                .poll()
                .ack(0, u16::MAX)
                .bytes,
            done(2, 0, 0, 0),
        ),
        (
            "time_wait_expires",
            Tcp::new(0, 0)
                .handshake(0)
                .shutdown(0)
                .ack(0, u16::MAX)
                .fin(0)
                .handshake(1)
                .shutdown(1)
                .fin_before_ours(1)
                .ack(1, u16::MAX)
                .bytes,
            done(2, 0, 0, 0),
        ),
        (
            "connection_limit",
            Tcp::new(2, 0)
                .room(1)
                .syn(0, false)
                .syn(1, false)
                .admit(1)
                .syn(2, false)
                .admit(0)
                .syn(3, false)
                .room(15)
                .poll()
                .ack(0, u16::MAX)
                .advance(3)
                .advance(3)
                .advance(4)
                .bytes,
            done(1, 0, 0, 0),
        ),
        (
            "keepalive",
            Tcp::new(0, 0)
                .handshake(3)
                .advance(7)
                .advance(5)
                .advance(5)
                .bytes,
            done(1, 0, 0, 0),
        ),
        (
            "segmented_small_window",
            Tcp::new(1 | 4 | 16, 0x88)
                .connect(3)
                .syn_ack(3)
                .poll()
                .write(0, WRITE_64K)
                .ack(3, u16::MAX)
                .poll()
                .ack(3, u16::MAX)
                .data(3, 0, LEN_1460)
                .data(3, 0, LEN_1460)
                .data(3, 0, LEN_1460)
                .data(3, 0, LEN_1460)
                .data(3, 0, LEN_1460)
                .poll()
                .read(0)
                .poll()
                .bytes,
            done(0, 1, 5840, 65_536),
        ),
        (
            "raw_segments",
            Tcp::new(0, 0)
                .syn(0, false)
                .raw(
                    0,
                    &[
                        0x9c, 0x40, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x12, 0xff, 0xff,
                    ],
                )
                .raw(1, &[0; 20])
                .poll()
                .bytes,
            done(0, 0, 0, 0),
        ),
        (
            "syn_while_opening",
            Tcp::new(0, 0)
                .connect(0)
                .syn(0, false)
                .poll()
                .syn_ack(0)
                .poll()
                .write(0, WRITE_1460)
                .bytes,
            done(0, 1, 0, 1460),
        ),
    ]
}

struct Frag(Vec<u8>);

impl Frag {
    fn new() -> Self {
        Frag(Vec::new())
    }

    /// A fragment of datagram `id`, `len` bytes at `offset`, each `fill` plus its index.
    fn piece(mut self, v6: bool, id: u8, offset: u16, more: bool, len: u16, fill: u8) -> Self {
        let selector = u8::from(v6) | id << 1;
        self.0.push(selector << 2);
        self.0
            .extend_from_slice(&(offset & 0xfff8 | u16::from(more)).to_be_bytes());
        self.0
            .extend_from_slice(&[(len & 7) as u8, (len >> 3) as u8, fill]);
        self
    }

    fn advance(mut self, step: u8) -> Self {
        self.0.push(step << 2 | 2);
        self
    }

    fn near_end_of_time(mut self) -> Self {
        self.0.extend_from_slice(&[0x3f << 2 | 2, 0, 0, 0x10, 0]);
        self
    }
}

/// Each fragment seed with how many datagrams it completes.
fn frag_seeds() -> Vec<(&'static str, Vec<u8>, usize)> {
    let three = |v6: bool, id: u8| {
        Frag::new()
            .piece(v6, id, 0, true, 800, 0)
            .piece(v6, id, 800, true, 800, 0x20)
            .piece(v6, id, 1600, false, 100, 0x40)
    };
    let gaps = (0..9).fold(Frag::new(), |frag, at| {
        frag.piece(false, 3, at * 16, true, 8, at as u8)
    });
    let crowd = (1..10).fold(Frag::new().piece(false, 0, 0, true, 8, 0), |frag, id| {
        frag.piece(false, id, 8, false, 8, id)
    });
    vec![
        ("v4_in_order", three(false, 1).0, 1),
        (
            "v4_whole_packet",
            Frag::new().piece(false, 1, 0, false, 512, 0).0,
            0,
        ),
        (
            "v6_reverse",
            Frag::new()
                .piece(true, 2, 1600, false, 100, 0x40)
                .piece(true, 2, 800, true, 800, 0x20)
                .piece(true, 2, 0, true, 800, 0)
                .0,
            1,
        ),
        (
            "overlap_later_wins",
            Frag::new()
                .piece(false, 4, 0, true, 800, 0)
                .piece(false, 4, 400, true, 800, 0x80)
                .piece(false, 4, 1200, false, 80, 0x40)
                .0,
            1,
        ),
        (
            "conflicting_end",
            Frag::new()
                .piece(false, 5, 800, false, 80, 0)
                .piece(false, 5, 1600, false, 80, 0)
                .piece(false, 5, 0, true, 800, 0)
                .0,
            0,
        ),
        ("too_many_ranges", gaps.0, 0),
        (
            "timeout",
            Frag::new()
                .piece(true, 6, 0, true, 800, 0)
                .advance(4)
                .piece(true, 6, 800, false, 8, 0)
                .0,
            0,
        ),
        ("eviction", crowd.piece(false, 0, 8, false, 8, 0).0, 0),
        (
            "oversize",
            Frag::new()
                .piece(true, 7, 0, true, 8, 0)
                .piece(true, 7, 65_528, false, 16, 0)
                .0,
            0,
        ),
        (
            "saturated_clock",
            three(false, 8)
                .near_end_of_time()
                .piece(false, 9, 0, true, 8, 0)
                .0,
            1,
        ),
        (
            "v6_unaligned",
            Frag::new()
                .piece(true, 10, 0, true, 801, 0)
                .piece(true, 10, 801, false, 8, 0)
                .0,
            0,
        ),
    ]
}

#[test]
fn tcp_seeds_are_current_and_reach_their_point() {
    let seeds = tcp_seeds();
    for (name, bytes, expected) in &seeds {
        assert_eq!(run(bytes).unwrap(), *expected, "{name}");
    }
    concord_test_support::fuzz_seeds::check(
        "netstack_tcp",
        seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
    );
}

#[test]
fn frag_seeds_are_current_and_reach_their_point() {
    let seeds = frag_seeds();
    for (name, bytes, whole) in &seeds {
        assert_eq!(reassembly(bytes), *whole, "{name}");
    }
    concord_test_support::fuzz_seeds::check(
        "netstack_frag",
        seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
    );
}
