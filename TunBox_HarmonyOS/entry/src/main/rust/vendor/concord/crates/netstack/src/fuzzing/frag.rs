use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Input, STEPS, pick};
use crate::frag::{MAX_ENTRIES, MAX_RANGES, Reassembler, TIMEOUT};
use crate::wire::{
    FragmentView, IPV4_HEADER, IPV6_HEADER, PROTO_ICMPV6, PROTO_IPV6_FRAG, PROTO_TCP, PROTO_UDP,
    Parsed, be16, finish, parse_packet, put16, put32, sum_bytes,
};

/// Feeds the reassembler fragments and clock steps read from `data` and checks each answer
/// against a model that keeps every datagram as a byte map, under the rules `frag.rs`
/// documents. Returns how many datagrams came out whole.
pub fn reassembly(data: &[u8]) -> usize {
    let mut input = Input(data);
    let mut real = Reassembler::default();
    let mut model = Model::default();
    let mut now = 0u64;
    let mut out = Vec::new();
    let mut whole = 0;
    while !input.is_empty() {
        let op = input.u8();
        match op & 3 {
            0 | 1 => {
                let packet = fragment(op >> 2, &mut input);
                whole += usize::from(feed(&mut real, &mut model, &packet, now, &mut out, true));
            }
            2 => {
                now = if op >> 2 == 0x3f {
                    u64::MAX - u64::from(input.u32())
                } else {
                    now.saturating_add(pick(&STEPS, op >> 2))
                };
                real.expire(now);
                model.expire(now);
            }
            _ => {
                let len = usize::from(input.u16());
                let packet = input.take(len);
                whole += usize::from(feed(&mut real, &mut model, packet, now, &mut out, false));
            }
        }
        assert_eq!(real.len(), model.entries.len(), "held datagrams differ");
        assert_eq!(real.next_deadline(), model.next_deadline());
        assert!(real.len() <= MAX_ENTRIES);
    }
    whole
}

/// Pushes one packet into both. `built` packets come from `fragment` and must parse, as a
/// fragment or, at offset 0 without more to come, as a whole IPv4 datagram that neither
/// takes; a datagram made only of built fragments must parse as a whole packet once rebuilt.
fn feed(
    real: &mut Reassembler,
    model: &mut Model,
    packet: &[u8],
    now: u64,
    out: &mut Vec<u8>,
    built: bool,
) -> bool {
    let frag = match parse_packet(packet) {
        Ok(Parsed::Fragment(frag)) => frag,
        Err(reason) if built => {
            panic!("the harness built a packet that does not parse: {reason:?}")
        }
        _ => return false,
    };
    let done = real.push(&frag, now, out);
    let Some((expected, all_built)) = model.push(&frag, now, built) else {
        assert!(!done, "a datagram came out that the model holds incomplete");
        return false;
    };
    assert!(done, "a complete datagram did not come out");
    assert_eq!(
        *out, expected,
        "the rebuilt datagram differs from its fragments"
    );
    if all_built {
        assert!(
            matches!(parse_packet(out), Ok(Parsed::Packet(_))),
            "a datagram rebuilt from well-formed fragments does not parse"
        );
    }
    true
}

/// The datagram a reassembler gives: the kept header with only the fields reassembly
/// changes rewritten (IPv4 total length, flags kept but the offset and more-fragments bit
/// cleared, checksum; IPv6 payload length and next header), then the payload in order.
fn rebuilt(header: &[u8], payload: &[u8], v6: bool, proto: u8) -> Option<Vec<u8>> {
    if v6 {
        let mut out = header.get(..IPV6_HEADER)?.to_vec();
        out.extend_from_slice(payload);
        put16(&mut out, 4, u16::try_from(payload.len()).ok()?)?;
        *out.get_mut(6)? = proto;
        return Some(out);
    }
    if header.len() < IPV4_HEADER {
        return None;
    }
    let total = u16::try_from(header.len() + payload.len()).ok()?;
    let flags = be16(header, 6)? & 0xc000;
    let mut out = header.to_vec();
    out.extend_from_slice(payload);
    put16(&mut out, 2, total)?;
    put16(&mut out, 6, flags)?;
    put16(&mut out, 10, 0)?;
    let sum = finish(sum_bytes(0, out.get(..header.len())?));
    put16(&mut out, 10, sum)?;
    Some(out)
}

/// A fragment of one of 32 datagrams: 16 identifiers in each family.
fn fragment(selector: u8, input: &mut Input<'_>) -> Vec<u8> {
    let v6 = selector & 1 != 0;
    let id = u32::from(selector >> 1 & 0x0f);
    let field = input.u16();
    let offset = field & 0xfff8;
    let more = field & 1 != 0;
    let sizes = input.u8();
    let len = usize::from(input.u8()) << 3 | usize::from(sizes & 7);
    let fill = input.u8();
    let payload = (0..len).map(|at| fill.wrapping_add(at as u8));
    let mut packet = if v6 {
        let mut packet = vec![0u8; IPV6_HEADER + 8];
        let total = 8 + len;
        let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets();
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        let proto = if sizes & 8 != 0 {
            PROTO_ICMPV6
        } else {
            PROTO_UDP
        };
        let filled = packet.first_mut().map(|byte| *byte = 0x60).is_some()
            && put16(&mut packet, 4, total as u16).is_some()
            && packet
                .get_mut(6)
                .map(|byte| *byte = PROTO_IPV6_FRAG)
                .is_some()
            && packet
                .get_mut(8..24)
                .map(|addr| addr.copy_from_slice(&src))
                .is_some()
            && packet
                .get_mut(24..40)
                .map(|addr| addr.copy_from_slice(&dst))
                .is_some()
            && packet.get_mut(40).map(|byte| *byte = proto).is_some()
            && put16(&mut packet, 42, offset | u16::from(more)).is_some()
            && put32(&mut packet, 44, id).is_some();
        assert!(filled);
        packet
    } else {
        let options = if sizes & 16 != 0 { 4 } else { 0 };
        let ihl = IPV4_HEADER + options;
        let mut packet = vec![0u8; ihl];
        let src = Ipv4Addr::new(198, 51, 100, 2).octets();
        let dst = Ipv4Addr::new(192, 0, 2, 1).octets();
        let proto = if sizes & 8 != 0 { PROTO_TCP } else { PROTO_UDP };
        let flags = offset >> 3 | if more { 0x2000 } else { 0 };
        let filled = packet
            .first_mut()
            .map(|byte| *byte = 0x40 | (ihl / 4) as u8)
            .is_some()
            && put16(&mut packet, 2, (ihl + len) as u16).is_some()
            && put16(&mut packet, 4, id as u16).is_some()
            && put16(&mut packet, 6, flags).is_some()
            && packet.get_mut(8).map(|byte| *byte = 64).is_some()
            && packet.get_mut(9).map(|byte| *byte = proto).is_some()
            && packet
                .get_mut(12..16)
                .map(|addr| addr.copy_from_slice(&src))
                .is_some()
            && packet
                .get_mut(16..20)
                .map(|addr| addr.copy_from_slice(&dst))
                .is_some();
        if let Some(option) = packet.get_mut(IPV4_HEADER..) {
            option.fill(1);
        }
        let sum = finish(sum_bytes(0, &packet));
        assert!(filled && put16(&mut packet, 10, sum).is_some());
        packet
    };
    packet.extend(payload);
    packet
}

type Key = (IpAddr, IpAddr, u32, u8);

struct Entry {
    key: Key,
    header: Vec<u8>,
    bytes: Vec<Option<u8>>,
    total: Option<usize>,
    started: u64,
    /// A fragment that did not come from `fragment` went into it.
    raw: bool,
}

impl Entry {
    fn runs(&self) -> usize {
        let mut runs = 0;
        let mut held = false;
        for byte in &self.bytes {
            runs += usize::from(byte.is_some() && !held);
            held = byte.is_some();
        }
        runs
    }
}

#[derive(Default)]
struct Model {
    entries: Vec<Entry>,
}

impl Model {
    fn expire(&mut self, now: u64) {
        self.entries
            .retain(|entry| now < entry.started.saturating_add(TIMEOUT));
    }

    fn next_deadline(&self) -> Option<u64> {
        let started = self.entries.iter().map(|entry| entry.started).min()?;
        Some(started.saturating_add(TIMEOUT))
    }

    /// The datagram `frag` completes, and whether only built fragments went into it.
    fn push(&mut self, frag: &FragmentView<'_>, now: u64, built: bool) -> Option<(Vec<u8>, bool)> {
        self.expire(now);
        let key = (frag.src, frag.dst, frag.id, frag.proto);
        let v6 = frag.src.is_ipv6();
        let end = frag.offset + frag.payload.len();
        if end > usize::from(u16::MAX) {
            self.entries.retain(|entry| entry.key != key);
            return None;
        }
        if v6 && frag.more && !frag.payload.len().is_multiple_of(8) {
            return None;
        }
        let index = match self.entries.iter().position(|entry| entry.key == key) {
            Some(index) => index,
            None => {
                if self.entries.len() >= MAX_ENTRIES {
                    self.entries.remove(0);
                }
                self.entries.push(Entry {
                    key,
                    header: Vec::new(),
                    bytes: Vec::new(),
                    total: None,
                    started: now,
                    raw: false,
                });
                self.entries.len() - 1
            }
        };
        let entry = self.entries.get_mut(index)?;
        entry.raw |= !built;
        if if v6 {
            entry.header.is_empty()
        } else {
            frag.offset == 0
        } {
            entry.header = frag.header.to_vec();
        }
        if frag.payload.is_empty() {
            return None;
        }
        let past_end = entry
            .total
            .is_some_and(|total| end > total || !frag.more && total != end);
        if entry.bytes.len() < end {
            entry.bytes.resize(end, None);
        }
        for (slot, &byte) in entry.bytes.iter_mut().skip(frag.offset).zip(frag.payload) {
            *slot = Some(byte);
        }
        if past_end || entry.runs() > MAX_RANGES {
            self.entries.remove(index);
            return None;
        }
        if !frag.more {
            entry.total = Some(end);
        }
        let whole = entry.total == Some(entry.bytes.len())
            && entry.runs() == 1
            && entry.bytes.first().is_some_and(Option::is_some);
        if !whole || entry.header.is_empty() {
            return None;
        }
        let entry = self.entries.remove(index);
        let payload: Vec<u8> = entry.bytes.iter().flatten().copied().collect();
        let datagram = rebuilt(&entry.header, &payload, v6, frag.proto)?;
        Some((datagram, !entry.raw))
    }
}
