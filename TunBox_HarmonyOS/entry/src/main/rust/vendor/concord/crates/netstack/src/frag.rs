use std::net::IpAddr;

use crate::wire::{FragmentView, IPV4_HEADER, IPV6_HEADER, be16, finish, put16, sum_bytes};

pub(crate) const MAX_ENTRIES: usize = if cfg!(target_os = "ios") { 4 } else { 8 };
pub(crate) const MAX_RANGES: usize = 8;
const MAX_PAYLOAD: usize = u16::MAX as usize;
pub(crate) const TIMEOUT: u64 = 3_000_000;

type Key = (IpAddr, IpAddr, u32, u8);

struct Entry {
    key: Key,
    header: Vec<u8>,
    data: Vec<u8>,
    ranges: Vec<(usize, usize)>,
    total: Option<usize>,
    started: u64,
}

impl Entry {
    fn expires_at(&self) -> u64 {
        self.started.saturating_add(TIMEOUT)
    }

    /// Whole only when the ranges have merged into exactly `[0, total)`; a range past the end a
    /// last fragment set leaves the entry to expire (sing-tun `stack_go_engine.go:994-996`).
    fn complete(&self) -> bool {
        self.total.is_some_and(|total| self.ranges == [(0, total)])
    }
}

/// Collects IP fragments into whole packets. Bounded in entries, size, age and the number of
/// separate ranges; a repeated or overlapping fragment merges into the ranges it touches and its
/// bytes replace the earlier ones, as in sing-tun (`stack_go_engine.go:969-1026`).
#[derive(Default)]
pub struct Reassembler {
    entries: Vec<Entry>,
}

impl Reassembler {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds a fragment. When it completes a packet, writes the packet to `out` and returns
    /// true.
    pub fn push(&mut self, frag: &FragmentView<'_>, now: u64, out: &mut Vec<u8>) -> bool {
        self.expire(now);
        let key = (frag.src, frag.dst, frag.id, frag.proto);
        let v6 = frag.src.is_ipv6();
        let Some(end) = frag
            .offset
            .checked_add(frag.payload.len())
            .filter(|&end| end <= MAX_PAYLOAD)
        else {
            self.entries.retain(|entry| entry.key != key);
            return false;
        };
        if v6 && frag.more && !frag.payload.len().is_multiple_of(8) {
            return false;
        }
        let index = match self.entries.iter().position(|e| e.key == key) {
            Some(index) => index,
            None => {
                if self.entries.len() >= MAX_ENTRIES {
                    self.entries.remove(0);
                }
                self.entries.push(Entry {
                    key,
                    header: Vec::new(),
                    data: Vec::new(),
                    ranges: Vec::new(),
                    total: None,
                    started: now,
                });
                self.entries.len() - 1
            }
        };
        let Some(entry) = self.entries.get_mut(index) else {
            return false;
        };
        let take_header = if v6 {
            entry.header.is_empty()
        } else {
            frag.offset == 0
        };
        if take_header {
            entry.header = frag.header.to_vec();
        }
        if frag.payload.is_empty() {
            return false;
        }
        let conflicting_end = !frag.more && entry.total.is_some_and(|t| t != end);
        if conflicting_end
            || entry.total.is_some_and(|t| end > t)
            || !merge(&mut entry.ranges, frag.offset, end)
        {
            self.entries.remove(index);
            return false;
        }
        if !frag.more {
            entry.total = Some(end);
        }
        if entry.data.len() < end {
            entry.data.resize(end, 0);
        }
        if let Some(dst) = entry.data.get_mut(frag.offset..end) {
            dst.copy_from_slice(frag.payload);
        }
        if !entry.complete() || entry.header.is_empty() {
            return false;
        }
        let entry = self.entries.remove(index);
        build(&entry, out)
    }

    pub fn expire(&mut self, now: u64) {
        self.entries.retain(|entry| now < entry.expires_at());
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.entries.iter().map(Entry::expires_at).min()
    }
}

/// Adds `[start, end)` to sorted, disjoint `ranges`, joining every range it touches. False when
/// it would be one range more than `MAX_RANGES`.
fn merge(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) -> bool {
    let first = ranges.partition_point(|&(_, e)| e < start);
    let last = first
        + ranges
            .get(first..)
            .unwrap_or_default()
            .partition_point(|&(s, _)| s <= end);
    match (
        ranges.get(first),
        last.checked_sub(1).and_then(|i| ranges.get(i)),
    ) {
        (Some(&(s, _)), Some(&(_, e))) if first < last => {
            ranges.splice(first..last, [(start.min(s), end.max(e))]);
            true
        }
        _ if ranges.len() >= MAX_RANGES => false,
        _ => {
            ranges.insert(first, (start, end));
            true
        }
    }
}

fn build(entry: &Entry, out: &mut Vec<u8>) -> bool {
    out.clear();
    let (_, _, _, proto) = entry.key;
    let Some(total) = entry.total else {
        return false;
    };
    let Some(payload) = entry.data.get(..total) else {
        return false;
    };
    match entry.key.0 {
        IpAddr::V4(_) => {
            let header = &entry.header;
            if header.len() < IPV4_HEADER {
                return false;
            }
            let Ok(len) = u16::try_from(header.len() + payload.len()) else {
                return false;
            };
            let Some(flags) = be16(header, 6) else {
                return false;
            };
            out.extend_from_slice(header);
            out.extend_from_slice(payload);
            let ok = put16(out, 2, len).is_some()
                && put16(out, 6, flags & 0xc000).is_some()
                && put16(out, 10, 0).is_some();
            if !ok {
                return false;
            }
            let sum = finish(sum_bytes(0, out.get(..header.len()).unwrap_or_default()));
            put16(out, 10, sum).is_some()
        }
        IpAddr::V6(_) => {
            let Some(header) = entry.header.get(..IPV6_HEADER) else {
                return false;
            };
            out.extend_from_slice(header);
            out.extend_from_slice(payload);
            let Ok(len) = u16::try_from(payload.len()) else {
                return false;
            };
            if let Some(next) = out.get_mut(6) {
                *next = proto;
            }
            put16(out, 4, len).is_some()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{L4Kind, Parsed, build_udp, emit_ip, parse_packet, parse_udp};

    fn fragments(packet: &[u8], size: usize) -> Vec<Vec<u8>> {
        let header = &packet[..IPV4_HEADER];
        let payload = &packet[IPV4_HEADER..];
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < payload.len() {
            let end = (offset + size).min(payload.len());
            let mut frag = header.to_vec();
            frag.extend_from_slice(&payload[offset..end]);
            let more = end < payload.len();
            let field = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
            let len = frag.len() as u16;
            frag[2..4].copy_from_slice(&len.to_be_bytes());
            frag[4..6].copy_from_slice(&7u16.to_be_bytes());
            frag[6..8].copy_from_slice(&field.to_be_bytes());
            frag[10..12].copy_from_slice(&[0, 0]);
            let sum = finish(sum_bytes(0, &frag[..IPV4_HEADER]));
            frag[10..12].copy_from_slice(&sum.to_be_bytes());
            out.push(frag);
            offset = end;
        }
        out
    }

    #[test]
    fn out_of_order_fragments_rebuild_the_datagram() {
        let mut packet = vec![0u8; 4000];
        let payload: Vec<u8> = (0..3000).map(|i| i as u8).collect();
        let n = build_udp(
            &mut packet,
            "10.0.0.2:5000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
            &payload,
            crate::wire::L4Checksum::Full,
        )
        .unwrap();
        packet.truncate(n);
        let mut frags = fragments(&packet, 1200);
        frags.reverse();
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let mut done = 0;
        for frag in &frags {
            let Ok(Parsed::Fragment(view)) = parse_packet(frag) else {
                panic!("expected a fragment");
            };
            if reassembler.push(&view, 0, &mut out) {
                done += 1;
            }
        }
        assert_eq!(done, 1);
        let Ok(Parsed::Packet(view)) = parse_packet(&out) else {
            panic!("expected a whole packet");
        };
        assert_eq!(view.kind, L4Kind::Udp);
        assert_eq!(parse_udp(&view).unwrap().payload, &payload[..]);
        assert!(reassembler.is_empty());
    }

    fn first_of_three(packet: &mut [u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        emit_ip(
            packet,
            "10.0.0.2".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            17,
            40,
        )
        .unwrap();
        for (i, byte) in packet[IPV4_HEADER..60].iter_mut().enumerate() {
            *byte = i as u8;
        }
        (
            fragments(&packet[..60], 16),
            packet[IPV4_HEADER..60].to_vec(),
        )
    }

    #[test]
    fn an_empty_last_fragment_does_not_cut_the_datagram_short() {
        let mut packet = vec![0u8; 64];
        let (frags, original) = first_of_three(&mut packet);
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let parsed: Vec<_> = frags
            .iter()
            .map(|frag| match parse_packet(frag) {
                Ok(Parsed::Fragment(view)) => view,
                _ => panic!("expected a fragment"),
            })
            .collect();
        assert!(!reassembler.push(&parsed[0], 0, &mut out));
        let empty = FragmentView {
            offset: parsed[1].offset,
            more: false,
            payload: &[],
            ..parsed[0]
        };
        assert!(!reassembler.push(&empty, 0, &mut out));
        assert!(!reassembler.push(&parsed[1], 0, &mut out));
        assert!(reassembler.push(&parsed[2], 0, &mut out));
        assert_eq!(&out[IPV4_HEADER..], &original[..]);
    }

    #[test]
    fn an_empty_fragment_still_gives_its_header() {
        let mut packet = vec![0u8; 64];
        let (frags, _) = first_of_three(&mut packet);
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let parsed: Vec<_> = frags
            .iter()
            .map(|frag| match parse_packet(frag) {
                Ok(Parsed::Fragment(view)) => view,
                _ => panic!("expected a fragment"),
            })
            .collect();
        assert!(!reassembler.push(&parsed[0], 0, &mut out));
        let mut header = parsed[0].header.to_vec();
        header[8] = 7;
        let empty = FragmentView {
            header: &header,
            payload: &[],
            ..parsed[0]
        };
        assert!(!reassembler.push(&empty, 0, &mut out));
        assert!(!reassembler.push(&parsed[1], 0, &mut out));
        assert!(reassembler.push(&parsed[2], 0, &mut out));
        assert_eq!(out[8], 7);
    }

    #[test]
    fn repeats_and_overlaps_merge_and_the_later_bytes_win() {
        let mut packet = vec![0u8; 64];
        let (frags, original) = first_of_three(&mut packet);
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        assert!(!reassembler.push(&first, 0, &mut out));
        let repeat = [0xee; 16];
        for _ in 0..3 {
            let view = FragmentView {
                payload: &repeat,
                ..first
            };
            assert!(!reassembler.push(&view, 0, &mut out));
        }
        assert_eq!(reassembler.entries[0].ranges, [(0, 16)]);
        let overlap = [0xdd; 16];
        let shifted = FragmentView {
            offset: 8,
            payload: &overlap,
            ..first
        };
        assert!(!reassembler.push(&shifted, 0, &mut out));
        assert_eq!(reassembler.entries[0].ranges, [(0, 24)]);

        let mut done = false;
        for frag in &frags[1..] {
            let Ok(Parsed::Fragment(view)) = parse_packet(frag) else {
                panic!()
            };
            done = reassembler.push(&view, 0, &mut out);
        }
        assert!(done);
        let payload = &out[IPV4_HEADER..];
        assert_eq!(payload[..8], [0xee; 8]);
        assert_eq!(payload[8..16], [0xdd; 8]);
        assert_eq!(payload[16..], original[16..]);
    }

    #[test]
    fn a_range_past_the_last_fragment_keeps_the_datagram_from_completing() {
        let mut packet = vec![0u8; 64];
        let (frags, _) = first_of_three(&mut packet);
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        let piece = [1u8; 8];
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let later = [2u8; 16];
        let beyond = FragmentView {
            offset: 16,
            payload: &later,
            ..first
        };
        let last = FragmentView {
            offset: 8,
            more: false,
            payload: &piece,
            ..first
        };
        let head = FragmentView {
            payload: &piece,
            ..first
        };
        for view in [&beyond, &last, &head] {
            assert!(!reassembler.push(view, 0, &mut out));
        }
        assert_eq!(reassembler.entries[0].ranges, [(0, 32)]);
    }

    #[test]
    fn one_range_past_the_bound_drops_the_entry() {
        let mut packet = vec![0u8; 64];
        let (frags, _) = first_of_three(&mut packet);
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        let piece = [1u8; 8];
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        for i in 0..MAX_RANGES {
            let view = FragmentView {
                offset: 1000 + 16 * i,
                payload: &piece,
                ..first
            };
            assert!(!reassembler.push(&view, 0, &mut out));
        }
        assert_eq!(reassembler.entries[0].ranges.len(), MAX_RANGES);
        let gap = FragmentView {
            offset: 8,
            payload: &piece,
            ..first
        };
        assert!(!reassembler.push(&gap, 0, &mut out));
        assert!(reassembler.is_empty());
    }

    #[test]
    fn an_entry_expires_after_its_timeout() {
        let mut packet = vec![0u8; 64];
        let (frags, _) = first_of_three(&mut packet);
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        assert!(!reassembler.push(&first, 0, &mut out));
        let Ok(Parsed::Fragment(second)) = parse_packet(&frags[1]) else {
            panic!()
        };
        assert!(!reassembler.push(&second, TIMEOUT, &mut out));
        assert_eq!(reassembler.len(), 1);
        assert_eq!(reassembler.entries[0].ranges, [(16, 32)]);
    }

    #[test]
    fn the_saturated_deadline_also_expires_the_entry() {
        let mut table = Reassembler::default();
        let mut out = Vec::new();
        let first = fragment(false, &[], &[0; 8]);
        let start = u64::MAX - 1;
        assert!(!table.push(&first, start, &mut out));
        assert_eq!(table.next_deadline(), Some(u64::MAX));
        table.expire(start);
        assert_eq!(table.len(), 1);
        table.expire(u64::MAX);
        assert!(table.is_empty());
        assert_eq!(table.next_deadline(), None);
    }

    fn fragment<'a>(v6: bool, header: &'a [u8], payload: &'a [u8]) -> FragmentView<'a> {
        let (src, dst) = if v6 {
            ("fd00::1", "fd00::2")
        } else {
            ("10.0.0.1", "10.0.0.2")
        };
        FragmentView {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            id: 1,
            proto: 17,
            offset: 0,
            more: true,
            header,
            payload,
        }
    }

    #[test]
    fn only_ipv6_requires_aligned_nonfinal_fragment_length() {
        for v6 in [false, true] {
            let mut table = Reassembler::default();
            let mut out = Vec::new();
            let frag = fragment(v6, &[], &[0; 9]);
            assert!(!table.push(&frag, 0, &mut out));
            assert_eq!(table.is_empty(), v6);
        }
    }

    #[test]
    fn an_oversize_fragment_discards_only_its_datagram() {
        for (v6, payload) in [
            (false, &[0; 8][..]),
            (true, &[0; 8][..]),
            (true, &[0; 9][..]),
        ] {
            let mut table = Reassembler::default();
            let mut out = Vec::new();
            let first = fragment(v6, &[], &[0; 8]);
            let excess = FragmentView {
                offset: 65_528,
                payload,
                ..first
            };
            for id in 1..=MAX_ENTRIES as u32 {
                assert!(!table.push(&FragmentView { id, ..first }, 0, &mut out));
            }
            let unmatched = FragmentView {
                id: MAX_ENTRIES as u32 + 1,
                ..excess
            };
            assert!(!table.push(&unmatched, 0, &mut out));
            assert_eq!(table.len(), MAX_ENTRIES);
            assert_eq!(table.entries[0].key.2, first.id);
            assert!(!table.push(&excess, 0, &mut out));
            assert_eq!(table.len(), MAX_ENTRIES - 1);
            assert_eq!(table.entries[0].key.2, first.id + 1);
        }
    }

    #[test]
    fn ipv4_rebuild_preserves_options_and_checks_total_length() {
        let mut header = [0u8; 24];
        header[0] = 0x46;
        header[6] = 0x60;
        header[9] = 17;
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        header[12..16].copy_from_slice(&src);
        header[16..20].copy_from_slice(&dst);
        header[20..24].copy_from_slice(&[1, 1, 0, 0]);
        for (payload_len, fits) in [(65_511, true), (65_512, false)] {
            let mut table = Reassembler::default();
            let mut out = Vec::new();
            let payload = vec![7; payload_len];
            let first = fragment(false, &header, &payload[..1024]);
            let last = FragmentView {
                offset: 1024,
                more: false,
                payload: &payload[1024..],
                ..first
            };
            assert!(!table.push(&first, 0, &mut out));
            assert_eq!(table.push(&last, 0, &mut out), fits);
            assert!(table.is_empty());
            if fits {
                assert_eq!(out.len(), 65_535);
                assert_eq!(out[0], 0x46);
                assert_eq!(&out[6..8], &[0x40, 0]);
                assert_eq!(&out[20..24], &header[20..24]);
                let Ok(Parsed::Packet(view)) = parse_packet(&out) else {
                    panic!("the full IPv4 header must have a valid checksum");
                };
                assert_eq!(view.l4, &payload);
            }
        }
    }

    #[test]
    fn ipv6_rebuild_uses_first_arrival_and_allows_a_full_length_payload() {
        let mut first_header = [0u8; IPV6_HEADER];
        first_header[0] = 0x60;
        first_header[6] = 44;
        first_header[7] = 31;
        let mut zero_offset_header = first_header;
        zero_offset_header[7] = 63;
        let payload = vec![7; 65_535];
        let head = fragment(true, &zero_offset_header, &payload[..1024]);
        let last = FragmentView {
            header: &first_header,
            offset: 1024,
            more: false,
            payload: &payload[1024..],
            ..head
        };
        let mut table = Reassembler::default();
        let mut out = Vec::new();
        assert!(!table.push(&last, 0, &mut out));
        assert!(table.push(&head, 0, &mut out));
        assert_eq!(out[6], 17);
        assert_eq!(out[7], 31);
        assert_eq!(u16::from_be_bytes([out[4], out[5]]), 65_535);
        assert_eq!(&out[IPV6_HEADER..], &payload);
        assert!(table.is_empty());
    }

    #[test]
    fn the_platform_limit_evicts_the_oldest_datagram() {
        #[cfg(target_os = "ios")]
        const _: () = assert!(MAX_ENTRIES == 4);

        let capacity = if cfg!(target_os = "ios") { 4 } else { 8 };
        let mut table = Reassembler::default();
        let mut out = Vec::new();
        let frag = fragment(false, &[], &[0; 8]);
        for id in 0..=capacity {
            assert!(!table.push(&FragmentView { id, ..frag }, u64::from(id), &mut out));
        }
        assert_eq!(table.len(), capacity as usize);
        assert!(table.entries.iter().all(|entry| entry.key.2 != 0));
        assert!(table.entries.iter().any(|entry| entry.key.2 == capacity));
    }
}
