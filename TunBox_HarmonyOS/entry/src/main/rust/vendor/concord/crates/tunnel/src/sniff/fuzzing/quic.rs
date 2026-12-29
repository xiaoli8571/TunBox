use concord_common::fuzzing::Input;

use super::super::dispatcher::{DestOverride, Policy, ValidatedHost};
use super::super::quic::{FRAME_CRYPTO, MAX_CRYPTO_STREAM_OFFSET, QuicSniffer};
use super::super::quic_crypto::{Labels, VERSIONS, Version};
use super::super::tls::{HANDSHAKE_HEADER_LEN, client_hello_size, read_client_hello};

/// At most this many CRYPTO fragments, each its own Initial packet.
const MAX_FRAGMENTS: u8 = 16;

/// Packet numbers stay below this, under half of the one-byte window of RFC 9000 appendix A.3,
/// so any order of arrival reconstructs each number exactly.
const PACKET_NUMBERS: u8 = 64;

/// The first byte's low bit picks the mode. Raw: the rest is datagrams, each behind a two-byte
/// length, fed as they come. Built: a version, a destination connection ID and up to sixteen
/// CRYPTO fragments (offset, length, packet number and its length, datagram, arrival rank)
/// over the rest, the ClientHello's stream; each fragment becomes a protected Initial packet,
/// packets sharing a datagram are coalesced, and the datagrams arrive in rank order. Whatever
/// the order, the sniffer must end with the name the contiguous start of the stream yields read
/// at once, as `try_assemble` reads it.
pub fn sniff_quic(data: &[u8]) {
    run(data);
}

/// The name the sniffer ends with.
pub(super) fn run(data: &[u8]) -> Option<String> {
    let mut input = Input::new(data);
    if input.u8() & 1 == 0 {
        raw(input)
    } else {
        built(input)
    }
}

fn raw(mut input: Input<'_>) -> Option<String> {
    let mut sniffer = sniffer();
    while !input.is_empty() {
        let len = usize::from(input.u16());
        sniffer.feed(input.take(len));
    }
    let host = sniffer.take_outcome()?.host().to_owned();
    assert!(ValidatedHost::parse(host.clone()).is_some());
    Some(host)
}

struct Fragment {
    start: usize,
    end: usize,
    packet_number: i64,
    packet_number_len: usize,
    datagram: u8,
    rank: u8,
}

fn built(mut input: Input<'_>) -> Option<String> {
    let version = VERSIONS
        .get(usize::from(input.u8()) % VERSIONS.len())
        .copied();
    let id_len = 1 + usize::from(input.u8() % 20);
    let dest_conn_id = input.take(id_len).to_vec();
    let count = 1 + input.u8() % MAX_FRAGMENTS;
    let marks: Vec<[u8; 7]> = (0..count)
        .map(|_| std::array::from_fn(|_| input.u8()))
        .collect();
    let stream = input.rest();
    let stream = stream.get(..MAX_CRYPTO_STREAM_OFFSET).unwrap_or(stream);
    let (Some(version), Some(labels)) = (
        version,
        version.and_then(|v| Labels::derive(&dest_conn_id, v)),
    ) else {
        return None;
    };

    let fragments: Vec<Fragment> = marks
        .iter()
        .map(|&[o0, o1, l0, l1, pn, shape, rank]| {
            let start = usize::from(u16::from_be_bytes([o0, o1])) % (stream.len() + 1);
            let len = usize::from(u16::from_be_bytes([l0, l1])) % (stream.len() - start + 1);
            Fragment {
                start,
                end: start + len,
                packet_number: i64::from(pn % PACKET_NUMBERS),
                packet_number_len: 1 + usize::from(shape & 3),
                datagram: (shape >> 2) % count,
                rank,
            }
        })
        .collect();

    let mut datagrams: Vec<(u8, u8, Vec<u8>)> = Vec::new();
    for fragment in &fragments {
        let data = stream.get(fragment.start..fragment.end).unwrap_or_default();
        let mut plaintext = crypto_frame(fragment.start as u64, data);
        // The header protection sample starts four bytes past the packet number.
        plaintext.resize(plaintext.len().max(4), 0);
        let (packet, _) = protected_initial(
            version,
            &dest_conn_id,
            &labels,
            fragment.packet_number,
            fragment.packet_number_len,
            &plaintext,
        );
        match datagrams
            .iter_mut()
            .find(|(id, _, _)| *id == fragment.datagram)
        {
            Some((_, _, datagram)) => datagram.extend_from_slice(&packet),
            None => datagrams.push((fragment.datagram, fragment.rank, packet)),
        }
    }
    datagrams.sort_by_key(|&(_, rank, _)| rank);

    let mut sniffer = sniffer();
    for (_, _, datagram) in &datagrams {
        sniffer.feed(datagram);
    }
    let found = sniffer
        .take_outcome()
        .map(|outcome| outcome.host().to_owned());
    let expected = read_at_once(stream, &fragments);
    assert_eq!(
        found,
        expected,
        "the sniffer's name depends on the order {} fragments arrived in",
        fragments.len()
    );
    found
}

/// What `try_assemble` gives the stream's contiguous start once every fragment is in.
fn read_at_once(stream: &[u8], fragments: &[Fragment]) -> Option<String> {
    let mut contiguous = 0;
    loop {
        let reach = fragments
            .iter()
            .filter(|f| f.start <= contiguous && f.end > contiguous)
            .map(|f| f.end)
            .max();
        match reach {
            Some(end) => contiguous = end,
            None => break,
        }
    }
    let prefix = stream.get(..contiguous).unwrap_or_default();
    if contiguous >= HANDSHAKE_HEADER_LEN {
        let header = prefix.get(..HANDSHAKE_HEADER_LEN).unwrap_or_default();
        if client_hello_size(header).ok()? > MAX_CRYPTO_STREAM_OFFSET {
            return None;
        }
    }
    match read_client_hello(prefix) {
        Ok(name) if !name.is_empty() => ValidatedHost::parse(name).map(|h| h.as_str().to_owned()),
        Ok(_) | Err(_) => None,
    }
}

fn sniffer() -> QuicSniffer {
    QuicSniffer::new(Policy::permissive(), DestOverride::ReplaceHost)
}

fn varint(value: u64) -> Vec<u8> {
    match value {
        0..=63 => vec![value as u8],
        64..=16383 => ((value as u16) | 0x4000).to_be_bytes().to_vec(),
        16384..=0x3fff_ffff => ((value as u32) | 0x8000_0000).to_be_bytes().to_vec(),
        _ => (value | 0xc000_0000_0000_0000).to_be_bytes().to_vec(),
    }
}

pub(in crate::sniff) fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![FRAME_CRYPTO];
    frame.extend(varint(offset));
    frame.extend(varint(data.len() as u64));
    frame.extend_from_slice(data);
    frame
}

/// A protected Initial packet (RFC 9001 section 5) and the offset of its packet number.
pub(in crate::sniff) fn protected_initial(
    version: &Version,
    dest_conn_id: &[u8],
    labels: &Labels,
    packet_number: i64,
    packet_number_len: usize,
    plaintext: &[u8],
) -> (Vec<u8>, usize) {
    let mut header = vec![0xc0 | (version.type_initial << 4) | (packet_number_len as u8 - 1)];
    header.extend_from_slice(&version.id.to_be_bytes());
    header.push(dest_conn_id.len() as u8);
    header.extend_from_slice(dest_conn_id);
    header.extend_from_slice(&[0, 0]);
    header.extend(varint((packet_number_len + plaintext.len() + 16) as u64));
    let pn_offset = header.len();
    for shift in (0..packet_number_len).rev() {
        header.push((packet_number as u64 >> (shift * 8)) as u8);
    }

    let mut packet = header.clone();
    packet.extend(labels.seal_for_test(packet_number, &header, plaintext));
    let mask = packet
        .get(pn_offset + 4..pn_offset + 20)
        .and_then(|sample| labels.mask_for_test(sample))
        .unwrap_or_default();
    let mut mask = mask.iter();
    if let (Some(first), Some(bits)) = (packet.first_mut(), mask.next()) {
        *first ^= bits & 0x0f;
    }
    for (byte, bits) in packet
        .iter_mut()
        .skip(pn_offset)
        .take(packet_number_len)
        .zip(mask)
    {
        *byte ^= bits;
    }
    (packet, pn_offset)
}
