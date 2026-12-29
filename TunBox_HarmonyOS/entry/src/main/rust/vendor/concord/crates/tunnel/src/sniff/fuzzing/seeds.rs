//! The seed corpora `sniff_stream`, `sniff_quic` and `hpack_decode` start from, written from
//! the captures and vectors the sniffer tests use. `CONCORD_BLESS=1` rewrites them.

use concord_common::Host;
use concord_common::fuzzing::encode_marks;

use super::super::http::{
    H2_CLIENT_PREFACE, H2_FLAG_END_HEADERS, H2_FRAME_CONTINUATION, H2_FRAME_HEADERS,
    H2_FRAME_SETTINGS,
};
use super::super::testdata::{
    QUIC_CLOUDFLARE, QUIC_GOOGLE, QUIC_MANY_OUT_OF_ORDER, QUIC_NGINX, QUIC_OPENAI,
    QUIC_OUT_OF_ORDER, QUIC_V2, QUIC_ZERO_RTT, TLS_CLICKTALE, TLS_IP_NAME, TLS_MICROSOFT,
    TLS_SHORT_NAME,
};
use super::super::testkit::make_client_hello;
use super::{hpack, quic, stream};

fn with_marks(marks: &[u16], data: &[u8]) -> Vec<u8> {
    let mut out = encode_marks(marks);
    out.extend_from_slice(data);
    out
}

fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = vec![
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        frame_type,
        flags,
    ];
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn h2_request(fragments: &[&[u8]]) -> Vec<u8> {
    let mut out = H2_CLIENT_PREFACE.to_vec();
    out.extend(h2_frame(H2_FRAME_SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100]));
    for (i, fragment) in fragments.iter().enumerate() {
        let kind = if i == 0 {
            H2_FRAME_HEADERS
        } else {
            H2_FRAME_CONTINUATION
        };
        let flags = if i + 1 == fragments.len() {
            H2_FLAG_END_HEADERS
        } else {
            0
        };
        out.extend(h2_frame(kind, flags, 1, fragment));
    }
    out
}

/// RFC 7541 C.4.1: a request whose `:authority` is Huffman coded.
const C4_1: &[u8] = &[
    0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
    0xff,
];

fn stream_seeds() -> Vec<(&'static str, Vec<u8>, Option<&'static str>)> {
    vec![
        (
            "tls_microsoft",
            with_marks(&[], TLS_MICROSOFT),
            Some("c.s-microsoft.com"),
        ),
        (
            "tls_clicktale_cut",
            with_marks(&[5, 9, 100], TLS_CLICKTALE),
            Some("www07.clicktale.net"),
        ),
        (
            "tls_short_name",
            with_marks(&[1], TLS_SHORT_NAME),
            Some("dogfish"),
        ),
        ("tls_ip_name", with_marks(&[], TLS_IP_NAME), None),
        (
            "http1_origin_form",
            with_marks(&[3, 20], b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            Some("example.com"),
        ),
        (
            "http1_absolute_form",
            with_marks(&[], b"GET http://example.com/path HTTP/1.1\r\n\r\n"),
            Some("example.com"),
        ),
        (
            "h2_headers",
            with_marks(&[24], &h2_request(&[C4_1])),
            Some("www.example.com"),
        ),
        (
            "h2_continuation_cut",
            with_marks(
                &[30, 52],
                &h2_request(&[C4_1.get(..5).unwrap(), C4_1.get(5..).unwrap()]),
            ),
            Some("www.example.com"),
        ),
    ]
}

/// A raw `sniff_quic` input: each datagram behind its two-byte length.
fn raw_quic(packets: &[&str]) -> Vec<u8> {
    let mut out = vec![0];
    for packet in packets {
        let datagram = hex::decode(packet).unwrap();
        out.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
        out.extend_from_slice(&datagram);
    }
    out
}

/// `(start, len, packet number, packet number length, datagram, rank)`.
type Piece = (u16, u16, u8, u8, u8, u8);

/// A built `sniff_quic` input over `stream`.
fn built_quic(version: u8, dest_conn_id: &[u8], pieces: &[Piece], stream: &[u8]) -> Vec<u8> {
    let mut out = vec![1, version, dest_conn_id.len() as u8 - 1];
    out.extend_from_slice(dest_conn_id);
    out.push(pieces.len() as u8 - 1);
    for &(start, len, pn, pn_len, datagram, rank) in pieces {
        out.extend_from_slice(&start.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&[pn, (pn_len - 1) | datagram << 2, rank]);
    }
    out.extend_from_slice(stream);
    out
}

fn quic_seeds() -> Vec<(&'static str, Vec<u8>, Option<&'static str>)> {
    let microsoft = TLS_MICROSOFT.get(5..).unwrap();
    let padded = make_client_hello("example.com", 1400);
    let len = padded.len() as u16;
    vec![
        ("raw_google", raw_quic(QUIC_GOOGLE), Some("www.google.com")),
        (
            "raw_cloudflare",
            raw_quic(QUIC_CLOUDFLARE),
            Some("cloudflare-dns.com"),
        ),
        ("raw_nginx", raw_quic(QUIC_NGINX), Some("quic.nginx.org")),
        ("raw_openai", raw_quic(QUIC_OPENAI), Some("chat.openai.com")),
        (
            "raw_zero_rtt",
            raw_quic(QUIC_ZERO_RTT),
            Some("fonts.gstatic.com"),
        ),
        (
            "raw_out_of_order",
            raw_quic(QUIC_OUT_OF_ORDER),
            Some("ogads-pa.clients6.google.com"),
        ),
        (
            "raw_many_out_of_order",
            raw_quic(QUIC_MANY_OUT_OF_ORDER),
            Some("www.google.com"),
        ),
        ("raw_v2", raw_quic(QUIC_V2), Some("test.example.com")),
        (
            "built_v1_one_packet",
            built_quic(1, &[0x83; 8], &[(0, 200, 0, 1, 0, 0)], microsoft),
            Some("c.s-microsoft.com"),
        ),
        (
            "built_v2_reversed",
            built_quic(
                2,
                &[0x51; 20],
                &[
                    (0, 600, 1, 2, 0, 2),
                    (600, 600, 2, 1, 1, 1),
                    (1200, len - 1200, 3, 4, 2, 0),
                ],
                &padded,
            ),
            Some("example.com"),
        ),
        (
            "built_draft29_coalesced_gap",
            built_quic(
                0,
                &[0x07; 4],
                &[
                    (0, 20, 5, 1, 0, 1),
                    (40, 400, 6, 2, 0, 1),
                    (20, 10, 7, 3, 1, 0),
                ],
                &padded,
            ),
            None,
        ),
    ]
}

fn hpack_seeds() -> Vec<(&'static str, Vec<u8>, usize)> {
    let rfc_c3_1: &[u8] = &[
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c,
        0x65, 0x2e, 0x63, 0x6f, 0x6d,
    ];
    let rfc_c6_1 = hex::decode(
        "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
    )
    .unwrap();
    let seed = |size: u8, marks: &[u16], block: &[u8]| {
        let mut out = vec![size];
        out.extend(with_marks(marks, block));
        out
    };
    vec![
        ("rfc_c3_1", seed(2, &[], rfc_c3_1), 4),
        ("rfc_c4_1_cut", seed(2, &[4, 9], C4_1), 4),
        ("rfc_c6_1_small_table", seed(1, &[2, 30], &rfc_c6_1), 4),
        (
            "size_update_then_field",
            seed(2, &[1], &[0x3f, 0xe1, 0x1f, 0x82]),
            1,
        ),
    ]
}

#[test]
fn stream_findings_pass() {
    for (finding, bytes) in concord_test_support::fuzz_seeds::findings("sniff_stream") {
        let passed = std::panic::catch_unwind(|| super::sniff_stream(&bytes));
        assert!(passed.is_ok(), "{finding}");
    }
}

#[test]
fn stream_seeds_are_current_and_reach_their_point() {
    let seeds = stream_seeds();
    for (name, bytes, host) in &seeds {
        assert_eq!(stream::run(bytes), host.map(Host::from), "{name}");
    }
    concord_test_support::fuzz_seeds::check(
        "sniff_stream",
        seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
    );
}

#[test]
fn quic_seeds_are_current_and_reach_their_point() {
    let seeds = quic_seeds();
    for (name, bytes, host) in &seeds {
        assert_eq!(quic::run(bytes).as_deref(), *host, "{name}");
    }
    concord_test_support::fuzz_seeds::check(
        "sniff_quic",
        seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
    );
}

#[test]
fn hpack_seeds_are_current_and_reach_their_point() {
    let seeds = hpack_seeds();
    for (name, bytes, fields) in &seeds {
        assert_eq!(hpack::run(bytes), *fields, "{name}");
    }
    concord_test_support::fuzz_seeds::check(
        "hpack_decode",
        seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
    );
}
