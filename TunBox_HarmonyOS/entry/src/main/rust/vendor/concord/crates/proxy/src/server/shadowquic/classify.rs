//! QUIC header/CID parsing and ShadowQUIC ingress datagram classification (`jls_forwarder.go`).

use std::net::{SocketAddr, SocketAddrV6};

use aws_lc_rs::{constant_time, hmac};
use quinn_proto::ConnectionId;
use tokio::time::Instant;

use super::forwarder::{self as fwd, CID_NONCE_LEN, CID_TAG_LEN, LOCAL_CID_LEN, MAX_DCID_LEN};
use super::state::{FlowPath, ForwardState, IncomingAction, SpawnJob};

/// Canonicalizes a peer UDP address: unmaps IPv4-mapped IPv6 with zero `scope_id` to IPv4
/// and zeroes IPv6 `flowinfo` while preserving non-zero `scope_id` (`net/udpsock.go:48-52`).
pub(super) fn canonical_peer(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) if v6.scope_id() == 0 => SocketAddr::from((v4, v6.port())),
            _ => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, v6.scope_id())),
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Signs an 8-byte random nonce into a 16-byte server CID (`nonce || HMAC-SHA256(key, nonce)[..8]`).
pub(super) fn sign_cid(key: &hmac::Key, nonce: &[u8; CID_NONCE_LEN]) -> [u8; LOCAL_CID_LEN] {
    let tag = hmac::sign(key, nonce);
    let mut out = [0u8; LOCAL_CID_LEN];
    let (head, tail) = out.split_at_mut(CID_NONCE_LEN);
    head.copy_from_slice(nonce);
    if let Some(mac) = tag.as_ref().get(..CID_TAG_LEN) {
        tail.copy_from_slice(mac);
    }
    out
}

pub(super) fn verify_cid_mac(key: &hmac::Key, cid: &[u8; LOCAL_CID_LEN]) -> bool {
    let (Some(nonce), Some(mac)) = (cid.get(..CID_NONCE_LEN), cid.get(CID_NONCE_LEN..)) else {
        return false;
    };
    let tag = hmac::sign(key, nonce);
    tag.as_ref()
        .get(..CID_TAG_LEN)
        .is_some_and(|expected| constant_time::verify_slices_are_equal(expected, mac).is_ok())
}

#[derive(Clone, Copy)]
enum PacketShape<'a> {
    Short,
    MalformedLong,
    Long(RawLongHeader<'a>, bool, bool),
}

fn classify_authenticated(
    guard: &ForwardState,
    shape: PacketShape<'_>,
    data: &[u8],
) -> Option<IncomingAction> {
    match shape {
        PacketShape::Short => parse_short_header_dcid(data)
            .is_some_and(|cid| guard.is_known_server_cid(&cid))
            .then_some(IncomingAction::Direct),
        PacketShape::Long(hdr, is_v1, is_initial) => {
            let known_server = <[u8; LOCAL_CID_LEN]>::try_from(hdr.dcid)
                .is_ok_and(|cid| guard.is_known_server_cid(&cid));
            let known_orig = !known_server
                && is_v1
                && is_initial
                && hdr.dcid.len() <= MAX_DCID_LEN
                && guard.is_authenticated_orig_dcid(&ConnectionId::new(hdr.dcid));
            (known_server || known_orig).then_some(if is_v1 && hdr.scid.len() <= MAX_DCID_LEN {
                IncomingAction::Direct
            } else {
                IncomingAction::Drop
            })
        }
        PacketShape::MalformedLong => None,
    }
}

pub(super) fn classify_datagram(
    guard: &mut ForwardState,
    from: FlowPath,
    data: &[u8],
    now: Instant,
) -> (IncomingAction, Option<SpawnJob>) {
    let peer = canonical_peer(from.peer);
    let path = FlowPath { peer, ..from };
    let Some(&first) = data.first() else {
        return (IncomingAction::Drop, None);
    };
    let shape = if first & 0x80 == 0 {
        PacketShape::Short
    } else if let Some(hdr) = parse_raw_long_header(data) {
        let is_v1 = hdr.version == u32::from_be_bytes(fwd::QUIC_V1_BYTES);
        PacketShape::Long(hdr, is_v1, first & 0xf0 == 0xc0)
    } else {
        PacketShape::MalformedLong
    };

    // Authenticated connections come before any camouflage flow (F865).
    if let Some(action) = classify_authenticated(guard, shape, data) {
        return (action, None);
    }
    if guard.feed_capture_flow(path, data) {
        return (IncomingAction::Drop, None);
    }
    let (hdr, is_v1, is_initial) = match shape {
        PacketShape::Short => {
            let job = if guard.feed_flow(path, data) {
                None
            } else {
                guard.open_probe_flow(path, data)
            };
            return (IncomingAction::Drop, job);
        }
        PacketShape::MalformedLong => return (IncomingAction::Drop, None),
        PacketShape::Long(hdr, is_v1, is_initial) => (hdr, is_v1, is_initial),
    };

    let fixed_bit = first & 0x40 != 0;
    let bounded_dcid = hdr.dcid.len() <= MAX_DCID_LEN;
    if is_v1
        && fixed_bit
        && bounded_dcid
        && let Some(action) = guard.match_capture(peer, ConnectionId::new(hdr.dcid), hdr.scid, data)
    {
        return (action, None);
    }

    // `server.go:512-537`: a v1 Initial opens a connection only whole and with bounded CIDs.
    let full_initial = is_v1
        && fixed_bit
        && is_initial
        && bounded_dcid
        && hdr.scid.len() <= MAX_DCID_LEN
        && data.len() >= fwd::MIN_QUIC_INITIAL_LEN;
    if full_initial
        && hdr.dcid.len() >= fwd::MIN_DCID_LEN
        && guard.admit_capture(
            path,
            ConnectionId::new(hdr.dcid),
            ConnectionId::new(hdr.scid),
            data,
            now,
        )
    {
        return (IncomingAction::Direct, None);
    }
    if guard.feed_flow(path, data) {
        return (IncomingAction::Drop, None);
    }

    // What the upstream would answer: another version (`server.go:455-460`), a greased Fixed
    // Bit (`:487-490`), or a whole v1 Initial no capture took (`:704-709`, `:791-799`). A
    // version of 0 or an overlong DCID is dropped (`:426-435`, `transport.go:608`).
    let probes = bounded_dcid && hdr.version != 0 && (!is_v1 || !fixed_bit || full_initial);
    let job = if probes {
        guard.open_probe_flow(path, data)
    } else {
        None
    };
    (IncomingAction::Drop, job)
}

#[derive(Clone, Copy)]
pub(super) struct RawLongHeader<'a> {
    pub(super) version: u32,
    pub(super) dcid: &'a [u8],
    pub(super) scid: &'a [u8],
}

/// Parses RFC 8999 long-header `version`, `dcid` (0..=255 B), and `scid` (0..=255 B)
/// (`internal/wire/header.go:41-62`).
pub(super) fn parse_raw_long_header(data: &[u8]) -> Option<RawLongHeader<'_>> {
    let version = u32::from_be_bytes(data.get(1..5)?.try_into().ok()?);
    let dcid_len = usize::from(*data.get(5)?);
    let dcid = data.get(6..6 + dcid_len)?;
    let pos = 6 + dcid_len;
    let scid_len = usize::from(*data.get(pos)?);
    let scid = data.get(pos + 1..pos + 1 + scid_len)?;
    Some(RawLongHeader {
        version,
        dcid,
        scid,
    })
}

fn parse_short_header_dcid(data: &[u8]) -> Option<[u8; LOCAL_CID_LEN]> {
    data.get(1..1 + LOCAL_CID_LEN)?.try_into().ok()
}
