use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::wire::{
    IPV4_HEADER, IPV6_HEADER, IpView, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, be16, be32, emit_ip,
    finish, fold, pseudo_header, put16, put32, sum_bytes,
};

const V4_UNREACHABLE: u8 = 3;
const V4_FRAGMENTATION_NEEDED: u8 = 4;
const V4_TIME_EXCEEDED: u8 = 11;
const V4_PARAMETER_PROBLEM: u8 = 12;
const V6_UNREACHABLE: u8 = 1;
const V6_PACKET_TOO_BIG: u8 = 2;
const V6_TIME_EXCEEDED: u8 = 3;
const V6_PARAMETER_PROBLEM: u8 = 4;
const ERROR_HEADER: usize = 8;
const QUOTED_TRANSPORT: usize = 8;
const V6_QUOTE_LIMIT: usize = PACKET_TOO_BIG_MAX - IPV6_HEADER - ERROR_HEADER;
pub const PACKET_TOO_BIG_MAX: usize = 1280;

pub(crate) const MIN_PATH_MTU_V4: usize = 576;
pub(crate) const MIN_PATH_MTU_V6: usize = 1280;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IcmpError {
    TooBig(usize),
    Unreachable(io::ErrorKind),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Quoted {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub seq: u32,
}

pub(crate) fn parse_error(view: &IpView<'_>) -> Option<(IcmpError, Quoted)> {
    let icmp = view.l4;
    let (kind, code) = (*icmp.first()?, *icmp.get(1)?);
    let error = match (view.src, view.dst) {
        (IpAddr::V4(_), IpAddr::V4(_)) => {
            if fold(sum_bytes(0, icmp)) != 0xffff {
                return None;
            }
            v4_error(kind, code, be16(icmp, 6)?)?
        }
        (IpAddr::V6(_), IpAddr::V6(_)) => {
            let pseudo = pseudo_header(view.src, view.dst, PROTO_ICMPV6, icmp.len());
            if fold(sum_bytes(pseudo, icmp)) != 0xffff {
                return None;
            }
            v6_error(kind, code, be32(icmp, 4)?)?
        }
        _ => return None,
    };
    Some((error, quoted_tcp(icmp.get(ERROR_HEADER..)?)?))
}

fn v4_error(kind: u8, code: u8, mtu: u16) -> Option<IcmpError> {
    Some(match (kind, code) {
        (V4_UNREACHABLE, V4_FRAGMENTATION_NEEDED) => IcmpError::TooBig(usize::from(mtu)),
        (V4_UNREACHABLE, 0 | 11) => IcmpError::Unreachable(io::ErrorKind::NetworkUnreachable),
        (V4_UNREACHABLE, 2) | (V4_PARAMETER_PROBLEM, _) => protocol_error(),
        (V4_UNREACHABLE, 3) => IcmpError::Unreachable(io::ErrorKind::ConnectionRefused),
        (V4_UNREACHABLE, 9 | 10) => IcmpError::Unreachable(io::ErrorKind::PermissionDenied),
        (V4_UNREACHABLE | V4_TIME_EXCEEDED, _) => {
            IcmpError::Unreachable(io::ErrorKind::HostUnreachable)
        }
        _ => return None,
    })
}

fn v6_error(kind: u8, code: u8, mtu: u32) -> Option<IcmpError> {
    Some(match (kind, code) {
        (V6_PACKET_TOO_BIG, _) => IcmpError::TooBig(usize::try_from(mtu).unwrap_or(usize::MAX)),
        (V6_UNREACHABLE, 0) => IcmpError::Unreachable(io::ErrorKind::NetworkUnreachable),
        (V6_UNREACHABLE, 1) => IcmpError::Unreachable(io::ErrorKind::PermissionDenied),
        (V6_UNREACHABLE, 4) => IcmpError::Unreachable(io::ErrorKind::ConnectionRefused),
        (V6_UNREACHABLE | V6_TIME_EXCEEDED, _) => {
            IcmpError::Unreachable(io::ErrorKind::HostUnreachable)
        }
        (V6_PARAMETER_PROBLEM, _) => protocol_error(),
        _ => return None,
    })
}

/// sing-tun reports EPROTO, which has no stable `io::ErrorKind`.
fn protocol_error() -> IcmpError {
    IcmpError::Unreachable(io::ErrorKind::Other)
}

/// The stack sends TCP with no IPv6 extension headers, so a quote of its own segment has TCP
/// right after the fixed header.
fn quoted_tcp(inner: &[u8]) -> Option<Quoted> {
    let (src, dst, transport): (IpAddr, IpAddr, &[u8]) = match *inner.first()? >> 4 {
        4 => {
            let ihl = usize::from(inner.first()? & 0x0f) * 4;
            if ihl < IPV4_HEADER || *inner.get(9)? != PROTO_TCP {
                return None;
            }
            (
                Ipv4Addr::from(be32(inner, 12)?).into(),
                Ipv4Addr::from(be32(inner, 16)?).into(),
                inner.get(ihl..)?,
            )
        }
        6 => {
            if *inner.get(6)? != PROTO_TCP {
                return None;
            }
            (
                v6_at(inner, 8)?,
                v6_at(inner, 24)?,
                inner.get(IPV6_HEADER..)?,
            )
        }
        _ => return None,
    };
    if transport.len() < QUOTED_TRANSPORT {
        return None;
    }
    Some(Quoted {
        local: SocketAddr::new(src, be16(transport, 0)?),
        remote: SocketAddr::new(dst, be16(transport, 2)?),
        seq: be32(transport, 4)?,
    })
}

fn v6_at(packet: &[u8], at: usize) -> Option<IpAddr> {
    let octets: [u8; 16] = packet.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(octets).into())
}

/// Quotes `original` as connect-ip-go `67ccdb0cf771` does (`icmp.go:13-73`), from its
/// destination back to its sender.
pub fn build_packet_too_big(out: &mut [u8], original: &[u8], mtu: usize) -> Option<usize> {
    let (src, dst, quote) = match *original.first()? >> 4 {
        4 => {
            let ihl = usize::from(original.first()? & 0x0f) * 4;
            (
                IpAddr::from(Ipv4Addr::from(be32(original, 16)?)),
                IpAddr::from(Ipv4Addr::from(be32(original, 12)?)),
                original.get(..original.len().min(ihl + QUOTED_TRANSPORT))?,
            )
        }
        6 => (
            v6_at(original, 24)?,
            v6_at(original, 8)?,
            original.get(..original.len().min(V6_QUOTE_LIMIT))?,
        ),
        _ => return None,
    };
    let len = ERROR_HEADER + quote.len();
    let (proto, ip_len) = if src.is_ipv4() {
        (PROTO_ICMP, IPV4_HEADER)
    } else {
        (PROTO_ICMPV6, IPV6_HEADER)
    };
    let total = ip_len + len;
    let icmp = out.get_mut(ip_len..total)?;
    icmp.fill(0);
    icmp.get_mut(ERROR_HEADER..)?.copy_from_slice(quote);
    let pseudo = if src.is_ipv4() {
        *icmp.first_mut()? = V4_UNREACHABLE;
        *icmp.get_mut(1)? = V4_FRAGMENTATION_NEEDED;
        put16(icmp, 6, u16::try_from(mtu).unwrap_or(u16::MAX))?;
        0
    } else {
        *icmp.first_mut()? = V6_PACKET_TOO_BIG;
        put32(icmp, 4, u32::try_from(mtu).unwrap_or(u32::MAX))?;
        pseudo_header(src, dst, PROTO_ICMPV6, len)
    };
    let sum = finish(sum_bytes(pseudo, icmp));
    put16(icmp, 2, sum)?;
    emit_ip(out, src, dst, proto, len)?;
    Some(total)
}
