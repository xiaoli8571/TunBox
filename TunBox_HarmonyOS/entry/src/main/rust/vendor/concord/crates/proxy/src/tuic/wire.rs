use std::io;

use bytes::Bytes;
use concord_common::Address;
use concord_quic::Fragment as Part;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::addr_codec::TUIC;
use crate::util::invalid_data;

pub(crate) const CMD_AUTH: u8 = 0;
pub(crate) const CMD_CONNECT: u8 = 1;
pub(crate) const CMD_PACKET: u8 = 2;
pub(crate) const CMD_DISSOCIATE: u8 = 3;
pub(crate) const CMD_HEARTBEAT: u8 = 4;
pub(crate) const CMD_RESPONSE: u8 = 0xff;

const ATYP_NONE: u8 = 255;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Version {
    V4,
    V5,
}

impl Version {
    #[cfg(feature = "server")]
    pub(crate) fn of(byte: u8) -> Option<Version> {
        match byte {
            4 => Some(Version::V4),
            5 => Some(Version::V5),
            _ => None,
        }
    }

    pub(crate) fn byte(self) -> u8 {
        match self {
            Version::V4 => 4,
            Version::V5 => 5,
        }
    }
}

/// Reads one TUIC address from a stream without waiting for EOF; `ATYP_NONE` consumes 1 byte.
pub(crate) async fn read_opt_addr<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<Address>> {
    let mut kind = [ATYP_NONE];
    reader.read_exact(&mut kind).await?;
    if kind == [ATYP_NONE] {
        return Ok(None);
    }
    TUIC.read(&mut kind.as_slice().chain(reader))
        .await
        .map(Some)
}

/// The address of a Connect, read to its end and no further.
#[cfg(feature = "server")]
pub(crate) async fn read_addr<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Address> {
    read_opt_addr(reader)
        .await?
        .ok_or_else(|| invalid_data("connect without an address"))
}

struct PacketHead {
    assoc: u32,
    packet: u16,
    total: u8,
    fragment: u8,
    size: usize,
}

impl PacketHead {
    const fn len(version: Version) -> usize {
        match version {
            Version::V5 => 8,
            Version::V4 => 6,
        }
    }

    fn decode(version: Version, head: &[u8]) -> io::Result<Self> {
        let short = || invalid_data("short tuic packet");
        match version {
            Version::V5 => match head {
                [a, b, c, d, total, fragment, e, f] => Ok(PacketHead {
                    assoc: u32::from(u16::from_be_bytes([*a, *b])),
                    packet: u16::from_be_bytes([*c, *d]),
                    total: *total,
                    fragment: *fragment,
                    size: usize::from(u16::from_be_bytes([*e, *f])),
                }),
                _ => Err(short()),
            },
            Version::V4 => match head {
                [a, b, c, d, e, f] => Ok(PacketHead {
                    assoc: u32::from_be_bytes([*a, *b, *c, *d]),
                    packet: 0,
                    total: 1,
                    fragment: 0,
                    size: usize::from(u16::from_be_bytes([*e, *f])),
                }),
                _ => Err(short()),
            },
        }
    }

    fn into_incoming(self, addr: Option<Address>, data: Bytes) -> Incoming {
        Incoming {
            assoc: self.assoc,
            part: Part {
                packet: self.packet,
                index: self.fragment,
                total: self.total,
                addr,
                data,
            },
        }
    }
}

/// Reads the body of a `CMD_PACKET` command after its 2-byte `[version, cmd]` header.
pub(crate) async fn read_packet_body<R: AsyncRead + Unpin>(
    version: Version,
    reader: &mut R,
) -> io::Result<Incoming> {
    let mut head_buf = [0u8; 8];
    let head_slice = head_buf
        .get_mut(..PacketHead::len(version))
        .unwrap_or_default();
    reader.read_exact(head_slice).await?;
    let head = PacketHead::decode(version, head_slice)?;
    let addr = read_opt_addr(reader).await?;
    // Grows as the bytes arrive, so a stalled stream does not hold its declared size.
    let mut data = Vec::new();
    (&mut *reader)
        .take(head.size as u64)
        .read_to_end(&mut data)
        .await?;
    if data.len() < head.size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(head.into_incoming(addr, Bytes::from(data)))
}

/// Reads the body of a `CMD_AUTH` command after its 2-byte `[version, cmd]` header.
#[cfg(feature = "server")]
pub(crate) async fn read_auth_body<R: AsyncRead + Unpin>(
    version: Version,
    reader: &mut R,
) -> io::Result<Credential> {
    match version {
        Version::V5 => {
            let mut uuid = [0u8; 16];
            let mut token = [0u8; 32];
            reader.read_exact(&mut uuid).await?;
            reader.read_exact(&mut token).await?;
            Ok(Credential::V5 { uuid, token })
        }
        Version::V4 => {
            let mut token = [0u8; 32];
            reader.read_exact(&mut token).await?;
            Ok(Credential::V4 { token })
        }
    }
}

/// Reads the body of a `CMD_DISSOCIATE` command after its 2-byte `[version, cmd]` header.
#[cfg(feature = "server")]
pub(crate) async fn read_dissociate_body<R: AsyncRead + Unpin>(
    version: Version,
    reader: &mut R,
) -> io::Result<u32> {
    match version {
        Version::V5 => {
            let mut id = [0u8; 2];
            reader.read_exact(&mut id).await?;
            Ok(u32::from(u16::from_be_bytes(id)))
        }
        Version::V4 => {
            let mut id = [0u8; 4];
            reader.read_exact(&mut id).await?;
            Ok(u32::from_be_bytes(id))
        }
    }
}

/// One relayed datagram or fragment of it, whichever version carried it.
pub(crate) struct Incoming {
    pub(crate) assoc: u32,
    pub(crate) part: Part<Address>,
}

pub(crate) enum Command {
    Packet(Incoming),
    Heartbeat,
    Other,
}

#[cfg(feature = "server")]
pub(crate) enum Credential {
    V4 { token: [u8; 32] },
    V5 { uuid: [u8; 16], token: [u8; 32] },
}

/// Parses one datagram command. A version byte that is not ours is an error.
pub(crate) fn parse_command(version: Version, input: &Bytes) -> io::Result<Command> {
    let [ver, kind, ..] = input.as_ref() else {
        return Err(invalid_data("short tuic command"));
    };
    if *ver != version.byte() {
        return Err(invalid_data("unexpected tuic version"));
    }
    match *kind {
        CMD_HEARTBEAT => Ok(Command::Heartbeat),
        CMD_PACKET => parse_packet(version, input).map(Command::Packet),
        _ => Ok(Command::Other),
    }
}

fn parse_packet(version: Version, input: &Bytes) -> io::Result<Incoming> {
    let body = input.get(2..).unwrap_or_default();
    let short = || invalid_data("short tuic packet");
    let (head_bytes, rest) = body
        .split_at_checked(PacketHead::len(version))
        .ok_or_else(short)?;
    let head = PacketHead::decode(version, head_bytes)?;
    let (addr, used) = if rest.first() == Some(&ATYP_NONE) {
        (None, 1)
    } else {
        let (addr, used) = TUIC.parse(rest)?.ok_or_else(short)?;
        (Some(addr), used)
    };
    let start = input.len() - rest.len() + used;
    let end = start + head.size;
    if input.len() < end {
        return Err(short());
    }
    Ok(head.into_incoming(addr, input.slice(start..end)))
}

pub(crate) fn auth_v5(uuid: &[u8; 16], token: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![5, CMD_AUTH];
    out.extend_from_slice(uuid);
    out.extend_from_slice(token);
    out
}

pub(crate) fn auth_v4(token: &[u8; 32]) -> Vec<u8> {
    let mut out = vec![4, CMD_AUTH];
    out.extend_from_slice(token);
    out
}

pub(crate) fn connect(version: Version, dst: &Address) -> io::Result<Vec<u8>> {
    let mut out = vec![version.byte(), CMD_CONNECT];
    TUIC.write(dst, &mut out)?;
    Ok(out)
}

pub(crate) fn dissociate(version: Version, assoc: u32) -> Vec<u8> {
    let mut out = vec![version.byte(), CMD_DISSOCIATE];
    match version {
        Version::V5 => out.extend_from_slice(&(assoc as u16).to_be_bytes()),
        Version::V4 => out.extend_from_slice(&assoc.to_be_bytes()),
    }
    out
}

const V5_HEADER: usize = 2 + 2 + 2 + 1 + 1 + 2;
/// Fixed part of a v5 packet plus the longest IP address, which is what the
/// relay-size limits are computed against.
pub(crate) const V5_OVERHEAD: usize = V5_HEADER + 19;
pub(crate) const V4_OVERHEAD: usize = 2 + 4 + 2 + 19;

/// The bytes ahead of a first fragment's data. A domain can be longer than any IP address.
pub(crate) fn v5_first_overhead(dst: &Address) -> usize {
    V5_HEADER + TUIC.len(dst)
}

pub(crate) struct Fragment<'a> {
    pub(crate) assoc: u32,
    pub(crate) packet: u16,
    pub(crate) total: u8,
    pub(crate) id: u8,
    pub(crate) addr: Option<&'a Address>,
    pub(crate) data: &'a [u8],
}

pub(crate) fn packet(version: Version, part: &Fragment<'_>) -> io::Result<Vec<u8>> {
    let size = u16::try_from(part.data.len()).map_err(|_| invalid_data("datagram too large"))?;
    let mut out = Vec::with_capacity(V5_OVERHEAD + part.data.len());
    out.push(version.byte());
    out.push(CMD_PACKET);
    match version {
        Version::V5 => {
            out.extend_from_slice(&(part.assoc as u16).to_be_bytes());
            out.extend_from_slice(&part.packet.to_be_bytes());
            out.push(part.total);
            out.push(part.id);
            out.extend_from_slice(&size.to_be_bytes());
        }
        Version::V4 => {
            out.extend_from_slice(&part.assoc.to_be_bytes());
            out.extend_from_slice(&size.to_be_bytes());
        }
    }
    match part.addr {
        Some(addr) => TUIC.write(addr, &mut out)?,
        None => out.push(ATYP_NONE),
    }
    out.extend_from_slice(part.data);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dst() -> Address {
        Address::new("example.com", 443)
    }

    #[test]
    fn a_v5_packet_round_trips() {
        let data = b"payload";
        let wire = packet(
            Version::V5,
            &Fragment {
                assoc: 0x1234,
                packet: 7,
                total: 1,
                id: 0,
                addr: Some(&dst()),
                data,
            },
        )
        .unwrap();
        assert_eq!(&wire[..8], &[5, 2, 0x12, 0x34, 0, 7, 1, 0]);
        let Command::Packet(parsed) = parse_command(Version::V5, &Bytes::from(wire)).unwrap()
        else {
            panic!("expected a packet");
        };
        let part = &parsed.part;
        assert_eq!((parsed.assoc, part.packet, part.total), (0x1234, 7, 1));
        assert_eq!(part.addr, Some(dst()));
        assert_eq!(&part.data[..], data);
    }

    #[test]
    fn a_v4_packet_round_trips() {
        let wire = packet(
            Version::V4,
            &Fragment {
                assoc: 0xdead_beef,
                packet: 0,
                total: 1,
                id: 0,
                addr: Some(&dst()),
                data: b"x",
            },
        )
        .unwrap();
        assert_eq!(&wire[..8], &[4, 2, 0xde, 0xad, 0xbe, 0xef, 0, 1]);
        let Command::Packet(parsed) = parse_command(Version::V4, &Bytes::from(wire)).unwrap()
        else {
            panic!("expected a packet");
        };
        assert_eq!(parsed.assoc, 0xdead_beef);
        assert_eq!(&parsed.part.data[..], b"x");
    }

    #[test]
    fn a_wrong_version_or_short_input_is_an_error() {
        assert!(parse_command(Version::V5, &Bytes::from_static(&[4, 2])).is_err());
        assert!(parse_command(Version::V5, &Bytes::from_static(&[5])).is_err());
        assert!(parse_command(Version::V5, &Bytes::from_static(&[5, 2, 0, 1])).is_err());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn the_server_reads_what_the_client_writes() {
        let auth5 = auth_v5(&[1; 16], &[2; 32]);
        let mut r = auth5.get(2..).unwrap();
        let Credential::V5 { uuid, token } = read_auth_body(Version::V5, &mut r).await.unwrap()
        else {
            panic!("expected a v5 auth");
        };
        assert_eq!((uuid, token), ([1; 16], [2; 32]));

        let auth4 = auth_v4(&[3; 32]);
        let mut r = auth4.get(2..).unwrap();
        let Credential::V4 { token } = read_auth_body(Version::V4, &mut r).await.unwrap() else {
            panic!("expected a v4 auth");
        };
        assert_eq!(token, [3; 32]);

        let dis5 = dissociate(Version::V5, 0x0102);
        let mut r = dis5.get(2..).unwrap();
        assert_eq!(
            read_dissociate_body(Version::V5, &mut r).await.unwrap(),
            0x0102
        );

        let dis4 = dissociate(Version::V4, 7);
        let mut r = dis4.get(2..).unwrap();
        assert_eq!(read_dissociate_body(Version::V4, &mut r).await.unwrap(), 7);

        let mut short = auth5.get(2..40).unwrap();
        assert!(read_auth_body(Version::V5, &mut short).await.is_err());

        // Stream packet with ATYP_NONE and trailing bytes reads exact fields without EOF.
        let mut pkt = packet(
            Version::V5,
            &Fragment {
                assoc: 9,
                packet: 3,
                total: 2,
                id: 1,
                addr: None,
                data: b"tail",
            },
        )
        .unwrap();
        pkt.extend_from_slice(b"extra");
        let mut r = pkt.get(2..).unwrap();
        let parsed = read_packet_body(Version::V5, &mut r).await.unwrap();
        assert_eq!(
            (parsed.assoc, parsed.part.packet, parsed.part.index),
            (9, 3, 1)
        );
        assert_eq!(parsed.part.addr, None);
        assert_eq!(&parsed.part.data[..], b"tail");
        assert_eq!(r, b"extra");
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_connect_address_is_read_without_the_data_after_it() {
        for dst in [
            dst(),
            Address::new("1.2.3.4", 80),
            Address::new("2001:db8::1", 443),
        ] {
            let frame = connect(Version::V5, &dst).unwrap();
            let mut input = frame.get(2..).unwrap().to_vec();
            input.extend_from_slice(b"data");
            let mut reader = input.as_slice();
            assert_eq!(read_addr(&mut reader).await.unwrap(), dst);
            assert_eq!(reader, b"data");
        }
        let mut cut: &[u8] = &[0, 3, b'a'];
        assert!(read_addr(&mut cut).await.is_err());
        let mut none: &[u8] = &[ATYP_NONE];
        assert!(read_addr(&mut none).await.is_err());
        let mut not_utf8: &[u8] = &[0, 1, 0xff, 0, 80];
        assert!(read_addr(&mut not_utf8).await.is_err());
    }

    #[tokio::test]
    async fn stream_and_datagram_decoders_match_across_v4_and_v5() {
        let v4_addr = Address::new("1.2.3.4", 53);
        let v6_addr = Address::new("2001:db8::1", 443);
        let dom_addr = dst();
        let samples = [
            (
                Version::V4,
                Fragment {
                    assoc: 0x0102_0304,
                    packet: 0,
                    total: 1,
                    id: 0,
                    addr: Some(&v4_addr),
                    data: b"v4-ipv4",
                },
            ),
            (
                Version::V4,
                Fragment {
                    assoc: 77,
                    packet: 0,
                    total: 1,
                    id: 0,
                    addr: Some(&dom_addr),
                    data: b"v4-domain",
                },
            ),
            (
                Version::V5,
                Fragment {
                    assoc: 9,
                    packet: 42,
                    total: 2,
                    id: 0,
                    addr: Some(&v6_addr),
                    data: b"v5-first",
                },
            ),
            (
                Version::V5,
                Fragment {
                    assoc: 9,
                    packet: 42,
                    total: 2,
                    id: 1,
                    addr: None,
                    data: b"v5-second",
                },
            ),
        ];
        for (version, frag) in samples {
            let wire = Bytes::from(packet(version, &frag).unwrap());
            let Command::Packet(dgram) = parse_command(version, &wire).unwrap() else {
                panic!("expected packet");
            };
            let mut reader = wire.get(2..).unwrap();
            let stream = read_packet_body(version, &mut reader).await.unwrap();
            assert!(reader.is_empty());
            assert_eq!(dgram.assoc, stream.assoc);
            assert_eq!(dgram.part.packet, stream.part.packet);
            assert_eq!(dgram.part.index, stream.part.index);
            assert_eq!(dgram.part.total, stream.part.total);
            assert_eq!(dgram.part.addr, stream.part.addr);
            assert_eq!(dgram.part.data, stream.part.data);
        }
    }

    #[tokio::test]
    async fn defrag_releases_decoded_datagram_backing_buffer_while_pending() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use concord_quic::Sessions;

        struct DropProbe {
            buf: Vec<u8>,
            dropped: Arc<AtomicBool>,
        }

        impl AsRef<[u8]> for DropProbe {
            fn as_ref(&self) -> &[u8] {
                &self.buf
            }
        }

        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }

        // 1. TUIC v5 fragmented datagram decoded through real `parse_command`.
        let addr = Address::new("1.2.3.4", 53);
        let raw = packet(
            Version::V5,
            &Fragment {
                assoc: 1,
                packet: 10,
                total: 2,
                id: 0,
                addr: Some(&addr),
                data: b"x",
            },
        )
        .unwrap();
        let mut slab = vec![0u8; 64 * 1024];
        slab[..raw.len()].copy_from_slice(&raw);
        let tuic_dropped = Arc::new(AtomicBool::new(false));
        let tuic_buf = Bytes::from_owner(DropProbe {
            buf: slab,
            dropped: Arc::clone(&tuic_dropped),
        });
        let tuic_sessions = Sessions::<Address>::default();
        let (sid, _inbox) = tuic_sessions.register(|_| Some(1)).unwrap();
        let Command::Packet(decoded) =
            parse_command(Version::V5, &tuic_buf.slice(..raw.len())).unwrap()
        else {
            panic!("expected tuic packet");
        };
        drop(tuic_buf);
        tuic_sessions.deliver(sid, decoded.part, Some);
        assert!(
            tuic_dropped.load(Ordering::Acquire),
            "pending TUIC fragment retained 64 KiB decoded backing buffer"
        );
        tuic_sessions.close();

        // 2. Hysteria2 fragmented datagram decoded through real `parse_udp`.
        let mut hy2_raw = Vec::new();
        crate::hysteria2::wire::put_udp_header(
            &mut hy2_raw,
            &crate::hysteria2::wire::UdpHeader {
                session: 1,
                packet: 20,
                fragment: 0,
                fragments: 2,
                addr: "1.2.3.4:53",
            },
        );
        hy2_raw.push(b'y');
        let mut hy2_slab = vec![0u8; 64 * 1024];
        hy2_slab[..hy2_raw.len()].copy_from_slice(&hy2_raw);
        let hy2_dropped = Arc::new(AtomicBool::new(false));
        let hy2_buf = Bytes::from_owner(DropProbe {
            buf: hy2_slab,
            dropped: Arc::clone(&hy2_dropped),
        });
        let hy2_sessions = Sessions::<String>::default();
        let (hsid, _hinbox) = hy2_sessions.register(|_| Some(1)).unwrap();
        let msg = crate::hysteria2::wire::parse_udp(&hy2_buf.slice(..hy2_raw.len())).unwrap();
        drop(hy2_buf);
        hy2_sessions.deliver(hsid, msg.into_fragment(), |a| Address::parse(&a));
        assert!(
            hy2_dropped.load(Ordering::Acquire),
            "pending Hysteria2 fragment retained 64 KiB decoded backing buffer"
        );
        hy2_sessions.close();
    }

    #[test]
    fn auth_and_connect_frames_match_the_protocol() {
        assert_eq!(&auth_v5(&[1; 16], &[2; 32])[..2], &[5, 0]);
        assert_eq!(auth_v4(&[2; 32]).len(), 34);
        let connect = connect(Version::V5, &Address::new("1.2.3.4", 80)).unwrap();
        assert_eq!(connect, [5, 1, 1, 1, 2, 3, 4, 0, 80]);
        assert_eq!(dissociate(Version::V5, 0x0102), [5, 3, 1, 2]);
        assert_eq!(dissociate(Version::V4, 1), [4, 3, 0, 0, 0, 1]);
    }
}
