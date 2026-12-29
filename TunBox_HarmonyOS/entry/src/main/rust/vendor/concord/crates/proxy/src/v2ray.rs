//! Shared V2Ray-family protocol helpers used by both VLESS and VMess:
//! UUID/v5 user identifiers, `PACKET_ADDR_MAGIC`, UDP framing modes, and XUDP frames.

use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::SocketAddr;
use std::sync::OnceLock;

use concord_common::{Address, PacketBuf};
use sha1::Digest as _;

use crate::addr_codec::{MAX_ADDR_LEN, VMESS};
use crate::dgram::{Decoded, Decoder, Encoder};
use crate::util::invalid_data;

pub(crate) const PACKET_ADDR_MAGIC: &str = "sp.packet-addr.v2fly.arpa";

pub(crate) const STATUS_NEW: u8 = 1;
pub(crate) const STATUS_KEEP: u8 = 2;
pub(crate) const STATUS_END: u8 = 3;
pub(crate) const STATUS_KEEP_ALIVE: u8 = 4;
pub(crate) const OPTION_DATA: u8 = 1;
pub(crate) const OPTION_ERROR: u8 = 2;
pub(crate) const NETWORK_UDP: u8 = 2;
/// Fixed Mux.Cool frame metadata bytes before optional network/address: id (2) + status (1) + option (1).
pub(crate) const MUX_META_MIN_LEN: usize = 4;
/// Fixed Mux.Cool/XUDP UDP metadata bytes before address: id (2) + status (1) + option (1) + network (1).
pub(crate) const UDP_META_FIXED_LEN: usize = MUX_META_MIN_LEN + 1;

pub(crate) fn udp_meta_len(addr_len: usize, extra_len: usize) -> Option<u16> {
    u16::try_from(
        UDP_META_FIXED_LEN
            .checked_add(addr_len)?
            .checked_add(extra_len)?,
    )
    .ok()
}

/// Encodes a minimal Mux.Cool frame header (length = [`MUX_META_MIN_LEN`], id, status, option).
#[cfg(feature = "server")]
pub(crate) fn mux_min_frame_header(id: u16, status: u8, option: u8) -> [u8; 2 + MUX_META_MIN_LEN] {
    let [len_hi, len_lo] = (MUX_META_MIN_LEN as u16).to_be_bytes();
    let [id_hi, id_lo] = id.to_be_bytes();
    [len_hi, len_lo, id_hi, id_lo, status, option]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketEncoding {
    PacketAddr,
    Xudp,
}

pub(crate) fn parse_packet_encoding(encoding: &str) -> Option<PacketEncoding> {
    match encoding {
        "packetaddr" | "packet" => Some(PacketEncoding::PacketAddr),
        "xudp" => Some(PacketEncoding::Xudp),
        _ => None,
    }
}

pub(crate) fn user_id(text: &str) -> [u8; 16] {
    if let Ok(parsed) = uuid::Uuid::parse_str(text) {
        return *parsed.as_bytes();
    }
    let mut hasher = sha1::Sha1::new();
    sha1::Digest::update(&mut hasher, [0u8; 16]);
    sha1::Digest::update(&mut hasher, text.as_bytes());
    let digest = sha1::Digest::finalize(hasher);
    let mut id = [0u8; 16];
    id.iter_mut()
        .zip(digest.iter())
        .for_each(|(slot, byte)| *slot = *byte);
    let [_, _, _, _, _, _, version, _, variant, ..] = &mut id;
    *version = (*version & 0x0f) | 0x50;
    *variant = (*variant & 0x3f) | 0x80;
    id
}

/// Outbound XUDP encoder: v2ray mux frames carrying one datagram each, on a connection opened
/// with the mux command.
pub(crate) struct XudpSender {
    first: Cell<bool>,
    global_id: [u8; 8],
}

impl XudpSender {
    pub(crate) fn new(source: Option<SocketAddr>) -> Self {
        XudpSender {
            first: Cell::new(true),
            global_id: source.map(global_id).unwrap_or_default(),
        }
    }
}

/// Inbound XUDP decoder for server-to-client mux datagram frames.
pub(crate) struct XudpReceiver;

/// mihomo's `utils.GlobalID`: a per-process keyed hash of the client address, which an
/// XUDP server uses to hand a reconnecting client its old session.
fn global_id(source: SocketAddr) -> [u8; 8] {
    static SEED: OnceLock<RandomState> = OnceLock::new();
    if source.port() == 0 {
        return [0; 8];
    }
    SEED.get_or_init(RandomState::new)
        .hash_one(source)
        .to_le_bytes()
}

impl Encoder for XudpSender {
    fn headroom(&self) -> usize {
        2 + UDP_META_FIXED_LEN + MAX_ADDR_LEN + 8 + 2
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let data_len = u16::try_from(pkt.len()).map_err(|_| invalid_data("datagram too long"))?;
        let addr_len = VMESS.len(dst);
        let first = self.first.get();
        let global_id: &[u8] = if first && self.global_id != [0; 8] {
            &self.global_id
        } else {
            &[]
        };
        let meta = udp_meta_len(addr_len, global_id.len())
            .ok_or_else(|| invalid_data("address too long"))?;
        let head = pkt.prepend(2 + usize::from(meta) + 2);
        let [meta_hi, meta_lo] = meta.to_be_bytes();
        let status = if first { STATUS_NEW } else { STATUS_KEEP };
        let (lead, rest) = head.split_at_mut(2 + UDP_META_FIXED_LEN);
        lead.copy_from_slice(&[meta_hi, meta_lo, 0, 0, status, OPTION_DATA, NETWORK_UDP]);
        let (addr, tail) = rest.split_at_mut(addr_len);
        VMESS.write_into(dst, addr)?;
        let (id, len) = tail.split_at_mut(global_id.len());
        id.copy_from_slice(global_id);
        len.copy_from_slice(&data_len.to_be_bytes());
        self.first.set(false);
        Ok(())
    }
}

impl Decoder for XudpReceiver {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let meta_len = usize::from(u16::from_be_bytes([hi, lo]));
        let meta_end = 2 + meta_len;
        let Some(meta) = input.get(2..meta_end) else {
            return Ok(Decoded::NeedMore);
        };
        let &[_, _, status, option, ref extra @ ..] = meta else {
            return Err(invalid_data("short xudp frame"));
        };
        if option & OPTION_ERROR != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "remote closed",
            ));
        }
        let addr = match (status, extra) {
            (STATUS_NEW, _) => return Err(invalid_data("unexpected frame new")),
            (STATUS_END, _) => return Err(io::ErrorKind::UnexpectedEof.into()),
            (STATUS_KEEP, [_, body @ ..]) => Some(
                VMESS
                    .parse(body)?
                    .ok_or_else(|| invalid_data("short xudp address"))?
                    .0,
            ),
            (STATUS_KEEP, []) | (STATUS_KEEP_ALIVE, _) => None,
            _ => return Err(invalid_data("unexpected xudp frame")),
        };
        if option & OPTION_DATA == 0 {
            return Ok(Decoded::Skip(meta_end));
        }
        let Some(&[dhi, dlo]) = input.get(meta_end..meta_end + 2) else {
            return Ok(Decoded::NeedMore);
        };
        let data_len = usize::from(u16::from_be_bytes([dhi, dlo]));
        let start = meta_end + 2;
        if input.len() < start + data_len {
            return Ok(Decoded::NeedMore);
        }
        if status == STATUS_KEEP_ALIVE {
            return Ok(Decoded::Skip(start + data_len));
        }
        Ok(Decoded::Packet {
            addr,
            payload: start..start + data_len,
            consumed: start + data_len,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_uuid_users_map_to_a_v5_uuid() {
        assert_eq!(
            user_id("b831381d-6324-4d53-ad4f-8cda48b30811"),
            [
                0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3,
                0x08, 0x11,
            ]
        );
        let id = user_id("not-a-uuid");
        let mut hasher = sha1::Sha1::new();
        sha1::Digest::update(&mut hasher, [0u8; 16]);
        sha1::Digest::update(&mut hasher, b"not-a-uuid");
        let digest = sha1::Digest::finalize(hasher);
        let mut expected = [0u8; 16];
        expected.copy_from_slice(&digest[..16]);
        expected[6] = (expected[6] & 0x0f) | 0x50;
        expected[8] = (expected[8] & 0x3f) | 0x80;
        assert_eq!(id, expected);
        assert_eq!(id.get(6).map(|b| b >> 4), Some(5));
        assert_eq!(id.get(8).map(|b| b >> 6), Some(2));
        assert_eq!(user_id("not-a-uuid"), id);
    }

    #[test]
    fn parse_packet_encoding_maps_aliases_and_unknown_values() {
        assert_eq!(
            parse_packet_encoding("packetaddr"),
            Some(PacketEncoding::PacketAddr)
        );
        assert_eq!(
            parse_packet_encoding("packet"),
            Some(PacketEncoding::PacketAddr)
        );
        assert_eq!(parse_packet_encoding("xudp"), Some(PacketEncoding::Xudp));
        assert_eq!(parse_packet_encoding(""), None);
        assert_eq!(parse_packet_encoding("plain"), None);
    }

    #[test]
    fn xudp_frames_lock_new_first_frame_and_keep_receive_layout() {
        let dst = Address::new("1.2.3.4", 53);
        let mut expected_addr = vec![0u8; VMESS.len(&dst)];
        VMESS.write_into(&dst, &mut expected_addr).unwrap();
        let source: SocketAddr = "10.0.0.2:5353".parse().unwrap();
        let enc = XudpSender::new(Some(source));

        // First outbound frame carries STATUS_NEW and the 8-byte GlobalID.
        let mut first = PacketBuf::with_headroom(enc.headroom());
        first.extend_from_slice(b"hi");
        enc.encode(&mut first, &dst).unwrap();
        let wire1 = first.as_slice();
        let expected_meta1 = udp_meta_len(expected_addr.len(), 8).unwrap();
        assert_eq!(&wire1[..2], &expected_meta1.to_be_bytes());
        assert_eq!(&wire1[2..7], &[0, 0, STATUS_NEW, OPTION_DATA, NETWORK_UDP]);
        let addr_end = 7 + expected_addr.len();
        assert_eq!(&wire1[7..addr_end], expected_addr.as_slice());
        assert_eq!(&wire1[addr_end..addr_end + 8], &global_id(source));
        assert_eq!(&wire1[addr_end + 8..addr_end + 10], &2u16.to_be_bytes());
        assert_eq!(&wire1[addr_end + 10..], b"hi");

        // Subsequent outbound frame carries STATUS_KEEP without GlobalID.
        let mut second = PacketBuf::with_headroom(enc.headroom());
        second.extend_from_slice(b"yo");
        enc.encode(&mut second, &dst).unwrap();
        let wire2 = second.as_slice();
        let expected_meta2 = udp_meta_len(expected_addr.len(), 0).unwrap();
        assert_eq!(&wire2[..2], &expected_meta2.to_be_bytes());
        assert_eq!(&wire2[2..7], &[0, 0, STATUS_KEEP, OPTION_DATA, NETWORK_UDP]);
        assert_eq!(&wire2[7..addr_end], expected_addr.as_slice());
        assert_eq!(&wire2[addr_end..addr_end + 2], &2u16.to_be_bytes());
        assert_eq!(&wire2[addr_end + 2..], b"yo");

        // Sourceless sender emits STATUS_NEW without GlobalID on the first frame.
        let enc_no_src = XudpSender::new(None);
        let mut no_src = PacketBuf::with_headroom(enc_no_src.headroom());
        no_src.extend_from_slice(b"hi");
        enc_no_src.encode(&mut no_src, &dst).unwrap();
        let wire_no_src = no_src.as_slice();
        assert_eq!(&wire_no_src[..2], &expected_meta2.to_be_bytes());
        assert_eq!(
            &wire_no_src[2..7],
            &[0, 0, STATUS_NEW, OPTION_DATA, NETWORK_UDP]
        );
        assert_eq!(&wire_no_src[7..addr_end], expected_addr.as_slice());
        assert_eq!(&wire_no_src[addr_end..addr_end + 2], &2u16.to_be_bytes());
        assert_eq!(&wire_no_src[addr_end + 2..], b"hi");

        // Receive path decodes a real server KEEP frame layout (no GlobalID).
        let mut dec = XudpReceiver;
        let mut server_frame = Vec::new();
        server_frame.extend_from_slice(&expected_meta2.to_be_bytes());
        server_frame.extend_from_slice(&[0x00, 0x01, STATUS_KEEP, OPTION_DATA, NETWORK_UDP]);
        server_frame.extend_from_slice(&expected_addr);
        server_frame.extend_from_slice(&4u16.to_be_bytes());
        server_frame.extend_from_slice(b"pong");
        let total = server_frame.len();
        let Decoded::Packet {
            addr,
            payload,
            consumed,
        } = dec.decode(&mut server_frame).unwrap()
        else {
            panic!("expected a packet");
        };
        assert_eq!(addr, Some(dst));
        assert_eq!(&server_frame[payload], b"pong");
        assert_eq!(consumed, total);

        // Client decoder rejects an inbound STATUS_NEW frame.
        let mut bad_new = wire1.to_vec();
        assert!(dec.decode(&mut bad_new).is_err());
    }
}
