mod encryption;
mod stream;
mod vision_io;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketBuf, PacketSession,
};
use concord_config::proxy::{ProxyDef, VlessOpts};

#[cfg(feature = "server")]
pub(crate) use self::encryption::Server as Decryption;
#[cfg(all(test, feature = "server"))]
pub(crate) async fn test_encrypt_handshake(
    encryption: &str,
    io: BoxStream,
) -> io::Result<BoxStream> {
    let client = encryption::Client::parse(encryption)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty encryption"))?;
    Ok(Box::new(client.handshake(io).await?))
}
pub(crate) use self::stream::request_header;
use self::stream::response_skip;
pub(crate) use self::stream::{CMD_MUX, CMD_TCP, CMD_UDP, FLOW_VISION, Vision};
use crate::addr_codec::{MAX_ADDR_LEN, PACKET_ADDR};
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::lazy::{HeadFirst, Kick};
use crate::link::{Flavor, LinkSpec, build_link};
use crate::node::Link;
use crate::v2ray::{
    PACKET_ADDR_MAGIC, PacketEncoding, XudpReceiver, XudpSender, parse_packet_encoding, user_id,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VlessUdpMode {
    PacketAddr,
    Xudp,
}

struct Vless {
    info: OutboundInfo,
    link: Link,
    user: [u8; 16],
    vision: bool,
    mode: VlessUdpMode,
    encryption: Option<Arc<encryption::Client>>,
}

impl Vless {
    async fn stream(&self, cx: &DialCx<'_>, command: u8, dst: &Address) -> io::Result<BoxStream> {
        let flow = self.vision.then_some(FLOW_VISION);
        let header = request_header(&self.user, flow, command, dst)?;
        if let Some(encryption) = &self.encryption {
            let encrypted = encryption.handshake(self.link.open(cx).await?).await?;
            if self.vision {
                let (read, write) = encrypted.into_halves();
                return Ok(Box::new(Vision::from_halves(
                    read, write, header, self.user,
                )));
            }
            return Ok(Box::new(response_skip(HeadFirst::new(encrypted, header))));
        }
        if self.vision {
            if self.link.tls.is_none() || !self.link.stack.is_empty() {
                return Err(io::Error::other(
                    "failed to use vision, maybe \"tls\" is not enable and \"encryption\" is empty",
                ));
            }
            let tls = self.link.open_tls(cx).await?;
            return Ok(Box::new(Vision::new(tls, header, self.user)?));
        }
        let io = self.link.open(cx).await?;
        Ok(Box::new(response_skip(HeadFirst::new(io, header))))
    }
}

#[async_trait]
impl Outbound for Vless {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    fn reset_sessions(&self) {
        self.link.stack.reset_sessions();
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        Ok(Box::new(Kick::new(self.stream(cx, CMD_TCP, dst).await?)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        match self.mode {
            VlessUdpMode::Xudp => {
                let stream = self.stream(cx, CMD_MUX, hint).await?;
                Ok(Arc::new(StreamSession::new(
                    stream,
                    XudpSender::new(cx.source()),
                    XudpReceiver,
                    hint.clone(),
                    self.link.tasks(),
                )))
            }
            VlessUdpMode::PacketAddr => {
                let magic = Address::new(PACKET_ADDR_MAGIC, 443);
                let stream = self.stream(cx, CMD_UDP, &magic).await?;
                Ok(Arc::new(StreamSession::new(
                    stream,
                    PacketAddrFrames,
                    PacketAddrFrames,
                    hint.clone(),
                    self.link.tasks(),
                )))
            }
        }
    }
}

/// `[length][packet-addr address][payload]`, the length covering the rest.
pub(crate) struct PacketAddrFrames;

impl Encoder for PacketAddrFrames {
    fn headroom(&self) -> usize {
        2 + MAX_ADDR_LEN
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        let addr_len = PACKET_ADDR.len(dst);
        let total = u16::try_from(addr_len + pkt.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too long"))?;
        PACKET_ADDR.write_into(dst, pkt.prepend(addr_len))?;
        pkt.prepend(2).copy_from_slice(&total.to_be_bytes());
        Ok(())
    }
}

impl Decoder for PacketAddrFrames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let Some(&[hi, lo]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        let Some(body) = input.get(2..2 + len) else {
            return Ok(Decoded::NeedMore);
        };
        let (addr, used) = PACKET_ADDR.parse(body)?.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "short packet-addr packet")
        })?;
        Ok(Decoded::Packet {
            addr: Some(addr),
            payload: 2 + used..2 + len,
            consumed: 2 + len,
        })
    }
}

fn vless_udp_mode(opts: &VlessOpts) -> VlessUdpMode {
    if parse_packet_encoding(opts.packet_encoding.as_str()) == Some(PacketEncoding::PacketAddr) {
        return VlessUdpMode::PacketAddr;
    }
    if opts.packet_addr && !opts.xudp {
        VlessUdpMode::PacketAddr
    } else {
        VlessUdpMode::Xudp
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &VlessOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let vision = if opts.flow.len() >= 16 {
        if opts.flow.get(..16) != Some(FLOW_VISION) {
            return Err(BuildError::invalid(format!(
                "unsupported xtls flow type: {}",
                opts.flow.get(..16).unwrap_or(&opts.flow)
            )));
        }
        true
    } else {
        false
    };
    let encryption = encryption::Client::parse(&opts.encryption)?;
    let link = build_link(
        LinkSpec {
            def,
            server: &opts.server,
            port: opts.port,
            tls: &opts.tls,
            transport: &opts.transport,
            flavor: Flavor::Vless,
        },
        ctx,
    )?;
    let mode = vless_udp_mode(opts);
    Ok(Arc::new(Vless {
        info: link
            .egress
            .info(OutboundKind::Vless, &opts.server, opts.port, def.common.udp),
        link,
        user: user_id(&opts.uuid),
        vision,
        mode,
        encryption,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_udp_mode_preserves_xudp_default_and_encoding_precedence() {
        let mode_for = |packet_addr, xudp, packet_encoding: &str| {
            vless_udp_mode(&VlessOpts {
                packet_addr,
                xudp,
                packet_encoding: packet_encoding.into(),
                ..VlessOpts::default()
            })
        };
        for encoding in ["", "xudp", "unknown"] {
            assert_eq!(mode_for(false, false, encoding), VlessUdpMode::Xudp);
            assert_eq!(mode_for(true, false, encoding), VlessUdpMode::PacketAddr);
            assert_eq!(mode_for(false, true, encoding), VlessUdpMode::Xudp);
            assert_eq!(mode_for(true, true, encoding), VlessUdpMode::Xudp);
        }
        for encoding in ["packetaddr", "packet"] {
            for packet_addr in [false, true] {
                for xudp in [false, true] {
                    assert_eq!(
                        mode_for(packet_addr, xudp, encoding),
                        VlessUdpMode::PacketAddr
                    );
                }
            }
        }
    }

    #[test]
    fn packet_addr_frames_round_trip() {
        let dst = Address::new("8.8.8.8", 53);
        let mut pkt = PacketBuf::with_headroom(PacketAddrFrames.headroom());
        pkt.extend_from_slice(b"dns");
        PacketAddrFrames.encode(&mut pkt, &dst).unwrap();
        let mut wire = pkt.as_slice().to_vec();
        let Decoded::Packet {
            addr,
            payload,
            consumed,
        } = PacketAddrFrames.decode(&mut wire).unwrap()
        else {
            panic!("expected a packet");
        };
        assert_eq!(addr, Some(dst));
        assert_eq!(&wire[payload], b"dns");
        assert_eq!(consumed, wire.len());
    }
}
