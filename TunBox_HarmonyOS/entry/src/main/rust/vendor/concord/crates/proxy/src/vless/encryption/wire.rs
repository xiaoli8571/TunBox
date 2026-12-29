use std::io;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use concord_common::BoxStream;
use tokio::io::AsyncWriteExt;

use super::crypto::Aead;
use super::invalid;

pub(super) const IV_LEN: usize = 16;
pub(super) const X25519_KEY_LEN: usize = 32;
#[cfg(feature = "server")]
pub(super) const MLKEM768_SEED_LEN: usize = 64;
pub(super) const MLKEM768_EK_LEN: usize = 1184;
pub(super) const MLKEM768_CT_LEN: usize = 1088;
pub(super) const HASH32_LEN: usize = 32;
pub(super) const TAG_LEN: usize = 16;
pub(super) const SEALED_LEN_SIZE: usize = 2 + TAG_LEN;
pub(super) const TICKET_LEN: usize = 16;
pub(super) const SEALED_TICKET_SIZE: usize = TICKET_LEN + TAG_LEN;
pub(super) const PFS_OFFER_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;
pub(super) const MIN_PFS_LEN: usize = PFS_OFFER_LEN + TAG_LEN;
pub(super) const PFS_REPLY_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN;
pub(super) const PFS_EXCHANGE_LEN: usize = PFS_REPLY_LEN + TAG_LEN;
pub(super) const PFS_SECRET_LEN: usize = 64;
pub(super) const MAX_NONCE: [u8; 12] = [255; 12];
#[cfg(feature = "server")]
pub(super) const EXPIRED_NOISE_MIN: usize = 1279;
#[cfg(feature = "server")]
pub(super) const EXPIRED_NOISE_MAX: usize = 2279;
#[cfg(feature = "server")]
pub(super) const MIN_RECORD_BODY: usize = 17;
#[cfg(feature = "server")]
pub(super) const MAX_RECORD_BODY: usize = 17000;

pub(super) struct PfsOffer;

impl PfsOffer {
    pub(super) fn encode(ek: &[u8], x25519: &[u8; X25519_KEY_LEN]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PFS_OFFER_LEN);
        out.extend_from_slice(ek);
        out.extend_from_slice(x25519);
        out
    }

    #[cfg(feature = "server")]
    pub(super) fn split(plain: &[u8]) -> io::Result<(&[u8], [u8; X25519_KEY_LEN])> {
        let (ek, rest) = plain
            .split_at_checked(MLKEM768_EK_LEN)
            .ok_or_else(|| invalid("short PFS public key"))?;
        let x25519: [u8; X25519_KEY_LEN] = rest
            .get(..X25519_KEY_LEN)
            .ok_or_else(|| invalid("short PFS public key"))?
            .try_into()
            .map_err(invalid)?;
        Ok((ek, x25519))
    }
}

pub(super) struct PfsReply;

impl PfsReply {
    #[cfg(feature = "server")]
    pub(super) fn encode(ct: &[u8], x25519: &[u8; X25519_KEY_LEN]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PFS_REPLY_LEN);
        out.extend_from_slice(ct);
        out.extend_from_slice(x25519);
        out
    }

    pub(super) fn split(plain: &[u8]) -> io::Result<(&[u8], [u8; X25519_KEY_LEN])> {
        let (ct, xpublic) = plain
            .split_at_checked(MLKEM768_CT_LEN)
            .ok_or_else(|| invalid("short PFS reply"))?;
        let x25519: [u8; X25519_KEY_LEN] = xpublic.try_into().map_err(invalid)?;
        Ok((ct, x25519))
    }
}

pub(super) struct TicketWire;

impl TicketWire {
    #[cfg(feature = "server")]
    pub(super) fn with_seconds(seconds: u16, mut raw: [u8; TICKET_LEN]) -> [u8; TICKET_LEN] {
        if let Some(head) = raw.get_mut(..2) {
            head.copy_from_slice(&seconds.to_be_bytes());
        }
        raw
    }

    pub(super) fn seconds(bytes: &[u8; TICKET_LEN]) -> u16 {
        let &[hi, lo, ..] = bytes;
        u16::from_be_bytes([hi, lo])
    }
}

pub(super) fn x25519_from_raw(raw: &[u8; X25519_KEY_LEN]) -> io::Result<PrivateKey> {
    PrivateKey::from_private_key(&X25519, raw).map_err(invalid)
}

pub(super) fn x25519_public(secret: &PrivateKey) -> io::Result<[u8; X25519_KEY_LEN]> {
    secret
        .compute_public_key()
        .map_err(invalid)?
        .as_ref()
        .try_into()
        .map_err(invalid)
}

pub(super) fn x25519_agree(
    secret: &PrivateKey,
    peer: &[u8; X25519_KEY_LEN],
    err_msg: &'static str,
) -> io::Result<[u8; X25519_KEY_LEN]> {
    agree(
        secret,
        UnparsedPublicKey::new(&X25519, peer),
        (),
        |shared| {
            let mut out = [0u8; X25519_KEY_LEN];
            if shared.len() != out.len() {
                return Err(());
            }
            out.copy_from_slice(shared);
            Ok(out)
        },
    )
    .map_err(|()| invalid(err_msg))
}

pub(super) fn make_pfs_secret(mlkem: &[u8], x25519: &[u8; 32]) -> io::Result<[u8; PFS_SECRET_LEN]> {
    let mut pfs = [0u8; PFS_SECRET_LEN];
    let (left, right) = pfs.split_at_mut(32);
    if mlkem.len() != left.len() {
        return Err(invalid("unexpected ML-KEM shared secret length"));
    }
    left.copy_from_slice(mlkem);
    right.copy_from_slice(x25519);
    Ok(pfs)
}

pub(super) fn unite_secrets(pfs: &[u8; PFS_SECRET_LEN], nfs: &[u8]) -> Arc<[u8]> {
    let mut united = Vec::with_capacity(pfs.len() + nfs.len());
    united.extend_from_slice(pfs);
    united.extend_from_slice(nfs);
    Arc::from(united)
}

pub(super) fn append_sealed(
    out: &mut Vec<u8>,
    aead: &mut Aead,
    plain: &[u8],
) -> io::Result<Vec<u8>> {
    let mut sealed = plain.to_vec();
    aead.seal(&mut sealed, &[])?;
    out.extend_from_slice(&sealed);
    Ok(sealed)
}

pub(super) fn append_sealed_padding(
    out: &mut Vec<u8>,
    aead: &mut Aead,
    padding_len: usize,
) -> io::Result<()> {
    let body_plain_len = padding_len
        .checked_sub(SEALED_LEN_SIZE + TAG_LEN)
        .ok_or_else(|| invalid("padding shorter than header and tag"))?;
    let pad_body_len = u16::try_from(padding_len - SEALED_LEN_SIZE).map_err(invalid)?;
    append_sealed(out, aead, &pad_body_len.to_be_bytes())?;
    let mut pad_body = vec![0u8; body_plain_len];
    aead.seal(&mut pad_body, &[])?;
    out.extend_from_slice(&pad_body);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GapFlush {
    None,
    BeforeGap,
}

/// Sends `hello` in `lens`-sized padding segments (with `prefix` merged into segment 0),
/// pausing for each non-zero `gaps[i]`. Server flushes before each gap; client flushes once
/// after all segments.
pub(super) async fn write_paced(
    io: &mut BoxStream,
    hello: &[u8],
    prefix: usize,
    lens: &[usize],
    gaps: &[Duration],
    gap_flush: GapFlush,
) -> io::Result<()> {
    let mut remaining = hello;
    for (i, &len) in lens.iter().enumerate() {
        let take = len + if i == 0 { prefix } else { 0 };
        if take > 0 {
            let (part, rest) = remaining
                .split_at_checked(take)
                .ok_or_else(|| invalid("padding split out of range"))?;
            io.write_all(part).await?;
            remaining = rest;
        }
        if let Some(gap) = gaps.get(i).filter(|g| !g.is_zero()) {
            if gap_flush == GapFlush::BeforeGap {
                io.flush().await?;
            }
            tokio::time::sleep(*gap).await;
        }
    }
    io.flush().await
}

#[cfg(test)]
pub(super) mod test_support {
    #![allow(clippy::unwrap_used, reason = "test recording sink")]
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[derive(Debug, PartialEq, Eq)]
    pub(in crate::vless::encryption) enum WriteEvent {
        Write(usize, u64),
        Flush(u64),
    }

    pub(in crate::vless::encryption) type SharedEvents = Arc<Mutex<Vec<WriteEvent>>>;
    pub(in crate::vless::encryption) type SharedBytes = Arc<Mutex<Vec<u8>>>;

    pub(in crate::vless::encryption) struct RecordingSink {
        start: tokio::time::Instant,
        events: SharedEvents,
        bytes: SharedBytes,
    }

    impl RecordingSink {
        pub(in crate::vless::encryption) fn new() -> (Self, SharedEvents, SharedBytes) {
            let events = Arc::new(Mutex::new(Vec::new()));
            let bytes = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    start: tokio::time::Instant::now(),
                    events: events.clone(),
                    bytes: bytes.clone(),
                },
                events,
                bytes,
            )
        }
    }

    impl AsyncRead for RecordingSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordingSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let ms = self.start.elapsed().as_millis() as u64;
            concord_common::sync::lock(&self.events).push(WriteEvent::Write(buf.len(), ms));
            concord_common::sync::lock(&self.bytes).extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let ms = self.start.elapsed().as_millis() as u64;
            concord_common::sync::lock(&self.events).push(WriteEvent::Flush(ms));
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl concord_common::Stream for RecordingSink {}
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        reason = "tests assert on fixed wire shapes"
    )]
    use super::*;

    #[test]
    fn pfs_offer_reply_ticket_and_padding_boundaries_match_wire_spec() {
        let offer = PfsOffer::encode(&[0x11; MLKEM768_EK_LEN], &[0x22; X25519_KEY_LEN]);
        assert_eq!(offer.len(), PFS_OFFER_LEN);
        #[cfg(feature = "server")]
        {
            let (ek, x) = PfsOffer::split(&offer).unwrap();
            assert_eq!(ek, &[0x11; MLKEM768_EK_LEN]);
            assert_eq!(x, [0x22; X25519_KEY_LEN]);
            assert!(PfsOffer::split(&offer[..PFS_OFFER_LEN - 1]).is_err());

            let reply = PfsReply::encode(&[0x33; MLKEM768_CT_LEN], &[0x44; X25519_KEY_LEN]);
            assert_eq!(reply.len(), PFS_REPLY_LEN);
            let (ct, rx) = PfsReply::split(&reply).unwrap();
            assert_eq!(ct, &[0x33; MLKEM768_CT_LEN]);
            assert_eq!(rx, [0x44; X25519_KEY_LEN]);
            assert!(PfsReply::split(&reply[..PFS_REPLY_LEN - 1]).is_err());

            let ticket = TicketWire::with_seconds(600, [0xaa; TICKET_LEN]);
            assert_eq!(TicketWire::seconds(&ticket), 600);
            assert_eq!(&ticket[2..], &[0xaa; TICKET_LEN - 2]);
        }

        let pfs = make_pfs_secret(&[0x55; 32], &[0x66; 32]).unwrap();
        let united = unite_secrets(&pfs, &[0x77; 32]);
        assert_eq!(united.len(), 96);
        assert_eq!(&united[..32], &[0x55; 32]);
        assert_eq!(&united[32..64], &[0x66; 32]);
        assert_eq!(&united[64..], &[0x77; 32]);
        assert!(make_pfs_secret(&[0x55; 31], &[0x66; 32]).is_err());

        let mut aead = Aead::new(&[1u8; IV_LEN], &[2u8; 32], true).unwrap();
        let mut out = Vec::new();
        assert!(append_sealed_padding(&mut out, &mut aead, SEALED_LEN_SIZE + TAG_LEN - 1).is_err());
        append_sealed_padding(&mut out, &mut aead, SEALED_LEN_SIZE + TAG_LEN).unwrap();
        assert_eq!(out.len(), SEALED_LEN_SIZE + TAG_LEN);
    }
}
