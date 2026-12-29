use std::io;

pub(crate) use concord_common::tls_wire::{
    EXT_SERVER_NAME, Extensions, MAX_HANDSHAKE_MESSAGE as MAX_HANDSHAKE, Truncated,
};

use super::schedule::CT_HANDSHAKE;
use crate::TlsError;
use crate::error::{invalid_data, refused};
use crate::record_io::RECORD_HEADER_LEN;

pub(crate) const EXT_STATUS_REQUEST: u16 = 5;
pub(crate) const EXT_SUPPORTED_GROUPS: u16 = 10;
pub(crate) const EXT_EC_POINT_FORMATS: u16 = 11;
pub(crate) const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub(crate) const EXT_ALPN: u16 = 16;
pub(crate) const EXT_SCT: u16 = 18;
pub(crate) const EXT_PADDING: u16 = 21;
pub(crate) const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
pub(crate) const EXT_COMPRESS_CERTIFICATE: u16 = 27;
pub(crate) const EXT_RECORD_SIZE_LIMIT: u16 = 28;
pub(crate) const EXT_DELEGATED_CREDENTIALS: u16 = 34;
pub(crate) const EXT_SESSION_TICKET: u16 = 35;
pub(crate) const EXT_PRE_SHARED_KEY: u16 = 41;
pub(crate) const EXT_EARLY_DATA: u16 = 42;
pub(crate) const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub(crate) const EXT_COOKIE: u16 = 44;
pub(crate) const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
pub(crate) const EXT_SIGNATURE_ALGORITHMS_CERT: u16 = 50;
pub(crate) const EXT_KEY_SHARE: u16 = 51;
pub(crate) const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 57;
pub(crate) const EXT_ECH: u16 = 0xfe0d;
pub(crate) const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
pub(crate) const TLS12: u16 = 0x0303;
pub(crate) const TLS13: u16 = 0x0304;

pub(crate) const HS_SERVER_HELLO: u8 = 2;
pub(crate) const HS_NEW_SESSION_TICKET: u8 = 4;
pub(crate) const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(crate) const HS_CERTIFICATE: u8 = 11;
pub(crate) const HS_CERTIFICATE_VERIFY: u8 = 15;
pub(crate) const HS_FINISHED: u8 = 20;
pub(crate) const CLOSE_NOTIFY: u8 = 0;
pub(crate) const MAX_CERTIFICATE_MESSAGE: usize = 262_144;

pub(crate) fn truncated_io_error(_: Truncated) -> io::Error {
    invalid_data("truncated tls message")
}

pub(crate) fn handshake_record(payload: &[u8], overflow: &'static str) -> io::Result<Vec<u8>> {
    let len = u16::try_from(payload.len()).map_err(|_| invalid_data(overflow))?;
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + payload.len());
    out.push(CT_HANDSHAKE);
    out.extend_from_slice(&TLS12.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub(crate) fn put_len16(out: &mut Vec<u8>, len: usize) -> Result<(), TlsError> {
    let len = u16::try_from(len).map_err(|_| TlsError::Config("tls field too long".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

pub(crate) fn certificate_verify_message(transcript_hash: &[u8]) -> Vec<u8> {
    let mut message = vec![0x20u8; 64];
    message.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    message.extend_from_slice(transcript_hash);
    message
}

pub(crate) struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.data
    }

    pub(crate) fn try_take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.data.split_at_checked(len)?;
        self.data = tail;
        Some(head)
    }

    pub(crate) fn try_take_array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, tail) = self.data.split_first_chunk::<N>()?;
        self.data = tail;
        Some(head)
    }

    pub(crate) fn try_u8(&mut self) -> Option<u8> {
        self.try_take_array::<1>().map(|&[value]| value)
    }

    pub(crate) fn try_u16(&mut self) -> Option<u16> {
        self.try_take_array::<2>()
            .map(|&bytes| u16::from_be_bytes(bytes))
    }

    pub(crate) fn try_u24(&mut self) -> Option<usize> {
        self.try_take_array::<3>()
            .map(|&[a, b, c]| (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c))
    }

    pub(crate) fn try_vec8(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.try_u8()?);
        self.try_take(len)
    }

    pub(crate) fn try_vec16(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.try_u16()?);
        self.try_take(len)
    }

    pub(crate) fn try_vec24(&mut self) -> Option<&'a [u8]> {
        let len = self.try_u24()?;
        self.try_take(len)
    }

    pub(crate) fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        self.try_take(len)
            .ok_or_else(|| truncated_io_error(Truncated))
    }

    pub(crate) fn u8(&mut self) -> io::Result<u8> {
        self.try_u8().ok_or_else(|| truncated_io_error(Truncated))
    }

    pub(crate) fn u16(&mut self) -> io::Result<u16> {
        self.try_u16().ok_or_else(|| truncated_io_error(Truncated))
    }

    pub(crate) fn u24(&mut self) -> io::Result<usize> {
        self.try_u24().ok_or_else(|| truncated_io_error(Truncated))
    }

    pub(crate) fn vec8(&mut self) -> io::Result<&'a [u8]> {
        self.try_vec8().ok_or_else(|| truncated_io_error(Truncated))
    }

    pub(crate) fn vec16(&mut self) -> io::Result<&'a [u8]> {
        self.try_vec16()
            .ok_or_else(|| truncated_io_error(Truncated))
    }

    pub(crate) fn vec24(&mut self) -> io::Result<&'a [u8]> {
        self.try_vec24()
            .ok_or_else(|| truncated_io_error(Truncated))
    }
}

pub(crate) fn put_u24(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&[
        u8::try_from((value >> 16) & 0xff).unwrap_or(0),
        u8::try_from((value >> 8) & 0xff).unwrap_or(0),
        u8::try_from(value & 0xff).unwrap_or(0),
    ]);
}

/// Parsed ordinary ServerHello `KeyShareEntry` (`group: u16` + `key_exchange: vec16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyShareEntry<'a> {
    pub(crate) group: u16,
    pub(crate) key_exchange: &'a [u8],
}

impl<'a> KeyShareEntry<'a> {
    fn parse_with_rest(data: &'a [u8]) -> Result<(Self, &'a [u8]), Truncated> {
        let mut cursor = Cursor::new(data);
        let group = cursor.try_u16().ok_or(Truncated)?;
        let key_exchange = cursor.try_vec16().ok_or(Truncated)?;
        Ok((
            Self {
                group,
                key_exchange,
            },
            cursor.rest(),
        ))
    }

    /// Reads `(group, key_exchange)` ignoring any trailing bytes in the extension payload
    /// (outbound baseline policy).
    pub(crate) fn parse_prefix(data: &'a [u8]) -> Result<Self, Truncated> {
        Self::parse_with_rest(data).map(|(entry, _)| entry)
    }

    /// Reads `(group, key_exchange)` requiring the extension payload to end immediately after
    /// `key_exchange` (Go `serverHelloMsg.unmarshal` policy).
    pub(crate) fn parse_exact(data: &'a [u8]) -> Option<Self> {
        let (entry, rest) = Self::parse_with_rest(data).ok()?;
        rest.is_empty().then_some(entry)
    }
}

/// Validates a non-empty, even-length `u16`-prefixed vector of big-endian `u16` values
/// (e.g. `supported_groups`, `signature_algorithms`, `signature_algorithms_cert`) with no
/// trailing bytes, returning the borrowed 2-byte chunks.
pub(crate) fn u16_list_chunks(data: &[u8]) -> Option<&[[u8; 2]]> {
    let mut ext = Cursor::new(data);
    let list = ext.try_vec16()?;
    if !ext.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
        return None;
    }
    Some(list.as_chunks::<2>().0)
}

/// Zero-allocation iterator over a client ALPN `ProtocolNameList` (RFC 7301 §3.1).
/// Yields `Some(proto)` for each non-empty protocol slice, or `None` on truncation
/// or a zero-length protocol entry.
pub(crate) struct AlpnProtocols<'a>(Cursor<'a>);

impl<'a> Iterator for AlpnProtocols<'a> {
    type Item = Option<&'a [u8]>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let Some(proto) = self.0.try_vec8().filter(|p| !p.is_empty()) else {
            self.0 = Cursor::new(&[]);
            return Some(None);
        };
        Some(Some(proto))
    }
}

/// Parses a client ALPN extension payload (`u16` non-empty `ProtocolNameList`, exact).
pub(crate) fn parse_alpn_list(data: &[u8]) -> Option<AlpnProtocols<'_>> {
    let mut ext = Cursor::new(data);
    let list = ext.try_vec16()?;
    if !ext.is_empty() || list.is_empty() {
        return None;
    }
    Some(AlpnProtocols(Cursor::new(list)))
}

/// Parses a server-selected ALPN extension payload (RFC 7301 §3.1: `ProtocolNameList`
/// containing exactly one non-empty protocol and no trailing bytes).
pub(crate) fn parse_alpn_single(data: &[u8]) -> Option<&[u8]> {
    let mut protos = parse_alpn_list(data)?;
    let proto = protos.next()??;
    protos.next().is_none().then_some(proto)
}

/// Zero-allocation iterator over `OfferedPsks.identities` (RFC 8446 §4.2.11).
pub(crate) struct PskIdentities<'a>(Cursor<'a>);

impl<'a> Iterator for PskIdentities<'a> {
    type Item = Option<&'a [u8]>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let Some(label) = self.0.try_vec16().filter(|id| !id.is_empty()) else {
            self.0 = Cursor::new(&[]);
            return Some(None);
        };
        if self.0.try_take(4).is_none() {
            self.0 = Cursor::new(&[]);
            return Some(None);
        }
        Some(Some(label))
    }
}

/// Zero-allocation iterator over `OfferedPsks.binders` (RFC 8446 §4.2.11).
/// Yields borrowed slices into the original message so callers can derive exact byte offsets.
pub(crate) struct PskBinders<'a>(Cursor<'a>);

impl<'a> Iterator for PskBinders<'a> {
    type Item = Option<&'a [u8]>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let Some(binder) = self.0.try_vec8().filter(|b| !b.is_empty()) else {
            self.0 = Cursor::new(&[]);
            return Some(None);
        };
        Some(Some(binder))
    }
}

/// Parses a `pre_shared_key` ClientHello extension payload (RFC 8446 §4.2.11: non-empty
/// identities list followed by non-empty binders list, exact).
pub(crate) fn parse_psk_offer(data: &[u8]) -> Option<(PskIdentities<'_>, PskBinders<'_>)> {
    let mut ext = Cursor::new(data);
    let identities = ext.try_vec16()?;
    let binders = ext.try_vec16()?;
    if !ext.is_empty() || identities.is_empty() || binders.is_empty() {
        return None;
    }
    Some((
        PskIdentities(Cursor::new(identities)),
        PskBinders(Cursor::new(binders)),
    ))
}

/// Zero-allocation borrowed view of a TLS ServerHello message, read once for both the outbound
/// TLS 1.3 checks and Go's `serverHelloMsg.unmarshal` framing.
pub(crate) struct ServerHelloView<'a> {
    pub(crate) legacy_version: u16,
    pub(crate) random: &'a [u8; 32],
    pub(crate) session_id: &'a [u8],
    pub(crate) cipher_suite: u16,
    pub(crate) compression_method: u8,
    extensions: Option<&'a [u8]>,
}

impl<'a> ServerHelloView<'a> {
    /// The view and what follows the extensions block; `None` when a field is cut short.
    fn parse_body(body: &'a [u8]) -> Option<(Self, &'a [u8])> {
        let mut cursor = Cursor::new(body);
        let legacy_version = cursor.try_u16()?;
        let random = cursor.try_take_array::<32>()?;
        let session_id = cursor.try_vec8()?;
        let cipher_suite = cursor.try_u16()?;
        let compression_method = cursor.try_u8()?;
        let extensions = if cursor.is_empty() {
            None
        } else {
            Some(cursor.try_vec16()?)
        };
        let view = Self {
            legacy_version,
            random,
            session_id,
            cipher_suite,
            compression_method,
            extensions,
        };
        Some((view, cursor.rest()))
    }

    /// Outbound handshake framing: validates type `HS_SERVER_HELLO`, exact 24-bit handshake
    /// length, rejects bytes after the handshake message, checks legacy version, HelloRetryRequest
    /// random and compression method, requires an extensions block, and tolerates trailing bytes
    /// after the extensions vector inside the handshake body.
    pub(crate) fn parse_outbound_tls13(
        message: &'a [u8],
        hrr_random: &[u8; 32],
    ) -> io::Result<Self> {
        let mut outer = Cursor::new(message);
        if outer.u8()? != HS_SERVER_HELLO {
            return Err(refused("expected ServerHello"));
        }
        let body = outer.vec24()?;
        if !outer.is_empty() {
            return Err(refused("trailing bytes after ServerHello"));
        }
        let truncated = || truncated_io_error(Truncated);
        let (view, _) = Self::parse_body(body).ok_or_else(truncated)?;
        if view.legacy_version != TLS12 {
            return Err(refused("unexpected ServerHello version"));
        }
        if view.random == hrr_random {
            return Err(refused("HelloRetryRequest is not supported"));
        }
        if view.compression_method != 0 {
            return Err(refused("invalid ServerHello compression"));
        }
        if view.extensions.is_none() {
            return Err(truncated());
        }
        Ok(view)
    }

    /// Go `serverHelloMsg.unmarshal` framing (`handshake_messages.go:905-920`): skips the
    /// 4-byte handshake header without checking type or length, allows absent extensions, and
    /// rejects any trailing bytes after the extensions block without allocating an `io::Error`.
    pub(crate) fn parse_go_unmarshal(message: &'a [u8]) -> Option<Self> {
        let mut outer = Cursor::new(message);
        outer.try_take(4)?;
        let (view, trailing) = Self::parse_body(outer.rest())?;
        trailing.is_empty().then_some(view)
    }

    pub(crate) fn extensions(&self) -> Extensions<'a> {
        Extensions::new(self.extensions.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_refuses_to_overrun() {
        let mut cursor = Cursor::new(&[1, 0, 2, 0, 0, 3, 9, 9, 9]);
        assert_eq!(cursor.u8().unwrap(), 1);
        assert_eq!(cursor.u16().unwrap(), 2);
        assert_eq!(cursor.vec24().unwrap(), &[9, 9, 9]);
        assert!(cursor.is_empty());
        assert!(cursor.u8().is_err());
        assert!(Cursor::new(&[0, 0, 9, 1]).vec24().is_err());
    }

    #[test]
    fn extensions_iterator_terminates_cleanly_on_overflow_and_truncation() {
        let mut bad = Extensions::new(&[0, 43, 0, 5, 3, 4]);
        assert_eq!(bad.next(), Some(Err(Truncated)));
        assert_eq!(bad.next(), None);

        let mut short = Extensions::new(&[0]);
        assert_eq!(short.next(), Some(Err(Truncated)));
        assert_eq!(short.next(), None);

        let valid = [0, 43, 0, 2, 3, 4, 0, 43, 0, 2, 3, 3];
        let collected: Vec<_> = Extensions::new(&valid).map(Result::unwrap).collect();
        assert_eq!(collected, vec![(43, &[3, 4][..]), (43, &[3, 3][..])]);
    }

    #[test]
    fn key_share_entry_separates_prefix_and_exact_trailing_policies() {
        let exact = [0, 29, 0, 2, 8, 9];
        assert_eq!(
            KeyShareEntry::parse_prefix(&exact),
            Ok(KeyShareEntry {
                group: 29,
                key_exchange: &[8, 9],
            })
        );
        assert_eq!(
            KeyShareEntry::parse_exact(&exact),
            Some(KeyShareEntry {
                group: 29,
                key_exchange: &[8, 9],
            })
        );

        let trailing = [0, 29, 0, 2, 8, 9, 0xff];
        assert_eq!(
            KeyShareEntry::parse_prefix(&trailing),
            Ok(KeyShareEntry {
                group: 29,
                key_exchange: &[8, 9],
            })
        );
        assert_eq!(KeyShareEntry::parse_exact(&trailing), None);
        assert_eq!(
            KeyShareEntry::parse_prefix(&[0, 29, 0, 5, 8]),
            Err(Truncated)
        );
        assert_eq!(KeyShareEntry::parse_exact(&[0, 29, 0, 5, 8]), None);
    }

    #[test]
    fn server_hello_view_separates_outbound_and_go_unmarshal_framing() {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x55; 32]);
        body.push(4);
        body.extend_from_slice(&[1, 2, 3, 4]);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0);

        // Wrong handshake type / bogus length: parse_outbound_tls13 rejects, parse_go_unmarshal accepts.
        let hrr = [0xff; 32];
        let mut go_only = vec![0x99, 0x00, 0x00, 0x00];
        go_only.extend_from_slice(&body);
        assert_eq!(
            ServerHelloView::parse_outbound_tls13(&go_only, &hrr)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let view = ServerHelloView::parse_go_unmarshal(&go_only).unwrap();
        assert_eq!(view.legacy_version, 0x0303);
        assert_eq!(view.random, &[0x55; 32]);
        assert_eq!(view.session_id, &[1, 2, 3, 4]);
        assert_eq!(view.cipher_suite, 0x1301);
        assert_eq!(view.compression_method, 0);
        assert_eq!(view.extensions().count(), 0);

        // Trailing bytes after extensions inside handshake body:
        // parse_outbound_tls13 tolerates them while parse_go_unmarshal rejects them.
        let mut trailing_body = body.clone();
        trailing_body.extend_from_slice(&[0, 0, 0xff]);
        let mut trailing_msg = vec![HS_SERVER_HELLO];
        put_u24(&mut trailing_msg, trailing_body.len());
        trailing_msg.extend_from_slice(&trailing_body);
        let view = ServerHelloView::parse_outbound_tls13(&trailing_msg, &hrr).unwrap();
        assert_eq!(view.legacy_version, 0x0303);
        assert_eq!(view.random, &[0x55; 32]);
        assert_eq!(view.session_id, &[1, 2, 3, 4]);
        assert_eq!(view.cipher_suite, 0x1301);
        assert_eq!(view.compression_method, 0);
        assert_eq!(view.extensions().count(), 0);
        assert!(ServerHelloView::parse_go_unmarshal(&trailing_msg).is_none());
    }
}
