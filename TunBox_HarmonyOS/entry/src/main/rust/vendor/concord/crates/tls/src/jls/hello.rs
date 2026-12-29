use crate::tls13::wire::{
    EXT_ALPN, EXT_KEY_SHARE, EXT_PRE_SHARED_KEY, EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_QUIC_TRANSPORT_PARAMETERS, EXT_SERVER_NAME, EXT_SIGNATURE_ALGORITHMS, EXT_SUPPORTED_GROUPS,
    EXT_SUPPORTED_VERSIONS, TLS13,
};
use std::collections::HashSet;
use std::io;
use std::ops::Range;

use concord_common::tls_wire::{
    ClientHelloView, HANDSHAKE_HEADER_LEN as MESSAGE_HEADER,
    HANDSHAKE_TYPE_CLIENT_HELLO as CLIENT_HELLO, HandshakeHeader,
    MAX_HANDSHAKE_MESSAGE as MAX_HANDSHAKE, MAX_SESSION_ID_LEN, MAX_TLS_PLAINTEXT as MAX_PLAINTEXT,
    RECORD_HEADER_LEN as HEADER, RECORD_TYPE_HANDSHAKE as CT_HANDSHAKE, RecordHeader,
    SNI_HOST_NAME as HOST_NAME, ServerNameEntries, parse_key_share_entries,
};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::tls13::wire::{Cursor, parse_alpn_list, parse_psk_offer, u16_list_chunks};

const FIRST_IMPOSSIBLE_VERSION: u16 = 0x1000;

const PSK_MODE_DHE: u8 = 1;

pub(super) enum ReadHello {
    /// A complete TLS ClientHello handshake message, plus every raw byte read from the
    /// client (`recorded`) and any bytes arriving after the records that carried it (`rest`).
    ClientHello {
        message: Vec<u8>,
        recorded: Vec<u8>,
        rest: Vec<u8>,
    },
    /// The client's bytes cannot form a TLS ClientHello (non-TLS, bad record header,
    /// truncated EOF, etc.); zero bytes were written to the client so `recorded` can be
    /// replayed directly to `dest`.
    NotHello { recorded: Vec<u8> },
}

/// Reads the client's first TLS ClientHello while recording every raw byte received and
/// writing nothing to the client (`jls-tls` `canFallbackJLS` + `handshakeRecorderConn`).
pub(super) async fn read_client_hello<R: AsyncRead + Unpin + ?Sized>(
    client: &mut R,
) -> io::Result<ReadHello> {
    let mut recorded = Vec::new();
    let mut pos = 0usize;
    let mut message = Vec::new();

    while let Some(end) = read_record(client, &mut recorded, pos).await? {
        message.extend_from_slice(recorded.get(pos + HEADER..end).unwrap_or_default());
        pos = end;
        let Ok((hs, _)) = HandshakeHeader::parse(&message) else {
            continue;
        };
        let total = hs.total_len();
        if hs.handshake_type != CLIENT_HELLO
            || total > MESSAGE_HEADER + MAX_HANDSHAKE
            || message.len() > total
        {
            break;
        }
        if message.len() == total {
            let rest = recorded.get(pos..).unwrap_or_default().to_vec();
            return Ok(ReadHello::ClientHello {
                message,
                recorded,
                rest,
            });
        }
    }
    Ok(ReadHello::NotHello { recorded })
}

/// Reads until the handshake record at `pos` is whole and returns where it ends, or `None`
/// once the bytes cannot be one. A wrong type or header is refused before its payload arrives,
/// however the reads split it (`jls-tls` `conn.go:673-680`).
async fn read_record<R: AsyncRead + Unpin + ?Sized>(
    client: &mut R,
    recorded: &mut Vec<u8>,
    pos: usize,
) -> io::Result<Option<usize>> {
    loop {
        let rest = recorded.get(pos..).unwrap_or_default();
        if rest.first().is_some_and(|&kind| kind != CT_HANDSHAKE) {
            return Ok(None);
        }
        if let Ok((header, _)) = RecordHeader::parse(rest) {
            if header.version() >= FIRST_IMPOSSIBLE_VERSION
                || !(1..=MAX_PLAINTEXT).contains(&header.length)
            {
                return Ok(None);
            }
            let end = pos + HEADER + header.length;
            if recorded.len() >= end {
                return Ok(Some(end));
            }
        }
        recorded.reserve(MAX_PLAINTEXT);
        if client.read_buf(recorded).await? == 0 {
            return Ok(None);
        }
    }
}

pub(super) struct ParsedClientHello<'a> {
    pub(super) random: [u8; 32],
    pub(super) session_id: &'a [u8],
    pub(super) cipher_suites: Vec<u16>,
    pub(super) compression_methods: &'a [u8],
    pub(super) server_name: Option<String>,
    pub(super) supported_groups: Vec<u16>,
    pub(super) signature_algorithms: Vec<u16>,
    pub(super) alpn: Vec<&'a [u8]>,
    pub(super) offers_tls13: bool,
    pub(super) psk_dhe_ke: bool,
    pub(super) key_shares: Vec<(u16, &'a [u8])>,
    pub(super) quic_transport_parameters: Option<&'a [u8]>,
    pub(super) psk_binder_ranges: Vec<Range<usize>>,
}

impl<'a> ParsedClientHello<'a> {
    pub(super) fn parse(message: &'a [u8]) -> Option<Self> {
        let view = ClientHelloView::parse_handshake_exact(message).ok()?;
        if view.session_id.len() > MAX_SESSION_ID_LEN
            || view.cipher_suites.is_empty()
            || !view.cipher_suites.len().is_multiple_of(2)
            || view.compression_methods.is_empty()
        {
            return None;
        }
        let cipher_suites = view
            .cipher_suites
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| u16::from_be_bytes([hi, lo]))
            .collect();

        let mut parsed = ParsedClientHello {
            random: *view.random,
            session_id: view.session_id,
            cipher_suites,
            compression_methods: view.compression_methods,
            server_name: None,
            supported_groups: Vec::new(),
            signature_algorithms: Vec::new(),
            alpn: Vec::new(),
            offers_tls13: false,
            psk_dhe_ke: false,
            key_shares: Vec::new(),
            quic_transport_parameters: None,
            psk_binder_ranges: Vec::new(),
        };

        let base_ptr = message.as_ptr() as usize;
        let mut exts = view.extensions();
        let mut seen = HashSet::new();
        while let Some(ext) = exts.next() {
            let (kind, data) = ext.ok()?;
            if !seen.insert(kind) {
                return None;
            }
            parsed.parse_extension(kind, data, exts.is_empty(), base_ptr)?;
        }
        Some(parsed)
    }

    fn parse_extension(
        &mut self,
        kind: u16,
        data: &'a [u8],
        is_last: bool,
        base_ptr: usize,
    ) -> Option<()> {
        match kind {
            EXT_SERVER_NAME => {
                for entry in ServerNameEntries::parse_exact(data).ok()? {
                    let (name_type, name) = entry.ok()?;
                    if name_type == HOST_NAME && self.server_name.is_none() {
                        self.server_name = Some(std::str::from_utf8(name).ok()?.to_owned());
                    }
                }
            }
            EXT_SUPPORTED_GROUPS => parse_u16_list(data, &mut self.supported_groups)?,
            EXT_SIGNATURE_ALGORITHMS => parse_u16_list(data, &mut self.signature_algorithms)?,
            EXT_ALPN => {
                for proto in parse_alpn_list(data)? {
                    self.alpn.push(proto?);
                }
            }
            EXT_SUPPORTED_VERSIONS => {
                let mut ext = Cursor::new(data);
                let list = ext.try_vec8()?;
                if !ext.is_empty() || list.is_empty() || !list.len().is_multiple_of(2) {
                    return None;
                }
                self.offers_tls13 = list.as_chunks::<2>().0.contains(&TLS13.to_be_bytes());
            }
            EXT_PSK_KEY_EXCHANGE_MODES => {
                let mut ext = Cursor::new(data);
                let modes = ext.try_vec8()?;
                if !ext.is_empty() {
                    return None;
                }
                self.psk_dhe_ke = modes.contains(&PSK_MODE_DHE);
            }
            EXT_KEY_SHARE => {
                for entry in parse_key_share_entries(data).ok()? {
                    let (group, key) = entry.ok()?;
                    if key.is_empty() {
                        return None;
                    }
                    self.key_shares.push((group, key));
                }
            }
            EXT_QUIC_TRANSPORT_PARAMETERS => {
                self.quic_transport_parameters = Some(data);
            }
            EXT_PRE_SHARED_KEY => {
                if !is_last {
                    return None;
                }
                self.parse_psk_binders(data, base_ptr)?;
            }
            _ => {}
        }
        Some(())
    }

    /// The binder bodies, which JLS authentication zeroes.
    fn parse_psk_binders(&mut self, data: &'a [u8], base_ptr: usize) -> Option<()> {
        for binder in parse_psk_offer(data)?.1 {
            let binder = binder?;
            let start = (binder.as_ptr() as usize).checked_sub(base_ptr)?;
            self.psk_binder_ranges.push(start..start + binder.len());
        }
        Some(())
    }

    pub(super) fn key_share(&self, group: u16) -> Option<&'a [u8]> {
        self.key_shares
            .iter()
            .find_map(|(g, key)| (*g == group).then_some(*key))
    }
}

fn parse_u16_list(data: &[u8], out: &mut Vec<u16>) -> Option<()> {
    for &[hi, lo] in u16_list_chunks(data)? {
        out.push(u16::from_be_bytes([hi, lo]));
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;

    fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).unwrap();
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn minimal_client_hello(exts: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        if !exts.is_empty() {
            body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
            body.extend_from_slice(exts);
        }
        let mut msg = vec![
            CLIENT_HELLO,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        msg.extend_from_slice(&body);
        msg
    }

    async fn feed(bytes: &[u8]) -> ReadHello {
        let (mut writer, mut reader) = duplex(bytes.len().max(1024) + 1024);
        let data = bytes.to_vec();
        let write = tokio::spawn(async move {
            writer.write_all(&data).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let result = read_client_hello(&mut reader).await.unwrap();
        write.await.unwrap();
        result
    }

    #[tokio::test(start_paused = true)]
    async fn non_tls_first_byte_falls_back_preserving_recorded() {
        // Shorter than a record header, so only byte 0 can decide it.
        match feed_open(b"GET").await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, b"GET"),
            ReadHello::ClientHello { .. } => panic!("expected NotHello"),
        }
    }

    /// Writes `bytes` while keeping the write half open so `read_client_hello` can only return
    /// by hitting a cap (never via EOF); removing any cap causes the outer timeout to fail.
    async fn feed_open(bytes: &[u8]) -> ReadHello {
        let (mut writer, mut reader) = duplex(bytes.len().max(1024) + 1024);
        writer.write_all(bytes).await.unwrap();
        writer.flush().await.unwrap();
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            read_client_hello(&mut reader),
        )
        .await
        .expect("cap must trigger immediately without waiting for EOF")
        .unwrap();
        drop(writer);
        res
    }

    /// Like [`feed_open`], but lets the reader consume each chunk before the next one arrives.
    async fn feed_open_split(chunks: &[&[u8]]) -> ReadHello {
        let (mut writer, mut reader) = duplex(64 * 1024);
        let read = tokio::spawn(async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                read_client_hello(&mut reader),
            )
            .await
        });
        for chunk in chunks {
            let _ = writer.write_all(chunk).await;
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let res = read
            .await
            .unwrap()
            .expect("cap must trigger immediately without waiting for EOF")
            .unwrap();
        drop(writer);
        res
    }

    /// `jls-tls` `conn.go:673-680` checks each record header while `haveVers` is false
    /// (`handshake_server.go:194` sets it after the ClientHello), so the outcome does not depend
    /// on how the header is split across reads.
    #[tokio::test(start_paused = true)]
    async fn record_headers_fall_back_before_payload_split_or_not() {
        let partial = record(CT_HANDSHAKE, &minimal_client_hello(&[])[..10]);
        let bad_headers: [[u8; HEADER]; 4] = [
            [23, 3, 3, 0, 100],
            [20, 3, 3, 0, 1],
            [24, 3, 3, 0, 100],
            [CT_HANDSHAKE, 0x16, 3, 0, 10],
        ];
        for bad in bad_headers {
            for prefix in [&[][..], &partial[..]] {
                let wire = [prefix, &bad[..]].concat();
                let one_shot = feed_open(&wire).await;
                let split = feed_open_split(&[prefix, &bad[..1], &bad[1..]]).await;
                for result in [one_shot, split] {
                    match result {
                        ReadHello::NotHello { recorded } => {
                            assert!(recorded.len() > prefix.len(), "{bad:?}");
                            assert!(wire.starts_with(&recorded), "{bad:?}");
                        }
                        ReadHello::ClientHello { .. } => panic!("{bad:?} must fall back"),
                    }
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn plausible_record_headers_wait_for_their_payload() {
        let header = [CT_HANDSHAKE, 3, 1, 0, 100];
        let (mut writer, mut reader) = duplex(1024);
        writer.write_all(&header).await.unwrap();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            read_client_hello(&mut reader),
        )
        .await;
        assert!(read.is_err(), "{header:?} must wait for its payload");
    }

    #[tokio::test(start_paused = true)]
    async fn message_and_record_size_caps_fall_back_preserving_recorded() {
        let over_pt = [CT_HANDSHAKE, 3, 1, 0x40, 0x01];
        match feed_open(&over_pt).await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, over_pt),
            ReadHello::ClientHello { .. } => panic!("record over MAX_PLAINTEXT must fall back"),
        }

        let over_msg_len = MAX_HANDSHAKE + 1;
        let header_msg = [
            CLIENT_HELLO,
            (over_msg_len >> 16) as u8,
            (over_msg_len >> 8) as u8,
            over_msg_len as u8,
            3,
            3,
        ];
        let over_msg = record(CT_HANDSHAKE, &header_msg);
        match feed_open(&over_msg).await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, over_msg),
            ReadHello::ClientHello { .. } => panic!("message over MAX_HANDSHAKE must fall back"),
        }

        let mut with_trailing = minimal_client_hello(&[]);
        with_trailing.push(0x99);
        let trailing_rec = record(CT_HANDSHAKE, &with_trailing);
        match feed_open(&trailing_rec).await {
            ReadHello::NotHello { recorded } => assert_eq!(recorded, trailing_rec),
            ReadHello::ClientHello { .. } => panic!("trailing handshake bytes must fall back"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_alert_before_the_client_hello_falls_back() {
        let wire = [
            record(21, &[1, 90]),
            record(CT_HANDSHAKE, &minimal_client_hello(&[])),
        ]
        .concat();
        match feed_open(&wire).await {
            ReadHello::NotHello { recorded } => assert!(wire.starts_with(&recorded)),
            ReadHello::ClientHello { .. } => panic!("expected NotHello"),
        }
    }

    #[test]
    fn client_hello_parse_takes_the_host_name_and_the_binder_ranges() {
        let mut sni = vec![0, 11, 0, 0, 8];
        sni.extend_from_slice(b"jls.test");
        let hello = minimal_client_hello(&ext(EXT_SERVER_NAME, &sni));
        let parsed = ParsedClientHello::parse(&hello).unwrap();
        assert_eq!(parsed.server_name.as_deref(), Some("jls.test"));

        let binder = [0xaa; 32];
        let mut data = vec![0, 7, 0, 1, 0x41, 0, 0, 0, 1, 0, 33, 32];
        data.extend_from_slice(&binder);
        let hello = minimal_client_hello(&ext(EXT_PRE_SHARED_KEY, &data));
        let parsed = ParsedClientHello::parse(&hello).unwrap();
        assert_eq!(parsed.psk_binder_ranges.len(), 1);
        assert_eq!(&hello[parsed.psk_binder_ranges[0].clone()], &binder[..]);

        for (kind, malformed) in [
            (EXT_SUPPORTED_GROUPS, &[0, 0][..]),
            (EXT_SIGNATURE_ALGORITHMS, &[0, 0]),
            (EXT_KEY_SHARE, &[0, 4, 0, 0x1d, 0, 0]),
            (EXT_PRE_SHARED_KEY, &[0, 7, 0, 1, 0x41, 0, 0, 0, 1, 0, 1, 0]),
        ] {
            let hello = minimal_client_hello(&ext(kind, malformed));
            assert!(ParsedClientHello::parse(&hello).is_none(), "{kind:#x}");
        }
    }

    #[tokio::test]
    async fn many_tiny_records_assemble_without_losing_recorded_or_rest() {
        let mut exts = Vec::new();
        let pad = vec![0u8; 4096];
        exts.extend_from_slice(&ext(0x0015, &pad));
        let hello = minimal_client_hello(&exts);
        let mut wire = Vec::with_capacity(hello.len() * 6 + 4);
        for &byte in &hello {
            wire.extend_from_slice(&record(CT_HANDSHAKE, &[byte]));
        }
        wire.extend_from_slice(b"tail");
        match feed(&wire).await {
            ReadHello::ClientHello {
                message,
                recorded,
                rest,
            } => {
                assert_eq!(message, hello);
                assert_eq!(recorded, wire);
                assert_eq!(rest, b"tail");
            }
            ReadHello::NotHello { .. } => panic!("expected ClientHello across tiny records"),
        }
    }

    #[test]
    fn client_hello_parse_locks_framing_limits_and_extension_policies() {
        let build_raw =
            |sid: &[u8], suites: &[u8], comp: &[u8], exts: Option<&[u8]>, tail: &[u8]| {
                let mut body = vec![3, 3];
                body.extend_from_slice(&[0x22; 32]);
                body.push(u8::try_from(sid.len()).unwrap());
                body.extend_from_slice(sid);
                body.extend_from_slice(&u16::try_from(suites.len()).unwrap().to_be_bytes());
                body.extend_from_slice(suites);
                body.push(u8::try_from(comp.len()).unwrap());
                body.extend_from_slice(comp);
                if let Some(exts) = exts {
                    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
                    body.extend_from_slice(exts);
                }
                body.extend_from_slice(tail);
                let mut msg = vec![
                    CLIENT_HELLO,
                    (body.len() >> 16) as u8,
                    (body.len() >> 8) as u8,
                    body.len() as u8,
                ];
                msg.extend_from_slice(&body);
                msg
            };

        // session_id > 32, empty/odd suites, empty compression, trailing after extensions rejected.
        assert!(
            ParsedClientHello::parse(&build_raw(&[1; 33], &[0x13, 0x01], &[0], None, &[]))
                .is_none()
        );
        assert!(ParsedClientHello::parse(&build_raw(&[], &[], &[0], None, &[])).is_none());
        assert!(ParsedClientHello::parse(&build_raw(&[], &[0x13], &[0], None, &[])).is_none());
        assert!(ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[], None, &[])).is_none());
        assert!(
            ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[0], Some(&[]), &[0xff]))
                .is_none()
        );

        // Both absent extensions and explicit empty extensions succeed.
        assert!(
            ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[0], None, &[])).is_some()
        );
        assert!(
            ParsedClientHello::parse(&build_raw(&[], &[0x13, 0x01], &[0], Some(&[]), &[]))
                .is_some()
        );

        // Duplicate extension rejected; PSK not last rejected.
        let dup = [ext(0x0015, &[]), ext(0x0015, &[])].concat();
        assert!(ParsedClientHello::parse(&minimal_client_hello(&dup)).is_none());
        let psk_not_last = [
            ext(
                EXT_PRE_SHARED_KEY,
                &[0, 7, 0, 1, 0x41, 0, 0, 0, 1, 0, 3, 2, 0xaa, 0xbb],
            ),
            ext(0x0015, &[]),
        ]
        .concat();
        assert!(ParsedClientHello::parse(&minimal_client_hello(&psk_not_last)).is_none());

        let bad_utf8_sni = ext(EXT_SERVER_NAME, &[0, 4, 0, 0, 1, 0xff]);
        assert!(ParsedClientHello::parse(&minimal_client_hello(&bad_utf8_sni)).is_none());

        // ALPN, supported_versions, PSK modes, QUIC params.
        let full_exts = [
            ext(EXT_ALPN, &[0, 5, 2, b'h', b'2', 1, b'a']),
            ext(EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]),
            ext(EXT_PSK_KEY_EXCHANGE_MODES, &[1, PSK_MODE_DHE]),
            ext(EXT_QUIC_TRANSPORT_PARAMETERS, &[9, 8]),
        ]
        .concat();
        let full_msg = minimal_client_hello(&full_exts);
        let full = ParsedClientHello::parse(&full_msg).unwrap();
        assert_eq!(full.alpn, [b"h2".as_slice(), b"a".as_slice()]);
        assert!(full.offers_tls13);
        assert!(full.psk_dhe_ke);
        assert_eq!(full.quic_transport_parameters, Some(&[9, 8][..]));

        // ALPN empty list or empty protocol is rejected; opaque non-UTF-8 protocols are preserved
        // (RFC 7301 §3.1, `jls-tls` `handshake_messages.go:574-586`).
        assert!(ParsedClientHello::parse(&minimal_client_hello(&ext(EXT_ALPN, &[0, 0]))).is_none());
        assert!(
            ParsedClientHello::parse(&minimal_client_hello(&ext(EXT_ALPN, &[0, 1, 0]))).is_none()
        );
        let binary_alpn_msg = minimal_client_hello(&ext(EXT_ALPN, &[0, 5, 1, 0xff, 2, b'h', b'2']));
        let binary_alpn = ParsedClientHello::parse(&binary_alpn_msg).unwrap();
        assert_eq!(binary_alpn.alpn, [&[0xff][..], b"h2".as_slice()]);
        assert_eq!(
            super::super::server::negotiate_alpn(
                &["h2".to_owned()],
                &binary_alpn.alpn,
                super::super::server::JlsTransport::Tcp,
            ),
            Some(Some("h2".to_owned()))
        );
    }

    #[test]
    fn truncated_vec8_extensions_reject_without_error_allocation() {
        let base = minimal_client_hello(&[]);
        let cases: [(u16, &[u8]); 2] = [
            (EXT_SUPPORTED_VERSIONS, &[4, 0x03, 0x04]),
            (EXT_PSK_KEY_EXCHANGE_MODES, &[2, PSK_MODE_DHE]),
        ];
        for (kind, data) in cases {
            assert!(ParsedClientHello::parse(&minimal_client_hello(&ext(kind, data))).is_none());
            let mut parsed = ParsedClientHello::parse(&base).unwrap();
            let (res, stats) =
                crate::tests::alloc::measure(|| parsed.parse_extension(kind, data, true, 0));
            assert!(res.is_none(), "extension {kind:#x} must reject");
            assert_eq!(
                stats.count, 0,
                "extension {kind:#x} parse failure must not allocate: {stats:?}"
            );
        }
    }
}
