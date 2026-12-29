use crate::tls13::wire::{EXT_SERVER_NAME, handshake_record};
use std::io;

use super::cert::RealityCert;
use super::dest::DestReader;
use super::hello::ClientHello;
use super::server_hello::ServerHelloMsg;
use crate::error::invalid_data;
use crate::tls13::finish::FinishedDue;
use crate::tls13::flight::ServerFlight;
use crate::tls13::schedule::{CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, Suite};
use crate::tls13::share::server_share;

const CHANGE_CIPHER_SPEC: [u8; 6] = [CT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];

/// What the server writes in `dest`'s place: `realityServerHandshakeStateTLS13.handshake`
/// (`reality.go:217-310`), each record padded to the length of `dest`'s
/// (`conn.go:540-578`).
pub(crate) struct Answer {
    pub(crate) wire: Vec<u8>,
    pub(crate) suite: Suite,
    pub(crate) group: u16,
    pub(crate) due: FinishedDue,
}

pub(crate) fn answer(
    hello: &ClientHello<'_>,
    dest: &DestReader,
    auth_key: &[u8],
    cert: &RealityCert,
) -> io::Result<Answer> {
    let unusable = || invalid_data("REALITY: dest's ServerHello cannot be taken on");
    let template = dest.server_hello().ok_or_else(unusable)?;
    let mut server_hello = ServerHelloMsg::unmarshal(template).ok_or_else(unusable)?;
    let suite = Suite::from_id(server_hello.cipher_suite).ok_or_else(unusable)?;
    let client_share = hello
        .share(server_hello.share_group)
        .ok_or_else(|| invalid_data("REALITY: the client has no share of the chosen group"))?;
    let (share, shared) = server_share(server_hello.share_group, client_share)?;
    server_hello.share = &share;
    let group = server_hello.share_group;
    let server_hello = server_hello.marshal()?;
    let flight = ServerFlight::new(suite, &shared, hello.message(), &server_hello);
    let mut server_key = flight.server_key()?;
    let client_key = flight.client_key()?;
    let (messages, awaiting) =
        flight.messages(&extensions(hello), &cert.for_client(auth_key), cert)?;
    let [_, _, flight_len, certificate_len, rest @ .., ticket_len] = dest.lengths();
    let mut wire = handshake_record(&server_hello, "REALITY: record too large")?;
    wire.extend_from_slice(&CHANGE_CIPHER_SPEC);
    if dest.coalesced() {
        wire.extend_from_slice(&server_key.seal_to(
            CT_HANDSHAKE,
            &messages.concat(),
            flight_len,
        )?);
    } else {
        let lengths = [flight_len, certificate_len].into_iter().chain(rest);
        for (message, len) in messages.iter().zip(lengths) {
            wire.extend_from_slice(&server_key.seal_to(CT_HANDSHAKE, message, len)?);
        }
    }
    let mut application_key = awaiting.server_application_key()?;
    if ticket_len != 0 {
        // Go seals a one-byte NewSessionTicket and rewrites it to application data's type,
        // and its inner type to 0 (`conn.go:557-561`): an empty application data record.
        wire.extend_from_slice(&application_key.seal_to(0, &[CT_APPLICATION_DATA], ticket_len)?);
    }
    Ok(Answer {
        wire,
        suite,
        group,
        due: FinishedDue {
            client_key,
            awaiting,
            server_key: application_key,
        },
    })
}

/// No ALPN: Go sets it only in `processClientHello` (`handshake_server_tls13.go:279`).
fn extensions(hello: &ClientHello<'_>) -> Vec<u8> {
    if hello.names_a_server() {
        [EXT_SERVER_NAME.to_be_bytes(), [0, 0]].concat()
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::agreement::{self, X25519};

    use super::super::dest::DestRead;
    use super::super::testing::{
        extension, hello, key_share, reality_cert, record as dest_record, server_hello_with,
        server_name, supported_versions,
    };
    use super::*;
    use crate::fingerprints::GROUP_X25519;
    use crate::tls13::wire::{EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS, TLS13};

    fn client_hello() -> Vec<u8> {
        let client = agreement::PrivateKey::generate(&X25519).unwrap();
        let public = client.compute_public_key().unwrap();
        let mut extensions = server_name(&[(0, b"reality.test")]);
        extensions.extend_from_slice(&supported_versions(&[TLS13]));
        extensions.extend_from_slice(&key_share(&[(GROUP_X25519, public.as_ref())]));
        hello([7; 32], Some(&extensions))
    }

    fn share_extension(share: &[u8]) -> Vec<u8> {
        let mut data = GROUP_X25519.to_be_bytes().to_vec();
        data.extend_from_slice(&u16::try_from(share.len()).unwrap().to_be_bytes());
        data.extend_from_slice(share);
        extension(EXT_KEY_SHARE, &data)
    }

    /// `dest`'s ServerHello, out of Go's order and with an extension Go does not know.
    fn template() -> Vec<u8> {
        let extensions = [
            share_extension(&[1; 32]),
            extension(0x1234, &[1]),
            extension(EXT_SUPPORTED_VERSIONS, &[3, 4]),
        ];
        server_hello_with(0x1301, Some(&extensions.concat()))
    }

    fn dest_answering(encrypted: &[usize]) -> DestReader {
        let mut wire = dest_record(CT_HANDSHAKE, &template());
        wire.extend_from_slice(&dest_record(20, &[1]));
        for len in encrypted {
            wire.extend_from_slice(&dest_record(CT_APPLICATION_DATA, &vec![0; *len]));
        }
        let mut reader = DestReader::default();
        assert_eq!(reader.push(&wire), DestRead::Ready);
        reader
    }

    fn records(wire: &[u8]) -> Vec<(u8, &[u8])> {
        let mut out = Vec::new();
        let mut rest = wire;
        while let [kind, _, _, hi, lo, ..] = *rest {
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            out.push((kind, &rest[5..5 + len]));
            rest = &rest[5 + len..];
        }
        out
    }

    fn answered(encrypted: &[usize]) -> io::Result<Answer> {
        let message = client_hello();
        let hello = ClientHello::parse(&message).unwrap();
        answer(
            &hello,
            &dest_answering(encrypted),
            &[3; 32],
            &reality_cert(),
        )
    }

    #[test]
    fn each_record_of_the_flight_is_as_long_as_dests() {
        let answer = answered(&[40, 900, 120, 60, 250]).unwrap();
        let records = records(&answer.wire);
        let shape: Vec<_> = records
            .iter()
            .map(|(kind, body)| (*kind, body.len()))
            .collect();
        let hello_len = records[0].1.len();
        assert_eq!(
            shape,
            [
                (22, hello_len),
                (20, 1),
                (23, 40),
                (23, 900),
                (23, 120),
                (23, 60),
                (23, 250)
            ]
        );
    }

    #[test]
    fn the_servers_application_key_goes_on_from_the_ticket() {
        for encrypted in [&[40, 900, 120, 60, 250][..], &[40, 900, 120, 60]] {
            let mut answer = answered(encrypted).unwrap();
            let mut reader = answer.due.awaiting.server_application_key().unwrap();
            let mut wire: Vec<u8> = records(&answer.wire)
                .into_iter()
                .skip(6)
                .flat_map(|(kind, body)| [&[kind, 3, 3][..], &u16_be(body.len()), body].concat())
                .collect();
            wire.extend(answer.due.server_key.seal(CT_HANDSHAKE, b"next").unwrap());
            let opened: Vec<Vec<u8>> = records(&wire)
                .into_iter()
                .map(|(kind, body)| {
                    let len = u16_be(body.len());
                    let header = [kind, 3, 3, len[0], len[1]];
                    let mut body = body.to_vec();
                    let (_, len) = reader.open_in_place(&header, &mut body).unwrap();
                    body.truncate(len);
                    body
                })
                .collect();
            assert_eq!(opened.last().map(Vec::as_slice), Some(&b"next"[..]));
        }
    }

    fn u16_be(len: usize) -> [u8; 2] {
        u16::try_from(len).unwrap().to_be_bytes()
    }

    #[test]
    fn the_server_hello_is_dests_in_gos_order_with_the_servers_share() {
        let answer = answered(&[40, 900, 120, 60]).unwrap();
        let sent = records(&answer.wire)[0].1;
        let share = ServerHelloMsg::unmarshal(sent).unwrap().share;
        assert_ne!(share, [1; 32]);
        let extensions = [
            extension(EXT_SUPPORTED_VERSIONS, &[3, 4]),
            share_extension(share),
        ];
        assert_eq!(sent, server_hello_with(0x1301, Some(&extensions.concat())));
    }

    #[test]
    fn a_flight_dest_sent_in_one_record_goes_in_one() {
        let answer = answered(&[3000]).unwrap();
        let shape: Vec<_> = records(&answer.wire)
            .iter()
            .skip(2)
            .map(|(kind, body)| (*kind, body.len()))
            .collect();
        assert_eq!(shape, [(23, 3000)]);
    }

    /// `conn.go:563-565`.
    #[test]
    fn a_record_of_dests_too_short_for_the_servers_ends_the_handshake() {
        assert!(answered(&[40, 100, 120, 60]).is_err());
        assert!(answered(&[40, 900, 120, 60, 17]).is_err());
        assert!(answered(&[40, 900, 120, 60, 18]).is_ok());
    }

    #[test]
    fn the_server_name_is_acknowledged_when_the_client_named_one() {
        let named = client_hello();
        assert_eq!(
            extensions(&ClientHello::parse(&named).unwrap()),
            [0, 0, 0, 0]
        );
        let unnamed = hello([7; 32], Some(&supported_versions(&[TLS13])));
        assert!(extensions(&ClientHello::parse(&unnamed).unwrap()).is_empty());
    }

    /// Guards that adding P-256/P-384/P-521 to `tls13::share::server_share` for JLS does not
    /// alter REALITY: `DestReader::usable` (`dest.rs:136-140`) still restricts `dest` to X25519
    /// and X25519MLKEM768, so a P-256 `dest` is refused and falls back before `answer` runs.
    #[test]
    fn dest_selecting_p256_is_refused_by_reality_dest_reader() {
        use crate::fingerprints::GROUP_P256;

        let client_key = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
        let client_pub = client_key.compute_public_key().unwrap();
        let mut exts = server_name(&[(0, b"reality.test")]);
        exts.extend_from_slice(&supported_versions(&[TLS13]));
        exts.extend_from_slice(&key_share(&[(GROUP_P256, client_pub.as_ref())]));
        let ch = hello([7; 32], Some(&exts));

        let mut ks_data = GROUP_P256.to_be_bytes().to_vec();
        ks_data.extend_from_slice(&65u16.to_be_bytes());
        ks_data.extend_from_slice(&[4u8; 65]);
        let dest_sh = server_hello_with(
            0x1301,
            Some(
                &[
                    extension(EXT_SUPPORTED_VERSIONS, &[3, 4]),
                    extension(EXT_KEY_SHARE, &ks_data),
                ]
                .concat(),
            ),
        );
        let mut wire = dest_record(CT_HANDSHAKE, &dest_sh);
        wire.extend_from_slice(&dest_record(20, &[1]));
        for len in [40, 900, 120, 60] {
            wire.extend_from_slice(&dest_record(CT_APPLICATION_DATA, &vec![0; len]));
        }
        let mut dest = DestReader::default();
        assert_eq!(dest.push(&wire), DestRead::Refused(Some(wire)));
        let parsed = ClientHello::parse(&ch).unwrap();
        assert!(answer(&parsed, &dest, &[3; 32], &reality_cert()).is_err());

        // `tls13::share::server_share` itself supports P-256 for JLS.
        let (srv_pub, srv_shared) = server_share(GROUP_P256, client_pub.as_ref()).unwrap();
        let cli_shared = agreement::agree(
            &client_key,
            agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &srv_pub),
            (),
            |k| Ok(k.to_vec()),
        )
        .unwrap();
        assert_eq!(srv_shared, cli_shared);
    }
}
