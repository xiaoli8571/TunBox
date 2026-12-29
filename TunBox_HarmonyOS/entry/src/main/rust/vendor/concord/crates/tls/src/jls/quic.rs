//! Transport-agnostic QUIC TLS 1.3 server handshake for JLS (`metacubex/jls-tls 67adc0e2f796`,
//! RFC 9001). Produces ServerHello, encrypted-level handshake messages, and Handshake/1-RTT
//! traffic secrets from raw QUIC `CRYPTO` frame bytes without depending on `quinn-proto`.

use std::io;
use std::sync::Arc;

use concord_common::tls_wire::{HANDSHAKE_TYPE_CLIENT_HELLO as HS_CLIENT_HELLO, HandshakeHeader};

use super::JlsAuth;
use super::replay::JlsReplays;
use super::server::{AdmitReject, JlsCore, JlsTransport, build_new_session_ticket};
use crate::tls13::flight::AwaitingFinished;
use crate::tls13::schedule::{expand_label, prk_from_secret};
use crate::tls13::wire::{HS_FINISHED, MAX_HANDSHAKE};

/// Configuration for [`JlsQuicServer`].
pub struct JlsQuicOptions {
    pub users: Vec<JlsAuth>,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub cert_der: Vec<u8>,
    pub cert_key: Vec<u8>,
}

/// TLS 1.3 cipher suite negotiated for a QUIC JLS connection.
pub use crate::tls13::schedule::Suite as JlsQuicSuite;

impl JlsQuicSuite {
    pub fn aead_algorithm(self) -> &'static aws_lc_rs::aead::Algorithm {
        self.algorithm()
    }

    /// Expands a QUIC traffic secret using RFC 9001 §5.1 HKDF-Expand-Label (`"tls13 " + label`).
    pub fn expand_quic_label(self, secret: &[u8], label: &str, len: usize) -> Vec<u8> {
        let prk = prk_from_secret(self.hash(), secret);
        expand_label(&prk, label, &[], len)
    }

    /// Ratchets a 1-RTT traffic secret for QUIC key update (RFC 9001 §6 `"quic ku"`).
    pub fn next_secret(self, secret: &[u8]) -> Vec<u8> {
        self.expand_quic_label(secret, "quic ku", self.hash().len())
    }
}

/// Why a QUIC JLS handshake step failed.
#[derive(Debug, thiserror::Error)]
pub enum JlsQuicError {
    /// ClientHello did not authenticate for JLS (stranger, wrong user/SNI, non-TLS13, replay,
    /// or HRR required): emit zero bytes and fall back.
    #[error("JLS QUIC client did not authenticate")]
    Unauthenticated,
    /// Authenticated JLS ClientHello violated a post-auth TLS 1.3 / RFC 9001 rule; close
    /// locally with `CRYPTO_ERROR(0x100 + alert)` without falling back.
    #[error("JLS QUIC rejected (alert {alert}): {reason}")]
    Rejected { alert: u8, reason: &'static str },
    /// Post-authentication TLS 1.3 handshake error (e.g. invalid Client Finished).
    #[error("JLS QUIC protocol error: {0}")]
    Protocol(String),
}

/// Server flight and traffic secrets produced once a QUIC JLS ClientHello authenticates.
pub struct JlsQuicFlight {
    pub user: Arc<str>,
    pub alpn: Option<Vec<u8>>,
    pub peer_transport_params: Vec<u8>,
    pub suite: JlsQuicSuite,
    /// JLS-sealed ServerHello handshake message (sent at QUIC Initial encryption level).
    pub server_hello: Vec<u8>,
    /// Concatenated EncryptedExtensions, Certificate, CertificateVerify, and Server Finished
    /// (sent at QUIC Handshake encryption level).
    pub handshake_flight: Vec<u8>,
    pub client_handshake_secret: Vec<u8>,
    pub server_handshake_secret: Vec<u8>,
    pub client_app_secret: Vec<u8>,
    pub server_app_secret: Vec<u8>,
}

/// Immutable QUIC JLS TLS 1.3 server configuration shared across connections.
pub struct JlsQuicServer {
    core: JlsCore,
}

impl JlsQuicServer {
    pub fn new(options: JlsQuicOptions, replays: Arc<JlsReplays>) -> io::Result<Arc<Self>> {
        let core = JlsCore::new(
            options.users,
            options.server_name,
            options.alpn,
            options.cert_der,
            &options.cert_key,
            replays,
        )?;
        Ok(Arc::new(Self { core }))
    }

    pub fn start_handshake(self: &Arc<Self>, server_transport_params: Vec<u8>) -> JlsQuicHandshake {
        JlsQuicHandshake {
            server: self.clone(),
            state: State::AwaitClientHello {
                buf: Vec::new(),
                server_tp: server_transport_params,
            },
        }
    }

    fn process_client_hello(
        &self,
        message: &[u8],
        server_tp: &[u8],
    ) -> Result<(JlsQuicFlight, AwaitingFinished), JlsQuicError> {
        let answer = self
            .core
            .answer(message, JlsTransport::Quic(server_tp))
            .map_err(|reject| match reject {
                AdmitReject::Unauthenticated => JlsQuicError::Unauthenticated,
                AdmitReject::PostAuth { alert, reason } => JlsQuicError::Rejected { alert, reason },
                AdmitReject::Failed(err) => protocol(err),
            })?;
        let app = answer.awaiting.application_secrets();
        let flight = JlsQuicFlight {
            user: answer.user,
            alpn: answer.alpn.map(String::into_bytes),
            peer_transport_params: answer.peer_transport_params,
            suite: answer.suite,
            server_hello: answer.server_hello,
            handshake_flight: answer.messages.concat(),
            client_handshake_secret: answer.handshake.client,
            server_handshake_secret: answer.handshake.server,
            client_app_secret: app.client,
            server_app_secret: app.server,
        };
        Ok((flight, answer.awaiting))
    }
}

fn protocol(err: io::Error) -> JlsQuicError {
    JlsQuicError::Protocol(err.to_string())
}

enum State {
    AwaitClientHello {
        buf: Vec<u8>,
        server_tp: Vec<u8>,
    },
    AwaitClientFinished {
        awaiting: AwaitingFinished,
        hash_len: usize,
        buf: Vec<u8>,
    },
    Established {
        pending_ticket: Option<Vec<u8>>,
    },
    Failed,
}

/// Per-connection QUIC JLS TLS 1.3 handshake state machine.
pub struct JlsQuicHandshake {
    server: Arc<JlsQuicServer>,
    state: State,
}

impl JlsQuicHandshake {
    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Established { .. })
    }

    /// Takes the post-handshake 1-RTT `NewSessionTicket` produced once Client Finished
    /// confirms the handshake (`jls-quic-go` `connection.go:1006-1016`).
    pub fn take_post_handshake_ticket(&mut self) -> Option<Vec<u8>> {
        match &mut self.state {
            State::Established { pending_ticket } => pending_ticket.take(),
            _ => None,
        }
    }

    /// Feeds raw TLS handshake bytes from QUIC `CRYPTO` frames.
    /// Returns `Ok(Some(flight))` once the ClientHello authenticates, `Ok(None)` when waiting
    /// for more bytes or once Client Finished completes the handshake.
    pub fn read_handshake(&mut self, data: &[u8]) -> Result<Option<JlsQuicFlight>, JlsQuicError> {
        let state = std::mem::replace(&mut self.state, State::Failed);
        match state {
            State::AwaitClientHello { mut buf, server_tp } => {
                if buf.len().saturating_add(data.len()) > MAX_HANDSHAKE + 4 {
                    return Err(JlsQuicError::Unauthenticated);
                }
                buf.extend_from_slice(data);
                if !whole_message(&buf, HS_CLIENT_HELLO)
                    .map_err(|()| JlsQuicError::Unauthenticated)?
                {
                    self.state = State::AwaitClientHello { buf, server_tp };
                    return Ok(None);
                }
                let (flight, awaiting) = self.server.process_client_hello(&buf, &server_tp)?;
                let hash_len = flight.suite.hash().len();
                self.state = State::AwaitClientFinished {
                    awaiting,
                    hash_len,
                    buf: Vec::new(),
                };
                Ok(Some(flight))
            }
            State::AwaitClientFinished {
                awaiting,
                hash_len,
                mut buf,
            } => {
                if buf.len().saturating_add(data.len()) > MAX_HANDSHAKE + 4 {
                    return Err(JlsQuicError::Protocol("ClientFinished too large".into()));
                }
                buf.extend_from_slice(data);
                if !whole_message(&buf, HS_FINISHED)
                    .map_err(|()| JlsQuicError::Protocol("expected only ClientFinished".into()))?
                {
                    self.state = State::AwaitClientFinished {
                        awaiting,
                        hash_len,
                        buf,
                    };
                    return Ok(None);
                }
                awaiting.client_finished(&buf).map_err(protocol)?;
                let ticket = build_new_session_ticket(hash_len).map_err(protocol)?;
                self.state = State::Established {
                    pending_ticket: Some(ticket),
                };
                Ok(None)
            }
            State::Established { pending_ticket } => {
                self.state = State::Established { pending_ticket };
                if data.is_empty() {
                    Ok(None)
                } else {
                    Err(JlsQuicError::Protocol(
                        "unexpected post-handshake CRYPTO data".into(),
                    ))
                }
            }
            State::Failed => Err(JlsQuicError::Protocol("handshake already failed".into())),
        }
    }
}

/// Whether `buf` holds exactly one handshake message of `kind`; `Err` once it cannot.
fn whole_message(buf: &[u8], kind: u8) -> Result<bool, ()> {
    let Ok((header, _)) = HandshakeHeader::parse(buf) else {
        return Ok(false);
    };
    if header.handshake_type != kind
        || header.body_len > MAX_HANDSHAKE
        || buf.len() > header.total_len()
    {
        return Err(());
    }
    Ok(buf.len() == header.total_len())
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
    use aws_lc_rs::rand::SystemRandom;
    use rcgen::{
        CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, SerialNumber,
    };

    use super::super::server::SIG_ECDSA_P256_SHA256;
    use super::*;
    use crate::fingerprints::{GROUP_X25519, GROUP_X25519_MLKEM768};
    use crate::tls13::schedule::{finished_verify_data, handshake_secrets};
    use crate::tls13::share::testing::client;
    use crate::tls13::wire::TLS13;
    use crate::tls13::wire::put_u24;

    /// Valid RFC 9000 client QUIC transport parameters: `initial_max_data = 1` (0x04) and
    /// `initial_source_connection_id` (0x0f, required by RFC 9000 §7.3/§18.2 and `jls-quic-go`
    /// `transport_parameters.go:239-241`).
    const VALID_QUIC_TP: &[u8] = &[0x04, 0x01, 0x01, 0x0f, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];

    fn test_server(users: Vec<JlsAuth>, sni: &str) -> Arc<JlsQuicServer> {
        test_server_with_alpn(users, sni, &["h3"])
    }

    fn test_server_with_alpn(users: Vec<JlsAuth>, sni: &str, alpn: &[&str]) -> Arc<JlsQuicServer> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.serial_number = Some(SerialNumber::from(vec![1]));
        let cert = params.self_signed(&key).unwrap();
        JlsQuicServer::new(
            JlsQuicOptions {
                users,
                server_name: sni.to_owned(),
                alpn: alpn.iter().map(|&p| p.to_owned()).collect(),
                cert_der: cert.der().to_vec(),
                cert_key: key.serialize_der(),
            },
            Arc::default(),
        )
        .unwrap()
    }

    fn build_quic_client_hello(
        sni: &str,
        x25519_pub: &[u8],
        quic_tp: Option<&[u8]>,
        versions: &[u16],
        alpn: Option<&[u8]>,
        extra_exts: &[u8],
    ) -> Vec<u8> {
        HelloSpec {
            sni,
            shares: &[(GROUP_X25519, x25519_pub)],
            quic_tp,
            versions,
            alpn,
            extra_exts,
            ..HelloSpec::default()
        }
        .encode()
    }

    struct HelloSpec<'a> {
        sni: &'a str,
        suites: &'a [u16],
        groups: &'a [u16],
        sig_algs: &'a [u16],
        shares: &'a [(u16, &'a [u8])],
        quic_tp: Option<&'a [u8]>,
        versions: &'a [u16],
        alpn: Option<&'a [u8]>,
        extra_exts: &'a [u8],
    }

    impl Default for HelloSpec<'_> {
        fn default() -> Self {
            Self {
                sni: "sq.test",
                suites: &[0x1301],
                groups: &[GROUP_X25519],
                sig_algs: &[SIG_ECDSA_P256_SHA256],
                shares: &[],
                quic_tp: Some(VALID_QUIC_TP),
                versions: &[TLS13],
                alpn: Some(b"h3"),
                extra_exts: &[],
            }
        }
    }

    impl HelloSpec<'_> {
        fn encode(&self) -> Vec<u8> {
            fn u16_list(exts: &mut Vec<u8>, kind: u16, list: &[u16]) {
                exts.extend_from_slice(&kind.to_be_bytes());
                exts.extend_from_slice(&((2 + 2 * list.len()) as u16).to_be_bytes());
                exts.extend_from_slice(&((2 * list.len()) as u16).to_be_bytes());
                for v in list {
                    exts.extend_from_slice(&v.to_be_bytes());
                }
            }
            let mut exts = Vec::new();
            if !self.sni.is_empty() {
                let mut list = vec![0u8];
                list.extend_from_slice(&(self.sni.len() as u16).to_be_bytes());
                list.extend_from_slice(self.sni.as_bytes());
                exts.extend_from_slice(&0u16.to_be_bytes());
                exts.extend_from_slice(&((2 + list.len()) as u16).to_be_bytes());
                exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
                exts.extend_from_slice(&list);
            }
            if !self.groups.is_empty() {
                u16_list(&mut exts, 10, self.groups);
            }
            if !self.sig_algs.is_empty() {
                u16_list(&mut exts, 13, self.sig_algs);
            }
            if let Some(proto) = self.alpn {
                let list_len = 1 + proto.len();
                exts.extend_from_slice(&16u16.to_be_bytes());
                exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
                exts.extend_from_slice(&(list_len as u16).to_be_bytes());
                exts.push(proto.len() as u8);
                exts.extend_from_slice(proto);
            }
            if !self.versions.is_empty() {
                let vers_len = self.versions.len() * 2;
                exts.extend_from_slice(&43u16.to_be_bytes());
                exts.extend_from_slice(&((1 + vers_len) as u16).to_be_bytes());
                exts.push(vers_len as u8);
                for &v in self.versions {
                    exts.extend_from_slice(&v.to_be_bytes());
                }
            }
            let mut entries = Vec::new();
            for &(group, key) in self.shares {
                entries.extend_from_slice(&group.to_be_bytes());
                entries.extend_from_slice(&(key.len() as u16).to_be_bytes());
                entries.extend_from_slice(key);
            }
            exts.extend_from_slice(&51u16.to_be_bytes());
            exts.extend_from_slice(&((2 + entries.len()) as u16).to_be_bytes());
            exts.extend_from_slice(&(entries.len() as u16).to_be_bytes());
            exts.extend_from_slice(&entries);
            if let Some(tp) = self.quic_tp {
                exts.extend_from_slice(&0x0039u16.to_be_bytes());
                exts.extend_from_slice(&(tp.len() as u16).to_be_bytes());
                exts.extend_from_slice(tp);
            }
            exts.extend_from_slice(self.extra_exts);

            let mut body = Vec::new();
            body.extend_from_slice(&0x0303u16.to_be_bytes());
            body.extend_from_slice(&[0u8; 32]);
            body.push(0); // empty legacy session id in QUIC
            body.extend_from_slice(&((2 * self.suites.len()) as u16).to_be_bytes());
            for suite in self.suites {
                body.extend_from_slice(&suite.to_be_bytes());
            }
            body.extend_from_slice(&[1, 0]);
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);

            let mut msg = vec![HS_CLIENT_HELLO];
            put_u24(&mut msg, body.len());
            msg.extend_from_slice(&body);
            msg
        }
    }

    #[tokio::test]
    async fn quic_jls_handshake_completes_including_fragmented_hello_and_key_update() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        // Both offers are ones jls-tls turns away (`docs/compatibility.md`).
        let early_data = [0x00, 0x2a, 0x00, 0x00];
        for (versions, extra_exts) in [
            (&[TLS13, 0x0303][..], &[][..]),
            (&[TLS13][..], &early_data[..]),
        ] {
            let server = test_server(vec![auth.clone()], "sq.test");
            let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
            let client_pub = client_sk.compute_public_key().unwrap();
            let mut ch = build_quic_client_hello(
                "sq.test",
                client_pub.as_ref(),
                Some(VALID_QUIC_TP),
                versions,
                Some(b"h3"),
                extra_exts,
            );
            auth.seal(&mut ch).unwrap();

            let mut hs = server.start_handshake(b"\x03\x04\x05".to_vec());
            assert!(hs.is_handshaking());
            assert!(hs.take_post_handshake_ticket().is_none());
            assert!(hs.read_handshake(&ch[..7]).unwrap().is_none());
            assert!(hs.read_handshake(&ch[7..25]).unwrap().is_none());
            let flight = hs.read_handshake(&ch[25..]).unwrap().unwrap();
            assert_eq!(&*flight.user, "alice");
            assert_eq!(flight.alpn.as_deref(), Some(b"h3".as_slice()));
            assert_eq!(flight.peer_transport_params, VALID_QUIC_TP);
            assert_eq!(flight.suite, JlsQuicSuite::Aes128Gcm);
            assert!(auth.verify(&flight.server_hello).unwrap());

            // Extract server X25519 share from ServerHello and derive client Finished.
            let server_pub = &flight.server_hello[flight.server_hello.len() - 32..];
            let shared = agree_ephemeral(
                client_sk,
                UnparsedPublicKey::new(&X25519, server_pub),
                (),
                |k| Ok(k.to_vec()),
            )
            .unwrap();
            let mut transcript = Vec::new();
            transcript.extend_from_slice(&ch);
            transcript.extend_from_slice(&flight.server_hello);
            let hs_sec = handshake_secrets(flight.suite.hash(), &shared, &transcript);
            assert_eq!(hs_sec.client, flight.client_handshake_secret);
            assert_eq!(hs_sec.server, flight.server_handshake_secret);
            transcript.extend_from_slice(&flight.handshake_flight);
            let verify_data =
                finished_verify_data(flight.suite.hash(), &hs_sec.client, &transcript);
            let mut client_fin = vec![HS_FINISHED];
            put_u24(&mut client_fin, verify_data.len());
            client_fin.extend_from_slice(&verify_data);

            assert!(hs.read_handshake(&client_fin).unwrap().is_none());
            assert!(!hs.is_handshaking());
            let nst = hs
                .take_post_handshake_ticket()
                .expect("post-handshake NewSessionTicket emitted after ClientFinished");
            assert!(hs.take_post_handshake_ticket().is_none());
            // HS_NEW_SESSION_TICKET (4), 7d lifetime, 0-byte nonce, label = 73 + 32 = 105, empty exts.
            assert_eq!(nst[0], 4);
            assert_eq!(
                u32::from_be_bytes([nst[4], nst[5], nst[6], nst[7]]),
                7 * 24 * 3600
            );
            assert_eq!(nst[12], 0);
            let label_len = usize::from(u16::from_be_bytes([nst[13], nst[14]]));
            assert_eq!(label_len, 73 + 32);
            assert_eq!(&nst[15 + label_len..], &[0, 0]);

            let next = flight.suite.next_secret(&flight.server_app_secret);
            assert_eq!(next.len(), flight.server_app_secret.len());
            assert_ne!(next, flight.server_app_secret);

            // Replaying the same ClientHello random is rejected without emitting a flight.
            assert!(matches!(
                server
                    .start_handshake(b"\x03\x04\x05".to_vec())
                    .read_handshake(&ch),
                Err(JlsQuicError::Unauthenticated)
            ));
        }
    }

    #[tokio::test]
    async fn unauthenticated_clients_are_rejected_without_protocol_alert() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let wrong = JlsAuth {
            username: "eve".into(),
            password: "wrong".into(),
        };
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();

        // Wrong user
        let mut ch_wrong = build_quic_client_hello(
            "sq.test",
            pub_bytes.as_ref(),
            Some(VALID_QUIC_TP),
            &[TLS13],
            Some(b"h3"),
            &[],
        );
        wrong.seal(&mut ch_wrong).unwrap();
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&ch_wrong),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Wrong SNI
        let mut ch_sni = build_quic_client_hello(
            "other.test",
            pub_bytes.as_ref(),
            Some(VALID_QUIC_TP),
            &[TLS13],
            Some(b"h3"),
            &[],
        );
        auth.seal(&mut ch_sni).unwrap();
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&ch_sni),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Non-JLS TLS 1.3 stranger
        let ch_stranger = build_quic_client_hello(
            "sq.test",
            pub_bytes.as_ref(),
            Some(VALID_QUIC_TP),
            &[TLS13],
            Some(b"h3"),
            &[],
        );
        assert!(matches!(
            server
                .start_handshake(Vec::new())
                .read_handshake(&ch_stranger),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Bytes after the ClientHello are refused at once rather than waited on.
        let mut trailing = ch_wrong.clone();
        trailing.push(0);
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&trailing),
            Err(JlsQuicError::Unauthenticated)
        ));

        // A stranger that would also fail negotiation stays `Unauthenticated`: silent
        // camouflage fallback, never a TLS alert.
        let ch_stranger_bad = build_quic_client_hello(
            "sq.test",
            pub_bytes.as_ref(),
            Some(VALID_QUIC_TP),
            &[TLS13, 0x0303],
            None,
            &[],
        );
        assert!(matches!(
            server
                .start_handshake(Vec::new())
                .read_handshake(&ch_stranger_bad),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Fragmented ClientHello exceeding MAX_HANDSHAKE + 4 is rejected without protocol alert.
        let mut oversized = server.start_handshake(Vec::new());
        let mut head = vec![HS_CLIENT_HELLO, 0x01, 0x00, 0x01]; // claims 65537 B > MAX_HANDSHAKE
        head.resize(16, 0);
        assert!(matches!(
            oversized.read_handshake(&head),
            Err(JlsQuicError::Unauthenticated)
        ));
        let mut chunked = server.start_handshake(Vec::new());
        let mut valid_len_head = vec![HS_CLIENT_HELLO, 0x00, 0xff, 0xff]; // 65535 B <= MAX_HANDSHAKE
        valid_len_head.resize(MAX_HANDSHAKE + 4, 0);
        assert!(
            chunked
                .read_handshake(&valid_len_head[..4096])
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            chunked.read_handshake(&vec![0u8; MAX_HANDSHAKE + 5]),
            Err(JlsQuicError::Unauthenticated)
        ));
    }

    #[tokio::test]
    async fn a_resuming_hello_authenticates_over_its_zeroed_psk_binder() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();

        // psk_key_exchange_modes, then a last-position pre_shared_key with one identity and one
        // 32-byte binder.
        let mut exts = vec![0x00, 0x2d, 0x00, 0x02, 0x01, 0x01];
        exts.extend_from_slice(&[
            0x00, 0x29, 0x00, 44, 0, 7, 0, 1, 0x41, 0, 0, 0, 1, 0, 33, 32,
        ]);
        exts.extend_from_slice(&[0xab; 32]);
        let mut ch = build_quic_client_hello(
            "sq.test",
            pub_bytes.as_ref(),
            Some(VALID_QUIC_TP),
            &[TLS13],
            Some(b"h3"),
            &exts,
        );
        let mut auth_data = ch.clone();
        auth_data[6..38].fill(0);
        auth_data[ch.len() - 32..].fill(0);
        ch[6..38].copy_from_slice(&auth.seal_random(&auth_data).unwrap());
        assert!(
            server
                .start_handshake(Vec::new())
                .read_handshake(&ch)
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn quic_rejects_authenticated_missing_alpn_with_no_application_protocol_alert() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();

        let mut ch = build_quic_client_hello(
            "sq.test",
            pub_bytes.as_ref(),
            Some(VALID_QUIC_TP),
            &[TLS13],
            None,
            &[],
        );
        auth.seal(&mut ch).unwrap();
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&ch),
            Err(JlsQuicError::Rejected { alert: 120, .. })
        ));
    }

    /// RFC 9001 §8.1; jls-tls `handshake_server.go:342-352` would let this client through
    /// without ALPN.
    #[tokio::test]
    async fn quic_rejects_authenticated_http11_client_of_h2_only_server() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = test_server_with_alpn(vec![auth.clone()], "sq.test", &["h2"]);
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();

        let mut ch = build_quic_client_hello(
            "sq.test",
            pub_bytes.as_ref(),
            Some(VALID_QUIC_TP),
            &[TLS13],
            Some(b"http/1.1"),
            &[],
        );
        auth.seal(&mut ch).unwrap();
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&ch),
            Err(JlsQuicError::Rejected { alert: 120, .. })
        ));
    }

    const X448: u16 = 0x001e;
    const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
    const TLS12_ONLY_SUITE: u16 = 0xc02f;

    fn alice() -> JlsAuth {
        JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        }
    }

    fn sealed(auth: &JlsAuth, spec: &HelloSpec<'_>) -> Vec<u8> {
        let mut ch = spec.encode();
        auth.seal(&mut ch).unwrap();
        ch
    }

    /// One violation each. `None` leaves a shared group without its key share, which would need
    /// a HelloRetryRequest and so revokes JLS authentication.
    fn post_auth_cases<'a>(
        share: &'a [(u16, &'a [u8])],
        zero_share: &'a [(u16, &'a [u8])],
    ) -> Vec<(&'static str, HelloSpec<'a>, Option<u8>)> {
        let base = || HelloSpec {
            shares: share,
            ..HelloSpec::default()
        };
        vec![
            (
                "no shared cipher suite",
                HelloSpec {
                    suites: &[TLS12_ONLY_SUITE],
                    ..base()
                },
                Some(40),
            ),
            (
                "no shared group",
                HelloSpec {
                    groups: &[X448],
                    ..base()
                },
                Some(40),
            ),
            (
                "shared group without a key share",
                HelloSpec {
                    groups: &[GROUP_X25519_MLKEM768],
                    ..base()
                },
                None,
            ),
            (
                "invalid client key share",
                HelloSpec {
                    shares: zero_share,
                    ..base()
                },
                Some(47),
            ),
            (
                "missing quic_transport_parameters",
                HelloSpec {
                    quic_tp: None,
                    ..base()
                },
                Some(109),
            ),
            (
                "missing signature_algorithms",
                HelloSpec {
                    sig_algs: &[],
                    ..base()
                },
                Some(40),
            ),
            (
                "no signature algorithm for the P-256 certificate",
                HelloSpec {
                    sig_algs: &[SIG_RSA_PSS_RSAE_SHA256],
                    ..base()
                },
                Some(40),
            ),
        ]
    }

    fn assert_outcome(
        name: &str,
        got: Result<Option<JlsQuicFlight>, JlsQuicError>,
        want: Option<u8>,
    ) {
        match (want, got) {
            (Some(want), Err(JlsQuicError::Rejected { alert, .. })) => {
                assert_eq!(alert, want, "{name}")
            }
            (None, Err(JlsQuicError::Unauthenticated)) => {}
            (_, other) => panic!("{name}: {:?}", other.map(|_| ())),
        }
    }

    #[tokio::test]
    async fn quic_post_auth_violations_get_alerts() {
        let auth = alice();
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();
        let share = [(GROUP_X25519, pub_bytes.as_ref())];
        let zero_share = [(GROUP_X25519, &[0u8; 32][..])];
        let baseline = HelloSpec {
            shares: &share,
            ..HelloSpec::default()
        };
        assert!(
            server
                .start_handshake(Vec::new())
                .read_handshake(&sealed(&auth, &baseline))
                .unwrap()
                .is_some(),
            "unmodified baseline fixture must succeed so each negative case breaks one field"
        );
        for (name, spec, want) in post_auth_cases(&share, &zero_share) {
            let got = server
                .start_handshake(Vec::new())
                .read_handshake(&sealed(&auth, &spec));
            assert_outcome(name, got, want);
        }
    }

    /// Unsigned hellos never reach the post-auth checks, alone or all at once.
    #[tokio::test]
    async fn quic_strangers_with_post_auth_violations_fall_back() {
        let server = test_server(vec![alice()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();
        let share = [(GROUP_X25519, pub_bytes.as_ref())];
        let zero_share = [(GROUP_X25519, &[0u8; 32][..])];
        let mut cases = post_auth_cases(&share, &zero_share);
        cases.push((
            "every violation at once",
            HelloSpec {
                suites: &[TLS12_ONLY_SUITE],
                groups: &[X448],
                sig_algs: &[],
                shares: &zero_share,
                quic_tp: None,
                versions: &[TLS13, 0x0303],
                alpn: None,
                ..HelloSpec::default()
            },
            None,
        ));
        for (name, spec, _) in cases {
            let got = server
                .start_handshake(Vec::new())
                .read_handshake(&spec.encode());
            assert_outcome(name, got, None);
        }
    }

    /// The random is recorded at authentication, before any post-auth rejection.
    #[tokio::test]
    async fn quic_post_auth_rejection_still_records_the_random() {
        let auth = alice();
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();
        let ch = sealed(
            &auth,
            &HelloSpec {
                shares: &[(GROUP_X25519, pub_bytes.as_ref())],
                quic_tp: None,
                ..HelloSpec::default()
            },
        );
        let first = server.start_handshake(Vec::new()).read_handshake(&ch);
        assert_outcome("first", first, Some(109));
        let replay = server.start_handshake(Vec::new()).read_handshake(&ch);
        assert_outcome("replay", replay, None);
    }

    /// TCP keeps falling back for every post-auth violation (`jls.go:133-136`: no bytes sent).
    #[tokio::test]
    async fn tcp_admission_rejects_post_auth_violations() {
        let auth = alice();
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();
        let share = [(GROUP_X25519, pub_bytes.as_ref())];
        let zero_share = [(GROUP_X25519, &[0u8; 32][..])];
        let valid = HelloSpec {
            shares: &share,
            quic_tp: None,
            ..HelloSpec::default()
        };
        assert!(
            server
                .core
                .answer(&sealed(&auth, &valid), JlsTransport::Tcp)
                .is_ok()
        );
        for (name, spec, _) in post_auth_cases(&share, &zero_share) {
            if spec.quic_tp.is_none() {
                continue;
            }
            let tcp = HelloSpec {
                quic_tp: None,
                ..spec
            };
            let ch = sealed(&auth, &tcp);
            assert!(
                server.core.answer(&ch, JlsTransport::Tcp).is_err(),
                "{name}"
            );
        }
    }

    /// Server order over the groups that have a key share; `None` needs a HelloRetryRequest,
    /// which revokes JLS authentication.
    #[tokio::test]
    async fn the_first_server_group_with_a_key_share_is_taken() {
        const GO_CLIENT_GROUPS: &[u16] = &[0x11ec, 0x11eb, 0x11ed, 0x001d, 0x0017, 0x0018, 0x0019];
        let auth = alice();
        let server = test_server(vec![auth.clone()], "sq.test");
        let cases: [(&[u16], &[u16], Option<u16>); 5] = [
            (GO_CLIENT_GROUPS, &[0x11ec, 0x001d], Some(0x11ec)),
            (&[0x001d, 0x11ec], &[0x001d, 0x11ec], Some(0x11ec)),
            (&[0x11ec, 0x001d], &[0x001d], Some(0x001d)),
            (&[0x0017], &[0x0017], Some(0x0017)),
            (&[0x11ec, 0x001d], &[], None),
        ];
        for (groups, with_share, want) in cases {
            let keys: Vec<(u16, Vec<u8>)> = with_share.iter().map(|&g| (g, client(g).0)).collect();
            let shares: Vec<(u16, &[u8])> = keys.iter().map(|(g, k)| (*g, &k[..])).collect();
            let spec = HelloSpec {
                groups,
                shares: &shares,
                ..HelloSpec::default()
            };
            let ch = sealed(&auth, &spec);
            match (server.core.answer(&ch, JlsTransport::Quic(&[])), want) {
                (Ok(answer), Some(want)) => assert_eq!(answer.group, want, "{groups:x?}"),
                (Err(AdmitReject::Unauthenticated), None) => {}
                _ => panic!("{groups:x?}: expected {want:x?}"),
            }
        }
    }
}
