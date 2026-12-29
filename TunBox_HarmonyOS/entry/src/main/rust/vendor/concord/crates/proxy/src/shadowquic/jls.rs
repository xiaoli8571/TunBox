use std::any::Any;
use std::cell::RefCell;
use std::sync::Arc;

use aws_lc_rs::agreement::{PrivateKey as X25519PrivateKey, UnparsedPublicKey, X25519, agree};
use concord_tls::JlsAuth;
use quinn::crypto::rustls::QuicClientConfig;
use quinn_proto::crypto::{
    ClientConfig, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rand::RngExt;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, GetRandomFailed, SecureRandom, SharedSecret, SupportedKxGroup,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, NamedGroup, SignatureScheme};

const RANDOM_LEN: usize = 32;
const HELLO_RANDOM_AT: usize = 6;
const HELLO_HEADER: usize = 4;
const SERVER_HELLO: u8 = 2;

fn refusal(code: TransportErrorCode, reason: &str) -> TransportError {
    TransportError {
        code,
        frame: None,
        reason: reason.to_string(),
    }
}

fn zero_random(message: &mut [u8]) -> Option<()> {
    message
        .get_mut(HELLO_RANDOM_AT..HELLO_RANDOM_AT + RANDOM_LEN)?
        .fill(0);
    Some(())
}

/// What a ServerHello that is still arriving has shown so far.
enum Verdict {
    Incomplete,
    Authenticated,
    Rejected,
}

fn judge_server_hello(user: &JlsAuth, received: &[u8]) -> Verdict {
    let Some(&[kind, a, b, c]) = received.get(..HELLO_HEADER) else {
        return Verdict::Incomplete;
    };
    if kind != SERVER_HELLO {
        return Verdict::Rejected;
    }
    let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
    let Some(hello) = received.get(..HELLO_HEADER + len) else {
        return Verdict::Incomplete;
    };
    match user.verify(hello) {
        Ok(true) => Verdict::Authenticated,
        Ok(false) | Err(_) => Verdict::Rejected,
    }
}

struct Script {
    random: [u8; RANDOM_LEN],
    filler: [u8; RANDOM_LEN],
    secret: [u8; 32],
}

thread_local! {
    // rustls takes its randomness from a `&'static dyn SecureRandom`, so the values for
    // one synchronous ClientHello construction can only reach it through the thread.
    static SCRIPT: RefCell<Option<Script>> = const { RefCell::new(None) };
}

struct Scripted;

impl std::fmt::Debug for Scripted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Scripted")
    }
}

static SCRIPTED: Scripted = Scripted;
static SCRIPTED_X25519: ScriptedX25519 = ScriptedX25519;

impl SecureRandom for Scripted {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        let scripted = SCRIPT.with(|slot| {
            slot.borrow().as_ref().map(|script| {
                if buf.len() == RANDOM_LEN {
                    buf.copy_from_slice(&script.random);
                } else {
                    for (byte, from) in buf.iter_mut().zip(script.filler.iter().cycle()) {
                        *byte = *from;
                    }
                }
            })
        });
        if scripted.is_none() {
            rand::rng().fill(buf);
        }
        Ok(())
    }
}

struct Restore(Option<Script>);

impl Drop for Restore {
    fn drop(&mut self) {
        SCRIPT.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}

fn with_script<T>(script: Script, build: impl FnOnce() -> T) -> T {
    let previous = SCRIPT.with(|slot| slot.borrow_mut().replace(script));
    let _restore = Restore(previous);
    build()
}

#[derive(Debug)]
struct ScriptedX25519;

struct ActiveX25519 {
    secret: X25519PrivateKey,
    public: [u8; 32],
}

impl SupportedKxGroup for ScriptedX25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let bytes = SCRIPT
            .with(|slot| slot.borrow().as_ref().map(|script| script.secret))
            .unwrap_or_else(|| rand::rng().random());
        let secret = X25519PrivateKey::from_private_key(&X25519, &bytes)
            .map_err(|_| rustls::Error::General("invalid x25519 secret key".into()))?;
        let public: [u8; 32] = secret
            .compute_public_key()
            .map_err(|_| rustls::Error::General("x25519 public key failed".into()))?
            .as_ref()
            .try_into()
            .map_err(|_| rustls::Error::General("unexpected x25519 public key length".into()))?;
        Ok(Box::new(ActiveX25519 { secret, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for ActiveX25519 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let peer: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| rustls::Error::General("invalid x25519 public key".into()))?;
        agree(
            &self.secret,
            UnparsedPublicKey::new(&X25519, &peer),
            rustls::Error::General("x25519 low order point".into()),
            |shared| Ok(SharedSecret::from(shared)),
        )
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// The server proves itself in its ServerHello random, so the certificate it
/// presents is only camouflage. The session refuses a server that did not.
#[derive(Debug)]
struct Camouflage(Vec<SignatureScheme>);

impl ServerCertVerifier for Camouflage {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.clone()
    }
}

/// QUIC client crypto that adds ShadowQUIC's JLS authentication to a TLS 1.3 handshake.
pub(super) struct JlsClient {
    quic: Arc<QuicClientConfig>,
    user: JlsAuth,
}

impl JlsClient {
    pub(super) fn new(user: JlsAuth, alpn: &[String]) -> Result<Self, String> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![&SCRIPTED_X25519];
        provider.secure_random = &SCRIPTED;
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| err.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Camouflage(schemes)))
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|name| name.as_bytes().to_vec()).collect();
        config.resumption = rustls::client::Resumption::disabled();
        let quic = QuicClientConfig::try_from(Arc::new(config)).map_err(|err| err.to_string())?;
        Ok(JlsClient {
            quic: Arc::new(quic),
            user,
        })
    }
}

impl ClientConfig for JlsClient {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let mut rng = rand::rng();
        let (filler, secret): ([u8; RANDOM_LEN], [u8; 32]) = (rng.random(), rng.random());
        let script = |random| Script {
            random,
            filler,
            secret,
        };
        let start = || {
            self.quic
                .clone()
                .start_session(version, server_name, params)
        };
        let mut probe = with_script(script([0; RANDOM_LEN]), start)?;
        let mut hello = Vec::new();
        probe.write_handshake(&mut hello);
        let random = self.user.seal_random(&hello).unwrap_or([0; RANDOM_LEN]);
        let inner = with_script(script(random), start)?;
        Ok(Box::new(JlsSession {
            inner,
            user: self.user.clone(),
            probe: Some(hello),
            server_hello: Some(Vec::new()),
            broken: false,
        }))
    }
}

struct JlsSession {
    inner: Box<dyn Session>,
    user: JlsAuth,
    /// The ClientHello the random was derived from, until the real one is written.
    probe: Option<Vec<u8>>,
    /// What has arrived of the first server flight, until it is judged.
    server_hello: Option<Vec<u8>>,
    broken: bool,
}

impl Session for JlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.inner.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if self.broken {
            return Err(refusal(
                TransportErrorCode::INTERNAL_ERROR,
                "jls: the ClientHello changed after its random was derived",
            ));
        }
        if let Some(received) = &mut self.server_hello {
            received.extend_from_slice(buf);
            match judge_server_hello(&self.user, received) {
                Verdict::Incomplete => {}
                Verdict::Authenticated => self.server_hello = None,
                Verdict::Rejected => {
                    return Err(refusal(
                        TransportErrorCode::PROTOCOL_VIOLATION,
                        "jls authentication failed",
                    ));
                }
            }
        }
        self.inner.read_handshake(buf)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let start = buf.len();
        let keys = self.inner.write_handshake(buf);
        if let Some(probe) = self.probe.take() {
            let mut sent = buf.get(start..).unwrap_or_default().to_vec();
            self.broken = zero_random(&mut sent).is_none() || sent != probe;
        }
        keys
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

#[cfg(test)]
mod tests {
    use concord_tls::server::{JlsQuicOptions, JlsQuicServer, JlsReplays};
    use rcgen::{CertificateParams, KeyPair as RcgenKeyPair};

    use super::*;

    fn user() -> JlsAuth {
        JlsAuth {
            username: "name".to_string(),
            password: "secret".to_string(),
        }
    }

    #[test]
    fn a_server_hello_is_judged_once_it_is_whole() {
        let mut hello = vec![SERVER_HELLO, 0, 0, 34];
        hello.extend_from_slice(&[3, 3]);
        hello.extend_from_slice(&[0; RANDOM_LEN]);
        let sealed = user().seal_random(&hello).unwrap();
        let mut wire = hello.clone();
        wire[HELLO_RANDOM_AT..HELLO_RANDOM_AT + RANDOM_LEN].copy_from_slice(&sealed);
        assert!(matches!(
            judge_server_hello(&user(), &wire[..20]),
            Verdict::Incomplete
        ));
        assert!(matches!(
            judge_server_hello(&user(), &wire),
            Verdict::Authenticated
        ));
        wire[10] ^= 1;
        assert!(matches!(
            judge_server_hello(&user(), &wire),
            Verdict::Rejected
        ));
        let mut not_hello = wire.clone();
        not_hello[0] = 1;
        assert!(matches!(
            judge_server_hello(&user(), &not_hello),
            Verdict::Rejected
        ));
    }

    #[test]
    fn shared_jls_vector_matches_across_client_and_quic_server() {
        // Go 1.27.3 / mihomo 3c0d10a5 ServerHello vector shared with concord-tls::jls::tests.
        let auth = user();
        let mut auth_hello = vec![SERVER_HELLO, 0, 0, 38, 3, 3];
        auth_hello.extend_from_slice(&[0; RANDOM_LEN]);
        auth_hello.extend_from_slice(&[1, 2, 3, 4]);
        let expected_random =
            hex::decode("ccb6b2b0df1c6c5accadfa86c2200989274ebd9d5f4da8fbde8e78dc2f4b9576")
                .unwrap();
        let mut wire_sh = auth_hello.clone();
        wire_sh[HELLO_RANDOM_AT..HELLO_RANDOM_AT + RANDOM_LEN].copy_from_slice(&expected_random);
        assert!(matches!(
            judge_server_hello(&auth, &wire_sh),
            Verdict::Authenticated
        ));

        // End-to-end ClientHello from JlsClient -> JlsQuicServer -> ServerHello judged by client.
        let key = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec!["sq.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server = JlsQuicServer::new(
            JlsQuicOptions {
                users: vec![auth.clone()],
                server_name: "sq.test".into(),
                alpn: vec!["h3".into()],
                cert_der: cert.der().to_vec(),
                cert_key: key.serialize_der(),
            },
            Arc::new(JlsReplays::default()),
        )
        .unwrap();

        let client = Arc::new(JlsClient::new(auth.clone(), &["h3".to_string()]).unwrap());
        let client_tp = TransportParameters::read(Side::Server, &mut &[][..]).unwrap();
        let mut client_sess = client
            .start_session(0x0000_0001, "sq.test", &client_tp)
            .unwrap();
        let mut client_hello = Vec::new();
        client_sess.write_handshake(&mut client_hello);

        let mut server_hs = server.start_handshake(Vec::new());
        let flight = server_hs
            .read_handshake(&client_hello)
            .expect("JlsQuicServer must authenticate JlsClient ClientHello")
            .expect("ServerHello flight ready");
        assert_eq!(&*flight.user, "name");
        assert!(matches!(
            judge_server_hello(&auth, &flight.server_hello),
            Verdict::Authenticated
        ));
    }

    #[test]
    fn the_scripted_source_repeats_a_handshake_and_restores_the_thread() {
        let script = || Script {
            random: [9; RANDOM_LEN],
            filler: [5; RANDOM_LEN],
            secret: [3; 32],
        };
        let first = with_script(script(), || {
            let (mut random, mut other) = ([0u8; RANDOM_LEN], [0u8; 2]);
            SCRIPTED.fill(&mut random).unwrap();
            SCRIPTED.fill(&mut other).unwrap();
            let key = SCRIPTED_X25519.start().unwrap().pub_key().to_vec();
            (random, other, key)
        });
        assert_eq!(first.0, [9; RANDOM_LEN]);
        assert_eq!(first.1, [5, 5]);
        let again = with_script(script(), || {
            SCRIPTED_X25519.start().unwrap().pub_key().to_vec()
        });
        assert_eq!(first.2, again);
        assert!(SCRIPT.with(|slot| slot.borrow().is_none()));
    }

    #[test]
    fn scripted_x25519_matches_rfc7748_repeats_across_dual_imports_and_rejects_bad_peers() {
        let unhex32 = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
        let alice_raw = unhex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub = unhex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_pub = unhex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_want =
            unhex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let script = || Script {
            random: [0; RANDOM_LEN],
            filler: [1; RANDOM_LEN],
            secret: alice_raw,
        };

        let probe = with_script(script(), || SCRIPTED_X25519.start().unwrap());
        let real = with_script(script(), || SCRIPTED_X25519.start().unwrap());
        assert_eq!(probe.pub_key(), &alice_pub);
        assert_eq!(real.pub_key(), &alice_pub);
        let shared = real.complete(&bob_pub).unwrap();
        assert_eq!(shared.secret_bytes(), &shared_want);

        let for_zero = with_script(script(), || SCRIPTED_X25519.start().unwrap());
        assert!(for_zero.complete(&[0u8; 32]).is_err());
        let for_short = with_script(script(), || SCRIPTED_X25519.start().unwrap());
        assert!(for_short.complete(&[1u8; 31]).is_err());
    }
}
