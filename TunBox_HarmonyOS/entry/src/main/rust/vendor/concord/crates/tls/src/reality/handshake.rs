use std::collections::HashSet;
use std::io;
use std::sync::Arc;

use aws_lc_rs::agreement;
use aws_lc_rs::signature::{self, ED25519};
use concord_common::budget::{BoundedReader, BudgetExceeded};
use concord_common::zstd::FrameReader;
use concord_common::{BoxStream, Tasks};
use rustls_pki_types::ServerName;
use tokio::io::AsyncReadExt;

mod steps;
mod verify;
use steps::{ClientAuthOutcome, ClientHelloAuth, Handshake, Hello, HelloMode, JlsFallback};

use super::auth::{AUTH_KEY_LEN, AuthPayload, SessionIdAuth};
use super::cert::{hmac_matches, parse_ed25519_cert};
use super::hello::SESSION_ID_LEN;
use super::spider;
use crate::error::{Refusal, invalid_data, refused, relabel};
use crate::fingerprints::{ClientFingerprint, FingerprintSpec, Tls13Fingerprint};
use crate::policy::CertPolicy;
use crate::record::RecordStream;
use crate::record_io::RecordIo;
use crate::tls13::schedule::{
    CT_ALERT, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, Hash, RecordKey,
    application_secrets, finished_verify_data,
};
#[cfg(test)]
use crate::tls13::share::MLKEM768_CIPHERTEXT_LEN;
use crate::tls13::stream::Tls13Stream;
use crate::tls13::wire::{
    Cursor, EXT_ALPN, EXT_EARLY_DATA, EXT_KEY_SHARE, EXT_SERVER_NAME, EXT_SUPPORTED_VERSIONS,
    Extensions, HS_CERTIFICATE, HS_CERTIFICATE_VERIFY, HS_ENCRYPTED_EXTENSIONS, HS_FINISHED,
    KeyShareEntry, MAX_CERTIFICATE_MESSAGE, MAX_HANDSHAKE, ServerHelloView, TLS13,
    certificate_verify_message, parse_alpn_single, truncated_io_error,
};
use crate::{RealityOptions, TlsError, TlsOptions, TrustStore};

const HS_COMPRESSED_CERTIFICATE: u8 = 25;
pub(crate) const SCHEME_ED25519: u16 = 0x0807;
const MAX_DECOMPRESSED: usize = (1 << 24) - 1;
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub type SessionIdSealer<'a> =
    &'a (dyn Fn(&[u8]) -> io::Result<[u8; SESSION_ID_LEN]> + Send + Sync);

/// Whether a decoy hello offers X25519MLKEM768 when its protocol survives the larger hello.
#[derive(Clone, Copy)]
pub(crate) enum HybridShare {
    Disabled,
    Enabled,
}

impl HybridShare {
    pub(crate) fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

struct HandshakeCore {
    spec: Tls13Fingerprint,
    alpn: Vec<String>,
    policy: Arc<CertPolicy>,
}

enum ClientAuth {
    Reality(RealityOptions),
    Jls(Arc<crate::JlsAuth>),
}

pub(crate) struct RealityClient {
    auth: ClientAuth,
    core: HandshakeCore,
    browser: spider::Browser,
}

pub(crate) struct DecoyClient {
    hybrid: HybridShare,
    core: HandshakeCore,
}

struct Record {
    header: [u8; 5],
    body: Vec<u8>,
}

async fn read_record(io: &mut RecordIo<BoxStream>) -> io::Result<Record> {
    let mut header = [0u8; 5];
    io.read_exact(&mut header).await?;
    let [_, _, _, hi, lo] = header;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes([hi, lo]))];
    io.read_exact(&mut body).await?;
    Ok(Record { header, body })
}

async fn read_server_hello(io: &mut RecordIo<BoxStream>) -> io::Result<Vec<u8>> {
    let mut hello = Vec::new();
    loop {
        let record = read_record(io).await?;
        match record.header.first().copied() {
            Some(20) if record.body == [1] => continue,
            Some(21) => return Err(alert_error(&record.body)),
            Some(22) => {
                if hello.is_empty()
                    && let Some(&[_, a, b, c]) = record.body.first_chunk::<4>()
                {
                    let len = (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c);
                    if record.body.len() == 4 + len {
                        return Ok(record.body);
                    }
                }
                hello.extend_from_slice(&record.body);
            }
            _ => return Err(invalid_data("TLS: expected a handshake record")),
        }
        if let Some(&[_, a, b, c]) = hello.first_chunk::<4>() {
            let len = (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c);
            if len > MAX_HANDSHAKE || hello.len() > 4 + len {
                return Err(invalid_data("TLS: invalid ServerHello length"));
            }
            if hello.len() == 4 + len {
                return Ok(hello);
            }
        }
    }
}

fn alert_error(body: &[u8]) -> io::Error {
    let description = body.get(1).copied().unwrap_or(0);
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        Refusal(format!("server sent tls alert {description}").into()),
    )
}

struct ServerHello<'a> {
    cipher: u16,
    session_id: &'a [u8],
    group: u16,
    key_share: &'a [u8],
}

/// Outbound ServerHello parser, tolerant of repeated extensions, of trailing bytes after the
/// extensions vector inside the handshake body, and of trailing bytes inside `key_share`.
fn parse_server_hello(message: &[u8]) -> io::Result<ServerHello<'_>> {
    let view = ServerHelloView::parse_outbound_tls13(message, &HELLO_RETRY_RANDOM)?;
    let mut tls13 = false;
    let mut share = None;
    for ext in view.extensions() {
        let (kind, data) = ext.map_err(truncated_io_error)?;
        match kind {
            EXT_SUPPORTED_VERSIONS => tls13 = data == TLS13.to_be_bytes(),
            EXT_KEY_SHARE => {
                let entry = KeyShareEntry::parse_prefix(data).map_err(truncated_io_error)?;
                share = Some(entry);
            }
            _ => {}
        }
    }
    let entry = share.ok_or_else(|| refused("ServerHello has no key share"))?;
    if !tls13 {
        return Err(refused("server did not negotiate TLS 1.3"));
    }
    Ok(ServerHello {
        cipher: view.cipher_suite,
        session_id: view.session_id,
        group: entry.group,
        key_share: entry.key_exchange,
    })
}

struct Message {
    kind: u8,
    body: Vec<u8>,
    raw: Vec<u8>,
}

fn next_message(buf: &mut Vec<u8>) -> io::Result<Option<Message>> {
    let Some(header) = buf.get(..4) else {
        return Ok(None);
    };
    let kind = header.first().copied().unwrap_or(0);
    let len = Cursor::new(header.get(1..).unwrap_or_default()).u24()?;
    let max = match kind {
        HS_CERTIFICATE | HS_COMPRESSED_CERTIFICATE => MAX_CERTIFICATE_MESSAGE,
        _ => MAX_HANDSHAKE,
    };
    if len > max {
        return Err(refused("handshake message too large"));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    let rest = buf.split_off(4 + len);
    let raw = std::mem::replace(buf, rest);
    let body = raw.get(4..).unwrap_or_default().to_vec();
    Ok(Some(Message { kind, body, raw }))
}

async fn fill_handshake(
    io: &mut RecordIo<BoxStream>,
    key: &mut RecordKey,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    loop {
        let mut record = read_record(io).await?;
        match record.header.first().copied() {
            Some(CT_CHANGE_CIPHER_SPEC) => continue,
            Some(CT_ALERT) => return Err(alert_error(&record.body)),
            Some(CT_APPLICATION_DATA) => {}
            _ => return Err(refused("expected an encrypted record")),
        }
        let (inner, len) = key.open_in_place(&record.header, &mut record.body)?;
        match inner {
            CT_HANDSHAKE => {
                buf.extend_from_slice(record.body.get(..len).unwrap_or_default());
                return Ok(());
            }
            CT_ALERT => return Err(alert_error(record.body.get(..len).unwrap_or_default())),
            _ => return Err(refused("unexpected record in handshake")),
        }
    }
}

/// Parses an `EncryptedExtensions` handshake body matching Go's
/// `encryptedExtensionsMsg.unmarshal` (`jls-tls` `handshake_messages.go:1055-1120`,
/// `utls v1.8.8` `handshake_messages.go:1091-1150`, RFC 7301 §3.1, RFC 8446 §4.2):
/// rejects trailing bytes after the extensions vector, rejects duplicate extensions,
/// requires ALPN (if present) to carry a single non-empty protocol with no trailing bytes,
/// requires empty bodies for `server_name` ack (0) and `early_data` (42), and validates
/// every remaining extension frame to the end.
fn parse_encrypted_extensions(body: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut cursor = Cursor::new(body);
    let extensions = cursor.vec16()?;
    if !cursor.is_empty() {
        return Err(refused("malformed EncryptedExtensions"));
    }
    let mut seen = HashSet::new();
    let mut alpn = None;
    for ext in Extensions::new(extensions) {
        let (kind, data) = ext.map_err(truncated_io_error)?;
        if !seen.insert(kind) {
            return Err(refused("duplicate EncryptedExtensions extension"));
        }
        match kind {
            EXT_ALPN => {
                let proto =
                    parse_alpn_single(data).ok_or_else(|| refused("malformed ALPN extension"))?;
                alpn = Some(proto.to_vec());
            }
            EXT_SERVER_NAME | EXT_EARLY_DATA if !data.is_empty() => {
                return Err(refused("malformed EncryptedExtensions"));
            }
            _ => {}
        }
    }
    Ok(alpn)
}

fn parse_certificates(body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut cursor = Cursor::new(body);
    cursor.vec8()?;
    let mut list = Cursor::new(cursor.vec24()?);
    let mut chain = Vec::new();
    while !list.is_empty() {
        chain.push(list.vec24()?.to_vec());
        list.vec16()?;
    }
    Ok(chain)
}

fn decompress_certificate(spec: &FingerprintSpec, body: &[u8]) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut cursor = Cursor::new(body);
    let algorithm = cursor.u16()?;
    let expected = cursor.u24()?;
    let compressed = cursor.vec24()?;
    if !cursor.is_empty() {
        return Err(refused("data after the compressed certificate"));
    }
    if !spec.cert_compression.contains(&algorithm) || expected > MAX_DECOMPRESSED {
        return Err(refused("unsolicited certificate compression"));
    }
    let mut out = Vec::with_capacity(expected);
    let limit = u64::try_from(expected).unwrap_or(0) + 1;
    match algorithm {
        1 => {
            flate2::read::ZlibDecoder::new(compressed)
                .take(limit)
                .read_to_end(&mut out)?;
        }
        2 => {
            brotli_decompressor::Decompressor::new(compressed, 4096)
                .take(limit)
                .read_to_end(&mut out)?;
        }
        3 => {
            let frames = FrameReader::new(compressed, MAX_DECOMPRESSED as u64 + 1, u64::MAX);
            let declared = expected as u64;
            // A window refusal is a `BudgetExceeded` too, at a limit above any declared length.
            BoundedReader::new(frames, declared)
                .read_to_end(&mut out)
                .map_err(|err| match BudgetExceeded::from_io(&err) {
                    Some(over) if over.limit == declared => refused("certificate length mismatch"),
                    _ => refused("invalid zstd certificate"),
                })?;
        }
        _ => return Err(refused("unknown certificate compression")),
    }
    if out.len() != expected {
        return Err(refused("certificate length mismatch"));
    }
    Ok(out)
}

fn browser_for(spec: &'static FingerprintSpec, tasks: &Option<Tasks>) -> spider::Browser {
    let user_agent = match spec.name {
        "firefox" | "firefox120" => "Firefox",
        "safari" | "safari16" => "Safari",
        "ios" => "iOS",
        "edge" => "Edge",
        "qq" => "QQBrowser",
        _ => "Chrome",
    };
    spider::Browser {
        user_agent,
        tasks: tasks.clone(),
    }
}

impl HandshakeCore {
    fn build(
        fingerprint: Option<ClientFingerprint>,
        alpn: Vec<String>,
        policy: Arc<CertPolicy>,
    ) -> Result<Self, TlsError> {
        let resolved = fingerprint
            .filter(|fp| *fp != ClientFingerprint::None)
            .unwrap_or(ClientFingerprint::Chrome)
            .resolve_random();
        let spec = match resolved.spec().and_then(Tls13Fingerprint::new) {
            Some(spec) => spec,
            None => {
                tracing::warn!(
                    "client-fingerprint {resolved} has no TLS 1.3 hello for REALITY; using chrome"
                );
                ClientFingerprint::Chrome
                    .spec()
                    .and_then(Tls13Fingerprint::new)
                    .ok_or_else(|| TlsError::Config("chrome fingerprint missing".into()))?
            }
        };
        Ok(Self { spec, alpn, policy })
    }

    fn authenticate_client(
        &self,
        flight: &Flight,
        server_hello_raw: &[u8],
        auth: ClientHelloAuth,
        name: &ServerName<'static>,
    ) -> io::Result<ClientAuthOutcome> {
        // The outcome once the certificate chain and CertificateVerify have both passed.
        let on_chain =
            match auth {
                ClientHelloAuth::Jls { auth: jls_auth } => {
                    if flight.alpn.as_ref().is_some_and(|alpn| {
                        !self.alpn.iter().any(|offered| offered.as_bytes() == alpn)
                    }) {
                        return Err(invalid_data("jls: server selected an unoffered ALPN"));
                    }
                    if jls_auth.verify(server_hello_raw)? {
                        self.verify_signature(flight)?;
                        return Ok(ClientAuthOutcome::Authenticated);
                    }
                    if std::ptr::eq(self.spec.spec(), &crate::jls::NATIVE) {
                        ClientAuthOutcome::JlsFallback(JlsFallback::Native)
                    } else {
                        ClientAuthOutcome::JlsFallback(JlsFallback::Browser)
                    }
                }
                ClientHelloAuth::Reality { auth_key } => {
                    if let Some(cert) = flight
                        .chain
                        .first()
                        .and_then(|leaf| parse_ed25519_cert(leaf))
                        .filter(|cert| hmac_matches(&auth_key, cert))
                    {
                        if flight.signature_scheme != SCHEME_ED25519 {
                            return Err(refused("unexpected signature scheme"));
                        }
                        signature::UnparsedPublicKey::new(&ED25519, &cert.public_key)
                            .verify(
                                &certificate_verify_message(&flight.certificate_verify_hash),
                                &flight.signature,
                            )
                            .map_err(|_| refused("CertificateVerify signature mismatch"))?;
                        return Ok(ClientAuthOutcome::Authenticated);
                    }
                    ClientAuthOutcome::RealityFallback
                }
                ClientHelloAuth::Decoy => ClientAuthOutcome::Authenticated,
            };
        self.verify_fallback_chain(flight, name)?;
        Ok(on_chain)
    }

    async fn read_flight(
        &self,
        io: &mut RecordIo<BoxStream>,
        key: &mut RecordKey,
        transcript: &mut Vec<u8>,
        hash: Hash,
        server_secret: &[u8],
    ) -> io::Result<Flight> {
        #[derive(PartialEq, PartialOrd, Clone, Copy)]
        enum Stage {
            Start,
            EncryptedExtensions,
            Certificate,
            CertificateVerify,
        }
        let mut stage = Stage::Start;
        let mut buf = Vec::new();
        let mut flight = Flight::default();
        loop {
            let Some(message) = next_message(&mut buf)? else {
                fill_handshake(io, key, &mut buf).await?;
                continue;
            };
            match (message.kind, stage) {
                (HS_ENCRYPTED_EXTENSIONS, Stage::Start) => {
                    flight.alpn = parse_encrypted_extensions(&message.body)?;
                    stage = Stage::EncryptedExtensions;
                }
                (HS_CERTIFICATE, Stage::EncryptedExtensions) => {
                    flight.chain = parse_certificates(&message.body)?;
                    stage = Stage::Certificate;
                }
                (HS_COMPRESSED_CERTIFICATE, Stage::EncryptedExtensions) => {
                    let body = decompress_certificate(self.spec.spec(), &message.body)?;
                    flight.chain = parse_certificates(&body)?;
                    stage = Stage::Certificate;
                }
                (HS_CERTIFICATE_VERIFY, Stage::Certificate) => {
                    let mut cursor = Cursor::new(&message.body);
                    flight.signature_scheme = cursor.u16()?;
                    flight.signature = cursor.vec16()?.to_vec();
                    flight.certificate_verify_hash = hash.digest(transcript);
                    stage = Stage::CertificateVerify;
                }
                (HS_FINISHED, Stage::CertificateVerify) => {
                    let expected = finished_verify_data(hash, server_secret, transcript);
                    if message.body != expected || !buf.is_empty() {
                        return Err(refused("server Finished mismatch"));
                    }
                    transcript.extend_from_slice(&message.raw);
                    if flight.chain.is_empty() {
                        return Err(refused("server sent no certificate"));
                    }
                    return Ok(flight);
                }
                _ => return Err(refused("unexpected handshake message")),
            }
            transcript.extend_from_slice(&message.raw);
        }
    }
}

impl RealityClient {
    pub(crate) fn new(
        options: RealityOptions,
        fingerprint: Option<ClientFingerprint>,
        alpn: Vec<String>,
        trust: Arc<TrustStore>,
        tasks: &Option<Tasks>,
    ) -> Result<Self, TlsError> {
        let policy = Arc::new(CertPolicy::new(&TlsOptions::default(), trust)?);
        let core = HandshakeCore::build(fingerprint, alpn, policy)?;
        let browser = browser_for(core.spec.spec(), tasks);
        Ok(Self {
            auth: ClientAuth::Reality(options),
            core,
            browser,
        })
    }

    pub(crate) fn jls(options: &TlsOptions, trust: Arc<TrustStore>) -> Result<Self, TlsError> {
        let auth = options
            .jls
            .clone()
            .ok_or_else(|| TlsError::Config("jls: missing credentials".into()))?;
        if auth.username.is_empty() || auth.password.is_empty() {
            return Err(TlsError::Config(
                "jls: username and password are required".into(),
            ));
        }
        let profile = options
            .client_fingerprint
            .and_then(|fp| fp.resolve_random().spec())
            .unwrap_or(&crate::jls::NATIVE);
        let spec = Tls13Fingerprint::new(profile)
            .ok_or_else(|| TlsError::Config("jls: fingerprint does not support TLS 1.3".into()))?;
        let policy = Arc::new(CertPolicy::new(&TlsOptions::default(), trust)?);
        let core = HandshakeCore {
            spec,
            alpn: options.alpn.clone(),
            policy,
        };
        let browser = browser_for(profile, &options.tasks);
        Ok(Self {
            auth: ClientAuth::Jls(Arc::new(auth)),
            core,
            browser,
        })
    }

    /// Builds a ClientHello bound to this client's context, authentication mode, and `name`.
    pub(crate) fn hello<'a>(
        &'a self,
        name: &'a ServerName<'static>,
        unix: u64,
    ) -> io::Result<Hello<'a>> {
        match &self.auth {
            ClientAuth::Reality(options) => self
                .core
                .build_hello(name, HelloMode::Reality { options, unix }),
            ClientAuth::Jls(auth) => self.core.build_hello(name, HelloMode::Jls { auth }),
        }
    }

    pub(crate) async fn connect(
        &self,
        io: BoxStream,
        name: &ServerName<'static>,
    ) -> io::Result<Tls13Stream> {
        let run = self.connect_tls13(io, name);
        match &self.auth {
            ClientAuth::Jls(_) => tokio::time::timeout(crate::jls::HANDSHAKE_TIMEOUT, run)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "JLS: handshake timed out"))?
                .map_err(|err| relabel(err, "JLS")),
            ClientAuth::Reality(_) => run.await,
        }
    }

    async fn connect_tls13(
        &self,
        io: BoxStream,
        name: &ServerName<'static>,
    ) -> io::Result<Tls13Stream> {
        let hello = self.hello(name, self.core.policy.now().as_secs())?;
        let Handshake {
            io,
            name,
            suite,
            hash,
            group,
            secrets,
            transcript,
            alpn,
            outcome,
            ..
        } = hello.finish(io).await?;
        let (client_secret, server_secret) =
            application_secrets(hash, &secrets.master, &transcript);
        let keys = crate::ciphers::tls13_keys(suite, client_secret, server_secret, 0, 0)?;
        let stream = Tls13Stream::new(
            RecordStream::new(io, keys, alpn, Vec::new(), Vec::new()),
            group,
        );
        match outcome {
            ClientAuthOutcome::Authenticated => Ok(stream),
            ClientAuthOutcome::JlsFallback(action) => {
                if action == JlsFallback::Browser {
                    self.browser.jls_fallback(stream, name).await;
                }
                Err(invalid_data("jls authentication failed"))
            }
            ClientAuthOutcome::RealityFallback => {
                let sni = match name {
                    ServerName::DnsName(dns) => dns.as_ref().to_owned(),
                    _ => String::new(),
                };
                self.browser.spawn(stream, sni);
                Err(invalid_data("REALITY authentication failed"))
            }
        }
    }
}

impl DecoyClient {
    pub(crate) fn new(
        options: &TlsOptions,
        trust: Arc<TrustStore>,
        hybrid: HybridShare,
    ) -> Result<Self, TlsError> {
        let policy = Arc::new(CertPolicy::new(options, trust)?);
        let core = HandshakeCore::build(options.client_fingerprint, options.alpn.clone(), policy)?;
        Ok(Self { hybrid, core })
    }

    pub(crate) async fn connect(
        &self,
        io: BoxStream,
        name: &ServerName<'static>,
        sealer: SessionIdSealer<'_>,
    ) -> io::Result<(BoxStream, Option<Vec<u8>>)> {
        let hello = self.core.build_hello(
            name,
            HelloMode::Decoy {
                hybrid: self.hybrid,
                sealer,
            },
        )?;
        let handshake = hello.finish(io).await?;
        Ok((handshake.io.into_inner(), handshake.alpn))
    }
}

#[derive(Default)]
struct Flight {
    alpn: Option<Vec<u8>>,
    chain: Vec<Vec<u8>>,
    signature_scheme: u16,
    signature: Vec<u8>,
    certificate_verify_hash: Vec<u8>,
}

pub(super) fn seal_reality(
    options: &RealityOptions,
    x25519: &agreement::PrivateKey,
    random: &[u8; 32],
    hello: &[u8],
    unix: u64,
) -> io::Result<([u8; SESSION_ID_LEN], [u8; AUTH_KEY_LEN])> {
    let auth = SessionIdAuth::derive(x25519, &options.public_key, random)
        .ok_or_else(|| refused("auth key initialization failed"))?;
    let session_id = auth
        .seal(AuthPayload::for_client(unix, options.short_id), hello)
        .ok_or_else(|| refused("session id seal"))?;
    Ok((session_id, auth.auth_key()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprints::{GROUP_X25519, GROUP_X25519_MLKEM768};
    use crate::tls13::wire::{HS_SERVER_HELLO, put_u24};

    fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn build_server_hello(
        version: u16,
        random: [u8; 32],
        session_id: &[u8],
        cipher: u16,
        compression: u8,
        extensions: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend_from_slice(&random);
        body.push(u8::try_from(session_id.len()).unwrap());
        body.extend_from_slice(session_id);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(compression);
        if let Some(extensions) = extensions {
            body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
            body.extend_from_slice(extensions);
        }
        let mut message = vec![HS_SERVER_HELLO];
        put_u24(&mut message, body.len());
        message.extend_from_slice(&body);
        message
    }

    fn key_share_ext(group: u16, share: &[u8]) -> Vec<u8> {
        let mut data = group.to_be_bytes().to_vec();
        data.extend_from_slice(&u16::try_from(share.len()).unwrap().to_be_bytes());
        data.extend_from_slice(share);
        extension(51, &data)
    }

    #[test]
    fn parse_server_hello_accepts_tls13_and_rejects_invalid_boundaries() {
        let sid = [0x42u8; 32];
        for (group, share) in [
            (GROUP_X25519, vec![0x11u8; 32]),
            (
                GROUP_X25519_MLKEM768,
                vec![0x22u8; MLKEM768_CIPHERTEXT_LEN + 32],
            ),
        ] {
            let exts = [extension(43, &[0x03, 0x04]), key_share_ext(group, &share)].concat();
            let raw = build_server_hello(0x0303, [7u8; 32], &sid, 0x1301, 0, Some(&exts));
            let parsed = parse_server_hello(&raw).unwrap();
            assert_eq!(parsed.cipher, 0x1301);
            assert_eq!(parsed.session_id, &sid);
            assert_eq!(parsed.group, group);
            assert_eq!(parsed.key_share, share.as_slice());
        }

        let valid_exts = [
            extension(43, &[0x03, 0x04]),
            key_share_ext(GROUP_X25519, &[0x33u8; 32]),
        ]
        .concat();
        let valid = build_server_hello(0x0303, [7u8; 32], &sid, 0x1301, 0, Some(&valid_exts));

        let mut wrong_type = valid.clone();
        wrong_type[0] = 1;
        let mut trailing_outer = valid.clone();
        trailing_outer.push(0);
        let wrong_version =
            build_server_hello(0x0302, [7u8; 32], &sid, 0x1301, 0, Some(&valid_exts));
        let hrr = build_server_hello(
            0x0303,
            HELLO_RETRY_RANDOM,
            &sid,
            0x1301,
            0,
            Some(&valid_exts),
        );
        let bad_compression =
            build_server_hello(0x0303, [7u8; 32], &sid, 0x1301, 1, Some(&valid_exts));
        let no_extensions = build_server_hello(0x0303, [7u8; 32], &sid, 0x1301, 0, None);
        let no_key_share = build_server_hello(
            0x0303,
            [7u8; 32],
            &sid,
            0x1301,
            0,
            Some(&extension(43, &[0x03, 0x04])),
        );
        let tls12_version = build_server_hello(
            0x0303,
            [7u8; 32],
            &sid,
            0x1301,
            0,
            Some(
                &[
                    extension(43, &[0x03, 0x03]),
                    key_share_ext(GROUP_X25519, &[0x33u8; 32]),
                ]
                .concat(),
            ),
        );
        let truncated_ext =
            build_server_hello(0x0303, [7u8; 32], &sid, 0x1301, 0, Some(&[0, 43, 0, 5, 3]));

        // Baseline-rejected boundaries: assert both ErrorKind::InvalidData and exact diagnostic text.
        for (label, message, expected_msg) in [
            ("wrong_type", wrong_type, "REALITY: expected ServerHello"),
            (
                "trailing_outer",
                trailing_outer,
                "REALITY: trailing bytes after ServerHello",
            ),
            (
                "wrong_version",
                wrong_version,
                "REALITY: unexpected ServerHello version",
            ),
            ("hrr", hrr, "REALITY: HelloRetryRequest is not supported"),
            (
                "bad_compression",
                bad_compression,
                "REALITY: invalid ServerHello compression",
            ),
            ("no_extensions", no_extensions, "truncated tls message"),
            (
                "no_key_share",
                no_key_share,
                "REALITY: ServerHello has no key share",
            ),
            (
                "tls12_version",
                tls12_version,
                "REALITY: server did not negotiate TLS 1.3",
            ),
            ("truncated_ext", truncated_ext, "truncated tls message"),
        ] {
            let err = parse_server_hello(&message).err().unwrap_or_else(|| {
                panic!("{label} must be rejected");
            });
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{label}");
            assert_eq!(err.to_string(), expected_msg, "{label}");
        }

        // Baseline-accepted outbound tolerances (intentionally distinct from Go ServerHelloMsg::unmarshal):
        // 1. Repeated supported_versions: last value decides TLS 1.3 negotiation.
        let dup_ver_accept = build_server_hello(
            0x0303,
            [7u8; 32],
            &sid,
            0x1301,
            0,
            Some(
                &[
                    extension(43, &[0x03, 0x03]),
                    extension(43, &[0x03, 0x04]),
                    key_share_ext(GROUP_X25519, &[0x33u8; 32]),
                ]
                .concat(),
            ),
        );
        let parsed = parse_server_hello(&dup_ver_accept).unwrap();
        assert_eq!(parsed.group, GROUP_X25519);
        assert_eq!(parsed.key_share, &[0x33u8; 32]);

        let dup_ver_reject = build_server_hello(
            0x0303,
            [7u8; 32],
            &sid,
            0x1301,
            0,
            Some(
                &[
                    extension(43, &[0x03, 0x04]),
                    extension(43, &[0x03, 0x03]),
                    key_share_ext(GROUP_X25519, &[0x33u8; 32]),
                ]
                .concat(),
            ),
        );
        let err = parse_server_hello(&dup_ver_reject).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "REALITY: server did not negotiate TLS 1.3");

        // 2. Repeated key_share: last key_share wins.
        let dup_share = build_server_hello(
            0x0303,
            [7u8; 32],
            &sid,
            0x1302,
            0,
            Some(
                &[
                    extension(43, &[0x03, 0x04]),
                    key_share_ext(GROUP_X25519, &[0x11u8; 32]),
                    key_share_ext(GROUP_X25519, &[0x99u8; 32]),
                ]
                .concat(),
            ),
        );
        let parsed = parse_server_hello(&dup_share).unwrap();
        assert_eq!(parsed.cipher, 0x1302);
        assert_eq!(parsed.key_share, &[0x99u8; 32]);

        // 3. Repeated unknown extension: ignored by outbound.
        let dup_unknown_ext = build_server_hello(
            0x0303,
            [7u8; 32],
            &sid,
            0x1301,
            0,
            Some(
                &[
                    extension(43, &[0x03, 0x04]),
                    key_share_ext(GROUP_X25519, &[0x33u8; 32]),
                    extension(0x1234, &[1]),
                    extension(0x1234, &[2]),
                ]
                .concat(),
            ),
        );
        let parsed = parse_server_hello(&dup_unknown_ext).unwrap();
        assert_eq!(parsed.key_share, &[0x33u8; 32]);

        // 4. Trailing bytes after extensions vector inside ServerHello body: accepted by outbound, rejected by Go view.
        let mut trailing_after_exts = valid.clone();
        trailing_after_exts.push(0xaa);
        let new_len = trailing_after_exts.len() - 4;
        trailing_after_exts[1..4]
            .copy_from_slice(&u32::try_from(new_len).unwrap().to_be_bytes()[1..]);
        let parsed = parse_server_hello(&trailing_after_exts).unwrap();
        assert_eq!(parsed.key_share, &[0x33u8; 32]);
        assert!(ServerHelloView::parse_go_unmarshal(&trailing_after_exts).is_none());

        // 5. Trailing bytes after inner key_share vector: accepted by outbound, rejected by KeyShareEntry::parse_exact.
        let mut key_share_trailing_data = GROUP_X25519.to_be_bytes().to_vec();
        key_share_trailing_data.extend_from_slice(&32u16.to_be_bytes());
        key_share_trailing_data.extend_from_slice(&[0x44u8; 32]);
        key_share_trailing_data.push(0xff);
        let trailing_key_share = build_server_hello(
            0x0303,
            [7u8; 32],
            &sid,
            0x1301,
            0,
            Some(
                &[
                    extension(43, &[0x03, 0x04]),
                    extension(51, &key_share_trailing_data),
                ]
                .concat(),
            ),
        );
        let parsed = parse_server_hello(&trailing_key_share).unwrap();
        assert_eq!(parsed.group, GROUP_X25519);
        assert_eq!(parsed.key_share, &[0x44u8; 32]);
        assert!(KeyShareEntry::parse_exact(&key_share_trailing_data).is_none());
    }

    #[test]
    fn jls_refuses_an_alpn_the_client_did_not_offer() {
        let trust = TrustStore::from_parts(Vec::new(), b"", Vec::new());
        let jls = crate::JlsAuth {
            username: "alice".to_owned(),
            password: "secret".to_owned(),
        };
        let opts = TlsOptions {
            alpn: vec!["h2".to_owned()],
            jls: Some(jls.clone()),
            ..TlsOptions::default()
        };
        let client = RealityClient::jls(&opts, trust).unwrap();
        let name = ServerName::try_from("example.com".to_owned()).unwrap();
        let flight = Flight {
            alpn: Some(b"http/1.1".to_vec()),
            ..Flight::default()
        };
        let auth = ClientHelloAuth::Jls {
            auth: Arc::new(jls),
        };
        let err = client
            .core
            .authenticate_client(&flight, &[], auth, &name)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "jls: server selected an unoffered ALPN");
    }

    #[test]
    fn a_zstd_certificate_is_read_only_where_offered_and_at_its_declared_length() {
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};
        let certificate: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let message = |declared: usize| {
            let compressed = compress_to_vec(certificate.as_slice(), CompressionLevel::Fastest);
            let mut body = 3u16.to_be_bytes().to_vec();
            put_u24(&mut body, declared);
            put_u24(&mut body, compressed.len());
            body.extend_from_slice(&compressed);
            body
        };
        let firefox = ClientFingerprint::Firefox.spec().unwrap();
        let read = decompress_certificate(firefox, &message(certificate.len())).unwrap();
        assert_eq!(read, certificate);
        assert!(decompress_certificate(firefox, &message(certificate.len() - 1)).is_err());
        assert!(decompress_certificate(firefox, &message(certificate.len() + 1)).is_err());
        let mut truncated = message(certificate.len());
        truncated.truncate(truncated.len() - 8);
        assert!(decompress_certificate(firefox, &truncated).is_err());
        let safari = ClientFingerprint::Safari.spec().unwrap();
        assert!(decompress_certificate(safari, &message(certificate.len())).is_err());
    }

    fn zstd_frame(bytes: &[u8]) -> Vec<u8> {
        use ruzstd::encoding::{CompressionLevel, compress_to_vec};
        compress_to_vec(bytes, CompressionLevel::Fastest)
    }

    fn read_zstd_certificate(
        declared: usize,
        compressed: &[u8],
        after: &[u8],
    ) -> io::Result<Vec<u8>> {
        let mut body = 3u16.to_be_bytes().to_vec();
        put_u24(&mut body, declared);
        put_u24(&mut body, compressed.len());
        body.extend_from_slice(compressed);
        body.extend_from_slice(after);
        decompress_certificate(ClientFingerprint::Firefox.spec().unwrap(), &body)
    }

    #[test]
    fn a_zstd_certificate_split_over_two_frames_is_whole() {
        let compressed = [zstd_frame(b"first half, "), zstd_frame(b"second half")].concat();
        let read = read_zstd_certificate(23, &compressed, &[]).unwrap();
        assert_eq!(read, b"first half, second half");
    }

    #[test]
    fn a_zstd_frame_past_the_declared_length_is_refused() {
        let compressed = [zstd_frame(b"certificate"), zstd_frame(b"more")].concat();
        assert!(read_zstd_certificate(11, &compressed, &[]).is_err());
    }

    #[test]
    fn a_truncated_later_zstd_frame_is_refused() {
        let mut compressed = [zstd_frame(b"certificate"), zstd_frame(b"")].concat();
        assert_eq!(
            read_zstd_certificate(11, &compressed, &[]).unwrap(),
            b"certificate"
        );
        compressed.pop();
        assert!(read_zstd_certificate(11, &compressed, &[]).is_err());
    }

    #[test]
    fn data_after_the_zstd_frames_is_refused() {
        let frame = zstd_frame(b"certificate");
        let inside = [frame.as_slice(), &[0]].concat();
        assert!(read_zstd_certificate(11, &inside, &[]).is_err());
        assert!(read_zstd_certificate(11, &frame, &[0]).is_err());
    }

    fn raw_zstd_frame(header: &[u8], content: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd];
        frame.extend_from_slice(header);
        let last_raw_block = (u32::try_from(content.len()).unwrap() << 3) | 1;
        frame.extend_from_slice(&last_raw_block.to_le_bytes()[..3]);
        frame.extend_from_slice(content);
        frame
    }

    fn skippable_zstd_frame(declared: u32, content: &[u8]) -> Vec<u8> {
        let mut frame = 0x184d_2a50u32.to_le_bytes().to_vec();
        frame.extend_from_slice(&declared.to_le_bytes());
        frame.extend_from_slice(content);
        frame
    }

    #[test]
    fn a_zstd_frame_with_neither_size_nor_checksum_is_read() {
        let frame = raw_zstd_frame(&[0x00, 0x00], b"certificate");
        assert_eq!(
            read_zstd_certificate(11, &frame, &[]).unwrap(),
            b"certificate"
        );
    }

    #[test]
    fn a_zstd_frame_that_fails_its_checksum_is_refused() {
        let good = zstd_frame(b"certificate");
        assert_eq!(
            read_zstd_certificate(11, &good, &[]).unwrap(),
            b"certificate"
        );
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        assert!(read_zstd_certificate(11, &bad, &[]).is_err());
        assert!(read_zstd_certificate(22, &[good, bad].concat(), &[]).is_err());
    }

    #[test]
    fn a_zstd_frame_that_is_not_its_declared_size_is_refused() {
        let good = raw_zstd_frame(&[0x20, 11], b"certificate");
        assert_eq!(
            read_zstd_certificate(11, &good, &[]).unwrap(),
            b"certificate"
        );
        let bad = raw_zstd_frame(&[0x20, 12], b"certificate");
        assert!(read_zstd_certificate(11, &bad, &[]).is_err());
        assert!(read_zstd_certificate(22, &[good, bad].concat(), &[]).is_err());
    }

    #[test]
    fn a_zstd_frame_with_the_reserved_bit_set_is_refused() {
        let good = raw_zstd_frame(&[0x20, 11], b"certificate");
        let bad = raw_zstd_frame(&[0x28, 11], b"certificate");
        assert!(read_zstd_certificate(11, &bad, &[]).is_err());
        assert!(read_zstd_certificate(22, &[good, bad].concat(), &[]).is_err());
    }

    #[test]
    fn skippable_zstd_frames_are_skipped() {
        let compressed = [
            skippable_zstd_frame(4, b"lead"),
            zstd_frame(b"first half, "),
            skippable_zstd_frame(3, b"mid"),
            zstd_frame(b"second half"),
            skippable_zstd_frame(0, b""),
        ]
        .concat();
        let read = read_zstd_certificate(23, &compressed, &[]).unwrap();
        assert_eq!(read, b"first half, second half");
    }

    #[test]
    fn a_truncated_skippable_zstd_frame_is_refused() {
        let compressed = [
            zstd_frame(b"certificate"),
            skippable_zstd_frame(10, b"short"),
        ]
        .concat();
        assert!(read_zstd_certificate(11, &compressed, &[]).is_err());
    }

    #[test]
    fn a_refused_zstd_certificate_says_whether_its_length_or_its_frames_were_wrong() {
        let reason = |declared, compressed: &[u8]| {
            let error = read_zstd_certificate(declared, compressed, &[]).unwrap_err();
            error.to_string()
        };
        let frame = zstd_frame(b"certificate");
        assert_eq!(reason(10, &frame), "REALITY: certificate length mismatch");
        assert_eq!(reason(12, &frame), "REALITY: certificate length mismatch");
        let mut bad = frame.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        assert_eq!(reason(11, &bad), "REALITY: invalid zstd certificate");
        let trailing = [frame.as_slice(), &[0]].concat();
        assert_eq!(reason(11, &trailing), "REALITY: invalid zstd certificate");

        let widest = raw_zstd_frame(&[0x00, 14 << 3], b"certificate");
        assert_eq!(
            read_zstd_certificate(11, &widest, &[]).unwrap(),
            b"certificate"
        );
        let too_wide = raw_zstd_frame(&[0x00, 14 << 3 | 1], b"certificate");
        assert_eq!(reason(11, &too_wide), "REALITY: invalid zstd certificate");
    }

    #[test]
    fn a_zstd_certificate_past_its_declared_length_is_refused_before_the_output_grows() {
        let block = raw_zstd_frame(&[0x00, 6 << 3], &[0; 1 << 16]);
        let compressed = [block.repeat(64), raw_zstd_frame(&[0x20, 1], &[0])].concat();
        let declared = 64 << 16;
        let mut body = 3u16.to_be_bytes().to_vec();
        put_u24(&mut body, declared);
        put_u24(&mut body, compressed.len());
        body.extend_from_slice(&compressed);
        let firefox = ClientFingerprint::Firefox.spec().unwrap();
        let (read, allocated) =
            crate::tests::alloc::measure(|| decompress_certificate(firefox, &body));
        let error = read.unwrap_err();
        assert_eq!(error.to_string(), "REALITY: certificate length mismatch");
        assert_eq!(allocated.largest, declared);
    }

    #[test]
    fn tls12_only_fingerprints_fall_back_for_reality_and_decoy_and_fail_for_jls() {
        let name = ServerName::try_from("example.com").unwrap();
        let server_key = agreement::PrivateKey::generate(&agreement::X25519).unwrap();
        let public_key = server_key
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap();
        for fingerprint in [ClientFingerprint::Android, ClientFingerprint::Qihoo360] {
            let trust = TrustStore::from_parts(Vec::new(), b"", Vec::new());
            let reality = RealityClient::new(
                RealityOptions {
                    public_key,
                    short_id: [0; 8],
                    support_x25519mlkem768: false,
                },
                Some(fingerprint),
                Vec::new(),
                trust.clone(),
                &None,
            )
            .unwrap();
            let options = TlsOptions {
                client_fingerprint: Some(fingerprint),
                jls: Some(crate::jls::JlsAuth {
                    username: "name".into(),
                    password: "secret".into(),
                }),
                ..Default::default()
            };
            let decoy = DecoyClient::new(&options, trust.clone(), HybridShare::Enabled).unwrap();
            assert_eq!(reality.core.spec.spec().name, "chrome");
            assert_eq!(decoy.core.spec.spec().name, "chrome");
            let reality_hello = reality.hello(&name, 0).unwrap();
            let decoy_hello = decoy
                .core
                .build_hello(
                    &name,
                    HelloMode::Decoy {
                        hybrid: decoy.hybrid,
                        sealer: &|_| Ok([0; SESSION_ID_LEN]),
                    },
                )
                .unwrap();
            for hello in [reality_hello, decoy_hello] {
                let view = concord_common::tls_wire::ClientHelloView::parse_handshake_exact(
                    hello.message(),
                )
                .unwrap();
                assert_eq!(
                    view.cipher_suites.len(),
                    2 * ClientFingerprint::Chrome
                        .spec()
                        .unwrap()
                        .cipher_suites
                        .len()
                );
            }
            assert!(matches!(
                RealityClient::jls(&options, trust),
                Err(TlsError::Config(message)) if message.contains("does not support TLS 1.3")
            ));
        }
    }

    #[test]
    fn seal_reality_refuses_low_order_keys() {
        use aws_lc_rs::agreement::X25519;

        let client_priv = agreement::PrivateKey::generate(&X25519).unwrap();
        let random = [0x3cu8; 32];
        let hello = [0x11u8; 80];
        let short_id = [1, 2, 3, 4, 5, 6, 7, 8];
        let unix = 1_700_000_123;

        let low_order_opts = RealityOptions {
            public_key: [0u8; 32],
            short_id,
            support_x25519mlkem768: false,
        };
        let err = seal_reality(&low_order_opts, &client_priv, &random, &hello, unix).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "REALITY: auth key initialization failed");
    }

    #[test]
    fn parse_encrypted_extensions_enforces_single_alpn_and_walks_remaining_extensions() {
        fn wrap_ee(exts: &[u8]) -> Vec<u8> {
            let mut out = u16::try_from(exts.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(exts);
            out
        }
        fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
            let mut out = kind.to_be_bytes().to_vec();
            out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
            out.extend_from_slice(data);
            out
        }

        // Empty extensions block and valid single ALPN followed by empty server_name ack,
        // empty early_data, and an unknown extension pass.
        assert_eq!(parse_encrypted_extensions(&wrap_ee(&[])).unwrap(), None);
        let valid_alpn = ext(16, &[0, 3, 2, b'h', b'2']);
        let valid_sni_ack = ext(0, &[]);
        let valid_early_data = ext(42, &[]);
        let unknown_ext = ext(0x9999, &[0xde, 0xad]);
        let ok_body = wrap_ee(
            &[
                valid_alpn.clone(),
                valid_sni_ack.clone(),
                valid_early_data,
                unknown_ext,
            ]
            .concat(),
        );
        assert_eq!(
            parse_encrypted_extensions(&ok_body).unwrap(),
            Some(b"h2".to_vec())
        );

        // Multiple ALPN entries rejected (RFC 7301 §3.1).
        let multi_alpn = wrap_ee(&ext(16, &[0, 6, 2, b'h', b'2', 2, b'h', b'3']));
        assert!(parse_encrypted_extensions(&multi_alpn).is_err());

        // Empty ALPN list or empty protocol entry rejected.
        assert!(parse_encrypted_extensions(&wrap_ee(&ext(16, &[0, 0]))).is_err());
        assert!(parse_encrypted_extensions(&wrap_ee(&ext(16, &[0, 1, 0]))).is_err());

        // Trailing bytes inside ALPN extension rejected.
        let alpn_trailing = wrap_ee(&ext(16, &[0, 3, 2, b'h', b'2', 0xff]));
        assert!(parse_encrypted_extensions(&alpn_trailing).is_err());

        // Truncated extension frame after a valid ALPN is caught (no early return).
        let mut after_alpn_truncated = valid_alpn.clone();
        after_alpn_truncated.extend_from_slice(&[0x00, 0x00, 0x00, 0x05, 0xaa]);
        assert!(parse_encrypted_extensions(&wrap_ee(&after_alpn_truncated)).is_err());

        // Well-framed known EE extensions with non-empty bodies after ALPN are rejected
        // (`utls:1126-1128,1144-1146`, `jls-tls:1096-1098,1104-1108,1114-1116`).
        let bad_early_data = wrap_ee(&[valid_alpn.clone(), ext(42, &[0x00])].concat());
        assert!(parse_encrypted_extensions(&bad_early_data).is_err());
        let bad_sni_ack = wrap_ee(&[valid_alpn, ext(0, &[0x00])].concat());
        assert!(parse_encrypted_extensions(&bad_sni_ack).is_err());

        // Duplicate extension rejected.
        let dup_ext = wrap_ee(&[valid_sni_ack.clone(), valid_sni_ack].concat());
        assert!(parse_encrypted_extensions(&dup_ext).is_err());

        // Trailing bytes after top-level EncryptedExtensions vector rejected.
        let mut top_trailing = ok_body;
        top_trailing.push(0x00);
        assert!(parse_encrypted_extensions(&top_trailing).is_err());
    }
}
