use std::io;
use std::sync::{Arc, Mutex, Weak};

use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::pkey::{PKey, Private};
use boring::ssl::{
    AlpnError, Ssl, SslAlert, SslContext, SslContextBuilder, SslEchKeys, SslMethod, SslMode,
    SslOptions, SslRef, SslSessionCacheMode, SslVerifyError, SslVerifyMode, SslVersion,
};
use boring::x509::X509;
use concord_common::BoxStream;
use concord_common::sync::lock;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use tokio::io::AsyncWriteExt;

use super::{EchCerts, ServerPolicy, ServerTlsError, select_alpn};
use crate::TlsConn;
use crate::boring_backend::{self, BoringStream, LogSlot};
use crate::ech::build_ssl_ech_keys;
use crate::record::RecordStream;
use crate::record_io::RecordIo;

pub(super) struct BoringCert {
    leaf: X509,
    chain: Vec<X509>,
    key: PKey<Private>,
}

impl BoringCert {
    pub(super) fn from_der(chain_der: &[&[u8]], key_der: &[u8]) -> Result<Self, ErrorStack> {
        let mut iter = chain_der.iter();
        let leaf = match iter.next() {
            Some(der) => X509::from_der(der)?,
            None => return Err(ErrorStack::get()),
        };
        let mut chain = Vec::with_capacity(iter.len());
        for der in iter {
            chain.push(X509::from_der(der)?);
        }
        let key = PKey::private_key_from_der(key_der)?;
        Ok(BoringCert { leaf, chain, key })
    }
}

struct EchState {
    keys: SslEchKeys,
    contexts: Vec<Weak<SslContext>>,
}

impl EchState {
    fn prune_contexts(&mut self) {
        self.contexts.retain(|weak| weak.strong_count() > 0);
    }
}

/// Server-side ECH keys; [`EchKeys::replace`] swaps them in-place on live BoringSSL contexts.
pub struct EchKeys(Mutex<EchState>);

impl std::fmt::Debug for EchKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EchKeys")
    }
}

impl EchKeys {
    pub fn new(pem_bytes: &[u8]) -> Result<Self, ServerTlsError> {
        let keys = build_ssl_ech_keys(pem_bytes)?;
        Ok(EchKeys(Mutex::new(EchState {
            keys,
            contexts: Vec::new(),
        })))
    }

    /// Keeps the current keys when the replacement PEM fails to parse or apply.
    pub fn replace(&self, pem_bytes: &[u8]) -> Result<(), ServerTlsError> {
        let keys = build_ssl_ech_keys(pem_bytes)?;
        let mut state = lock(&self.0);
        // SSL_CTX_set1_ech_keys checks the bundle's retry config before touching a context.
        // build_ssl_ech_keys supplies one, so there is no context-specific failure to undo.
        for ctx in state.contexts.iter().filter_map(Weak::upgrade) {
            ctx.set_ech_keys(&keys).map_err(boring_err("ech-key"))?;
        }
        state.prune_contexts();
        state.keys = keys;
        Ok(())
    }

    pub(super) fn attach(&self, ctx: &Arc<SslContext>) -> Result<(), ServerTlsError> {
        let mut state = lock(&self.0);
        ctx.set_ech_keys(&state.keys)
            .map_err(boring_err("ech-key"))?;
        state.prune_contexts();
        state.contexts.push(Arc::downgrade(ctx));
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct BoringServer {
    ctx: Arc<SslContext>,
    certs: Arc<EchCerts>,
    log: Index<Ssl, LogSlot>,
}

fn boring_err(field: &'static str) -> impl FnOnce(ErrorStack) -> ServerTlsError {
    move |source| ServerTlsError::Boring { field, source }
}

#[derive(Clone, Copy)]
enum ReadMode {
    Unaligned,
    Aligned,
}

impl BoringServer {
    pub(super) fn new(policy: &ServerPolicy, certs: Arc<EchCerts>) -> Result<Self, ServerTlsError> {
        let (mut builder, log) = Self::context(policy)?;
        builder.set_options(SslOptions::NO_TICKET);
        builder.set_session_cache_mode(SslSessionCacheMode::OFF);
        Self::with_context(builder, log, certs)
    }

    fn context(
        policy: &ServerPolicy,
    ) -> Result<(SslContextBuilder, Index<Ssl, LogSlot>), ServerTlsError> {
        let mut builder =
            SslContextBuilder::new(SslMethod::tls()).map_err(boring_err("context"))?;
        builder.set_mode(SslMode::ENABLE_PARTIAL_WRITE | SslMode::ACCEPT_MOVING_WRITE_BUFFER);
        builder.set_options(SslOptions::NO_COMPRESSION);
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(boring_err("min version"))?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(boring_err("max version"))?;

        let ciphers = boring_backend::joined(
            policy
                .tls12_ciphers
                .iter()
                .map(|id| boring_backend::cipher_name(*id)),
        );
        if !ciphers.is_empty() {
            builder
                .set_cipher_list(&ciphers)
                .map_err(boring_err("cipher list"))?;
        }

        if policy.verifier.offer_client_auth() {
            let mode = if policy.verifier.client_auth_mandatory() {
                SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT
            } else {
                SslVerifyMode::PEER
            };
            for ca in &policy.client_cas {
                let x509 = X509::from_der(ca.as_ref()).map_err(boring_err("client-auth-cert"))?;
                builder
                    .add_client_ca(&x509)
                    .map_err(boring_err("client-auth-cert"))?;
            }
            let verifier = policy.verifier.clone();
            builder.set_custom_verify_callback(mode, move |ssl| verify_client(&*verifier, ssl));
        } else {
            builder.set_verify(SslVerifyMode::NONE);
        }

        if !policy.alpn.is_empty() {
            let offered = policy.alpn.clone();
            builder.set_alpn_select_callback(move |_ssl, client_wire| {
                select_alpn(&offered, client_wire).ok_or(AlpnError::ALERT_FATAL)
            });
        }

        let log = boring_backend::log_slot().map_err(boring_err("ex index"))?;
        builder.set_keylog_callback(move |ssl, line| {
            if let Some(slot) = ssl.ex_data(log) {
                boring_backend::record_secret(slot, line);
            }
        });

        Ok((builder, log))
    }

    fn with_context(
        builder: SslContextBuilder,
        log: Index<Ssl, LogSlot>,
        certs: Arc<EchCerts>,
    ) -> Result<Self, ServerTlsError> {
        let ctx = Arc::new(builder.build());
        certs.keys.attach(&ctx)?;
        Ok(BoringServer { ctx, certs, log })
    }

    fn prepare_ssl(&self, log: LogSlot) -> io::Result<Ssl> {
        let mut ssl = Ssl::new(&self.ctx).map_err(io::Error::other)?;
        let cert = self.certs.cert.load();
        ssl.set_certificate(&cert.leaf).map_err(io::Error::other)?;
        for extra in &cert.chain {
            ssl.add_chain_cert(extra).map_err(io::Error::other)?;
        }
        ssl.set_private_key(&cert.key).map_err(io::Error::other)?;
        ssl.set_ex_data(self.log, log);
        Ok(ssl)
    }

    async fn handshake(&self, stream: BoxStream) -> io::Result<(BoringStream, LogSlot)> {
        let slot = LogSlot::default();
        let ssl = self.prepare_ssl(slot.clone())?;
        let stream = tokio_boring::SslStreamBuilder::new(ssl, RecordIo::new(stream))
            .accept()
            .await
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok((stream, slot))
    }

    fn handoff(
        mut stream: BoringStream,
        slot: &LogSlot,
        read_mode: ReadMode,
    ) -> io::Result<TlsConn> {
        let handed_off = boring_backend::handoff_for(stream.ssl(), slot, true)?;
        let Some((keys, alpn)) = handed_off else {
            if matches!(read_mode, ReadMode::Unaligned) {
                stream.get_mut().set_unaligned();
            }
            return Ok(TlsConn::Boring(Box::new(stream)));
        };
        let placeholder: BoxStream = Box::new(tokio::io::duplex(1).0);
        let io = std::mem::replace(stream.get_mut(), RecordIo::new(placeholder));
        let mut record = RecordStream::new(io, keys, alpn, Vec::new(), Vec::new()).serving();
        if matches!(read_mode, ReadMode::Unaligned) {
            record = record.strict_eof();
            record.set_unaligned();
        }
        Ok(TlsConn::Record(Box::new(record)))
    }

    async fn accept_mode(&self, stream: BoxStream, read_mode: ReadMode) -> io::Result<TlsConn> {
        let (mut stream, slot) = self.handshake(stream).await?;
        stream.flush().await?;
        Self::handoff(stream, &slot, read_mode)
    }

    pub(super) async fn accept(&self, stream: BoxStream) -> io::Result<TlsConn> {
        self.accept_mode(stream, ReadMode::Unaligned).await
    }

    pub(super) async fn accept_records(&self, stream: BoxStream) -> io::Result<TlsConn> {
        self.accept_mode(stream, ReadMode::Aligned).await
    }
}

fn verify_client(
    verifier: &dyn ClientCertVerifier,
    ssl: &mut SslRef,
) -> Result<(), SslVerifyError> {
    let ders = boring_backend::peer_chain_der(ssl);
    let chain: Vec<CertificateDer<'_>> = ders
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let Some((leaf, intermediates)) = chain.split_first() else {
        return Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REQUIRED));
    };
    verifier
        .verify_client_cert(leaf, intermediates, UnixTime::now())
        .map(|_| ())
        .map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
}

#[cfg(test)]
pub(super) mod testing {
    use super::*;

    pub(in crate::server) async fn fallback(
        server: &BoringServer,
        stream: BoxStream,
    ) -> io::Result<TlsConn> {
        let (mut stream, _) = server.handshake(stream).await?;
        stream.flush().await?;
        // Without exported traffic keys, the production handoff keeps BoringSSL.
        let conn = BoringServer::handoff(stream, &LogSlot::default(), ReadMode::Unaligned)?;
        assert!(matches!(&conn, TlsConn::Boring(stream) if !stream.get_ref().is_aligned()));
        Ok(conn)
    }

    pub(in crate::server) async fn preface_then_records(
        server: &BoringServer,
        stream: BoxStream,
        preface: &[u8],
    ) -> io::Result<TlsConn> {
        let (mut stream, slot) = server.handshake(stream).await?;
        stream.write_all(preface).await?;
        stream.flush().await?;
        BoringServer::handoff(stream, &slot, ReadMode::Unaligned)
    }

    pub(crate) fn boring_with_tickets(
        options: &super::super::ServerOptions<'_, Arc<EchCerts>>,
    ) -> super::super::TlsServer {
        use super::super::{ServerBackend, TlsServer};

        let policy = ServerPolicy::new(options, rustls::DEFAULT_VERSIONS).unwrap();
        let (builder, log) = BoringServer::context(&policy).unwrap();
        let server = BoringServer::with_context(builder, log, options.certs.clone()).unwrap();
        TlsServer {
            backend: ServerBackend::Boring(server),
        }
    }
}
