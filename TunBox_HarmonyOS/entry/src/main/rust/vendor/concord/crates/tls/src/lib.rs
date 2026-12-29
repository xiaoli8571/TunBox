#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod boring_backend;
mod buffered;
mod ciphers;
mod client_auth;
mod conn;
mod connector;
mod ech;
mod error;
pub mod fingerprints;
mod jls;
mod options;
mod policy;
mod quic;
mod reality;
mod record;
mod record_io;
mod rustls_backend;
pub mod server;
mod tls13;
mod trust;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;

pub use ciphers::aes_gcm_hardware;
pub use client_auth::{has_certificate_pem, has_private_key_pem};
pub use conn::TlsConn;
pub use connector::{Backend, DecoyHandshake, TlsConnector};
pub use ech::{EchFailure, EchLookup, redial_once};
pub use error::TlsError;
pub use fingerprints::{ClientFingerprint, FingerprintSpec};
pub use jls::JlsAuth;
pub use options::{REALITY_SHORT_ID_LEN, RealityOptions, TlsOptions};
pub use policy::CertPolicy;
pub use quic::{QuicOffer, QuicTls};
pub use reality::SessionIdSealer;
pub use record::{TlsRead, TlsWrite};
pub use record_io::RecordIo;
pub use tls13::stream::Tls13Stream;
pub use trust::{SystemRoots, TrustStore, parse_certificates};

pub use rustls::ClientConfig;

/// Connects a caller-configured rustls client through the native record engine.
/// The config must enable secret extraction for the record-layer handoff.
pub async fn connect_config(
    config: &Arc<ClientConfig>,
    server_name: &str,
    io: concord_common::BoxStream,
) -> io::Result<TlsConn> {
    let name = rustls::pki_types::ServerName::try_from(server_name.to_owned())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    Ok(TlsConn::Record(Box::new(
        rustls_backend::connect(config, name, io, false).await?,
    )))
}

pub fn quic_client_config(
    options: &TlsOptions,
    trust: Arc<TrustStore>,
    alpn: &[&str],
) -> Result<Arc<ClientConfig>, TlsError> {
    let policy = Arc::new(CertPolicy::new(options, trust)?);
    let auth = client_auth::load_client_auth(options)?;
    rustls_backend::client_config(
        policy,
        alpn_bytes(alpn),
        auth,
        true,
        options.ech_config_list.as_deref(),
    )
}

/// The global `skip-cert-verify` is passed here by the caller and nowhere else.
pub fn http_client_config(
    trust: Arc<TrustStore>,
    skip_cert_verify: bool,
    alpn: &[&str],
) -> Result<Arc<ClientConfig>, TlsError> {
    let options = TlsOptions {
        skip_cert_verify,
        ..TlsOptions::default()
    };
    http_client_config_for(&options, trust, alpn)
}

pub fn http_client_config_for(
    options: &TlsOptions,
    trust: Arc<TrustStore>,
    alpn: &[&str],
) -> Result<Arc<ClientConfig>, TlsError> {
    let policy = Arc::new(CertPolicy::new(options, trust)?);
    let auth = client_auth::load_client_auth(options)?;
    rustls_backend::client_config(
        policy,
        alpn_bytes(alpn),
        auth,
        false,
        options.ech_config_list.as_deref(),
    )
}

fn alpn_bytes(alpn: &[&str]) -> Vec<Vec<u8>> {
    alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect()
}

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
