use std::sync::Arc;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, DigitallySignedStruct, Error, InconsistentKeys, RootCertStore,
    SignatureScheme,
};
use x509_parser::der_parser::asn1_rs::Any;
use x509_parser::prelude::{FromDer, X509Certificate, X509Version};

use crate::ctx::BuildError;

/// mihomo checks the server certificate against the node's `ca` alone, with EKU serverAuth
/// and no host name: OpenVPN servers present certificates named for the server, not for the
/// address a profile dials.
#[derive(Debug)]
struct CaOnly(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for CaOnly {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self
            .0
            .verify_server_cert(end_entity, intermediates, name, ocsp, now)
        {
            Err(Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// webpki reads only X.509 v3, while mihomo loads v1 and v2 client certificates through Go's
/// `tls.X509KeyPair`.
fn older_certificate_spki(der: &[u8]) -> Option<&[u8]> {
    let (rest, cert) = X509Certificate::from_der(der).ok()?;
    let older = matches!(cert.version(), X509Version::V1 | X509Version::V2);
    (rest.is_empty() && older && passes_go_structure_checks(der)?)
        .then_some(cert.tbs_certificate.subject_pki.raw)
}

/// Go's parser compares the two signature algorithm identifiers and reads a version and a name to
/// their last byte. x509-parser does neither: der-parser drops what a nested parser leaves unread.
fn passes_go_structure_checks(der: &[u8]) -> Option<bool> {
    let (certificate, _) = split_element(der)?;
    let (tbs, after_tbs) = split_element(certificate)?;
    let (outer_algorithm, _) = split_element(after_tbs)?;
    let (mut fields, mut whole_version) = (tbs, true);
    if fields.first() == Some(&0xa0) {
        let (version, rest) = split_element(fields)?;
        (fields, whole_version) = (rest, split_element(version)?.1.is_empty());
    }
    let (_serial, fields) = split_element(fields)?;
    let (inner_algorithm, fields) = split_element(fields)?;
    let (issuer, fields) = split_element(fields)?;
    let (_validity, fields) = split_element(fields)?;
    let (subject, _) = split_element(fields)?;
    let whole_name = |rdns| consists_of(0x31, rdns, |rdn| consists_of(0x30, rdn, |_| true));
    Some(
        whole_version
            && inner_algorithm == outer_algorithm
            && whole_name(issuer)
            && whole_name(subject),
    )
}

fn split_element(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (rest, element) = Any::from_der(der).ok()?;
    Some((element.data, rest))
}

fn consists_of(tag: u8, mut der: &[u8], content_passes: impl Fn(&[u8]) -> bool) -> bool {
    while let Some(&first) = der.first() {
        match split_element(der) {
            Some((content, rest)) if first == tag && content_passes(content) => der = rest,
            _ => return false,
        }
    }
    true
}

fn client_identity(
    provider: &CryptoProvider,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<SingleCertAndKey, Error> {
    let identity = CertifiedKey::new(chain, provider.key_provider.load_private_key(key)?);
    if let Err(refused) = identity.keys_match() {
        let leaf = identity.cert.first();
        let Some(spki) = leaf.and_then(|leaf| older_certificate_spki(leaf)) else {
            return Err(refused);
        };
        match identity.key.public_key() {
            Some(public) if public.as_ref() == spki => {}
            Some(_) => return Err(InconsistentKeys::KeyMismatch.into()),
            None => return Err(refused),
        }
    }
    Ok(identity.into())
}

fn invalid(what: &str, err: impl std::fmt::Display) -> BuildError {
    BuildError::invalid(format!("openvpn {what}: {err}"))
}

/// The TLS client mihomo builds per epoch, built once: TLS 1.2 and 1.3, no SNI, no session
/// resumption, the CA-only check, and the client certificate when the node has one.
pub(super) fn config(
    ca: &str,
    cert: &str,
    key: &str,
) -> Result<Arc<rustls::ClientConfig>, BuildError> {
    let mut roots = RootCertStore::empty();
    let certs = CertificateDer::pem_slice_iter(ca.as_bytes()).filter_map(Result::ok);
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(BuildError::invalid("parse openvpn ca certificate"));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| invalid("ca", e))?;
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| invalid("TLS", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CaOnly(inner)));
    let mut config = if cert.trim().is_empty() {
        builder.with_no_client_auth()
    } else {
        let chain = CertificateDer::pem_slice_iter(cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| invalid("client certificate", e))?;
        let key =
            PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| invalid("client key", e))?;
        let identity = client_identity(&provider, chain, key)
            .map_err(|e| invalid("client certificate/key", e))?;
        builder.with_client_cert_resolver(Arc::new(identity))
    };
    config.enable_sni = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}
