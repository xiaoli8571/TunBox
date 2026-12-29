use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::{TlsError, TlsOptions};

pub struct ClientAuth {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Clone for ClientAuth {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

impl std::fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAuth")
            .field("chain", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Returns `true` when `pem` parses as at least one valid PEM-encoded X.509 certificate.
pub fn has_certificate_pem(pem: &[u8]) -> bool {
    let mut found = false;
    for item in CertificateDer::pem_slice_iter(pem) {
        if item.is_err() {
            return false;
        }
        found = true;
    }
    found
}

/// Returns `true` when `pem` parses as a valid PEM-encoded private key.
pub fn has_private_key_pem(pem: &[u8]) -> bool {
    PrivateKeyDer::from_pem_slice(pem).is_ok()
}

pub(crate) fn load_client_auth(options: &TlsOptions) -> Result<Option<ClientAuth>, TlsError> {
    let certificate = options.certificate.as_deref().unwrap_or_default();
    let private_key = options.private_key.as_deref().unwrap_or_default();
    if certificate.is_empty() && private_key.is_empty() {
        return Ok(None);
    }
    parse_pair(certificate.as_bytes(), private_key.as_bytes())
        .map(Some)
        .map_err(|err| TlsError::Config(format!("parse certificate failed: {err}")))
}

fn parse_pair(certificate: &[u8], private_key: &[u8]) -> Result<ClientAuth, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(certificate)
        .collect::<Result<_, _>>()
        .map_err(|err| format!("certificate: {err}"))?;
    if chain.is_empty() {
        return Err("certificate: no PEM certificate found".into());
    }
    let key = PrivateKeyDer::from_pem_slice(private_key).map_err(|err| format!("key: {err}"))?;
    Ok(ClientAuth { chain, key })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (String, String) {
        let key = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
        (key.cert.pem(), key.signing_key.serialize_pem())
    }

    #[test]
    fn empty_options_mean_no_client_auth() {
        assert!(load_client_auth(&TlsOptions::default()).unwrap().is_none());
    }

    #[test]
    fn inline_pem_loads_and_filesystem_paths_are_not_read() {
        let (cert, key) = pair();
        assert!(has_certificate_pem(cert.as_bytes()));
        assert!(has_private_key_pem(key.as_bytes()));
        let opts = TlsOptions {
            certificate: Some(cert.clone()),
            private_key: Some(key.clone()),
            ..TlsOptions::default()
        };
        assert_eq!(load_client_auth(&opts).unwrap().unwrap().chain.len(), 1);

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("-----BEGIN-c.pem");
        let key_path = dir.path().join("-----BEGIN-k.pem");
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        assert!(!has_certificate_pem(cert_path.to_string_lossy().as_bytes()));
        assert!(!has_private_key_pem(key_path.to_string_lossy().as_bytes()));
        let opts = TlsOptions {
            certificate: Some(cert_path.to_string_lossy().into_owned()),
            private_key: Some(key_path.to_string_lossy().into_owned()),
            ..TlsOptions::default()
        };
        assert!(
            load_client_auth(&opts).is_err(),
            "concord-tls must never fall back to reading filesystem paths"
        );
    }

    #[test]
    fn garbage_is_rejected() {
        let opts = TlsOptions {
            certificate: Some("nope".into()),
            private_key: Some("nope".into()),
            ..TlsOptions::default()
        };
        let err = load_client_auth(&opts).unwrap_err().to_string();
        assert!(err.contains("parse certificate failed"), "{err}");
    }

    #[test]
    fn a_lone_certificate_is_an_error() {
        let (cert, _) = pair();
        let opts = TlsOptions {
            certificate: Some(cert),
            ..TlsOptions::default()
        };
        assert!(load_client_auth(&opts).is_err());
    }
}
