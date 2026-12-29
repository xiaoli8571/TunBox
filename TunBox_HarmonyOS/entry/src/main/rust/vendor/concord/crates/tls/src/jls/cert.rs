use std::io;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};

use crate::error::invalid_data;
use crate::tls13::flight::ServerSigner;

/// RFC 8446 §4.2.3 `ecdsa_secp256r1_sha256` (0x0403).
const SCHEME_ECDSA_P256_SHA256: u16 = 0x0403;

/// P-256 certificate and signing key for a TCP JLS server (`transport/jls/jls.go:149-157`).
pub(crate) struct JlsCert {
    der: Vec<u8>,
    key: EcdsaKeyPair,
}

impl JlsCert {
    pub(crate) fn new(der: Vec<u8>, pkcs8: &[u8]) -> io::Result<Self> {
        if der.is_empty() {
            return Err(invalid_data("JLS: empty certificate"));
        }
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8)
            .map_err(|_| invalid_data("JLS: invalid P-256 private key"))?;
        Ok(JlsCert { der, key })
    }

    pub(crate) fn der(&self) -> &[u8] {
        &self.der
    }
}

impl ServerSigner for JlsCert {
    fn scheme(&self) -> u16 {
        SCHEME_ECDSA_P256_SHA256
    }

    fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>> {
        let rng = SystemRandom::new();
        let sig = self
            .key
            .sign(&rng, message)
            .map_err(|_| invalid_data("JLS: ECDSA sign failed"))?;
        Ok(sig.as_ref().to_vec())
    }
}
