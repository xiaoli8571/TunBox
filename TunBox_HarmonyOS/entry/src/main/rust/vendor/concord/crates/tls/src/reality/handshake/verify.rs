use super::{Flight, HandshakeCore};
use crate::error::refused;
use crate::tls13::wire::certificate_verify_message;
use rustls_pki_types::{CertificateDer, ServerName};
use std::io;

impl HandshakeCore {
    pub(super) fn verify_fallback_chain(
        &self,
        flight: &Flight,
        name: &ServerName<'static>,
    ) -> io::Result<()> {
        let chain: Vec<CertificateDer<'_>> = flight
            .chain
            .iter()
            .map(|der| CertificateDer::from(der.as_slice()))
            .collect();
        self.policy.verify(&chain, name, self.policy.now())?;
        self.verify_signature(flight)
    }

    pub(super) fn verify_signature(&self, flight: &Flight) -> io::Result<()> {
        let leaf = flight
            .chain
            .first()
            .ok_or_else(|| refused("server sent no certificate"))?;
        let der = CertificateDer::from(leaf.as_slice());
        let end_entity =
            webpki::EndEntityCert::try_from(&der).map_err(|_| refused("unparsable certificate"))?;
        let message = certificate_verify_message(&flight.certificate_verify_hash);
        let verified = self
            .policy
            .algorithms()
            .mapping
            .iter()
            .filter(|(scheme, _)| u16::from(*scheme) == flight.signature_scheme)
            .flat_map(|(_, algs)| algs.iter())
            .any(|alg| {
                end_entity
                    .verify_signature(*alg, &message, &flight.signature)
                    .is_ok()
            });
        if verified {
            Ok(())
        } else {
            Err(refused("CertificateVerify signature mismatch"))
        }
    }
}
