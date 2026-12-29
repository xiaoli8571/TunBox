use std::io;

use aws_lc_rs::agreement::{self, ECDH_P256, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};

use crate::error::invalid_data;
use crate::fingerprints::{GROUP_P256, GROUP_X25519, GROUP_X25519_MLKEM768};

pub(crate) const X25519_KEY: usize = 32;
pub(crate) const MLKEM768_KEY: usize = 1184;
pub(crate) const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const P256_POINT: usize = 65;
pub(crate) const GROUP_SECP384R1: u16 = 0x0018;
pub(crate) const GROUP_SECP521R1: u16 = 0x0019;
pub(crate) const GROUP_SECP256R1_MLKEM768: u16 = 0x11eb;
pub(crate) const GROUP_SECP384R1_MLKEM1024: u16 = 0x11ed;

/// Computes the server's key share and shared secret for `group` and `client_share`.
pub(crate) fn server_share(group: u16, client_share: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    match group {
        GROUP_X25519 => ecdhe_share(&X25519, X25519_KEY, client_share),
        GROUP_P256 => ecdhe_share(&ECDH_P256, P256_POINT, client_share),
        GROUP_X25519_MLKEM768 => x25519_mlkem768_share(client_share),
        _ => Err(invalid_data("TLS 1.3: unsupported key exchange group")),
    }
}

/// Like Go's `crypto/ecdh`, takes only the wire encoding: a raw X25519 key or an uncompressed
/// P-256 point (RFC 8446 §4.2.8.2), where aws-lc-rs would also parse SubjectPublicKeyInfo and
/// compressed and hybrid points.
fn ecdhe_share(
    algorithm: &'static agreement::Algorithm,
    share_len: usize,
    peer: &[u8],
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let wire_form = *algorithm == X25519 || peer.first() == Some(&4);
    if peer.len() != share_len || !wire_form {
        return Err(invalid_data("TLS 1.3: invalid client key share"));
    }
    let private = agreement::PrivateKey::generate(algorithm)
        .map_err(|_| invalid_data("TLS 1.3: key generation"))?;
    let public = private
        .compute_public_key()
        .map_err(|_| invalid_data("TLS 1.3: key generation"))?;
    let peer = UnparsedPublicKey::new(algorithm, peer);
    let shared = agreement::agree(&private, peer, (), |s| Ok(s.to_vec()))
        .map_err(|()| invalid_data("TLS 1.3: key agreement"))?;
    Ok((public.as_ref().to_vec(), shared))
}

/// draft-ietf-tls-ecdhe-mlkem X25519MLKEM768: ML-KEM leads in both shares and in the secret.
fn x25519_mlkem768_share(client_share: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let (kem_key, x25519_key) = client_share
        .split_at_checked(MLKEM768_KEY)
        .ok_or_else(|| invalid_data("TLS 1.3: invalid client key share"))?;
    let (public, secret) = ecdhe_share(&X25519, X25519_KEY, x25519_key)?;
    let (ciphertext, kem_secret) = EncapsulationKey::new(&ML_KEM_768, kem_key)
        .map_err(encapsulation_failed)?
        .encapsulate()
        .map_err(encapsulation_failed)?;
    Ok((
        [ciphertext.as_ref(), &public].concat(),
        [kem_secret.as_ref(), &secret].concat(),
    ))
}

fn encapsulation_failed<E>(_: E) -> io::Error {
    invalid_data("TLS 1.3: ML-KEM encapsulation")
}

#[cfg(test)]
pub(crate) mod testing {
    use rustls::crypto::SupportedKxGroup;
    use rustls::crypto::aws_lc_rs::kx_group;

    use super::*;

    pub(crate) type Complete = Box<dyn FnOnce(&[u8]) -> Vec<u8>>;

    /// A client key share for `group` and how that client turns the server's share into the
    /// shared secret, from implementations other than [`server_share`].
    pub(crate) fn client(group: u16) -> (Vec<u8>, Complete) {
        let kx: &dyn SupportedKxGroup = match group {
            GROUP_X25519 => kx_group::X25519,
            GROUP_P256 => kx_group::SECP256R1,
            GROUP_X25519_MLKEM768 => kx_group::X25519MLKEM768,
            _ => unreachable!("{group:#x}"),
        };
        let active = kx.start().unwrap();
        let share = active.pub_key().to_vec();
        let complete =
            move |server: &[u8]| active.complete(server).unwrap().secret_bytes().to_vec();
        (share, Box::new(complete))
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::encoding::{AsBigEndian, AsDer, EcPublicKeyCompressedBin, PublicKeyX509Der};

    use super::testing::client;
    use super::*;

    #[test]
    fn shares_agree_with_independent_clients() {
        for (group, share_len, secret_len) in [
            (GROUP_X25519, 32, 32),
            (GROUP_P256, 65, 32),
            (GROUP_X25519_MLKEM768, 1088 + 32, 32 + 32),
        ] {
            let (share, complete) = client(group);
            let (server, secret) = server_share(group, &share).unwrap();
            assert_eq!((server.len(), secret.len()), (share_len, secret_len));
            assert_eq!(complete(&server[..]), secret, "{group:#x}");
        }
    }

    /// `jls-tls` `key_schedule.go:192-194`, including inputs shorter than either half.
    #[test]
    fn hybrid_shares_must_have_the_exact_length() {
        let (share, _) = client(GROUP_X25519_MLKEM768);
        let mut longer = share.clone();
        longer.push(0);
        for wrong in [&share[..share.len() - 1], &longer[..], &share[..1], &[][..]] {
            assert!(server_share(GROUP_X25519_MLKEM768, wrong).is_err());
        }
    }

    #[test]
    fn x25519_shares_take_only_the_raw_key() {
        let (raw, _) = client(GROUP_X25519);
        assert!(server_share(GROUP_X25519, &raw).is_ok());
        let public = agreement::PrivateKey::generate(&X25519)
            .unwrap()
            .compute_public_key()
            .unwrap();
        let spki: PublicKeyX509Der<'_> = public.as_der().unwrap();
        assert!(server_share(GROUP_X25519, spki.as_ref()).is_err());
        let (hybrid, _) = client(GROUP_X25519_MLKEM768);
        let with_spki = [&hybrid[..MLKEM768_KEY], spki.as_ref()].concat();
        assert!(server_share(GROUP_X25519_MLKEM768, &with_spki).is_err());
    }

    #[test]
    fn nist_shares_must_be_uncompressed_points() {
        let public = agreement::PrivateKey::generate(&ECDH_P256)
            .unwrap()
            .compute_public_key()
            .unwrap();
        let uncompressed = public.as_ref().to_vec();
        assert!(server_share(GROUP_P256, &uncompressed).is_ok());
        let compressed: EcPublicKeyCompressedBin<'_> = public.as_be_bytes().unwrap();
        let spki: PublicKeyX509Der<'_> = public.as_der().unwrap();
        let mut hybrid = uncompressed.clone();
        hybrid[0] = 6 | (uncompressed[uncompressed.len() - 1] & 1);
        for encoded in [compressed.as_ref(), spki.as_ref(), &hybrid] {
            assert!(server_share(GROUP_P256, encoded).is_err());
        }
    }
}
