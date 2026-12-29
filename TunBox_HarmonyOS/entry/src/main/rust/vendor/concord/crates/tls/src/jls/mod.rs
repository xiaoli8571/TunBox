mod cert;
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod fuzzing;
mod hello;
pub(crate) mod quic;
pub(crate) mod rate_limit;
pub(crate) mod replay;
pub(crate) mod server;

use std::ops::Range;

use aes_gcm::aead::array::typenum::U32;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{AesGcm, aes::Aes256};
use aws_lc_rs::digest::{Context, SHA256};

use crate::error::invalid_data;
use crate::fingerprints::{
    Ext, FingerprintSpec, GROUP_P256, GROUP_X25519, GROUP_X25519_MLKEM768, KeyShareKind,
};
use crate::tls13::share::{
    GROUP_SECP256R1_MLKEM768, GROUP_SECP384R1, GROUP_SECP384R1_MLKEM1024, GROUP_SECP521R1,
};

use crate::tls13::wire::{TLS12, TLS13};

pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// `jls-tls` `defaults.go:16-21`: the groups a jls-tls client offers, in preference order.
const DEFAULT_GROUPS: [u16; 7] = [
    GROUP_X25519_MLKEM768,
    GROUP_SECP256R1_MLKEM768,
    GROUP_SECP384R1_MLKEM1024,
    GROUP_X25519,
    GROUP_P256,
    GROUP_SECP384R1,
    GROUP_SECP521R1,
];

pub(crate) static NATIVE: FingerprintSpec = FingerprintSpec {
    name: "native",
    grease: false,
    permute_extensions: false,
    tls13: true,
    cipher_suites: &[
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x1301,
        0x1302, 0x1303,
    ],
    extensions: &[
        Ext::ServerName,
        Ext::PointFormats,
        Ext::RenegotiationInfo,
        Ext::ExtendedMasterSecret,
        Ext::Sct,
        Ext::StatusRequest,
        Ext::SupportedGroups,
        Ext::SignatureAlgorithms,
        Ext::SignatureAlgorithmsCert(&[
            0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201,
            0x0203,
        ]),
        Ext::Alpn,
        Ext::SupportedVersions,
        Ext::KeyShare,
    ],
    groups: &DEFAULT_GROUPS,
    key_shares: &[KeyShareKind::X25519MlKem768, KeyShareKind::X25519],
    signature_algorithms: &[
        0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603,
    ],
    delegated_credentials: &[],
    versions: &[TLS13, TLS12],
    alpn: &["h2", "http/1.1"],
    alps_protocols: &[],
    cert_compression: &[],
    record_size_limit: 0,
    ech_grease: None,
};

#[derive(Clone, Debug)]
pub struct JlsAuth {
    pub username: String,
    pub password: String,
}

impl JlsAuth {
    fn digest(value: &str, hello: &[u8]) -> [u8; 32] {
        let mut hash = Context::new(&SHA256);
        hash.update(value.as_bytes());
        hash.update(hello);
        let mut out = [0u8; 32];
        out.copy_from_slice(hash.finish().as_ref());
        out
    }

    fn cipher(&self, hello: &[u8]) -> AesGcm<Aes256, U32> {
        AesGcm::new(&Self::digest(&self.password, hello).into())
    }

    fn auth_data(hello: &[u8], kind: u8) -> std::io::Result<Vec<u8>> {
        let Some(&[ty, a, b, c]) = hello.first_chunk::<4>() else {
            return Err(invalid_data("jls: invalid hello"));
        };
        let len = (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c);
        if ty != kind || len + 4 != hello.len() {
            return Err(invalid_data("jls: invalid hello"));
        }
        let mut auth = hello.to_vec();
        auth.get_mut(6..38)
            .ok_or_else(|| invalid_data("jls: short hello"))?
            .fill(0);
        Ok(auth)
    }

    /// Seals a fresh 16-byte seed into a 32-byte JLS hello random bound to `auth_data`
    /// (a wire hello with its 32-byte random and any PSK binders zeroed), retrying any
    /// TLS 1.3 downgrade or HelloRetryRequest sentinel tail (`jls-tls` `jls.go`).
    pub fn seal_random(&self, auth_data: &[u8]) -> std::io::Result<[u8; 32]> {
        let nonce = Self::digest(&self.username, auth_data);
        let cipher = self.cipher(auth_data);
        loop {
            let seed: [u8; 16] = rand::random();
            let sealed = cipher
                .encrypt(&nonce.into(), seed.as_slice())
                .map_err(|_| invalid_data("jls: random seal failed"))?;
            let random: [u8; 32] = sealed
                .try_into()
                .map_err(|_| invalid_data("jls: random seal length mismatch"))?;
            if !forbidden(&random) {
                return Ok(random);
            }
        }
    }

    /// Verifies that a 32-byte JLS hello `random` decrypts to a 16-byte seed under `auth_data`.
    fn verify_random(&self, random: &[u8], auth_data: &[u8]) -> bool {
        if random.len() != 32 {
            return false;
        }
        let nonce = Self::digest(&self.username, auth_data);
        self.cipher(auth_data)
            .decrypt(&nonce.into(), random)
            .is_ok_and(|seed| seed.len() == 16)
    }

    pub(crate) fn seal(&self, hello: &mut [u8]) -> std::io::Result<()> {
        self.seal_kind(hello, 1)
    }

    pub(crate) fn seal_server_hello(&self, hello: &mut [u8]) -> std::io::Result<()> {
        self.seal_kind(hello, 2)
    }

    fn seal_kind(&self, hello: &mut [u8], kind: u8) -> std::io::Result<()> {
        let auth = Self::auth_data(hello, kind)?;
        let sealed = self.seal_random(&auth)?;
        hello
            .get_mut(6..38)
            .ok_or_else(|| invalid_data("jls: short hello"))?
            .copy_from_slice(&sealed);
        Ok(())
    }

    /// Authenticates a whole TLS 1.3 ServerHello wire message.
    pub fn verify(&self, hello: &[u8]) -> std::io::Result<bool> {
        let auth = Self::auth_data(hello, 2)?;
        Ok(self.verify_auth(hello, &auth))
    }

    /// Authenticates a TLS 1.3 ClientHello wire message, zeroing both its 32-byte random
    /// and any PSK binder bodies (`jls-tls` `jls.go:333-376`).
    pub(crate) fn verify_client_hello(
        &self,
        hello: &[u8],
        psk_binders: &[Range<usize>],
    ) -> std::io::Result<bool> {
        let mut auth = Self::auth_data(hello, 1)?;
        for range in psk_binders {
            auth.get_mut(range.clone())
                .ok_or_else(|| invalid_data("jls: malformed psk binders"))?
                .fill(0);
        }
        Ok(self.verify_auth(hello, &auth))
    }

    fn verify_auth(&self, hello: &[u8], auth: &[u8]) -> bool {
        self.verify_random(hello.get(6..38).unwrap_or_default(), auth)
    }
}

fn forbidden(random: &[u8]) -> bool {
    [
        b"DOWNGRD\x00",
        b"DOWNGRD\x01",
        b"\x07\x9e\x09\xe2\xc8\xa8\x33\x9c",
    ]
    .iter()
    .any(|tail| random.ends_with(tail.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> JlsAuth {
        JlsAuth {
            username: "name".into(),
            password: "secret".into(),
        }
    }

    #[test]
    fn a_sealed_random_is_accepted_only_for_its_hello() {
        let mut hello = vec![1u8, 0, 0, 40, 3, 3];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[7; 4]);
        let random = user().seal_random(&hello).unwrap();
        assert!(user().verify_random(&random, &hello));
        let mut other = hello.clone();
        other[40] ^= 1;
        assert!(!user().verify_random(&random, &other));
        let stranger = JlsAuth {
            password: "other".into(),
            ..user()
        };
        assert!(!stranger.verify_random(&random, &hello));
    }

    #[test]
    fn the_tails_tls_reserves_are_never_produced() {
        assert!(forbidden(&[
            0, 0, 0, 0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01
        ]));
        assert!(forbidden(&[
            1, 2, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
        ]));
        assert!(!forbidden(&[0; 32]));
        for _ in 0..50 {
            assert!(!forbidden(&user().seal_random(b"hello").unwrap()));
        }
    }

    #[test]
    fn jls_authentication_binds_the_complete_wire_hello() {
        let auth = user();
        let mut hello = vec![1, 0, 0, 38, 3, 3];
        hello.extend_from_slice(&[0; 32]);
        hello.extend_from_slice(&[1, 2, 3, 4]);
        let plain = hello.clone();
        auth.seal(&mut hello).unwrap();
        let nonce = JlsAuth::digest("name", &plain);
        assert_eq!(
            auth.cipher(&plain)
                .decrypt(&nonce.into(), &hello[6..38])
                .unwrap()
                .len(),
            16
        );
        assert!(!forbidden(&hello[6..38]));
        hello[0] = 2;
        let server_auth = JlsAuth::auth_data(&hello, 2).unwrap();
        let nonce = JlsAuth::digest("name", &server_auth);
        let sealed = auth
            .cipher(&server_auth)
            .encrypt(&nonce.into(), [7; 16].as_slice())
            .unwrap();
        // Go 1.27.3, mihomo 3c0d10a5 transport/jls: AES-256-GCM with a 32-byte nonce, key
        // SHA-256("secret" || hello), nonce SHA-256("name" || hello), sealing sixteen 7s.
        assert_eq!(
            hex::encode(&sealed),
            "ccb6b2b0df1c6c5accadfa86c2200989274ebd9d5f4da8fbde8e78dc2f4b9576"
        );
        hello[6..38].copy_from_slice(&sealed);
        assert!(auth.verify(&hello).unwrap());
        hello[41] ^= 1;
        assert!(!auth.verify(&hello).unwrap());
        assert!(auth.verify(&hello[..20]).is_err());
    }
}
