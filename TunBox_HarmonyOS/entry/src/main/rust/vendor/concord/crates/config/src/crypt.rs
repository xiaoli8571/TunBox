use std::borrow::Cow;
use std::io::BufReader;

use age::armor::ArmoredReader;
use age::{Decryptor, Identity, IdentityFile};
use concord_common::budget::{BudgetExceeded, read_to_vec_bounded};

use crate::error::{ConfigError, Result};

pub const ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";

pub fn is_armored(data: &[u8]) -> bool {
    data.starts_with(ARMOR_HEADER.as_bytes())
}

fn identities(secret_keys: &[&str]) -> Result<Vec<Box<dyn Identity + Send + Sync>>> {
    let mut out = Vec::new();
    for key in secret_keys {
        if key.lines().any(|line| {
            line.trim()
                .to_ascii_uppercase()
                .starts_with("AGE-SECRET-KEY-PQ-")
        }) {
            return Err(ConfigError::new(
                "post-quantum (AGE-SECRET-KEY-PQ-1) keys are not supported by this core",
            ));
        }
        let file = IdentityFile::from_buffer(BufReader::new(key.as_bytes()))
            .map_err(|err| ConfigError::new(err.to_string()))?;
        let parsed = file
            .into_identities()
            .map_err(|err| ConfigError::new(err.to_string()))?;
        out.extend(parsed);
    }
    Ok(out)
}

pub fn verify_secret_key(secret_key: &str) -> Result<()> {
    identities(&[secret_key]).map(|_| ())
}

/// For a profile, the user's own file, which has no size limit; a downloaded resource takes
/// [`decrypt_bytes_bounded`].
pub fn decrypt_bytes<'a>(data: &'a [u8], secret_keys: &[&str]) -> Result<Cow<'a, [u8]>> {
    decrypt_bytes_bounded(data, secret_keys, u64::MAX)
}

pub fn decrypt_bytes_bounded<'a>(
    data: &'a [u8],
    secret_keys: &[&str],
    limit: u64,
) -> Result<Cow<'a, [u8]>> {
    if !is_armored(data) {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if len > limit {
            let exceeded = BudgetExceeded {
                limit,
                attempted: len,
            };
            return Err(ConfigError::from_source(exceeded));
        }
        return Ok(Cow::Borrowed(data));
    }
    let identities = identities(secret_keys)?;
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(data))
        .map_err(|err| ConfigError::new(err.to_string()))?;
    let reader = decryptor
        .decrypt(
            identities
                .iter()
                .map(|identity| identity.as_ref() as &dyn Identity),
        )
        .map_err(|err| ConfigError::new(err.to_string()))?;
    let plain = read_to_vec_bounded(reader, limit).map_err(|err| {
        if let Some(exceeded) = BudgetExceeded::from_io(&err) {
            ConfigError::from_source(exceeded)
        } else {
            ConfigError::from_source(err)
        }
    })?;
    Ok(Cow::Owned(plain))
}

pub fn decrypt_config<'a>(data: &'a [u8], secret_keys: &[&str]) -> Result<Cow<'a, [u8]>> {
    decrypt_config_bounded(data, secret_keys, u64::MAX)
}

pub fn decrypt_config_bounded<'a>(
    data: &'a [u8],
    secret_keys: &[&str],
    limit: u64,
) -> Result<Cow<'a, [u8]>> {
    decrypt_bytes_bounded(data, secret_keys, limit)
        .map_err(|err| err.prefixed("decrypt config error: "))
}

#[cfg(test)]
#[allow(
    deprecated,
    reason = "the tests encrypt to X25519, which age deprecates"
)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use age::x25519;

    #[test]
    fn a_post_quantum_key_is_named_as_unsupported() {
        let err = verify_secret_key("AGE-SECRET-KEY-PQ-1QQQQ").unwrap_err();
        assert_eq!(
            err.message(),
            "post-quantum (AGE-SECRET-KEY-PQ-1) keys are not supported by this core"
        );
    }

    #[test]
    fn a_lowercased_secret_key_is_rejected() {
        let secret = x25519::Identity::generate().to_string();
        verify_secret_key(secret.expose_secret()).unwrap();
        assert!(verify_secret_key(&secret.expose_secret().to_ascii_lowercase()).is_err());
    }

    #[test]
    fn armored_input_round_trips_and_plain_input_passes_through() {
        let identity = x25519::Identity::generate();
        let secret = identity.to_string();
        let armored = age::encrypt_and_armor(&identity.to_public(), b"proxies: []\n").unwrap();
        assert!(is_armored(armored.as_bytes()));
        let plain = decrypt_bytes(armored.as_bytes(), &[secret.expose_secret()]).unwrap();
        assert_eq!(&*plain, b"proxies: []\n");
        let untouched = decrypt_bytes(b"mode: rule\n", &[]).unwrap();
        assert!(matches!(untouched, Cow::Borrowed(_)));
        assert!(decrypt_bytes(armored.as_bytes(), &[]).is_err());
        assert!(verify_secret_key("not a key").is_err());
    }

    #[test]
    fn a_profile_has_no_size_limit() {
        let profile = vec![b'#'; concord_common::budget::DEFAULT_RESOURCE_LIMIT as usize + 1];
        assert_eq!(decrypt_config(&profile, &[]).unwrap().len(), profile.len());
        assert_eq!(decrypt_bytes(&profile, &[]).unwrap().len(), profile.len());
    }

    #[test]
    fn decrypt_bytes_bounded_enforces_plaintext_limit() {
        let identity = x25519::Identity::generate();
        let secret = identity.to_string();
        let payload = vec![b'a'; 4096];
        let armored = age::encrypt_and_armor(&identity.to_public(), &payload).unwrap();
        let ok =
            decrypt_bytes_bounded(armored.as_bytes(), &[secret.expose_secret()], 4096).unwrap();
        assert_eq!(ok.len(), 4096);
        let err = decrypt_config_bounded(armored.as_bytes(), &[secret.expose_secret()], 1024)
            .unwrap_err();
        assert!(err.message().contains("length limit exceeded"), "{err:?}");
        assert!(err.message().contains("1024"), "{err:?}");
        assert_eq!(
            std::error::Error::source(&err)
                .and_then(|s| s.downcast_ref::<BudgetExceeded>())
                .map(|b| b.limit),
            Some(1024)
        );

        let plain_err = decrypt_config_bounded(&payload, &[], 1024).unwrap_err();
        assert!(plain_err.message().contains("1024"), "{plain_err:?}");
        assert_eq!(
            std::error::Error::source(&plain_err)
                .and_then(|s| s.downcast_ref::<BudgetExceeded>())
                .map(|b| b.limit),
            Some(1024)
        );
    }
}
