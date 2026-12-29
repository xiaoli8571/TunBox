use std::error::Error;
use std::fmt::{self, Debug};
use std::io;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use boring::error::ErrorStack;
use boring::hpke::HpkeKey;
use boring::ssl::SslEchKeys;
use concord_common::error::context;
use concord_common::sync::lock;
use rustls::PeerIncompatible;
use rustls::internal::msgs::codec::Codec;

use crate::TlsError;
use crate::tls13::wire::EXT_ECH;

const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
const ECH_CONFIG_HEADER_LEN: usize = 7;
const GO_PEM_BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

#[derive(Debug, thiserror::Error)]
pub enum EchKeyError {
    #[error("invalid ECH keys pem")]
    InvalidPem,
    #[error("parse ECH keys: {0}")]
    Malformed(&'static str),
    #[error(
        "unsupported ECH HPKE KEM 0x{0:04x}: only DHKEM(X25519, HKDF-SHA256) (0x0020) is supported"
    )]
    UnsupportedKem(u16),
    #[error("boringssl ech key: {0}")]
    Boring(#[from] ErrorStack),
}

pub(crate) struct RawEchKey {
    pub(crate) private_key: Vec<u8>,
    pub(crate) config: Vec<u8>,
    pub(crate) kem_id: u16,
}

fn read_u16_prefixed<'a>(input: &mut &'a [u8], err: &'static str) -> Result<&'a [u8], EchKeyError> {
    let (head, rest) = input
        .split_first_chunk::<2>()
        .ok_or(EchKeyError::Malformed(err))?;
    let len = usize::from(u16::from_be_bytes(*head));
    let (body, tail) = rest
        .split_at_checked(len)
        .ok_or(EchKeyError::Malformed(err))?;
    *input = tail;
    Ok(body)
}

fn parse_config_kem(config: &[u8]) -> Result<u16, EchKeyError> {
    let Some((header, _)) = config.split_first_chunk::<ECH_CONFIG_HEADER_LEN>() else {
        return Err(EchKeyError::Malformed("error parsing config"));
    };
    let [v0, v1, l0, l1, _, k0, k1] = *header;
    let version = u16::from_be_bytes([v0, v1]);
    let body_len = usize::from(u16::from_be_bytes([l0, l1]));
    if version != EXT_ECH || body_len + 4 != config.len() {
        return Err(EchKeyError::Malformed("error parsing config"));
    }
    Ok(u16::from_be_bytes([k0, k1]))
}

/// The `ECH KEYS` block, which must be the first block and the last thing in `pem_bytes`.
/// No ECH key generator writes the headers Go's `pem.Decode` also takes.
fn decode_pem(pem_bytes: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(pem_bytes);
    let (_, block) = text.split_once("-----BEGIN ")?;
    let (body, tail) = block
        .strip_prefix("ECH KEYS-----")?
        .split_once("-----END ECH KEYS-----")?;
    if !matches!(tail.trim_start_matches([' ', '\t', '\r']), "" | "\n") {
        return None;
    }
    let body: String = body.split_ascii_whitespace().collect();
    GO_PEM_BASE64.decode(body).ok()
}

pub(crate) fn parse_ech_keys_pem(pem_bytes: &[u8]) -> Result<Vec<RawEchKey>, EchKeyError> {
    let raw = decode_pem(pem_bytes).ok_or(EchKeyError::InvalidPem)?;
    let mut cursor = raw.as_slice();
    let mut keys = Vec::new();
    while !cursor.is_empty() {
        let private_key = read_u16_prefixed(&mut cursor, "error parsing private key")?;
        let config = read_u16_prefixed(&mut cursor, "error parsing config")?;
        let kem_id = parse_config_kem(config)?;
        keys.push(RawEchKey {
            private_key: private_key.to_vec(),
            config: config.to_vec(),
            kem_id,
        });
    }
    if keys.is_empty() {
        return Err(EchKeyError::Malformed("empty ECH keys"));
    }
    Ok(keys)
}

pub(crate) fn build_ssl_ech_keys(pem_bytes: &[u8]) -> Result<SslEchKeys, EchKeyError> {
    let entries = parse_ech_keys_pem(pem_bytes)?;
    let mut builder = SslEchKeys::builder()?;
    for entry in entries {
        if entry.kem_id != KEM_X25519_HKDF_SHA256 {
            return Err(EchKeyError::UnsupportedKem(entry.kem_id));
        }
        // vendor/boring 5.4.0 names its EVP_hpke_x25519_hkdf_sha256 wrapper `dhkem_p256_sha256`.
        let key = HpkeKey::dhkem_p256_sha256(&entry.private_key)?;
        builder.add_key(true, &entry.config, key)?;
    }
    Ok(builder.build())
}

/// Where the `ECHConfigList` of a server comes from when the node does not carry one.
#[async_trait]
pub trait EchLookup: Send + Sync + Debug {
    async fn config_list(&self, server_name: &str) -> io::Result<Vec<u8>>;
}

/// BoringSSL's rejection of a handshake that sent ECH, with the `ECHConfigList` the server
/// answered with.
#[derive(Debug)]
pub(crate) struct BoringRejection {
    pub(crate) text: String,
    pub(crate) retry: Vec<u8>,
}

impl fmt::Display for BoringRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl Error for BoringRejection {}

/// The `ECHConfigList` a server answered a rejected ECH offer with, from either backend's error.
pub(crate) fn retry_list(err: &io::Error) -> Option<Vec<u8>> {
    let source = err.get_ref()?;
    if let Some(rejection) = source.downcast_ref::<BoringRejection>() {
        return Some(rejection.retry.clone());
    }
    rejected_with(source.downcast_ref::<rustls::Error>()?)
}

/// The `ECHConfigList` a server answered a rejected ECH offer with.
pub(crate) fn rejected_with(err: &rustls::Error) -> Option<Vec<u8>> {
    match err {
        rustls::Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(
            Some(configs),
        )) if !configs.is_empty() => Some(configs.get_encoding()),
        _ => None,
    }
}

/// What is built from the list a server last answered a rejected offer with, which later offers
/// use in place of what the source's list built. Each rejection with a list replaces it, as each
/// sing-box rejection becomes the node's list; it lives as long as its holder, which is built once
/// per source list.
pub(crate) struct Adopted<T> {
    last: Mutex<Option<Arc<T>>>,
}

impl<T> Default for Adopted<T> {
    fn default() -> Self {
        Adopted {
            last: Mutex::new(None),
        }
    }
}

impl<T> Adopted<T> {
    pub(crate) fn get(&self) -> Option<Arc<T>> {
        lock(&self.last).clone()
    }

    /// Makes what `build` makes of `answer` the adopted one and returns it to offer again with;
    /// `None` when there is no answer or it does not build.
    pub(crate) fn adopt(
        &self,
        answer: Option<Vec<u8>>,
        build: impl FnOnce(Vec<u8>) -> Result<Arc<T>, TlsError>,
    ) -> Option<Arc<T>> {
        let built = build(answer?).ok()?;
        *lock(&self.last) = Some(built.clone());
        Some(built)
    }
}

/// How one attempt that offered ECH failed.
pub enum EchFailure<R> {
    Error(io::Error),
    /// The server rejected the offer and answered with a list, now adopted; `R` is what the next
    /// attempt offers.
    Rejected(R, io::Error),
}

impl<R> EchFailure<R> {
    pub fn into_error(self) -> io::Error {
        match self {
            EchFailure::Error(err) | EchFailure::Rejected(_, err) => err,
        }
    }
}

impl<R> From<io::Error> for EchFailure<R> {
    fn from(err: io::Error) -> Self {
        EchFailure::Error(err)
    }
}

/// One dial's ECH budget, sing-box's `echRetry` (`common/tls/client.go:154-170`): an attempt the
/// server rejected with a list gets one more with what it answered, and that one's error is the
/// dial's. Each `attempt` opens its own transport; a caller that holds a single one does not
/// come here.
pub async fn redial_once<T, R, F>(first: R, mut attempt: impl FnMut(R) -> F) -> io::Result<T>
where
    F: Future<Output = Result<T, EchFailure<R>>>,
{
    match attempt(first).await {
        Ok(done) => Ok(done),
        Err(EchFailure::Error(err)) => Err(err),
        Err(EchFailure::Rejected(next, _)) => attempt(next).await.map_err(EchFailure::into_error),
    }
}

/// The last thing built for a looked-up list; a handshake builds again only when the list changed.
pub(crate) struct ByList<T> {
    last: Mutex<Option<(Vec<u8>, Arc<T>)>>,
}

impl<T> ByList<T> {
    pub(crate) fn new() -> Self {
        ByList {
            last: Mutex::new(None),
        }
    }

    pub(crate) async fn get(
        &self,
        lookup: &dyn EchLookup,
        server_name: &str,
        build: impl FnOnce(&[u8]) -> Result<Arc<T>, TlsError>,
    ) -> io::Result<Arc<T>> {
        let list = lookup
            .config_list(server_name)
            .await
            .map_err(|err| context(err, "resolve ECH config error"))?;
        let cached = lock(&self.last).clone();
        if let Some((seen, built)) = cached
            && seen == list
        {
            return Ok(built);
        }
        let built = build(&list)?;
        {
            let mut last = lock(&self.last);
            *last = Some((list, built.clone()));
        }
        Ok(built)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[derive(Debug)]
    struct Fixed(Mutex<io::Result<Vec<u8>>>);

    #[async_trait]
    impl EchLookup for Fixed {
        async fn config_list(&self, _: &str) -> io::Result<Vec<u8>> {
            match &*lock(&self.0) {
                Ok(list) => Ok(list.clone()),
                Err(err) => Err(io::Error::new(err.kind(), err.to_string())),
            }
        }
    }

    #[tokio::test]
    async fn a_build_is_reused_until_the_list_changes() {
        let lookup = Fixed(Mutex::new(Ok(vec![1])));
        let builds = AtomicUsize::new(0);
        let cache = ByList::<u8>::new();
        let get = || {
            cache.get(&lookup, "a.test", |list| {
                builds.fetch_add(1, Ordering::SeqCst);
                Ok(Arc::new(list[0]))
            })
        };
        assert_eq!(*get().await.unwrap(), 1);
        assert_eq!(*get().await.unwrap(), 1);
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        *lock(&lookup.0) = Ok(vec![2]);
        assert_eq!(*get().await.unwrap(), 2);
        assert_eq!(builds.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failed_lookup_names_the_step() {
        let lookup = Fixed(Mutex::new(Err(io::Error::other(
            "no ECH config found in DNS records",
        ))));
        let err = ByList::<u8>::new()
            .get(&lookup, "a.test", |_| Ok(Arc::new(0)))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "resolve ECH config error: no ECH config found in DNS records"
        );
    }

    #[derive(Debug)]
    struct Rejecting;

    #[async_trait]
    impl EchLookup for Rejecting {
        async fn config_list(&self, _: &str) -> io::Result<Vec<u8>> {
            Err(concord_common::CoreError::Rejected("REJECT".into()).into())
        }
    }

    #[tokio::test]
    async fn a_lookup_concord_rejected_is_not_a_peer_refusing() {
        let err = ByList::<u8>::new()
            .get(&Rejecting, "a.test", |_| Ok(Arc::new(0)))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(!concord_common::is_refused(&err), "{err}");
    }

    /// A dial whose first `rejections` attempts are rejected, each answered with the next list.
    async fn dial(rejections: usize) -> (io::Result<u8>, Vec<u8>) {
        let mut offered = Vec::new();
        let result = redial_once(1u8, |list| {
            offered.push(list);
            let rejected = offered.len() <= rejections;
            async move {
                if rejected {
                    let err = io::Error::other(format!("rejected {list}"));
                    Err(EchFailure::Rejected(list + 1, err))
                } else {
                    Ok(list)
                }
            }
        })
        .await;
        (result, offered)
    }

    #[tokio::test]
    async fn a_dial_offers_what_a_rejection_answered_once() {
        let (result, offered) = dial(1).await;
        assert_eq!((result.unwrap(), offered), (2, vec![1, 2]));
        let (result, offered) = dial(2).await;
        assert_eq!(result.unwrap_err().to_string(), "rejected 2");
        assert_eq!(offered, vec![1, 2], "no third attempt");
    }

    #[tokio::test]
    async fn a_failure_without_an_answer_is_not_dialed_again() {
        let mut attempts = 0;
        let err = redial_once((), |()| {
            attempts += 1;
            async { Err::<(), _>(EchFailure::Error(io::Error::other("refused"))) }
        })
        .await
        .unwrap_err();
        assert_eq!((err.to_string(), attempts), ("refused".to_string(), 1));
    }

    #[test]
    fn each_answer_replaces_the_adopted_one_and_none_keeps_it() {
        let adopted = Adopted::<u8>::default();
        let build = |list: Vec<u8>| Ok(Arc::new(list[0]));
        assert_eq!(adopted.adopt(Some(vec![1]), build).as_deref(), Some(&1));
        assert_eq!(adopted.adopt(Some(vec![2]), build).as_deref(), Some(&2));
        assert_eq!(adopted.adopt(None, build), None);
        let failing = |_: Vec<u8>| Err(TlsError::Config("bad list".into()));
        assert_eq!(adopted.adopt(Some(vec![3]), failing), None);
        assert_eq!(adopted.get().as_deref(), Some(&2));
    }
}
