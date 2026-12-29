use crate::leave::{AuthorityState, Authorization, CaState, HostPin, Section};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use arc_swap::ArcSwap;
use concord_common::PRODUCT_NAME;
use concord_common::sync::lock;
use concord_platform::HomeDir;
use rand::Rng;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256, RsaKeySize, SanType,
    SerialNumber,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

mod resumption;

use resumption::Sessions;

pub const CERT_FILE_NAME: &str = "ca.crt";
pub const KEY_FILE_NAME: &str = "ca.key";
pub const AUTHORITY_DIR: &str = "mitm";

const CA_VALIDITY: Duration = Duration::days(10 * 365);
const LEAF_VALIDITY: Duration = Duration::days(45);
const LEAF_RENEWAL: Duration = Duration::days(15);
const BACKDATE: Duration = Duration::hours(1);
const MAX_COMMON_NAME: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("no CA has been generated")]
    Missing,
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl CaError {
    fn invalid(message: impl Into<String>) -> CaError {
        CaError::Invalid(message.into())
    }
}

fn read_error(err: io::Error) -> CaError {
    if err.kind() == io::ErrorKind::NotFound {
        CaError::Missing
    } else {
        CaError::Io(err)
    }
}

#[derive(Clone, Debug)]
pub struct CertificateInfo {
    pub pem: String,
    pub fingerprint: String,
    pub subject: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}

struct Leaf {
    certified: Arc<CertifiedKey>,
    der: CertificateDer<'static>,
    issued: OffsetDateTime,
    expires: OffsetDateTime,
    number: usize,
    /// One for each protocol list the leaf was served with.
    configs: Mutex<Vec<Arc<ServerConfig>>>,
}

#[derive(Default)]
struct LeafCache {
    der_bytes: usize,
    leaves: HashMap<String, (Arc<Leaf>, u64)>,
    tick: u64,
}

impl LeafCache {
    fn get(&mut self, host: &str, now: OffsetDateTime) -> Option<Arc<Leaf>> {
        self.tick += 1;
        let tick = self.tick;
        let (leaf, used) = self.leaves.get_mut(host)?;
        let age = now - leaf.issued;
        if age.is_negative() || age >= LEAF_RENEWAL || now >= leaf.expires {
            return None;
        }
        *used = tick;
        Some(leaf.clone())
    }

    fn insert(&mut self, host: String, leaf: Arc<Leaf>, size: usize) {
        self.tick += 1;
        let bytes = leaf.der.len();
        if let Some((old, _)) = self.leaves.insert(host, (leaf, self.tick)) {
            self.der_bytes -= old.der.len();
        }
        self.der_bytes += bytes;
        while self.leaves.len() > size.max(1) {
            let oldest = self
                .leaves
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(host, _)| host.clone());
            match oldest {
                Some(host) => {
                    if let Some((old, _)) = self.leaves.remove(&host) {
                        self.der_bytes -= old.der.len();
                    }
                }
                None => break,
            };
        }
    }
}

struct LeafKey {
    pair: KeyPair,
    signing: Arc<dyn rustls::sign::SigningKey>,
}

type LeafOutcome = Result<Arc<Leaf>, Arc<str>>;

struct InflightGuard {
    ca: Arc<Ca>,
    host: String,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        lock(&self.ca.inflight).remove(&self.host);
    }
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(aws_lc_rs::default_provider()))
        .clone()
}

/// One key serves every leaf, so issuing a leaf costs a signature only.
pub struct Ca {
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    fingerprint: String,
    subject: String,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    leaf_key: LeafKey,
    leaves: Mutex<LeafCache>,
    inflight: Mutex<HashMap<String, watch::Receiver<Option<LeafOutcome>>>>,
    cache_size: AtomicUsize,
    retired: CancellationToken,
    sessions: Sessions,
    next_leaf: AtomicUsize,
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

impl Ca {
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn info(&self) -> CertificateInfo {
        CertificateInfo {
            pem: encode_certificate(&self.cert_der),
            fingerprint: self.fingerprint.clone(),
            subject: self.subject.clone(),
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }

    pub fn set_cache_size(&self, size: usize) {
        self.cache_size.store(size, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn cached_leaves(&self) -> usize {
        lock(&self.leaves).leaves.len()
    }

    #[cfg(test)]
    pub(crate) fn inflight_len(&self) -> usize {
        lock(&self.inflight).len()
    }

    /// Cancelled once the CA is replaced, so that the clients of its decrypted
    /// connections reconnect and are handed a certificate of the new one.
    pub fn retired(&self) -> &CancellationToken {
        &self.retired
    }

    pub fn retire(&self) {
        self.retired.cancel();
    }

    /// Makes the next handshake of every client a full one; the leaves already signed are kept.
    fn forget_sessions(&self) {
        // The store goes first, or a config built between the two steps stays cached on the old one.
        self.sessions.forget();
        for (leaf, _) in lock(&self.leaves).leaves.values() {
            lock(&leaf.configs).clear();
        }
    }

    /// Signs a leaf for `host` as the engine would for a client, so that the
    /// host can check whether its trust store accepts the CA's leaves.
    pub fn issue_pem(&self, host: &str) -> Result<String, CaError> {
        Ok(encode_certificate(&self.leaf(host)?.der))
    }

    pub(crate) async fn server_config_async(
        self: &Arc<Self>,
        host: &str,
        alpn: &[&str],
        tasks: &concord_common::Tasks,
    ) -> Result<Arc<ServerConfig>, CaError> {
        let leaf = self.leaf_async(host, tasks).await?;
        self.server_config(&leaf, alpn)
    }

    fn server_config(&self, leaf: &Leaf, alpn: &[&str]) -> Result<Arc<ServerConfig>, CaError> {
        let mut configs = lock(&leaf.configs);
        let wanted = || alpn.iter().map(|proto| proto.as_bytes());
        if let Some(config) = configs
            .iter()
            .find(|config| config.alpn_protocols.iter().map(Vec::as_slice).eq(wanted()))
        {
            return Ok(config.clone());
        }
        let config = self.build_server_config(leaf, alpn)?;
        configs.push(config.clone());
        Ok(config)
    }

    fn build_server_config(
        &self,
        leaf: &Leaf,
        alpn: &[&str],
    ) -> Result<Arc<ServerConfig>, CaError> {
        let mut config = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| CaError::invalid(err.to_string()))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(leaf.certified.clone())));
        config.alpn_protocols = alpn.iter().map(|proto| proto.as_bytes().to_vec()).collect();
        config.session_storage = self.sessions.of_leaf(leaf.number);
        Ok(Arc::new(config))
    }

    pub fn leaf_der(&self, host: &str) -> Result<CertificateDer<'static>, CaError> {
        Ok(self.leaf(host)?.der.clone())
    }

    fn cache_leaf(&self, host: String, leaf: Arc<Leaf>) {
        let size = match self.cache_size.load(Ordering::Relaxed) {
            0 => crate::limits::DEFAULT_CERTIFICATE_CACHE as usize,
            size => size,
        };
        lock(&self.leaves).insert(host, leaf, size);
    }

    fn leaf(&self, host: &str) -> Result<Arc<Leaf>, CaError> {
        let host = host.to_ascii_lowercase();
        let now = OffsetDateTime::now_utc();
        if let Some(leaf) = lock(&self.leaves).get(&host, now) {
            return Ok(leaf);
        }
        let leaf = Arc::new(self.issue(&host, now)?);
        self.cache_leaf(host, leaf.clone());
        Ok(leaf)
    }

    async fn leaf_async(
        self: &Arc<Self>,
        host: &str,
        tasks: &concord_common::Tasks,
    ) -> Result<Arc<Leaf>, CaError> {
        let host = host.to_ascii_lowercase();
        let now = OffsetDateTime::now_utc();
        if let Some(leaf) = lock(&self.leaves).get(&host, now) {
            return Ok(leaf);
        }
        let (mut rx, leader) = {
            let mut inflight = lock(&self.inflight);
            if let Some(leaf) = lock(&self.leaves).get(&host, now) {
                return Ok(leaf);
            }
            if let Some(rx) = inflight.get(&host) {
                (rx.clone(), None)
            } else {
                let (tx, rx) = watch::channel(None);
                inflight.insert(host.clone(), rx.clone());
                (rx, Some(tx))
            }
        };
        if let Some(tx) = leader {
            let guard = InflightGuard {
                ca: self.clone(),
                host: host.clone(),
            };
            let ca = self.clone();
            tasks.spawn_blocking(move || {
                let outcome = ca.leaf(&host).map_err(|err| Arc::from(err.to_string()));
                drop(guard);
                let _ = tx.send(Some(outcome));
            });
        }
        let outcome = rx
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|guard| guard.clone());
        match outcome {
            Some(Ok(leaf)) => Ok(leaf),
            Some(Err(msg)) => Err(CaError::invalid(msg.as_ref())),
            None => Err(CaError::invalid("leaf signing did not finish")),
        }
    }

    fn issue(&self, host: &str, now: OffsetDateTime) -> Result<Leaf, CaError> {
        let number = self.next_leaf.fetch_add(1, Ordering::SeqCst);
        let mut params = CertificateParams::default();
        params.serial_number = Some(random_serial());
        params.not_before = (now - BACKDATE).max(self.not_before);
        params.not_after = (now + LEAF_VALIDITY).min(self.not_after);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.is_ca = IsCa::ExplicitNoCa;
        params.use_authority_key_identifier_extension = true;
        params.distinguished_name = DistinguishedName::new();
        if host.len() <= MAX_COMMON_NAME {
            params.distinguished_name.push(DnType::CommonName, host);
        }
        params.subject_alt_names =
            vec![match host.parse::<IpAddr>() {
                Ok(ip) => SanType::IpAddress(ip),
                Err(_) => SanType::DnsName(host.try_into().map_err(|_| {
                    CaError::invalid(format!("{host} cannot be a certificate name"))
                })?),
            }];
        let certificate = params
            .signed_by(&self.leaf_key.pair, &self.issuer)
            .map_err(|err| CaError::invalid(err.to_string()))?;
        let der = certificate.der().clone();
        Ok(Leaf {
            certified: Arc::new(CertifiedKey::new(
                vec![der.clone()],
                self.leaf_key.signing.clone(),
            )),
            der,
            issued: now,
            expires: params.not_after,
            number,
            configs: Mutex::default(),
        })
    }
}

fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    if let Some(first) = bytes.first_mut() {
        *first &= 0x7f;
        *first |= 0x01;
    }
    SerialNumber::from_slice(&bytes)
}

fn encode_certificate(der: &CertificateDer<'_>) -> String {
    pem_encode("CERTIFICATE", der.as_ref())
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub fn fingerprint_of(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn parse_ca(cert_pem: &str, key_pem: &str) -> Result<Ca, CaError> {
    let cert_der = rustls_pki_types::pem::PemObject::pem_slice_iter(cert_pem.as_bytes())
        .filter_map(Result::ok)
        .next()
        .map(|der: CertificateDer<'static>| der)
        .ok_or_else(|| CaError::invalid("no certificate in the CA file"))?;
    let (subject, not_before, not_after, spki_key) = {
        let (_, cert) = x509_parser::parse_x509_certificate(cert_der.as_ref())
            .map_err(|err| CaError::invalid(err.to_string()))?;
        if !cert.is_ca() {
            return Err(CaError::invalid("the certificate is not a CA"));
        }
        let subject = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|name| name.as_str().ok())
            .unwrap_or_default()
            .to_string();
        (
            subject,
            cert.validity().not_before.to_datetime(),
            cert.validity().not_after.to_datetime(),
            cert.public_key().subject_public_key.data.to_vec(),
        )
    };
    let key = KeyPair::from_pkcs8_pem_and_sign_algo(key_pem, &PKCS_RSA_SHA256)
        .or_else(|_| KeyPair::from_pem(key_pem))
        .map_err(|err| CaError::invalid(format!("the CA key: {err}")))?;
    if rcgen::PublicKeyData::der_bytes(&key) != spki_key.as_slice() {
        return Err(CaError::invalid(
            "the CA key does not belong to its certificate",
        ));
    }
    let issuer = Issuer::from_ca_cert_der(&cert_der, key)
        .map_err(|err| CaError::invalid(err.to_string()))?;
    let leaf_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| CaError::invalid(err.to_string()))?;
    let leaf_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(leaf_pair.serialize_der()));
    let signing = aws_lc_rs::sign::any_supported_type(&leaf_der)
        .map_err(|err| CaError::invalid(err.to_string()))?;
    Ok(Ca {
        fingerprint: fingerprint_of(cert_der.as_ref()),
        cert_der,
        issuer,
        subject,
        not_before,
        not_after,
        leaf_key: LeafKey {
            pair: leaf_pair,
            signing,
        },
        leaves: Mutex::default(),
        inflight: Mutex::default(),
        cache_size: AtomicUsize::new(crate::limits::DEFAULT_CERTIFICATE_CACHE as usize),
        retired: CancellationToken::new(),
        sessions: Sessions::new(),
        next_leaf: AtomicUsize::new(0),
    })
}

fn authority_path(name: &str) -> String {
    format!("{AUTHORITY_DIR}/{name}")
}

pub fn load_ca(home: &HomeDir) -> Result<Ca, CaError> {
    let cert = home
        .read(authority_path(CERT_FILE_NAME))
        .map_err(read_error)?;
    let key = home
        .read(authority_path(KEY_FILE_NAME))
        .map_err(read_error)?;
    parse_ca(
        &String::from_utf8_lossy(&cert),
        &String::from_utf8_lossy(&key),
    )
}

/// Replaces any CA in the directory, so clients that trusted the old one have
/// to install the new one.
pub fn generate_ca(home: &HomeDir) -> Result<Ca, CaError> {
    let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)
        .map_err(|err| CaError::invalid(err.to_string()))?;
    let serial = random_serial();
    let tail = serial.to_bytes();
    let low = tail
        .iter()
        .rev()
        .take(4)
        .rev()
        .fold(0u32, |acc, byte| acc << 8 | u32::from(*byte));
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.serial_number = Some(serial);
    params.not_before = now - BACKDATE;
    params.not_after = now + CA_VALIDITY;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, format!("{PRODUCT_NAME} CA {low:08X}"));
    params
        .distinguished_name
        .push(DnType::OrganizationName, PRODUCT_NAME);
    let certificate = params
        .self_signed(&key)
        .map_err(|err| CaError::invalid(err.to_string()))?;
    let cert_pem = certificate.pem();
    let key_pem = key.serialize_pem();
    home.create_dir_all(AUTHORITY_DIR)?;
    home.write_private(authority_path(KEY_FILE_NAME), key_pem.as_bytes())?;
    home.write_atomic(authority_path(CERT_FILE_NAME), cert_pem.as_bytes())?;
    parse_ca(&cert_pem, &key_pem)
}

/// Pre-loaded CA data produced on a blocking prepare thread and installed without file I/O during
/// [`crate::Mitm::commit`].
pub(crate) struct PreparedCa {
    observed_version: u64,
    next: Result<Ca, CaError>,
}

/// The CA of a home directory. A missing CA is remembered too, because the
/// engine asks for it on every connection.
pub struct Authority {
    home: Arc<HomeDir>,
    state: ArcSwap<AuthorityState>,
    state_lock: Mutex<u64>,
    cache_size: AtomicUsize,
}

impl Authority {
    pub fn new(home: Arc<HomeDir>) -> Authority {
        let leave = CancellationToken::new();
        Authority {
            home,
            state: ArcSwap::from_pointee(AuthorityState {
                ca: CaState::Unread,
                host: None,
                section: Section::Off,
                leave: leave.clone(),
                pinned: leave.child_token(),
            }),
            state_lock: Mutex::new(0),
            cache_size: AtomicUsize::new(crate::limits::DEFAULT_CERTIFICATE_CACHE as usize),
        }
    }

    pub(crate) fn leaf_memory(&self) -> Option<(usize, usize)> {
        let state = self.state.load();
        let cache = state.ca.ready()?.leaves.try_lock().ok()?;
        Some((cache.leaves.len(), cache.der_bytes))
    }

    /// Sizes the leaf cache of the CA in use and of every one read or made after it.
    pub fn set_cache_size(&self, size: usize) {
        self.cache_size.store(size, Ordering::Relaxed);
        if let Some(ca) = self.state.load().ca.ready() {
            ca.set_cache_size(size);
        }
    }

    pub fn dir(&self) -> std::path::PathBuf {
        self.home.join(AUTHORITY_DIR)
    }

    pub fn resources_dir(&self) -> std::path::PathBuf {
        self.dir().join("resources")
    }

    pub fn home(&self) -> &Arc<HomeDir> {
        &self.home
    }

    /// `Err(CaError::Missing)` while none has been generated.
    pub fn current(&self) -> Result<Arc<Ca>, CaError> {
        match &self.loaded_state().ca {
            CaState::Ready(ca) => Ok(ca.clone()),
            CaState::Unread | CaState::Missing => Err(CaError::Missing),
            CaState::Failed(message) => Err(CaError::invalid(message.to_string())),
        }
    }

    /// The CA to sign with and the leave to use it, if there is one that `selected`, the
    /// section that chose the host, allows too.
    pub(crate) fn authorize(&self, selected: &Section) -> Option<Authorization> {
        // This host never exposes TLS interception, even with a legacy CA on disk.
        if cfg!(target_env = "ohos") {
            return None;
        }
        let state = self.state_for(selected)?;
        let (ca, revoked) = state.signer_for(selected)?;
        Some(Authorization {
            ca: ca.clone(),
            revoked: revoked.clone(),
        })
    }

    /// `authorize(selected).is_some()` without cloning anything.
    pub(crate) fn may_decrypt(&self, selected: &Section) -> bool {
        !cfg!(target_env = "ohos")
            && self
                .state_for(selected)
                .is_some_and(|state| state.signer_for(selected).is_some())
    }

    fn state_for(&self, selected: &Section) -> Option<arc_swap::Guard<Arc<AuthorityState>>> {
        (!matches!(selected, Section::Off)).then(|| self.loaded_state())
    }

    /// The state once the CA has been looked for on disk.
    fn loaded_state(&self) -> arc_swap::Guard<Arc<AuthorityState>> {
        if matches!(self.state.load().ca, CaState::Unread) {
            let mut version = lock(&self.state_lock);
            if matches!(self.state.load().ca, CaState::Unread) {
                let next = load_ca(&self.home);
                self.keep_policy_locked(&mut version, next);
            }
        }
        self.state.load()
    }

    /// Publishes what a section commit brings; `None` keeps the host's word in force.
    pub(crate) fn commit_section(
        &self,
        prepared: Option<PreparedCa>,
        section: Section,
        host: Option<HostPin>,
    ) {
        self.put_in_force(prepared, Some(section), host);
        self.forget_sessions();
    }

    /// For whenever the host applies or drops a section, so that a client which has stopped
    /// trusting the CA is asked to check a certificate again.
    pub(crate) fn forget_sessions(&self) {
        if let Some(ca) = self.state.load().ca.ready() {
            ca.forget_sessions();
        }
    }

    pub(crate) fn set_host(&self, host: HostPin) {
        self.put_in_force(None, None, Some(host));
    }

    /// One publication, so that no combination a change never asked for can be read.
    fn put_in_force(
        &self,
        prepared: Option<PreparedCa>,
        section: Option<Section>,
        host: Option<HostPin>,
    ) {
        let mut version = lock(&self.state_lock);
        let state = self.state.load_full();
        let section = section.unwrap_or_else(|| state.section.clone());
        let host = host.map_or_else(|| state.host.clone(), HostPin::into_inner);
        match prepared.filter(|prepared| prepared.observed_version == *version) {
            Some(PreparedCa { next, .. }) => {
                if let Err(err) = &next {
                    tracing::warn!("[MITM] reading the CA again: {err}");
                }
                self.replace_locked(&mut version, next, section, host);
            }
            None => self.publish_locked(state.ca.clone(), section, host),
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn host_pin(&self) -> Option<Arc<str>> {
        self.state.load().host.clone()
    }

    pub fn renew(&self) -> Result<Arc<Ca>, CaError> {
        let mut version = lock(&self.state_lock);
        let ca = generate_ca(&self.home)?;
        self.keep_policy_locked(&mut version, Ok(ca));
        drop(version);
        self.current()
    }

    /// Reads the CA from disk off-runtime during `Mitm::prepare` whenever the expected
    /// fingerprint does not match the currently loaded CA (or nothing is loaded yet).
    pub(crate) fn prepare_ca_for(&self, expected_fingerprint: &str) -> Option<PreparedCa> {
        if expected_fingerprint.is_empty() {
            return None;
        }
        let observed_version = {
            let version = lock(&self.state_lock);
            let matches_loaded = self
                .state
                .load()
                .ca
                .ready()
                .is_some_and(|ca| ca.fingerprint == expected_fingerprint);
            if matches_loaded {
                return None;
            }
            *version
        };
        let next = load_ca(&self.home);
        Some(PreparedCa {
            observed_version,
            next,
        })
    }

    /// Reads the CA from disk again, for one another process wrote.
    pub fn reload(&self) -> Result<Arc<Ca>, CaError> {
        let mut version = lock(&self.state_lock);
        let next = load_ca(&self.home);
        self.keep_policy_locked(&mut version, next);
        drop(version);
        self.current()
    }

    fn keep_policy_locked(&self, version: &mut u64, next: Result<Ca, CaError>) {
        let state = self.state.load_full();
        self.replace_locked(version, next, state.section.clone(), state.host.clone());
    }

    /// Ends the decrypted connections of a CA that is no longer the one in use;
    /// the same CA read again keeps serving them.
    fn replace_locked(
        &self,
        version: &mut u64,
        next: Result<Ca, CaError>,
        section: Section,
        host: Option<Arc<str>>,
    ) {
        *version = version.wrapping_add(1);
        let previous = self.state.load_full();
        let ca = match next {
            Ok(ca) => {
                let ca = match previous.ca.ready() {
                    Some(current) if current.fingerprint == ca.fingerprint => current.clone(),
                    _ => Arc::new(ca),
                };
                ca.set_cache_size(self.cache_size.load(Ordering::Relaxed));
                CaState::Ready(ca)
            }
            Err(CaError::Missing) => CaState::Missing,
            Err(err) => CaState::Failed(Arc::from(err.to_string())),
        };
        self.publish_locked(ca, section, host);
    }

    /// The only writer of the state, under `state_lock`. What no longer holds is revoked
    /// before the next state can be read.
    fn publish_locked(&self, ca: CaState, section: Section, host: Option<Arc<str>>) {
        let previous = self.state.load_full();
        let (leave, pinned) = previous.leaves(ca.ready(), &section, host.as_deref());
        self.state.store(Arc::new(AuthorityState {
            ca,
            host,
            section,
            leave,
            pinned,
        }));
    }
}

#[cfg(test)]
mod tests {
    use rustls::RootCertStore;
    use rustls::pki_types::ServerName;
    use x509_parser::prelude::FromDer;

    use super::*;
    use rustls::server::StoresServerSessions;

    fn home() -> (tempfile::TempDir, Arc<HomeDir>) {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        (dir, home)
    }

    fn unread(authority: &Authority) -> bool {
        matches!(authority.state.load().ca, CaState::Unread)
    }

    #[test]
    fn an_off_section_does_not_load_the_ca_on_authorization_queries() {
        let (_dir, home) = home();
        let authority = Authority::new(home);
        assert!(!authority.may_decrypt(&Section::Off));
        assert!(unread(&authority));
        assert!(authority.authorize(&Section::Off).is_none());
        assert!(unread(&authority));
    }

    #[test]
    fn a_policy_set_before_the_ca_is_read_binds_it_and_keeps_a_prepared_read() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        let authority = Authority::new(home);
        let prepared = authority.prepare_ca_for(ca.fingerprint());
        let pinned = Section::Pinned(Arc::from(ca.fingerprint()));
        let host = Some(HostPin::new(Some(String::new())));
        authority.put_in_force(None, Some(pinned), host);
        authority.put_in_force(prepared, None, None);
        assert!(!unread(&authority), "the read was dropped as stale");
        assert!(authority.authorize(&Section::Open).is_none());
        authority.put_in_force(None, Some(Section::Open), None);
        assert!(authority.authorize(&Section::Open).is_some());
    }

    #[test]
    fn a_generated_ca_reloads_and_keeps_its_key_private() {
        #[cfg_attr(not(unix), allow(unused_variables, reason = "Unix mode check"))]
        let (dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        let loaded = load_ca(&home).unwrap();
        assert_eq!(loaded.info().fingerprint, ca.info().fingerprint);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("mitm/ca.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let info = ca.info();
        assert!(info.not_after > OffsetDateTime::now_utc() + Duration::days(9 * 365));
        assert!(
            info.subject.starts_with(&format!("{PRODUCT_NAME} CA "))
                && info.fingerprint.len() == 95
        );
        assert!(info.pem.starts_with("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn load_refuses_a_key_of_another_certificate() {
        let (dir, home) = home();
        generate_ca(&home).unwrap();
        let (other_dir, other_home) = self::home();
        generate_ca(&other_home).unwrap();
        let key = std::fs::read(other_dir.path().join("mitm/ca.key")).unwrap();
        std::fs::write(dir.path().join("mitm/ca.key"), key).unwrap();
        assert!(matches!(load_ca(&home), Err(CaError::Invalid(_))));
    }

    #[test]
    fn a_missing_ca_is_reported_as_missing() {
        let (_dir, home) = home();
        assert!(matches!(load_ca(&home), Err(CaError::Missing)));
    }

    fn verifies(ca: &Ca, host: &str) {
        verifies_leaf(ca, host, &ca.leaf_der(host).unwrap());
    }

    fn verifies_leaf(ca: &Ca, host: &str, leaf: &CertificateDer<'_>) {
        let mut roots = RootCertStore::empty();
        roots.add(ca.cert_der.clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let name = ServerName::try_from(host.to_string()).unwrap();
        rustls::client::danger::ServerCertVerifier::verify_server_cert(
            verifier.as_ref(),
            leaf,
            &[],
            &name,
            &[],
            rustls_pki_types::UnixTime::now(),
        )
        .unwrap_or_else(|err| panic!("{host}: {err}"));
    }

    #[test]
    fn a_leaf_verifies_against_the_ca() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        for host in ["www.example.com", "10.1.2.3", "2001:db8::1"] {
            verifies(&ca, host);
            assert!(
                Arc::ptr_eq(&ca.leaf(host).unwrap(), &ca.leaf(host).unwrap()),
                "{host} was issued twice"
            );
        }
    }

    #[test]
    fn a_leaf_names_the_ca_subject_byte_for_byte_as_its_issuer() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        let leaf = ca.leaf_der("a.example.com").unwrap();
        let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()).unwrap();
        let (_, root) =
            x509_parser::certificate::X509Certificate::from_der(ca.cert_der.as_ref()).unwrap();
        assert_eq!(leaf.issuer().as_raw(), root.subject().as_raw());
        assert!(!leaf.is_ca());
    }

    #[test]
    fn a_ca_with_printable_string_names_keeps_its_issuer_bytes() {
        let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(
            DnType::CommonName,
            rcgen::DnValue::PrintableString("Concord CA 0A1B2C3D".try_into().unwrap()),
        );
        params.distinguished_name.push(
            DnType::OrganizationName,
            rcgen::DnValue::PrintableString("Concord".try_into().unwrap()),
        );
        let cert = params.self_signed(&key).unwrap();
        let ca = parse_ca(&cert.pem(), &key.serialize_pem()).unwrap();
        let leaf = ca.leaf_der("a.example.com").unwrap();
        let (_, leaf) = x509_parser::certificate::X509Certificate::from_der(leaf.as_ref()).unwrap();
        let (_, root) =
            x509_parser::certificate::X509Certificate::from_der(ca.cert_der.as_ref()).unwrap();
        assert_eq!(leaf.issuer().as_raw(), root.subject().as_raw());
        verifies(&ca, "a.example.com");
    }

    #[test]
    fn leaf_memory_does_not_load_a_ca_and_tracks_replacement_and_eviction() {
        let (_dir, home) = home();
        let authority = Authority::new(home);
        assert_eq!(authority.leaf_memory(), None);
        assert!(unread(&authority));
        authority.set_cache_size(1);
        let ca = authority.renew().unwrap();
        assert_eq!(authority.leaf_memory(), Some((0, 0)));
        ca.leaf("a.test").unwrap();
        let replacement = Arc::new(ca.issue("a.test", OffsetDateTime::now_utc()).unwrap());
        ca.cache_leaf("a.test".into(), replacement.clone());
        assert_eq!(authority.leaf_memory(), Some((1, replacement.der.len())));
        let b = ca.leaf("longer.test").unwrap();
        assert_eq!(authority.leaf_memory(), Some((1, b.der.len())));
        let guard = lock(&ca.leaves);
        assert_eq!(authority.leaf_memory(), None);
        drop(guard);
        authority.renew().unwrap();
        assert_eq!(authority.leaf_memory(), Some((0, 0)));
    }

    #[test]
    fn the_leaf_cache_evicts_the_least_recently_used() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        ca.set_cache_size(2);
        let a = ca.leaf("a.test").unwrap();
        ca.leaf("b.test").unwrap();
        ca.leaf("a.test").unwrap();
        ca.leaf("c.test").unwrap();
        assert!(Arc::ptr_eq(&a, &ca.leaf("a.test").unwrap()));
        let cache = lock(&ca.leaves);
        assert_eq!(cache.leaves.len(), 2);
        assert!(!cache.leaves.contains_key("b.test"));
    }

    #[test]
    fn a_panicked_holder_leaves_the_leaf_cache_and_the_ca_load_working() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        concord_test_support::poison(&ca.leaves);
        let leaf = ca.leaf("a.test").unwrap();
        assert!(Arc::ptr_eq(&leaf, &ca.leaf("a.test").unwrap()));
        assert_eq!(ca.cached_leaves(), 1);

        let authority = Authority::new(home);
        concord_test_support::poison(&authority.state_lock);
        assert_eq!(
            authority.current().unwrap().info().fingerprint,
            ca.info().fingerprint
        );
    }

    #[test]
    fn the_authority_keeps_the_ca_it_reads_again_and_retires_a_replaced_one() {
        let (_dir, home) = home();
        let authority = Authority::new(home);
        assert!(matches!(authority.current(), Err(CaError::Missing)));
        let first = authority.renew().unwrap();
        let again = authority.reload().unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert!(!first.retired().is_cancelled());
        let second = authority.renew().unwrap();
        assert!(first.retired().is_cancelled());
        assert!(!second.retired().is_cancelled());
        assert!(Arc::ptr_eq(&authority.current().unwrap(), &second));
    }

    #[test]
    fn an_issued_pem_verifies_as_a_server_certificate() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        let pem = ca.issue_pem("check.example.test").unwrap();
        let (rest, parsed) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).unwrap();
        assert!(rest.iter().all(u8::is_ascii_whitespace), "one certificate");
        assert_eq!(parsed.label, "CERTIFICATE");
        verifies_leaf(
            &ca,
            "check.example.test",
            &CertificateDer::from(parsed.contents),
        );
    }

    #[test]
    fn the_authority_sizes_the_leaf_cache_of_every_ca() {
        let (_dir, home) = home();
        let authority = Authority::new(home);
        let first = authority.renew().unwrap();
        authority.set_cache_size(2);
        let second = authority.renew().unwrap();
        for ca in [&first, &second] {
            for host in ["a.test", "b.test", "c.test"] {
                ca.leaf(host).unwrap();
            }
            assert_eq!(ca.cached_leaves(), 2);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn async_leaf_coalesces_same_sni_handles_errors_renewal_and_cancellation() {
        let (_dir, home) = home();
        let ca = Arc::new(generate_ca(&home).unwrap());
        let own = concord_common::Tasks::current(
            tokio_util::task::TaskTracker::new(),
            tokio_util::sync::CancellationToken::new(),
        );

        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let ca = ca.clone();
            let barrier = barrier.clone();
            let own = own.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                ca.leaf_async("Coalesce.Example.Test", &own).await.unwrap()
            }));
        }
        let mut results = Vec::new();
        for task in tasks {
            results.push(task.await.unwrap());
        }
        for leaf in &results[1..] {
            assert!(Arc::ptr_eq(&results[0], leaf));
        }
        assert_eq!(ca.next_leaf.load(Ordering::SeqCst), 1);
        assert!(lock(&ca.inflight).is_empty());
        verifies_leaf(&ca, "coalesce.example.test", &results[0].der);

        let distinct = [
            "a.example.test",
            "b.example.test",
            "c.example.test",
            "d.example.test",
        ];
        let mut handles = Vec::new();
        for host in distinct {
            let ca = ca.clone();
            let own = own.clone();
            handles.push(tokio::spawn(async move {
                (
                    host,
                    ca.server_config_async(host, &["h2"], &own).await.unwrap(),
                )
            }));
        }
        for handle in handles {
            let (host, cfg) = handle.await.unwrap();
            assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);
            verifies(&ca, host);
        }
        let both = ca
            .server_config_async("a.example.test", &["h2", "http/1.1"], &own)
            .await
            .unwrap();
        assert_eq!(
            both.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        assert!(matches!(
            ca.leaf_async("bad\u{00ff}.test", &own).await,
            Err(CaError::Invalid(_))
        ));
        assert!(lock(&ca.inflight).is_empty());

        let expired = Arc::new(Leaf {
            certified: results[0].certified.clone(),
            der: results[0].der.clone(),
            issued: OffsetDateTime::now_utc(),
            expires: OffsetDateTime::now_utc(),
            number: 0,
            configs: Mutex::default(),
        });
        ca.cache_leaf("renew.example.test".into(), expired.clone());
        let renewed = ca.leaf_async("renew.example.test", &own).await.unwrap();
        assert!(!Arc::ptr_eq(&expired, &renewed));
        assert!(lock(&ca.inflight).is_empty());

        let ca2 = ca.clone();
        let own2 = own.clone();
        let leader =
            tokio::spawn(async move { ca2.leaf_async("cancel.example.test", &own2).await });
        let follower = {
            let ca = ca.clone();
            let own = own.clone();
            tokio::spawn(async move { ca.leaf_async("cancel.example.test", &own).await })
        };
        leader.abort();
        let got = follower.await.unwrap().unwrap();
        verifies_leaf(&ca, "cancel.example.test", &got.der);
        assert!(lock(&ca.inflight).is_empty());
    }

    /// Counts the sessions the server looked up and found.
    #[derive(Debug)]
    struct Found(Arc<dyn StoresServerSessions>, Arc<AtomicUsize>);

    impl StoresServerSessions for Found {
        fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
            self.0.put(key, value)
        }

        fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.0.get(key)
        }

        fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
            let session = self.0.take(key);
            self.1
                .fetch_add(usize::from(session.is_some()), Ordering::SeqCst);
            session
        }

        fn can_cache(&self) -> bool {
            self.0.can_cache()
        }
    }

    async fn handshake(
        client: &Arc<rustls::ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> rustls::HandshakeKind {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (near, far) = tokio::io::duplex(64 << 10);
        let name = rustls_pki_types::ServerName::try_from("a.test").unwrap();
        let (near, far) = tokio::join!(
            tokio_rustls::TlsConnector::from(client.clone()).connect(name, near),
            tokio_rustls::TlsAcceptor::from(server).accept(far),
        );
        let (mut near, mut far) = (near.unwrap(), far.unwrap());
        far.write_all(b"x").await.unwrap();
        far.flush().await.unwrap();
        // The client takes its tickets in with the bytes that follow them.
        near.read_exact(&mut [0]).await.unwrap();
        near.get_ref().1.handshake_kind().unwrap()
    }

    #[tokio::test]
    async fn a_session_is_resumed_only_for_its_own_leaf_and_server_name() {
        use rustls::HandshakeKind::{Full, Resumed};
        let (_dir, home) = home();
        let ca = Arc::new(generate_ca(&home).unwrap());
        let found = Arc::new(AtomicUsize::new(0));
        let store: Arc<dyn StoresServerSessions> = Arc::clone(&ca.sessions.store.load());
        ca.sessions
            .store
            .store(Arc::new(Arc::new(Found(store, found.clone()))));
        let tasks = concord_common::Tasks::current(Default::default(), Default::default());
        let alpn = &["http/1.1"];
        let client = crate::testing::client_config(&ca.cert_der, alpn);

        let due = OffsetDateTime::now_utc() - LEAF_RENEWAL;
        let old = Arc::new(ca.issue("a.test", due).unwrap());
        let served = ca.server_config(&old, alpn).unwrap();
        assert!(Arc::ptr_eq(&served, &ca.server_config(&old, alpn).unwrap()));
        assert_eq!(handshake(&client, served.clone()).await, Full);
        assert_eq!(handshake(&client, served).await, Resumed);

        ca.cache_leaf("a.test".into(), old);
        let renewed = ca
            .server_config_async("a.test", alpn, &tasks)
            .await
            .unwrap();
        assert_eq!(handshake(&client, renewed.clone()).await, Full);
        assert_eq!(handshake(&client, renewed.clone()).await, Resumed);

        let mut nameless = (*client).clone();
        nameless.enable_sni = false;
        let before = found.load(Ordering::SeqCst);
        assert_eq!(handshake(&Arc::new(nameless), renewed.clone()).await, Full);
        assert_eq!(
            found.load(Ordering::SeqCst),
            before + 1,
            "the session is found and refused for its server name"
        );

        let client = crate::testing::client_config(&ca.cert_der, alpn);
        assert_eq!(handshake(&client, renewed.clone()).await, Full);
        let issued = ca.next_leaf.load(Ordering::SeqCst);
        ca.forget_sessions();
        let after = ca
            .server_config_async("a.test", alpn, &tasks)
            .await
            .unwrap();
        assert!(!Arc::ptr_eq(&renewed, &after));
        assert_eq!(ca.next_leaf.load(Ordering::SeqCst), issued);

        assert_eq!(handshake(&client, renewed).await, Resumed);
        assert_eq!(
            handshake(&client, after).await,
            Full,
            "a handshake on a config from before the drop leaves nothing to resume"
        );
    }

    /// A TLS 1.2 session is looked up with `get`, where TLS 1.3 uses `take`.
    #[tokio::test]
    async fn a_tls12_session_is_resumed_only_for_its_own_leaf() {
        use rustls::HandshakeKind::{Full, Resumed};
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der.clone()).unwrap();
        let client = Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let served = |leaf: &Leaf| ca.server_config(leaf, &[]).unwrap();

        let first = ca.issue("a.test", OffsetDateTime::now_utc()).unwrap();
        assert_eq!(handshake(&client, served(&first)).await, Full);
        assert_eq!(handshake(&client, served(&first)).await, Resumed);

        let reissued = ca.issue("a.test", OffsetDateTime::now_utc()).unwrap();
        assert_eq!(handshake(&client, served(&reissued)).await, Full);
    }

    #[test]
    fn a_cached_leaf_is_reissued_once_it_is_fifteen_days_old() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        let base = OffsetDateTime::now_utc();
        let issued = Arc::new(ca.issue("renew-boundary.test", base).unwrap());
        let mut cache = LeafCache::default();
        cache.insert("renew-boundary.test".into(), issued.clone(), 4);

        let almost = base + Duration::days(15) - Duration::seconds(1);
        assert!(cache.get("renew-boundary.test", almost).is_some());
        assert!(
            cache
                .get("renew-boundary.test", base + Duration::days(15))
                .is_none()
        );
        let clock_set_back = base - Duration::seconds(1);
        assert!(cache.get("renew-boundary.test", clock_set_back).is_none());
    }

    /// Chromium takes a CA in Android's system store for a public root and refuses a leaf of it
    /// that spans too long: `HasTooLongValidity` in `net/cert/cert_verify_proc.cc`, whose lowest
    /// limit is 47 days, for leaves issued from March 2029.
    #[test]
    fn a_leaf_spans_what_chromium_accepts_and_allows_for_a_wrong_client_clock() {
        let (_dir, home) = home();
        let ca = generate_ca(&home).unwrap();
        let der = ca.leaf_der("span.example.test").unwrap();
        let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der).unwrap();
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        let span = not_after - not_before;
        assert!(span <= Duration::days(47).whole_seconds(), "{span} s");

        let now = OffsetDateTime::now_utc().unix_timestamp();
        assert!(not_before <= now - 3599, "a clock an hour slow");
        let left_at_renewal = not_after - now - LEAF_RENEWAL.whole_seconds();
        assert!(
            left_at_renewal >= Duration::days(30).whole_seconds() - 60,
            "a clock a month fast: {left_at_renewal} s"
        );
    }

    #[test]
    fn prepared_ca_install_is_versioned_and_performs_no_disk_io() {
        let (dir, home) = home();
        let remove_files = || {
            for name in ["ca.crt", "ca.key"] {
                std::fs::remove_file(dir.path().join("mitm").join(name)).unwrap();
            }
        };
        let authority = Authority::new(home.clone());
        let ca_a = authority.renew().unwrap();

        // Prepare captures CA A at pre-rotation version when expected fingerprint differs.
        let stale = authority.prepare_ca_for("00:00");
        assert!(stale.is_some());

        // Concurrent renew rotates CA A -> CA B and bumps Authority version.
        let ca_b = authority.renew().unwrap();
        assert_ne!(ca_a.fingerprint(), ca_b.fingerprint());

        // Installing stale PreparedCa(A) keeps CA B live and unretired.
        authority.put_in_force(stale, None, None);
        assert_eq!(
            authority.current().unwrap().fingerprint(),
            ca_b.fingerprint()
        );
        assert!(!ca_b.retired().is_cancelled());

        // A fresh prepare installs an externally written CA C without reading the disk again.
        let external = generate_ca(&home).unwrap();
        assert_ne!(external.fingerprint(), ca_b.fingerprint());
        let fresh = authority.prepare_ca_for(external.fingerprint());
        assert!(fresh.is_some());
        remove_files();
        authority.put_in_force(fresh, None, None);
        assert_eq!(
            authority.current().unwrap().fingerprint(),
            external.fingerprint()
        );
        assert!(ca_b.retired().is_cancelled());
    }

    #[test]
    fn leaf_async_tracks_blocking_signing_in_tasks_tracker() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (_dir, home) = home();
            let ca = Authority::new(home).renew().unwrap();

            // Occupy the sole blocking worker so leaf_async's Tasks::spawn_blocking call stays
            // deterministically queued in the tracker until released.
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
            });
            entered_rx.await.unwrap();

            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = concord_common::Tasks::current(
                tracker.clone(),
                tokio_util::sync::CancellationToken::new(),
            );
            let ca_task = ca.clone();
            let fut =
                tokio::spawn(
                    async move { ca_task.leaf_async("tracked.example.test", &tasks).await },
                );
            tokio::task::yield_now().await;
            assert_eq!(
                tracker.len(),
                1,
                "leaf_async must register its blocking leaf signing in Tasks::tracker"
            );

            drop(release_tx);
            blocker.await.unwrap();
            let leaf = fut.await.unwrap().unwrap();
            assert!(!leaf.der.is_empty());
            tracker.close();
            tracker.wait().await;
            assert_eq!(tracker.len(), 0);
        });
    }
}
