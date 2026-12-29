//! The certificate a listener serves: inline PEM, files under the home directory that a
//! change reloads, or one made for the listener when it names none
//! (`component/ca/keypair.go:25-75`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_config::listener::{ClientAuth, ServerTls, TcpTls};
use concord_platform::{FileWatch, HomeDir};
use concord_tls::has_certificate_pem;
use concord_tls::server::{
    Certs, ClientAuth as TlsClientAuth, EchCerts, EchKeys, ServerOptions, ServerTlsError, TcpCerts,
};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519,
    PKCS_RSA_SHA256, RsaKeySize, SerialNumber,
};
use time::{Date, Duration, Month, OffsetDateTime, Time};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{ServerEnv, ServerError};
use crate::util::lock;

const SELF_SIGNED_VALIDITY_DAYS: i64 = 365;

/// A certificate made for a listener, kept across reloads so clients that pinned it still
/// connect, where mihomo makes a new one each time.
#[derive(Default)]
pub(super) struct SelfSigned(Mutex<Option<(String, String)>>);

impl SelfSigned {
    fn pair(&self) -> Result<(String, String), ServerError> {
        let mut made = lock(&self.0);
        if let Some(pair) = made.as_ref() {
            return Ok(pair.clone());
        }
        let pair = self_signed()?;
        *made = Some(pair.clone());
        Ok(pair)
    }
}

enum Validity {
    Relative(Duration),
    ZeroTime,
}

struct SelfSignedProfile {
    label: &'static str,
    key: fn() -> Result<KeyPair, rcgen::Error>,
    serial: u8,
    validity: Validity,
}

impl SelfSignedProfile {
    // mihomo `component/ca/keypair.go:116-150`.
    const TLS: Self = Self {
        label: "self-signed certificate",
        key: || KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048),
        serial: 1,
        validity: Validity::Relative(Duration::days(SELF_SIGNED_VALIDITY_DAYS)),
    };
    const JLS: Self = Self {
        label: "JLS certificate",
        key: || KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256),
        ..Self::TLS
    };
    // utls `reality.go:200-205`.
    const REALITY: Self = Self {
        label: "REALITY certificate",
        key: || KeyPair::generate_for(&PKCS_ED25519),
        serial: 0,
        validity: Validity::ZeroTime,
    };
}

fn generate_self_signed(
    profile: SelfSignedProfile,
) -> Result<(rcgen::Certificate, KeyPair), ServerError> {
    let label = profile.label;
    let invalid = |err: rcgen::Error| ServerError::Invalid(format!("{label}: {err}"));
    let key = (profile.key)().map_err(invalid)?;
    let (not_before, not_after) = match profile.validity {
        Validity::Relative(validity) => {
            let now = OffsetDateTime::now_utc();
            (now - validity, now + validity)
        }
        Validity::ZeroTime => {
            let zero = Date::from_calendar_date(1, Month::January, 1)
                .map(|date| OffsetDateTime::new_utc(date, Time::MIDNIGHT))
                .map_err(|err| ServerError::Invalid(format!("{label}: {err}")))?;
            (zero, zero)
        }
    };
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.serial_number = Some(SerialNumber::from(vec![profile.serial]));
    (params.not_before, params.not_after) = (not_before, not_after);
    let cert = params.self_signed(&key).map_err(invalid)?;
    Ok((cert, key))
}

fn self_signed() -> Result<(String, String), ServerError> {
    let (cert, key) = generate_self_signed(SelfSignedProfile::TLS)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Random P-256 self-signed DER certificate and PKCS#8 key for TCP and QUIC JLS listeners.
pub(super) fn jls_p256() -> Result<(Vec<u8>, Vec<u8>), ServerError> {
    let (cert, key) = generate_self_signed(SelfSignedProfile::JLS)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

/// Process-wide Ed25519 self-signed DER certificate and PKCS#8 key for REALITY listeners.
pub(super) fn reality_ed25519() -> Result<&'static (Vec<u8>, Vec<u8>), ServerError> {
    static CERT: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    if let Some(pair) = CERT.get() {
        return Ok(pair);
    }
    let (cert, key) = generate_self_signed(SelfSignedProfile::REALITY)?;
    Ok(CERT.get_or_init(|| (cert.der().to_vec(), key.serialize_der())))
}

/// Cancellation guards for the listener's certificate and ECH file watches.
#[derive(Default)]
pub(super) struct CertificateWatches {
    _watches: [Option<DropGuard>; 2],
}

pub(super) struct LoadedEch {
    pub(super) keys: Arc<EchKeys>,
    watch: Option<DropGuard>,
}

struct FileSource {
    path: PathBuf,
    diagnostic_name: String,
}

impl FileSource {
    fn visible_path(text: &str, home: &HomeDir) -> Result<Self, ServerError> {
        let path = Self::confine(text, home, text)?;
        let diagnostic_name = path.display().to_string();
        Ok(Self {
            path,
            diagnostic_name,
        })
    }

    fn for_field(text: &str, home: &HomeDir, field: &'static str) -> Result<Self, ServerError> {
        let path = Self::confine(text, home, field)?;
        let diagnostic_name = field.into();
        Ok(Self {
            path,
            diagnostic_name,
        })
    }

    fn confine(text: &str, home: &HomeDir, label: &str) -> Result<PathBuf, ServerError> {
        home.confine_profile_file(text)
            .map_err(|source| ServerError::File {
                diagnostic_name: label.into(),
                source,
            })
    }

    fn read(&self, home: &HomeDir) -> Result<Vec<u8>, ServerError> {
        home.read_bounded(&self.path, DEFAULT_RESOURCE_LIMIT)
            .map_err(|source| ServerError::File {
                diagnostic_name: self.diagnostic_name.clone(),
                source,
            })
    }
}

fn read_pem(text: &str, home: &HomeDir) -> Result<Vec<u8>, ServerError> {
    if has_certificate_pem(text.as_bytes()) {
        return Ok(text.as_bytes().to_vec());
    }
    FileSource::visible_path(text, home)?.read(home)
}

struct FileWatches<const N: usize>(FileWatch, [FileWatch; N]);

/// The watches, then what the first file and the rest held.
type Watched<const N: usize> = (FileWatches<N>, Vec<u8>, [Vec<u8>; N]);

fn watch_then_read<const N: usize>(
    first: &FileSource,
    rest: [&FileSource; N],
    home: &HomeDir,
) -> Result<Watched<N>, ServerError> {
    let watch = |file: &FileSource| FileWatch::new(file.path.clone());
    let watches = FileWatches(watch(first), rest.map(watch));
    let first = first.read(home)?;
    let mut contents = std::array::from_fn(|_| Vec::new());
    for (file, buf) in rest.into_iter().zip(&mut contents) {
        *buf = file.read(home)?;
    }
    Ok((watches, first, contents))
}

type ReplaceCert<C> = fn(&C, &[u8], &[u8]) -> Result<(), ServerTlsError>;

fn load<C: Send + Sync + 'static>(
    certificate: &str,
    private_key: &str,
    env: &ServerEnv<'_>,
    new: impl Fn(&[u8], &[u8]) -> Result<C, ServerTlsError>,
    replace: ReplaceCert<C>,
) -> Result<(Arc<C>, Option<DropGuard>), ServerError> {
    // mihomo selects the source for the pair with one X509KeyPair attempt.
    if let Ok(certs) = new(certificate.as_bytes(), private_key.as_bytes()) {
        return Ok((Arc::new(certs), None));
    }
    let cert_file = FileSource::for_field(certificate, env.home, "certificate")?;
    let key_file = FileSource::for_field(private_key, env.home, "private-key")?;
    let (watches, cert, [key]) = watch_then_read(&cert_file, [&key_file], env.home)?;
    let certs = Arc::new(new(&cert, &key)?);
    let watch = watch_reload(&certs, watches, env, "certificate", move |certs, home| {
        Ok(replace(
            certs,
            &cert_file.read(home)?,
            &key_file.read(home)?,
        )?)
    });
    Ok((certs, Some(watch)))
}

/// Loads ECH server keys by trying inline PEM first and falling back to a confined file
/// under the home directory watched for hot reload, matching mihomo's `ech.LoadECHKey`.
pub(super) fn load_ech(text: &str, env: &ServerEnv<'_>) -> Result<LoadedEch, ServerError> {
    let inline_err = match EchKeys::new(text.as_bytes()) {
        Ok(keys) => {
            return Ok(LoadedEch {
                keys: Arc::new(keys),
                watch: None,
            });
        }
        Err(err) => err,
    };
    let looks_inline = text.contains('\n') || text.contains("-----BEGIN");
    let file = match FileSource::for_field(text, env.home, "ech-key") {
        Ok(source) => source,
        Err(_) if looks_inline => {
            return Err(inline_err.into());
        }
        Err(err) => return Err(err),
    };
    let (watches, pem, []) = watch_then_read(&file, [], env.home)
        .map_err(|err| if looks_inline { inline_err.into() } else { err })?;
    let keys = Arc::new(EchKeys::new(&pem)?);
    let watch = watch_reload(&keys, watches, env, "ECH keys", move |keys, home| {
        Ok(keys.replace(&file.read(home)?)?)
    });
    Ok(LoadedEch {
        keys,
        watch: Some(watch),
    })
}

fn watch_reload<T: Send + Sync + 'static, const N: usize>(
    target: &Arc<T>,
    FileWatches(mut first, mut rest): FileWatches<N>,
    env: &ServerEnv<'_>,
    what: &'static str,
    replace: impl Fn(&T, &HomeDir) -> Result<(), ServerError> + Send + 'static,
) -> DropGuard {
    let target = Arc::downgrade(target);
    let home = env.home.clone();
    let stop = CancellationToken::new();
    let cancelled = stop.clone();
    env.tasks.spawn(async move {
        loop {
            let changed = futures_util::future::select_all(
                std::iter::once(&mut first)
                    .chain(&mut rest)
                    .map(|watch| Box::pin(watch.changed())),
            );
            tokio::select! {
                () = cancelled.cancelled() => return,
                _ = changed => {}
            }
            let Some(target) = target.upgrade() else {
                return;
            };
            match replace(&target, &home) {
                Ok(()) => tracing::info!("listener {what} reloaded"),
                Err(err) => tracing::warn!("listener {what} kept, the new ones failed: {err}"),
            }
        }
    });
    stop.drop_guard()
}

/// A listener's certificate and how it asks clients for theirs.
pub(super) struct TlsSetup<C = Arc<Certs>> {
    pub(super) watches: CertificateWatches,
    material: C,
    client_auth: TlsClientAuth,
    client_ca: Option<Vec<u8>>,
}

fn load_quic(
    certificate: &str,
    private_key: &str,
    self_signed: &SelfSigned,
    env: &ServerEnv<'_>,
) -> Result<(Arc<Certs>, Option<DropGuard>), ServerError> {
    if certificate.is_empty() && private_key.is_empty() {
        let (certificate, private_key) = self_signed.pair()?;
        let certs = Certs::new(certificate.as_bytes(), private_key.as_bytes())?;
        return Ok((Arc::new(certs), None));
    }
    load(certificate, private_key, env, Certs::new, Certs::replace)
}

impl TlsSetup {
    pub(super) fn new(
        tls: &ServerTls,
        self_signed: &SelfSigned,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let (material, watch) = load_quic(&tls.certificate, &tls.private_key, self_signed, env)?;
        Self::with_parts(tls, material, watch, None, env)
    }

    pub(super) fn new_tcp(
        tcp: &TcpTls,
        env: &ServerEnv<'_>,
    ) -> Result<TlsSetup<TcpCerts>, ServerError> {
        let tls = &tcp.tls;
        let (material, watch, ech_watch) = if tcp.ech_key.is_empty() {
            let (certs, watch) = load(
                &tls.certificate,
                &tls.private_key,
                env,
                Certs::new,
                Certs::replace,
            )?;
            (TcpCerts::Rustls(certs), watch, None)
        } else {
            let ech = load_ech(&tcp.ech_key, env)?;
            let (certs, watch) = load(
                &tls.certificate,
                &tls.private_key,
                env,
                |cert, key| EchCerts::new(cert, key, ech.keys.clone()),
                EchCerts::replace,
            )?;
            (TcpCerts::Ech(certs), watch, ech.watch)
        };
        TlsSetup::with_parts(tls, material, watch, ech_watch, env)
    }
}

impl<C: Clone> TlsSetup<C> {
    fn with_parts(
        tls: &ServerTls,
        material: C,
        watch: Option<DropGuard>,
        ech_watch: Option<DropGuard>,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let client_ca = (!tls.client_auth_cert.is_empty())
            .then(|| read_pem(&tls.client_auth_cert, env.home))
            .transpose()?;
        Ok(TlsSetup {
            watches: CertificateWatches {
                _watches: [watch, ech_watch],
            },
            material,
            client_auth: match tls.client_auth {
                ClientAuth::None => TlsClientAuth::None,
                ClientAuth::Request => TlsClientAuth::Request,
                ClientAuth::RequireAny => TlsClientAuth::RequireAny,
                ClientAuth::VerifyIfGiven => TlsClientAuth::VerifyIfGiven,
                ClientAuth::RequireAndVerify => TlsClientAuth::RequireAndVerify,
            },
            client_ca,
        })
    }

    pub(super) fn options(&self, alpn: Vec<Vec<u8>>) -> ServerOptions<'_, C> {
        ServerOptions {
            certs: self.material.clone(),
            client_auth: self.client_auth,
            client_ca_pem: self.client_ca.as_deref(),
            alpn,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use concord_common::{ClockOffset, Tasks};
    use rustls::pki_types::CertificateDer;

    use super::super::{Carried, Keep};
    use super::*;

    struct Home {
        dir: tempfile::TempDir,
        home: Arc<HomeDir>,
        tasks: Tasks,
    }

    impl Home {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let home = Arc::new(HomeDir::new(dir.path()));
            Home {
                dir,
                home,
                tasks: crate::testing::test_tasks(),
            }
        }

        fn load(
            &self,
            certificate: &str,
            key: &str,
            made: Option<&SelfSigned>,
        ) -> Result<(Arc<Certs>, Option<DropGuard>), ServerError> {
            let env = ServerEnv {
                home: &self.home,
                tasks: &self.tasks,
                keep: &Keep::Named("in".into()),
                installed: &Carried::default(),
                carried: &mut Carried::default(),
                clock: &Arc::new(ClockOffset::default()),
                resolver: None,
                trust: None,
            };
            match made {
                Some(self_signed) => load_quic(certificate, key, self_signed, &env),
                None => load(certificate, key, &env, Certs::new, Certs::replace),
            }
        }

        fn write(&self, (cert, key): &(String, String)) {
            std::fs::write(self.dir.path().join("server.crt"), cert).unwrap();
            std::fs::write(self.dir.path().join("server.key"), key).unwrap();
        }

        /// The watch compares modification time and size: a same-size rewrite within one tick of
        /// the file system's clock looks untouched.
        fn backdate(&self, name: &str) {
            let file = std::fs::File::options()
                .write(true)
                .open(self.dir.path().join(name))
                .unwrap();
            let earlier = std::time::SystemTime::now() - Duration::from_secs(60);
            file.set_modified(earlier).unwrap();
        }
    }

    fn leaf(certs: &Certs) -> CertificateDer<'static> {
        certs.current().cert[0].clone()
    }

    fn leaf_of((cert, key): &(String, String)) -> CertificateDer<'static> {
        leaf(&Certs::new(cert.as_bytes(), key.as_bytes()).unwrap())
    }

    #[tokio::test]
    async fn a_listener_naming_neither_part_signs_one_and_keeps_it() {
        let home = Home::new();
        let made = SelfSigned::default();
        let other = SelfSigned::default();
        let first = home.load("", "", Some(&made)).unwrap();
        let again = home.load("", "", Some(&made)).unwrap();
        let second = home.load("", "", Some(&other)).unwrap();
        assert_eq!(leaf(&first.0), leaf(&again.0));
        let der_a = leaf(&first.0);
        let der_b = leaf(&second.0);
        let (_, cert_a) = x509_parser::prelude::parse_x509_certificate(der_a.as_ref()).unwrap();
        let (_, cert_b) = x509_parser::prelude::parse_x509_certificate(der_b.as_ref()).unwrap();
        assert_ne!(cert_a.public_key().raw, cert_b.public_key().raw);
        assert!(home.load("", "", None).is_err());
    }

    #[tokio::test]
    async fn a_listener_file_over_the_resource_limit_is_refused() {
        let home = Home::new();
        home.write(&self_signed().unwrap());
        std::fs::OpenOptions::new()
            .write(true)
            .open(home.dir.path().join("server.key"))
            .unwrap()
            .set_len(DEFAULT_RESOURCE_LIMIT + 1)
            .unwrap();
        let error = home.load("server.crt", "server.key", None).err().unwrap();
        assert!(error.to_string().contains("limit exceeded"), "{error}");
    }

    #[tokio::test]
    async fn one_part_alone_is_an_error() {
        let home = Home::new();
        let pair = self_signed().unwrap();
        home.write(&pair);
        let made = SelfSigned::default();
        assert!(home.load("server.crt", "", Some(&made)).is_err());
        assert!(home.load("", "server.key", Some(&made)).is_err());
    }

    #[tokio::test]
    async fn source_selection_uses_a_parsable_pem_pair() {
        let home = Home::new();
        let (cert, key) = self_signed().unwrap();
        let cert_path = "server-----BEGIN.crt";
        let key_path = "server-----BEGIN.key";
        std::fs::write(home.dir.path().join(cert_path), &cert).unwrap();
        std::fs::write(home.dir.path().join(key_path), &key).unwrap();

        let (from_text, inline_watch) = home.load(&cert, &key, None).unwrap();
        let (from_files, file_watch) = home.load(cert_path, key_path, None).unwrap();
        assert_eq!(leaf(&from_text), leaf(&from_files));
        assert!(inline_watch.is_none());
        assert!(file_watch.is_some());
        assert!(home.load(&cert, key_path, None).is_err());
        let message = home.load(cert_path, &key, None).err().unwrap().to_string();
        assert!(
            !message.contains(key.lines().nth(1).unwrap()),
            "the diagnostic exposed private key material"
        );
        assert!(message.starts_with("private-key: "));
        let missing = "missing-private-key.pem";
        let message = home
            .load(cert_path, missing, None)
            .err()
            .unwrap()
            .to_string();
        assert!(message.starts_with("private-key: "));
        assert!(!message.contains(missing));
        assert_eq!(read_pem(cert_path, &home.home).unwrap(), cert.as_bytes());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rewritten_certificate_file_updates_the_live_slot() {
        let home = Home::new();
        let (old, new) = (self_signed().unwrap(), self_signed().unwrap());
        home.write(&old);
        home.backdate("server.crt");
        home.backdate("server.key");
        let loaded = home.load("server.crt", "server.key", None).unwrap();
        assert_eq!(leaf(&loaded.0), leaf_of(&old));

        home.write(&new);
        let deadline = Instant::now() + Duration::from_secs(10);
        while leaf(&loaded.0) != leaf_of(&new) {
            assert!(
                Instant::now() < deadline,
                "the new certificate never loaded"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ech_keys_load_inline_and_from_confined_file_with_hot_reload() {
        use base64::Engine as _;
        use concord_config::listener::{ClientAuth, ServerTls, TcpTls};
        use concord_tls::server::TlsServer;
        use rustls::client::{EchConfig, EchMode};
        use rustls::pki_types::{EchConfigListBytes, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let home = Home::new();
        let made = rcgen::generate_simple_self_signed(vec![
            "localhost".to_owned(),
            "public.ech.test".to_owned(),
        ])
        .unwrap();
        std::fs::write(home.dir.path().join("server.crt"), made.cert.pem()).unwrap();
        std::fs::write(
            home.dir.path().join("server.key"),
            made.signing_key.serialize_pem(),
        )
        .unwrap();

        let (cfg1, pem1) = concord_test_support::ech::FIRST;
        let (cfg2, pem2) = concord_test_support::ech::SECOND;
        let (cfg3, pem3) = concord_test_support::ech::THIRD;
        let env = ServerEnv {
            home: &home.home,
            tasks: &home.tasks,
            keep: &Keep::Named("in".into()),
            installed: &Carried::default(),
            carried: &mut Carried::default(),
            clock: &Arc::new(ClockOffset::default()),
            resolver: None,
            trust: None,
        };

        let loaded_inline = load_ech(pem1, &env).unwrap();
        assert!(loaded_inline.watch.is_none());
        assert!(loaded_inline.keys.replace(b"broken").is_err());
        assert!(load_ech("../outside.pem", &env).is_err());
        assert!(
            load_ech(
                "-----BEGIN ECH KEYS-----\nAAAA\n-----END ECH KEYS-----\n",
                &env
            )
            .is_err()
        );

        let one_line = "-----BEGIN ECH KEYS----- c2VjcmV0 -----END ECH KEYS-----";
        let message = load_ech(one_line, &env).err().unwrap().to_string();
        assert!(!message.contains("c2VjcmV0"), "{message}");
        for body in ["c2VjcmV0", "/c2VjcmV0"] {
            let message = load_ech(body, &env).err().unwrap().to_string();
            assert!(message.starts_with("ech-key: "), "{message}");
            assert!(!message.contains("c2VjcmV0"), "{message}");
        }

        std::fs::create_dir_all(home.dir.path().join("keys")).unwrap();
        std::fs::write(home.dir.path().join("keys/my-----BEGIN.pem"), pem1).unwrap();
        let loaded_begin_path = load_ech("keys/my-----BEGIN.pem", &env).unwrap();
        assert!(loaded_begin_path.watch.is_some());

        std::fs::write(home.dir.path().join("ech.pem"), pem1).unwrap();
        home.backdate("ech.pem");
        let tls = TcpTls {
            tls: ServerTls {
                certificate: "server.crt".into(),
                private_key: "server.key".into(),
                client_auth: ClientAuth::None,
                client_auth_cert: String::new(),
            },
            ech_key: "ech.pem".into(),
        };
        let (server, kept_certs) = {
            let setup = TlsSetup::new_tcp(&tls, &env).unwrap();
            let server = Arc::new(TlsServer::new(&setup.options(vec![])).unwrap());
            (server, setup.watches)
        };

        let cert_der = made.cert.der().clone();
        let single_shot = |server: Arc<TlsServer>, cfg_b64: &str| {
            let list = base64::engine::general_purpose::STANDARD
                .decode(cfg_b64)
                .unwrap();
            let cert_der = cert_der.clone();
            async move {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(cert_der).unwrap();
                let ech = EchConfig::new(
                    EchConfigListBytes::from(list),
                    rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
                )
                .unwrap();
                let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_ech(EchMode::Enable(ech))
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
                client_cfg.resumption = rustls::client::Resumption::disabled();
                let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let srv = tokio::spawn(async move {
                    if let Ok(mut s) = server.accept(server_io).await {
                        let mut b = [0u8; 4];
                        if s.read_exact(&mut b).await.is_ok() {
                            let _ = s.write_all(&b).await;
                            let _ = s.shutdown().await;
                        }
                    }
                });
                let name = ServerName::try_from("localhost").unwrap();
                let res = match connector.connect(name, client_io).await {
                    Ok(mut c) => {
                        c.write_all(b"ping").await.unwrap();
                        let mut got = [0u8; 4];
                        c.read_exact(&mut got).await.unwrap();
                        assert_eq!(&got, b"ping");
                        Ok(())
                    }
                    Err(err) => Err(err),
                };
                let _ = srv.await;
                res
            }
        };

        single_shot(server.clone(), cfg1).await.unwrap();
        assert!(single_shot(server.clone(), cfg2).await.is_err());

        std::fs::write(home.dir.path().join("ech.pem"), pem2).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while single_shot(server.clone(), cfg2).await.is_err() {
            assert!(
                Instant::now() < deadline,
                "reloaded ECH key never became active"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let err = single_shot(server.clone(), cfg1).await.unwrap_err();
        let retry_present = err
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>())
            .is_some_and(|e| {
                matches!(
                    e,
                    rustls::Error::PeerIncompatible(
                        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs))
                    ) if !configs.is_empty()
                )
            });
        assert!(retry_present, "old key must trigger retry_configs: {err}");

        std::fs::write(home.dir.path().join("ech.pem"), pem3).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while single_shot(server.clone(), cfg3).await.is_err() {
            assert!(
                Instant::now() < deadline,
                "watcher did not apply the third ECH key"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let err = single_shot(server.clone(), cfg2).await.unwrap_err();
        let retry_present = err
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>())
            .is_some_and(|e| {
                matches!(
                    e,
                    rustls::Error::PeerIncompatible(
                        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs))
                    ) if !configs.is_empty()
                )
            });
        assert!(
            retry_present,
            "superseded key2 must trigger retry_configs: {err}"
        );

        drop(kept_certs);
    }

    #[test]
    fn self_signed_rsa_profile_has_serial_one_empty_dn_and_two_year_validity() {
        use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
        use rcgen::PublicKeyData;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use x509_parser::pem::Pem;
        use x509_parser::public_key::PublicKey;

        const YEAR: i64 = 365 * 86_400;

        let before = OffsetDateTime::now_utc().unix_timestamp();
        let (cert_pem, key_pem) = self_signed().unwrap();
        let after = OffsetDateTime::now_utc().unix_timestamp();

        let cert_blocks: Vec<_> = Pem::iter_from_buffer(cert_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        assert_eq!(cert_blocks.len(), 1);
        assert_eq!(cert_blocks[0].label, "CERTIFICATE");

        let key_blocks: Vec<_> = Pem::iter_from_buffer(key_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        assert_eq!(key_blocks.len(), 1);
        assert_eq!(key_blocks[0].label, "PRIVATE KEY");

        let (rest, cert) =
            x509_parser::prelude::parse_x509_certificate(&cert_blocks[0].contents).unwrap();
        assert!(rest.is_empty());
        assert_eq!(cert.raw_serial(), [1]);
        assert!(cert.subject().iter().next().is_none());
        assert!(cert.issuer().iter().next().is_none());
        assert!(cert.extensions().is_empty());
        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.113549.1.1.11"
        );
        match cert.public_key().parsed().unwrap() {
            PublicKey::RSA(rsa) => assert_eq!(rsa.key_size(), 2048),
            other => panic!("expected RSA 2048 public key, got {other:?}"),
        }
        UnparsedPublicKey::new(
            &RSA_PKCS1_2048_8192_SHA256,
            cert.public_key().subject_public_key.as_ref(),
        )
        .verify(cert.tbs_certificate.as_ref(), cert.signature_value.as_ref())
        .unwrap();

        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_blocks[0].contents.clone()));
        let parsed_key = KeyPair::try_from(&key_der).unwrap();
        assert_eq!(parsed_key.subject_public_key_info(), cert.public_key().raw);

        let nb = cert.validity().not_before.timestamp();
        let na = cert.validity().not_after.timestamp();
        assert!(nb >= before - YEAR - 1 && nb <= after - YEAR + 1);
        assert!(na >= before + YEAR - 1 && na <= after + YEAR + 1);
        assert_eq!(na - nb, 2 * YEAR);
    }

    #[test]
    fn reality_ed25519_returns_single_process_wide_pair() {
        use std::sync::Barrier;

        let barrier = Barrier::new(8);
        let ptrs: Vec<usize> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        std::ptr::from_ref(reality_ed25519().unwrap()).addr()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let first = *ptrs.first().unwrap();
        assert!(ptrs.iter().all(|ptr| *ptr == first));
    }
}
