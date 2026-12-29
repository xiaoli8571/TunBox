use std::fmt;
use std::io;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;

use concord_common::Initiator;
use concord_config::proxy::{TlsOpts, decode_ech_config, deprecated_fingerprint};
use concord_tls::{ClientFingerprint, EchLookup, RealityOptions, TlsConnector, TlsOptions};
use concord_transport::current_dial_scope;

use crate::ctx::{BuildCtx, BuildError};

/// Asks the resolver of the active per-dial [`concord_transport::DialScope`] for the proxy-server path.
struct EnvEch {
    query_server_name: String,
}

impl fmt::Debug for EnvEch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvEch")
            .field("query_server_name", &self.query_server_name)
            .finish()
    }
}

#[async_trait]
impl EchLookup for EnvEch {
    async fn config_list(&self, server_name: &str) -> io::Result<Vec<u8>> {
        let env = current_dial_scope()
            .and_then(|scope| scope.env)
            .ok_or_else(|| io::Error::other("no dial environment for the ECH lookup"))?;
        let name = if self.query_server_name.is_empty() {
            server_name
        } else {
            &self.query_server_name
        };
        env.session_resolver()
            .resolve_ech(name, Initiator::Proxy)
            .await
    }
}

pub(crate) struct TlsSpec {
    pub(crate) sni: String,
    pub(crate) alpn: Vec<String>,
}

/// This mihomo has dropped `global-client-fingerprint`, so only the node's own value counts;
/// an unknown name is ignored, as `GetFingerprint` does. The deprecated uTLS names are read as
/// the modern fingerprint the config warning names.
fn parse_fingerprint(node: &str) -> Result<Option<ClientFingerprint>, &str> {
    if node.is_empty() {
        return Ok(None);
    }
    let node = deprecated_fingerprint(node).unwrap_or(node);
    ClientFingerprint::from_str(node)
        .map(Some)
        .map_err(|_| node)
}

pub(crate) fn client_fingerprint(node: &str) -> Option<ClientFingerprint> {
    match parse_fingerprint(node) {
        Ok(fingerprint) => fingerprint,
        Err(bad) => {
            tracing::warn!("unknown client-fingerprint {bad:?} ignored");
            None
        }
    }
}

pub(crate) fn has_client_fingerprint(node: &str) -> bool {
    matches!(parse_fingerprint(node), Ok(Some(fp)) if fp != ClientFingerprint::None)
}

fn non_empty(text: &str) -> Option<String> {
    Some(text).filter(|t| !t.is_empty()).map(str::to_string)
}

/// When `allow_ech_lookup` is false, `ech-opts` with no inline `config` is rejected.
pub(crate) fn tls_options(
    tls: &TlsOpts,
    spec: TlsSpec,
    ctx: &BuildCtx,
    allow_ech_lookup: bool,
) -> Result<TlsOptions, BuildError> {
    if let Some(auth) = &tls.jls {
        return Ok(TlsOptions {
            server_name: non_empty(&spec.sni),
            alpn: spec.alpn,
            tasks: Some(ctx.tasks.clone()),
            client_fingerprint: client_fingerprint(&tls.client_fingerprint),
            jls: Some(concord_tls::JlsAuth {
                username: auth.username.clone(),
                password: auth.password.clone(),
            }),
            ..TlsOptions::default()
        });
    }
    let (ech_config_list, ech_lookup) = match tls
        .ech
        .as_ref()
        .filter(|ech| ech.enable && tls.jls.is_none())
    {
        None => (None, None),
        Some(ech) if ech.config.is_empty() => {
            if !allow_ech_lookup {
                return Err(BuildError::unsupported(
                    "ech-opts without a config is not implemented for this connection",
                ));
            }
            let lookup: Arc<dyn EchLookup> = Arc::new(EnvEch {
                query_server_name: ech.query_server_name.clone(),
            });
            (None, Some(lookup))
        }
        Some(ech) => (
            Some(decode_ech_config(&ech.config).map_err(|err| {
                BuildError::invalid(format!("base64 decode ech config string failed: {err}"))
            })?),
            None,
        ),
    };
    let fingerprint = client_fingerprint(&tls.client_fingerprint);
    let reality = match &tls.reality {
        Some(reality) if !reality.public_key.is_empty() => {
            if !tls.enabled {
                return Err(BuildError::invalid("REALITY requires TLS"));
            }
            if fingerprint.is_none_or(|fp| fp == ClientFingerprint::None) {
                return Err(BuildError::invalid(
                    "REALITY is based on uTLS, please set a client-fingerprint",
                ));
            }
            Some(RealityOptions::parse(
                &reality.public_key,
                &reality.short_id,
                reality.support_x25519_mlkem768,
            )?)
        }
        _ => None,
    };
    Ok(TlsOptions {
        server_name: non_empty(&spec.sni),
        alpn: spec.alpn,
        tasks: Some(ctx.tasks.clone()),
        skip_cert_verify: tls.skip_cert_verify,
        name_cert_verify: non_empty(&tls.name_cert_verify),
        fingerprint: non_empty(&tls.fingerprint),
        certificate: client_identity(
            "certificate",
            &tls.certificate,
            concord_tls::has_certificate_pem,
            ctx,
        )?,
        private_key: client_identity(
            "private-key",
            &tls.private_key,
            concord_tls::has_private_key_pem,
            ctx,
        )?,
        client_fingerprint: fingerprint,
        reality,
        jls: None,
        ech_config_list,
        ech_lookup,
    })
}

fn client_identity(
    field: &str,
    value: &str,
    is_valid_pem: fn(&[u8]) -> bool,
    ctx: &BuildCtx,
) -> Result<Option<String>, BuildError> {
    if value.is_empty() {
        return Ok(None);
    }
    crate::ctx::read_pem_or_file(ctx.home.as_deref(), value, is_valid_pem)
        .map(Some)
        .map_err(|err| BuildError::invalid(format!("{field} {value}: {err}")))
}

pub(crate) fn connector(
    tls: &TlsOpts,
    spec: TlsSpec,
    ctx: &BuildCtx,
    allow_ech_lookup: bool,
) -> Result<TlsConnector, BuildError> {
    Ok(TlsConnector::new(
        tls_options(tls, spec, ctx, allow_ech_lookup)?,
        ctx.trust.clone(),
    )?)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use concord_config::proxy::RealityOpts;

    use super::*;

    use concord_common::sync::lock;

    fn spec() -> TlsSpec {
        TlsSpec {
            sni: "a.test".into(),
            alpn: vec!["h2".into()],
        }
    }

    fn test_ctx() -> BuildCtx {
        BuildCtx::new(
            concord_tls::TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        )
    }

    #[test]
    fn a_client_certificate_path_resolves_inside_the_home_directory_only() {
        let dir = tempfile::tempdir().unwrap();
        let made = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
        let cert_pem = made.cert.pem();
        let key_pem = made.signing_key.serialize_pem();
        std::fs::write(dir.path().join("client.pem"), &cert_pem).unwrap();
        let ctx = test_ctx().with_home(Arc::new(concord_platform::HomeDir::new(dir.path())));
        let tls = |path: &str| TlsOpts {
            enabled: true,
            certificate: path.into(),
            private_key: key_pem.clone(),
            ..TlsOpts::default()
        };
        let options = tls_options(&tls("client.pem"), spec(), &ctx, false).unwrap();
        assert_eq!(options.certificate.as_deref(), Some(cert_pem.as_str()));
        assert_eq!(options.private_key.as_deref(), Some(key_pem.as_str()));
        let outside = dir.path().parent().unwrap().join("id.pem");
        let err = tls_options(&tls(&outside.to_string_lossy()), spec(), &ctx, false).unwrap_err();
        assert!(
            err.to_string().contains("not subpath of home directory"),
            "{err}"
        );
        // A path whose name contains "-----BEGIN" must still go through HomeDir confinement.
        let begin_outside = dir.path().parent().unwrap().join("-----BEGIN-id.pem");
        let err =
            tls_options(&tls(&begin_outside.to_string_lossy()), spec(), &ctx, false).unwrap_err();
        assert!(
            err.to_string().contains("not subpath of home directory"),
            "{err}"
        );
        assert!(tls_options(&tls("mitm/ca.key"), spec(), &ctx, false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn elevated_client_identity_refuses_hard_links_and_symlink_parents() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let made = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
        let pem = made.cert.pem();
        let key_pem = made.signing_key.serialize_pem();
        std::fs::write(dir.path().join("client.pem"), &pem).unwrap();
        std::fs::write(dir.path().join("origin.pem"), &pem).unwrap();
        std::fs::hard_link(dir.path().join("origin.pem"), dir.path().join("hard.pem")).unwrap();
        std::fs::hard_link(
            dir.path().join("origin.pem"),
            dir.path().join("-----BEGIN-hard.pem"),
        )
        .unwrap();
        std::fs::write(outside.path().join("ext.pem"), &pem).unwrap();
        symlink(outside.path(), dir.path().join("linkdir")).unwrap();
        symlink(outside.path(), dir.path().join("-----BEGIN")).unwrap();

        let meta = std::fs::metadata(dir.path()).unwrap();
        let home = Arc::new(concord_platform::HomeDir::with_owner(
            dir.path(),
            meta.uid(),
            meta.gid(),
        ));
        let ctx = test_ctx().with_home(home);
        let tls = |path: &str| TlsOpts {
            enabled: true,
            certificate: path.into(),
            private_key: key_pem.clone(),
            ..TlsOpts::default()
        };

        let ok = tls_options(&tls("client.pem"), spec(), &ctx, false).unwrap();
        assert_eq!(ok.certificate.as_deref(), Some(pem.as_str()));
        for bad in [
            "hard.pem",
            "-----BEGIN-hard.pem",
            "linkdir/ext.pem",
            "-----BEGIN/ext.pem",
        ] {
            assert!(
                tls_options(&tls(bad), spec(), &ctx, false).is_err(),
                "{bad} must be rejected when elevated"
            );
        }
    }

    #[test]
    fn only_a_known_node_fingerprint_counts() {
        assert_eq!(client_fingerprint(""), None);
        assert_eq!(client_fingerprint("nonsense"), None);
        assert_eq!(
            client_fingerprint("chrome"),
            Some(ClientFingerprint::Chrome)
        );
    }

    #[test]
    fn deprecated_names_are_read_as_their_modern_fingerprint() {
        for name in [
            "chrome_psk",
            "chrome_psk_shuffle",
            "chrome_padding_psk_shuffle",
            "chrome_pq",
            "chrome_pq_psk",
        ] {
            assert_eq!(client_fingerprint(name), Some(ClientFingerprint::Chrome));
        }
        assert_eq!(
            client_fingerprint("randomized"),
            Some(ClientFingerprint::Random)
        );
    }

    #[test]
    fn reality_accepts_a_deprecated_fingerprint() {
        let tls = TlsOpts {
            enabled: true,
            client_fingerprint: "chrome_pq".into(),
            reality: Some(RealityOpts {
                public_key: "A".repeat(43),
                short_id: "ab".into(),
                support_x25519_mlkem768: false,
            }),
            ..TlsOpts::default()
        };
        let options = tls_options(&tls, spec(), &test_ctx(), false).unwrap();
        assert_eq!(options.client_fingerprint, Some(ClientFingerprint::Chrome));
        assert!(options.reality.is_some());
    }

    #[test]
    fn reality_needs_tls_and_a_fingerprint() {
        let reality = RealityOpts {
            public_key: "A".repeat(43),
            short_id: "ab".into(),
            support_x25519_mlkem768: false,
        };
        let mut tls = TlsOpts {
            reality: Some(reality),
            ..TlsOpts::default()
        };
        let err = tls_options(&tls, spec(), &test_ctx(), false).unwrap_err();
        assert!(err.to_string().contains("requires TLS"));
        tls.enabled = true;
        let err = tls_options(&tls, spec(), &test_ctx(), false).unwrap_err();
        assert!(err.to_string().contains("client-fingerprint"));
        tls.client_fingerprint = "chrome".into();
        let options = tls_options(&tls, spec(), &test_ctx(), false).unwrap();
        assert!(options.reality.is_some());
    }

    #[test]
    fn a_referenced_file_over_the_resource_limit_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.pem");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(concord_common::budget::DEFAULT_RESOURCE_LIMIT + 1)
            .unwrap();
        let home = Arc::new(concord_platform::HomeDir::new(dir.path()));
        for ctx in [test_ctx(), test_ctx().with_home(home)] {
            let err = ctx
                .read_file("certificate", &path.to_string_lossy())
                .unwrap_err()
                .to_string();
            assert!(err.contains("limit exceeded"), "{err}");
        }
    }

    #[test]
    fn identity_fields_reach_the_tls_options() {
        let tls = TlsOpts {
            enabled: true,
            skip_cert_verify: true,
            fingerprint: "AA:BB".into(),
            ..TlsOpts::default()
        };
        let options = tls_options(&tls, spec(), &test_ctx(), false).unwrap();
        assert!(options.skip_cert_verify);
        assert_eq!(options.fingerprint.as_deref(), Some("AA:BB"));
        assert_eq!(options.server_name.as_deref(), Some("a.test"));
        assert_eq!(options.alpn, ["h2"]);
    }

    #[test]
    fn ech_without_a_config_looks_the_record_up() {
        let tls = |config: &str| TlsOpts {
            enabled: true,
            ech: Some(concord_config::proxy::EchOpts {
                enable: true,
                config: config.to_string(),
                ..Default::default()
            }),
            ..TlsOpts::default()
        };
        assert!(
            tls_options(&tls(""), spec(), &test_ctx(), false)
                .unwrap_err()
                .is_unsupported()
        );
        let options = tls_options(&tls(""), spec(), &test_ctx(), true).unwrap();
        assert!(options.ech_config_list.is_none() && options.ech_lookup.is_some());
        assert!(
            !tls_options(&tls("!"), spec(), &test_ctx(), false)
                .unwrap_err()
                .is_unsupported()
        );
        let options = tls_options(&tls("AQID"), spec(), &test_ctx(), false).unwrap();
        assert_eq!(options.ech_config_list.as_deref(), Some(&[1u8, 2, 3][..]));
        assert!(options.ech_lookup.is_none());
    }

    struct EchRecords(Mutex<Vec<String>>, io::Result<Vec<u8>>);

    #[async_trait]
    impl concord_common::HostResolver for EchRecords {
        async fn lookup(
            &self,
            _: &str,
            _: concord_common::IpVersion,
            _: Initiator,
        ) -> io::Result<concord_common::LookupIps> {
            Err(io::Error::other("no ip lookups here"))
        }

        async fn resolve_ech(&self, host: &str, initiator: Initiator) -> io::Result<Vec<u8>> {
            assert_eq!(initiator, Initiator::Proxy);
            lock(&self.0).push(host.to_string());
            match &self.1 {
                Ok(list) => Ok(list.clone()),
                Err(err) => Err(io::Error::new(err.kind(), err.to_string())),
            }
        }
    }

    async fn handshake_with(
        query_server_name: &str,
        answer: io::Result<Vec<u8>>,
    ) -> (Arc<EchRecords>, io::Result<()>) {
        let tls = TlsOpts {
            enabled: true,
            ech: Some(concord_config::proxy::EchOpts {
                enable: true,
                query_server_name: query_server_name.to_string(),
                ..Default::default()
            }),
            ..TlsOpts::default()
        };
        let connector = connector(
            &tls,
            spec(),
            &BuildCtx::new(
                concord_tls::TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            ),
            true,
        )
        .unwrap();
        let records = Arc::new(EchRecords(Mutex::default(), answer));
        let mut env = crate::testing::test_env();
        env.resolver = records.clone();
        let (near, _far) = tokio::io::duplex(1024);
        let early = connector.connect(Box::new(near), "a.test").await.map(drop);
        assert!(early.is_err(), "no dial scope yet");
        let cx = concord_common::DialCx::new(&env, Initiator::Proxy, None);
        let scope = concord_transport::DialScope::from_cx(&cx);
        let (near, _far) = tokio::io::duplex(1024);
        let result = scope
            .scoped(connector.connect(Box::new(near), "a.test"))
            .await
            .map(drop);
        (records, result)
    }

    #[tokio::test]
    async fn the_lookup_asks_for_the_sni_or_the_query_server_name() {
        let miss = || Err(io::Error::other("no ECH config found in DNS records"));
        let (records, result) = handshake_with("", miss()).await;
        assert_eq!(
            result.unwrap_err().to_string(),
            "resolve ECH config error: no ECH config found in DNS records"
        );
        assert_eq!(*lock(&records.0), ["a.test"]);
        let (records, _) = handshake_with("ech.example.com", miss()).await;
        assert_eq!(*lock(&records.0), ["ech.example.com"]);
    }

    #[tokio::test]
    async fn an_unusable_answer_fails_the_handshake_not_the_build() {
        let (_, result) = handshake_with("", Ok(vec![1, 2, 3])).await;
        assert!(result.unwrap_err().to_string().contains("ech"));
    }

    #[test]
    fn ech_config_decodes_like_go_std_encoding() {
        for (config, expected) in [("AA\r\nAA\n", vec![0, 0, 0]), ("AB==", vec![0])] {
            let tls = TlsOpts {
                enabled: true,
                ech: Some(concord_config::proxy::EchOpts {
                    enable: true,
                    config: config.into(),
                    query_server_name: String::new(),
                }),
                ..TlsOpts::default()
            };
            let options = tls_options(&tls, spec(), &test_ctx(), false).unwrap();
            assert_eq!(options.ech_config_list, Some(expected), "{config:?}");
        }
        for bad in ["AAAA ", "AA"] {
            let tls = TlsOpts {
                enabled: true,
                ech: Some(concord_config::proxy::EchOpts {
                    enable: true,
                    config: bad.into(),
                    query_server_name: String::new(),
                }),
                ..TlsOpts::default()
            };
            let err = tls_options(&tls, spec(), &test_ctx(), false).unwrap_err();
            assert!(
                err.to_string()
                    .contains("base64 decode ech config string failed"),
                "{bad:?}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_dials_keep_per_dial_ech_resolver_under_interleaving() {
        use concord_common::mesh::TAILSCALE;
        use concord_common::{Address, BoxStream, DialCx, NodeDialer, PacketSession};
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        use serde_json::json;
        use tokio::sync::Notify;

        struct GatedHop {
            barred_entered: Arc<Notify>,
            release_barred: Arc<Notify>,
        }

        struct SinkPackets;

        impl PacketSession for SinkPackets {
            fn poll_send_with(
                &self,
                _cx: &mut std::task::Context<'_>,
                _ticket: Option<&mut concord_common::waiters::Ticket>,
                _buf: &mut concord_common::PacketBuf,
                _dst: &Address,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_recv(
                &self,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut concord_common::PacketBuf,
            ) -> std::task::Poll<io::Result<Address>> {
                std::task::Poll::Pending
            }
        }

        #[async_trait]
        impl NodeDialer for GatedHop {
            async fn dial_via(
                &self,
                _name: &str,
                cx: &DialCx<'_>,
                _dst: &Address,
            ) -> io::Result<BoxStream> {
                if cx.barred().is_some() {
                    self.barred_entered.notify_one();
                    self.release_barred.notified().await;
                }
                let (near, _far) = tokio::io::duplex(1024);
                Ok(Box::new(near))
            }

            async fn associate_via(
                &self,
                _name: &str,
                cx: &DialCx<'_>,
                _hint: &Address,
            ) -> io::Result<Arc<dyn PacketSession>> {
                if cx.barred().is_some() {
                    self.barred_entered.notify_one();
                    self.release_barred.notified().await;
                }
                Ok(Arc::new(SinkPackets))
            }
        }

        let configs = [
            (
                "tls",
                json!({
                    "name": "ech-tls",
                    "type": "vless",
                    "server": "127.0.0.1",
                    "port": 443,
                    "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                    "tls": true,
                    "servername": "ech-tls.example",
                    "dialer-proxy": "hop",
                    "ech-opts": { "enable": true }
                }),
                "ech-tls.example",
            ),
            (
                "quic",
                json!({
                    "name": "ech-quic",
                    "type": "hysteria2",
                    "server": "127.0.0.1",
                    "port": 443,
                    "password": "pw",
                    "sni": "ech-quic.example",
                    "dialer-proxy": "hop",
                    "ech-opts": { "enable": true }
                }),
                "ech-quic.example",
            ),
        ];

        for (label, node, expected_sni) in configs {
            let Ok(ProxyParse::Ok(def)) =
                parse_proxy(node.as_object().unwrap(), &Capabilities::full())
            else {
                panic!("{label}: failed to parse");
            };
            let outbound = crate::build_outbound(&def, &test_ctx()).unwrap();
            let barred_entered = Arc::new(Notify::new());
            let release_barred = Arc::new(Notify::new());
            let hop = Arc::new(GatedHop {
                barred_entered: barred_entered.clone(),
                release_barred: release_barred.clone(),
            });

            let ordinary_res = Arc::new(EchRecords(
                Mutex::default(),
                Err(io::Error::other("ordinary-ech")),
            ));
            let barred_res = Arc::new(EchRecords(
                Mutex::default(),
                Err(io::Error::other("barred-ech")),
            ));

            let mut ordinary_env = crate::testing::test_env();
            ordinary_env.nodes = hop.clone();
            ordinary_env.resolver = ordinary_res.clone();

            let mut barred_env = crate::testing::test_env();
            barred_env.nodes = hop;
            barred_env.resolver = barred_res.clone();

            let out_b = outbound.clone();
            let barred_task = tokio::spawn(async move {
                let cx = DialCx::new(&barred_env, Initiator::Direct, None).barring(TAILSCALE);
                out_b
                    .connect(&cx, &Address::new("10.0.0.1", 80))
                    .await
                    .map(drop)
            });

            barred_entered.notified().await;

            let ordinary_cx = DialCx::new(&ordinary_env, Initiator::Direct, None);
            let ord_err = outbound
                .connect(&ordinary_cx, &Address::new("10.0.0.1", 80))
                .await
                .map(drop)
                .unwrap_err();
            assert!(
                ord_err.to_string().contains("ordinary-ech"),
                "{label}: {ord_err}"
            );

            release_barred.notify_one();
            let bar_err = barred_task.await.unwrap().unwrap_err();
            assert!(
                bar_err.to_string().contains("barred-ech"),
                "{label}: {bar_err}"
            );

            assert_eq!(
                *lock(&ordinary_res.0),
                [expected_sni],
                "{label}: ordinary resolver"
            );
            assert_eq!(
                *lock(&barred_res.0),
                [expected_sni],
                "{label}: barred resolver"
            );
        }
    }
}
