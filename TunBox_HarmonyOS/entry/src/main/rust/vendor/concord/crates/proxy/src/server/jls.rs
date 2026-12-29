//! A listener's `jls-config` in front of its TCP protocol (`transport/jls/jls.go`).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::Address;
use concord_common::serve::{HANDSHAKE_TIMEOUT, InboundCx, ServeFuture};
use concord_config::listener::JlsServer as JlsDef;
use concord_tls::server::{JlsReplays, JlsServer, JlsServerOptions};
use concord_tls::{JlsAuth, Tls13Stream};
use tokio::net::TcpStream;

use super::front::authenticated;
use super::{ServerError, certs, inner};

pub(super) struct JlsFront {
    server: JlsServer,
    dest: Address,
    proxy: Option<Arc<str>>,
}

impl JlsFront {
    pub(super) fn new(def: &JlsDef, replays: Arc<JlsReplays>) -> Result<Arc<Self>, ServerError> {
        let (cert_der, cert_key) = certs::jls_p256()?;
        let users = def
            .users
            .iter()
            .map(|u| JlsAuth {
                username: u.username.clone(),
                password: u.password.clone(),
            })
            .collect();
        let options = JlsServerOptions {
            users,
            server_name: def.sni.clone(),
            alpn: def.alpn.clone(),
            rate_limit_bps: def.rate_limit,
            cert_der,
            cert_key,
        };
        let server = JlsServer::new(options, replays)
            .map_err(|err| ServerError::Invalid(err.to_string()))?;
        Ok(Arc::new(JlsFront {
            server,
            dest: def.dest.clone(),
            proxy: (!def.proxy.is_empty()).then(|| Arc::from(def.proxy.as_str())),
        }))
    }

    /// Runs the JLS server handshake. The returned future ends once the client is admitted or
    /// not, which is as long as the listener holds its handshake permit; the rest runs on
    /// `cx.tasks`. `dest` is dialed lazily through an inner flow only when a client fails
    /// authentication and falls back (`transport/jls/jls.go:213-224`).
    pub(super) fn serve<F, Fut>(
        self: Arc<Self>,
        stream: TcpStream,
        src: SocketAddr,
        cx: Arc<InboundCx>,
        then: F,
    ) -> ServeFuture
    where
        F: FnOnce(Tls13Stream, Arc<str>, Arc<InboundCx>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Box::pin(async move {
            let tasks = cx.tasks.clone();
            let dial_cx = cx.clone();
            let dst = self.dest.clone();
            let proxy = self.proxy.clone();
            let dial_dest = move || async move { Ok(inner::dial(&dial_cx, dst, proxy, Some(src))) };
            let rest = match self.server.admit(Box::new(stream), dial_dest).await {
                Ok(rest) => rest,
                Err(err) => {
                    tracing::debug!("jls: {err}");
                    return;
                }
            };
            tasks.spawn(async move {
                if let Some(accepted) = authenticated(rest.await, "jls") {
                    let _ = tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        then(accepted.stream, accepted.user, cx),
                    )
                    .await;
                }
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use concord_common::InboundKind;
    use concord_config::listener::{JlsUser, UserSecurity};
    use concord_test_support::tcp_pair;
    use concord_tls::{ClientFingerprint, TlsConnector, TlsOptions, TrustStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::front::AuthFront;
    use super::super::quic_testing::{Flows, inbound_cx};
    use super::super::{Carried, Keep, ServerEnv};
    use super::*;

    fn def(dest: String) -> JlsDef {
        JlsDef {
            dest: Address::parse(&dest).unwrap(),
            sni: "jls.test".into(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            users: vec![JlsUser {
                username: "alice".into(),
                password: "secret".into(),
            }],
            rate_limit: 0,
            proxy: "out".into(),
        }
    }

    #[tokio::test]
    async fn stranger_reaches_dest_through_inner_flow_while_authed_client_never_dials_dest() {
        let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flows = Arc::new(Flows::default());
        flows.forward();
        let cx = inbound_cx(flows.clone());
        let front =
            JlsFront::new(&def(dest.local_addr().unwrap().to_string()), Arc::default()).unwrap();

        // 1) Authenticated JLS client succeeds and opens ZERO inner flows to dest.
        let (client, served) = tcp_pair().await;
        let src = served.peer_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let admission =
            front
                .clone()
                .serve(served, src, cx.clone(), |mut stream, user, _| async move {
                    let mut got = [0u8; 4];
                    stream.read_exact(&mut got).await.unwrap();
                    stream.write_all(b"pong").await.unwrap();
                    stream.flush().await.unwrap();
                    let _ = tx.send((user, got));
                });
        tokio::spawn(admission);

        let opts = TlsOptions {
            jls: Some(JlsAuth {
                username: "alice".into(),
                password: "secret".into(),
            }),
            client_fingerprint: Some(ClientFingerprint::Chrome),
            ..TlsOptions::default()
        };
        let connector = TlsConnector::new(opts, TrustStore::new(b"", Vec::new())).unwrap();
        let mut tls = connector
            .connect(Box::new(client), "jls.test")
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        let (user, got) = rx.await.unwrap();
        assert_eq!(&*user, "alice");
        assert_eq!(&got, b"ping");
        assert!(
            flows.opened().is_empty(),
            "authenticated JLS client must never dial dest"
        );

        // 2) Stranger reaches dest through an Inner flow with exact bytes relayed.
        let (mut stranger, served) = tcp_pair().await;
        let src = served.peer_addr().unwrap();
        let admission = front.serve(served, src, cx, |_, _, _| async {
            panic!("stranger got past JLS")
        });
        stranger.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), admission)
            .await
            .expect("the fallback relay must not hold the admission future");
        let (mut far, _) = tokio::time::timeout(Duration::from_secs(5), dest.accept())
            .await
            .unwrap()
            .unwrap();
        let mut req = [0u8; 18];
        far.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"GET / HTTP/1.1\r\n\r\n");
        far.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let mut resp = [0u8; 19];
        stranger.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(flows.opened().len(), 1);
        assert_eq!(flows.kinds(), [InboundKind::Inner]);
        assert_eq!(flows.sources(), [src]);
    }

    /// The listener's handshake permit lives as long as the future it is handed.
    #[tokio::test]
    async fn every_connection_awaiting_admission_keeps_its_serve_future_pending() {
        let cx = inbound_cx(Arc::new(Flows::default()));
        let front = JlsFront::new(&def("127.0.0.1:9".into()), Arc::default()).unwrap();
        let mut waiting = Vec::new();
        for _ in 0..2 {
            let (mut client, served) = tcp_pair().await;
            let src = served.peer_addr().unwrap();
            client.write_all(&[22, 3, 1, 0, 64]).await.unwrap();
            let admission = front
                .clone()
                .serve(served, src, cx.clone(), |_, _, _| async {
                    panic!("half a ClientHello got past JLS")
                });
            waiting.push((client, tokio::spawn(admission)));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            waiting
                .iter()
                .all(|(_, admission)| !admission.is_finished())
        );
        for (client, admission) in waiting {
            drop(client);
            tokio::time::timeout(Duration::from_secs(5), admission)
                .await
                .unwrap()
                .unwrap();
        }
    }

    /// A listener rebuilt under its name keeps the replay filter.
    #[test]
    fn a_listener_built_again_shares_the_hellos_its_name_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut carried = Carried::default();
        let keep = Keep::Named("in".into());
        let mut env = ServerEnv {
            home: &Arc::new(concord_platform::HomeDir::new(dir.path())),
            tasks: &crate::testing::test_tasks(),
            keep: &keep,
            installed: &Carried::default(),
            carried: &mut carried,
            clock: &Arc::default(),
            resolver: None,
            trust: None,
        };
        let security = UserSecurity::Jls(def("a.test:443".into()));
        let first = AuthFront::new(&security, &mut env).unwrap();
        let again = AuthFront::new(&security, &mut env).unwrap();
        assert_eq!(Arc::strong_count(&carried.of(&keep).jls), 3);
        drop((first, again));
    }

    #[test]
    fn random_p256_cert_has_serial_one_and_empty_dn() {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, UnparsedPublicKey,
        };
        use rcgen::{KeyPair, PublicKeyData};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use time::OffsetDateTime;

        const YEAR: i64 = 365 * 86_400;

        let before = OffsetDateTime::now_utc().unix_timestamp();
        let (der, key) = certs::jls_p256().unwrap();
        let after = OffsetDateTime::now_utc().unix_timestamp();
        let (other_der, other_key) = certs::jls_p256().unwrap();
        assert_ne!(der, other_der);
        assert_ne!(key, other_key);

        let (rest, cert) = x509_parser::prelude::parse_x509_certificate(&der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(cert.raw_serial(), [1]);
        assert!(cert.subject().iter().next().is_none());
        assert!(cert.issuer().iter().next().is_none());
        assert!(cert.extensions().is_empty());
        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.2"
        );
        assert_eq!(
            cert.public_key().algorithm.algorithm.to_id_string(),
            "1.2.840.10045.2.1"
        );
        let curve = cert
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .unwrap()
            .as_oid()
            .unwrap()
            .to_id_string();
        assert_eq!(curve, "1.2.840.10045.3.1.7");
        UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1,
            cert.public_key().subject_public_key.as_ref(),
        )
        .verify(cert.tbs_certificate.as_ref(), cert.signature_value.as_ref())
        .unwrap();

        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &key).unwrap();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let parsed_key = KeyPair::try_from(&key_der).unwrap();
        assert_eq!(parsed_key.subject_public_key_info(), cert.public_key().raw);

        let nb = cert.validity().not_before.timestamp();
        let na = cert.validity().not_after.timestamp();
        assert!(nb >= before - YEAR - 1 && nb <= after - YEAR + 1);
        assert!(na >= before + YEAR - 1 && na <= after + YEAR + 1);
        assert_eq!(na - nb, 2 * YEAR);
    }
}
