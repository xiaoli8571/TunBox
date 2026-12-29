use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use concord_common::serve::InboundCx;
use concord_common::{Address, BoxStream};
use concord_platform::HomeDir;
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::time::timeout;

use super::{
    CONNECT_RESP_TIMEOUT, CONTROL_TIMEOUT, DEFAULT_TTL_SECS, DEREGISTER_TIMEOUT, MAX_CONTROL_BODY,
    RealmConfig,
};
use crate::hysteria2::realm::control::{path_escape, status_error};
use crate::server::{ServerError, inner};

#[derive(Debug)]
pub(super) enum ControlError {
    Status { status: u16, err: io::Error },
    Io(io::Error),
}

impl ControlError {
    pub(super) fn is_session_lost(&self) -> bool {
        matches!(
            self,
            ControlError::Status {
                status: 401 | 404,
                ..
            }
        )
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::Status { err, .. } | ControlError::Io(err) => err.fmt(f),
        }
    }
}

impl From<io::Error> for ControlError {
    fn from(err: io::Error) -> Self {
        ControlError::Io(err)
    }
}

pub(super) struct ControlClient {
    cfg: Arc<RealmConfig>,
    cx: Arc<InboundCx>,
}

impl ControlClient {
    pub(super) fn new(cfg: Arc<RealmConfig>, cx: Arc<InboundCx>) -> Self {
        ControlClient { cfg, cx }
    }

    async fn dial(&self) -> io::Result<BoxStream> {
        let addr = Address::new(&self.cfg.target.host, self.cfg.target.port);
        if self.cfg.target.https {
            let tls = self
                .cfg
                .tls
                .connect_dialing(
                    || {
                        let stream =
                            inner::dial(&self.cx, addr.clone(), self.cfg.proxy.clone(), None);
                        async move { Ok(stream) }
                    },
                    &self.cfg.target.host,
                )
                .await?;
            Ok(Box::new(tls))
        } else {
            Ok(inner::dial(&self.cx, addr, self.cfg.proxy.clone(), None))
        }
    }

    async fn send_http(
        &self,
        method: Method,
        path: &str,
        bearer: &str,
        body: Bytes,
    ) -> io::Result<(StatusCode, Bytes)> {
        let io = self.dial().await?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(|err| io::Error::other(format!("realm http1 handshake: {err}")))?;
        self.cx.tasks.spawn(async move {
            let _ = conn.await;
        });
        let uri = format!("{}{path}", self.cfg.target.prefix);
        let mut builder = Request::builder()
            .method(method)
            .uri(&uri)
            .header(HOST, &self.cfg.target.authority);
        if !bearer.is_empty() {
            builder = builder.header(AUTHORIZATION, format!("Bearer {bearer}"));
        }
        if !body.is_empty() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        let req = builder
            .body(Full::new(body))
            .map_err(|err| io::Error::other(format!("realm build request: {err}")))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| io::Error::other(format!("realm send request: {err}")))?;
        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), MAX_CONTROL_BODY)
            .collect()
            .await
            .map_err(|err| io::Error::other(format!("realm read body: {err}")))?
            .to_bytes();
        Ok((status, bytes))
    }

    pub(super) async fn register(
        &self,
        addrs: &[SocketAddr],
    ) -> Result<(String, u64), ControlError> {
        let body = json!({
            "addresses": addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        })
        .to_string();
        let path = format!("/v1/{}", path_escape(&self.cfg.realm_id));
        let (status, resp) = timeout(
            CONTROL_TIMEOUT,
            self.send_http(Method::POST, &path, &self.cfg.token, Bytes::from(body)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm register timed out"))??;
        if !status.is_success() {
            let code = status.as_u16();
            return Err(ControlError::Status {
                status: code,
                err: status_error(code, &resp),
            });
        }
        let val: Value = serde_json::from_slice(&resp)
            .map_err(|err| io::Error::other(format!("decode register response: {err}")))?;
        let sid = val
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::other("register response missing session_id"))?
            .to_owned();
        let ttl = val
            .get("ttl")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_TTL_SECS);
        Ok((sid, ttl))
    }

    pub(super) async fn heartbeat(
        &self,
        sid: &str,
        updated: Option<&[SocketAddr]>,
    ) -> Result<u64, ControlError> {
        let body = match updated {
            Some(addrs) => Bytes::from(
                json!({ "addresses": addrs.iter().map(ToString::to_string).collect::<Vec<_>>() })
                    .to_string(),
            ),
            None => Bytes::new(),
        };
        let path = format!("/v1/{}/heartbeat", path_escape(&self.cfg.realm_id));
        let (status, resp) = timeout(
            CONTROL_TIMEOUT,
            self.send_http(Method::POST, &path, sid, body),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm heartbeat timed out"))??;
        if !status.is_success() {
            let code = status.as_u16();
            return Err(ControlError::Status {
                status: code,
                err: status_error(code, &resp),
            });
        }
        let ttl = serde_json::from_slice::<Value>(&resp)
            .ok()
            .and_then(|v| v.get("ttl").and_then(Value::as_u64))
            .unwrap_or(DEFAULT_TTL_SECS);
        Ok(ttl)
    }

    pub(super) async fn deregister(&self, sid: &str) {
        if sid.is_empty() {
            return;
        }
        let path = format!("/v1/{}", path_escape(&self.cfg.realm_id));
        let _ = timeout(
            DEREGISTER_TIMEOUT,
            self.send_http(Method::DELETE, &path, sid, Bytes::new()),
        )
        .await;
    }

    pub(super) async fn post_connects(
        &self,
        sid: &str,
        nonce_hex: &str,
        addrs: &[SocketAddr],
    ) -> io::Result<()> {
        let path = format!(
            "/v1/{}/connects/{}",
            path_escape(&self.cfg.realm_id),
            path_escape(nonce_hex)
        );
        let body = Bytes::from(
            json!({ "addresses": addrs.iter().map(ToString::to_string).collect::<Vec<_>>() })
                .to_string(),
        );
        let _ = timeout(
            CONNECT_RESP_TIMEOUT,
            self.send_http(Method::POST, &path, sid, body),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm connects timed out"))??;
        Ok(())
    }

    pub(super) async fn open_sse(&self, session_id: &str) -> io::Result<Incoming> {
        let io = self.dial().await?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(io))
            .await
            .map_err(|err| io::Error::other(format!("realm sse handshake: {err}")))?;
        self.cx.tasks.spawn(async move {
            let _ = conn.await;
        });
        let uri = format!(
            "{}/v1/{}/events",
            self.cfg.target.prefix,
            path_escape(&self.cfg.realm_id)
        );
        let req = Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .header(HOST, &self.cfg.target.authority)
            .header(AUTHORIZATION, format!("Bearer {session_id}"))
            .header(ACCEPT, "text/event-stream")
            .body(Full::new(Bytes::new()))
            .map_err(|err| io::Error::other(format!("realm build sse request: {err}")))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|err| io::Error::other(format!("realm send sse request: {err}")))?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = Limited::new(resp.into_body(), MAX_CONTROL_BODY)
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            return Err(status_error(status, &body));
        }
        Ok(resp.into_body())
    }
}

pub(super) fn build_tls(
    opts: &concord_config::proxy::Hysteria2Realm,
    home: &Arc<HomeDir>,
    trust: Option<&Arc<TrustStore>>,
) -> Result<TlsConnector, ServerError> {
    let mut tls_opts = TlsOptions {
        server_name: (!opts.sni.is_empty()).then(|| opts.sni.clone()),
        skip_cert_verify: opts.skip_cert_verify,
        name_cert_verify: (!opts.name_cert_verify.is_empty())
            .then(|| opts.name_cert_verify.clone()),
        fingerprint: (!opts.fingerprint.is_empty()).then(|| opts.fingerprint.clone()),
        alpn: vec!["http/1.1".into()],
        ..TlsOptions::default()
    };
    if !opts.certificate.is_empty() && !opts.private_key.is_empty() {
        tls_opts.certificate = Some(
            crate::ctx::read_pem_or_file(
                Some(home),
                &opts.certificate,
                concord_tls::has_certificate_pem,
            )
            .map_err(|source| ServerError::File {
                diagnostic_name: opts.certificate.clone(),
                source,
            })?,
        );
        tls_opts.private_key = Some(
            crate::ctx::read_pem_or_file(
                Some(home),
                &opts.private_key,
                concord_tls::has_private_key_pem,
            )
            .map_err(|source| ServerError::File {
                diagnostic_name: opts.private_key.clone(),
                source,
            })?,
        );
    }
    let store = trust
        .cloned()
        .unwrap_or_else(|| TrustStore::new(&[], Vec::new()));
    TlsConnector::new(tls_opts, store)
        .map_err(|err| ServerError::Invalid(format!("realm-opts TLS: {err}")))
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    #[test]
    fn elevated_realm_resolve_pem_refuses_hard_links_and_symlink_parents() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let made = rcgen::generate_simple_self_signed(vec!["realm.test".into()]).unwrap();
        let pem = made.cert.pem();
        let key_pem = made.signing_key.serialize_pem();
        std::fs::write(dir.path().join("cert.pem"), &pem).unwrap();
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
        let home = Arc::new(HomeDir::with_owner(dir.path(), meta.uid(), meta.gid()));
        let opts = |cert: &str, key: &str| concord_config::proxy::Hysteria2Realm {
            certificate: cert.into(),
            private_key: key.into(),
            ..Default::default()
        };

        assert!(build_tls(&opts("cert.pem", &key_pem), &home, None).is_ok());
        assert!(build_tls(&opts(&pem, &key_pem), &home, None).is_ok());
        for bad in [
            "hard.pem",
            "-----BEGIN-hard.pem",
            "linkdir/ext.pem",
            "-----BEGIN/ext.pem",
            &outside.path().join("ext.pem").to_string_lossy(),
        ] {
            assert!(
                build_tls(&opts(bad, &key_pem), &home, None).is_err(),
                "{bad} must be rejected when elevated"
            );
        }
    }
}
