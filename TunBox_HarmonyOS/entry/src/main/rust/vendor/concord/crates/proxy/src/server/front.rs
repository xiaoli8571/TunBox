use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::BoxStream;
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_config::listener::{
    HttpCarriers as HttpCarriersDef, Security, TcpSecurity, UserSecurity,
};
use concord_tls::server::TlsServer;
use concord_tls::{Tls13Stream, TlsConn};
use concord_transport::XhttpServer;
use concord_transport::server::{self, AuthHandle, HttpCarriers, OnStream};
use tokio::net::TcpStream;

use super::certs::{CertificateWatches, TlsSetup};
use super::jls::JlsFront;
use super::mux::Mux;
use super::reality::RealityFront;
use super::shadowtls::ShadowFront;
use super::{ServerEnv, ServerError};

/// What lies between an accepted connection and the protocol: TLS, ShadowTLS, REALITY or JLS,
/// then a websocket or gun streams, as the listener's options ask.
pub(super) struct Front {
    security: FrontSecurity,
    carriers: HttpCarriers,
}

enum FrontSecurity {
    Plain,
    Tls {
        server: TlsServer,
        _cert_watches: CertificateWatches,
    },
    Wrap(Wrap),
}

impl Front {
    pub(super) fn build(
        security: &TcpSecurity,
        carriers: &HttpCarriersDef,
        env: &mut ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let xhttp = carriers.xhttp.clone().map(XhttpServer::new);
        let carriers = HttpCarriers {
            ws_path: carriers.ws_path.clone(),
            grpc_service_name: carriers.grpc_service_name.clone(),
            xhttp,
        };
        let security = match security {
            TcpSecurity::Plain => FrontSecurity::Plain,
            TcpSecurity::Tls(tls) => {
                let setup = TlsSetup::new_tcp(tls, env)?;
                let server = TlsServer::new(&setup.options(carriers.alpn()))?;
                FrontSecurity::Tls {
                    server,
                    _cert_watches: setup.watches,
                }
            }
            TcpSecurity::Wrapped(Security::Reality(reality)) => FrontSecurity::Wrap(Wrap::Reality(
                RealityFront::new(reality, env.kept().reality.clone(), env.clock.clone())?,
            )),
            TcpSecurity::Wrapped(Security::WithUser(security)) => {
                FrontSecurity::Wrap(Wrap::WithUser(AuthFront::new(security, env)?))
            }
        };
        Ok(Front { security, carriers })
    }
}

/// A layer in place of the listener's TLS that runs its own handshake against a `dest`.
enum Wrap {
    WithUser(AuthFront),
    Reality(Arc<RealityFront>),
}

/// Authentication-carrying front layer (`shadow-tls` or TCP `jls-config`) for protocols
/// (`shadowsocks`, `snell`) that propagate the outer authenticated user to `IN-USER`.
pub(super) enum AuthFront {
    ShadowTls(Arc<ShadowFront>),
    Jls(Arc<JlsFront>),
}

impl AuthFront {
    pub(super) fn new(
        security: &UserSecurity,
        env: &mut ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        Ok(match security {
            UserSecurity::ShadowTls(shadow) => Self::ShadowTls(ShadowFront::new(shadow)),
            UserSecurity::Jls(jls) => Self::Jls(JlsFront::new(jls, env.kept().jls.clone())?),
        })
    }

    pub(super) fn serve<F, Fut>(
        &self,
        stream: TcpStream,
        src: SocketAddr,
        cx: Arc<InboundCx>,
        then: F,
    ) -> ServeFuture
    where
        F: FnOnce(BoxStream, Option<Arc<str>>, Arc<InboundCx>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        match self {
            AuthFront::ShadowTls(shadow) => shadow.clone().serve(stream, src, cx, then),
            AuthFront::Jls(jls) => jls.clone().serve(stream, src, cx, |stream, user, cx| {
                then(Box::new(stream), Some(user), cx)
            }),
        }
    }
}

/// One protocol connection over a stream the front opened. It reads the request under its
/// own bound and hands the flow on.
pub(super) trait Conn: Send + Sync + 'static {
    fn mux(&self) -> Mux;

    /// `auth` is settled once the protocol's own header authenticates the stream.
    fn handle(
        self: Arc<Self>,
        stream: BoxStream,
        auth: AuthHandle,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture;

    /// Whether the listener's TLS, when nothing is carried over it, comes to
    /// [`Conn::handle_tls`] with its own record layer, for a protocol that may take the
    /// transport beneath (XTLS Vision). The others use `TlsServer::accept` (tokio-rustls
    /// without `ech-key`, or BoringSSL handed off to Concord's record layer — retaining
    /// BoringSSL's own record layer when handoff is unavailable — with `ech-key`).
    fn takes_records(&self) -> bool {
        false
    }

    fn handle_tls(
        self: Arc<Self>,
        tls: TlsConn,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture {
        self.handle(Box::new(tls), AuthHandle::noop(), peer, cx, mux)
    }
}

pub(super) struct Fronted<C> {
    front: Front,
    conn: Arc<C>,
}

impl<C: Conn> Fronted<C> {
    pub(super) fn service(front: Front, conn: C) -> Arc<dyn StreamService> {
        Arc::new(Fronted {
            front,
            conn: Arc::new(conn),
        })
    }
}

impl<C: Conn> StreamService for Fronted<C> {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let plain_socket = !matches!(self.front.security, FrontSecurity::Tls { .. });
            let attach_socket = self.front.carriers.is_empty() && plain_socket;
            let mux = if attach_socket {
                self.conn.mux().with_socket(&stream)
            } else {
                self.conn.mux()
            };
            let stream: BoxStream = match &self.front.security {
                FrontSecurity::Wrap(wrap) => {
                    match wrap {
                        Wrap::WithUser(AuthFront::ShadowTls(shadow)) => {
                            shadow
                                .clone()
                                .serve(stream, peer.src, cx, move |stream, _, cx| {
                                    self.carry(stream, peer, cx, mux)
                                })
                                .await;
                        }
                        Wrap::Reality(reality) => {
                            reality
                                .clone()
                                .serve(stream, peer.src, cx, move |stream, cx| {
                                    self.tls13(stream, peer, cx, mux)
                                })
                                .await;
                        }
                        Wrap::WithUser(AuthFront::Jls(jls)) => {
                            jls.clone()
                                .serve(stream, peer.src, cx, move |stream, _, cx| {
                                    self.tls13(stream, peer, cx, mux)
                                })
                                .await;
                        }
                    }
                    return;
                }
                FrontSecurity::Tls { server: tls, .. } if self.takes_records() => {
                    if let Ok(tls) = tls.accept_records(Box::new(stream)).await {
                        self.conn.clone().handle_tls(tls, peer, cx, mux).await;
                    }
                    return;
                }
                FrontSecurity::Tls { server: tls, .. } => match tls.accept(stream).await {
                    Ok(tls) => Box::new(tls),
                    Err(_) => return,
                },
                FrontSecurity::Plain => Box::new(stream),
            };
            self.carry(stream, peer, cx, mux).await;
        })
    }
}

pub(super) fn authenticated<T>(
    outcome: std::io::Result<concord_tls::server::ServeOutcome<T>>,
    protocol: &'static str,
) -> Option<T> {
    use concord_tls::server::ServeOutcome;
    match outcome {
        Ok(ServeOutcome::Established(stream)) => Some(stream),
        Ok(ServeOutcome::Relayed) => None,
        Err(err) => {
            tracing::debug!("{protocol}: {err}");
            None
        }
    }
}

impl<C: Conn> Fronted<C> {
    fn takes_records(&self) -> bool {
        self.front.carriers.is_empty() && self.conn.takes_records()
    }

    async fn tls13(self: Arc<Self>, stream: Tls13Stream, peer: Peer, cx: Arc<InboundCx>, mux: Mux) {
        if self.takes_records() {
            let tls = TlsConn::Tls13(Box::new(stream));
            self.conn.clone().handle_tls(tls, peer, cx, mux).await;
        } else {
            self.carry(Box::new(stream), peer, cx, mux).await;
        }
    }

    async fn carry(self: Arc<Self>, stream: BoxStream, peer: Peer, cx: Arc<InboundCx>, mux: Mux) {
        if self.front.carriers.is_empty() {
            let conn = self.conn.clone();
            conn.handle(stream, AuthHandle::noop(), peer, cx, mux).await;
            return;
        }
        let conn = self.conn.clone();
        let carried = cx.clone();
        let on_stream: OnStream = Arc::new(move |stream, auth| {
            carried.tasks.spawn(conn.clone().handle(
                stream,
                auth,
                peer,
                carried.clone(),
                mux.clone(),
            ));
        });
        let _ = server::accept(stream, &self.front.carriers, &cx.tasks, on_stream).await;
    }
}

/// A stream-up upload is answered to its end only once its protocol settled the session,
/// and is reset otherwise (`transport/src/xhttp/server/h2.rs`).
#[cfg(test)]
pub(super) mod carried_testing {
    use bytes::Bytes;
    use concord_config::listener::XhttpServer as XhttpOptions;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::server::quic_testing::{Flows, inbound_cx};

    /// Sends `request` as one stream-up session through the front. Returns whether the
    /// upload's response ended cleanly and how many flows were delivered.
    pub(in crate::server) async fn session(conn: impl Conn, request: Vec<u8>) -> (bool, usize) {
        session_as(conn, |mut stream| async move {
            stream.write_all(&request).await.unwrap();
            stream
        })
        .await
    }

    /// [`session`] with `client` speaking over the carried stream, which it hands back to
    /// keep open.
    pub(in crate::server) async fn session_as<F>(
        conn: impl Conn,
        client: impl FnOnce(BoxStream) -> F,
    ) -> (bool, usize)
    where
        F: Future<Output = BoxStream>,
    {
        let front = Front {
            security: FrontSecurity::Plain,
            carriers: HttpCarriers {
                ws_path: None,
                grpc_service_name: None,
                xhttp: Some(XhttpServer::new(XhttpOptions::default())),
            },
        };
        let flows = Arc::new(Flows::default());
        let cx = inbound_cx(flows.clone());
        let (socket, server) = concord_test_support::tcp_pair().await;
        let peer = Peer {
            src: socket.local_addr().unwrap(),
            local: server.local_addr().unwrap(),
        };
        tokio::spawn(Fronted::service(front, conn).serve(server, peer, cx));
        let (mut h2, connection) = h2::client::handshake(socket).await.unwrap();
        tokio::spawn(connection);
        let referer = format!("http://x/?x_padding={}", "X".repeat(200));
        let builder = |method: &str, uri: &str| {
            http::Request::builder()
                .method(method)
                .uri(uri)
                .header("referer", referer.as_str())
                .body(())
                .unwrap()
        };
        let (download, _) = h2
            .send_request(builder("GET", "http://x/sid"), true)
            .unwrap();
        let mut download = download.await.unwrap().into_body();
        let (upload, mut send) = h2
            .send_request(builder("POST", "http://x/sid"), false)
            .unwrap();
        let (mine, theirs) = tokio::io::duplex(1 << 16);
        let (mut sent, mut received) = tokio::io::split(theirs);
        tokio::spawn(async move {
            while let Some(Ok(chunk)) = download.data().await {
                download
                    .flow_control()
                    .release_capacity(chunk.len())
                    .unwrap();
                if received.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok(n @ 1..) = sent.read(&mut buffer).await {
                if send
                    .send_data(Bytes::copy_from_slice(&buffer[..n]), false)
                    .is_err()
                {
                    break;
                }
            }
            std::future::pending::<()>().await;
        });
        let _open = tokio::time::timeout(std::time::Duration::from_secs(5), client(Box::new(mine)))
            .await
            .expect("the client speaks");
        let upload = upload.await.unwrap();
        assert_eq!(upload.status(), 200);
        let mut body = upload.into_body();
        let clean = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(chunk) = body.data().await {
                let Ok(chunk) = chunk else {
                    return false;
                };
                body.flow_control().release_capacity(chunk.len()).unwrap();
            }
            true
        })
        .await
        .expect("the session ends");
        (clean, flows.opened().len())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use concord_config::listener::{MuxBrutal, MuxServer};
    use concord_test_support::tcp_pair;
    use concord_tls::server::{Certs, ClientAuth, ServerOptions};

    use concord_config::listener::{
        ShadowTlsHandshake, ShadowTlsServer as ShadowTlsDef, WildcardSni,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::mux::MuxServe;
    use super::super::quic_testing::{Flows, SHADOW_TLS_V1_RECORDS, inbound_cx};
    use super::super::shadowtls::ShadowFront;
    use super::*;
    use crate::util::lock;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Handed {
        Stream,
        Records,
    }

    struct Seen {
        serve: Arc<MuxServe>,
        records: bool,
        got: Arc<Mutex<Vec<(Handed, bool)>>>,
    }

    impl Seen {
        fn note(&self, handed: Handed, mux: &Mux) -> ServeFuture {
            let has_socket = matches!(mux, Mux::Sing(_, Some(_)) | Mux::SingUot(_, Some(_)));
            lock(&self.got).push((handed, has_socket));
            Box::pin(async {})
        }
    }

    impl Conn for Seen {
        fn mux(&self) -> Mux {
            Mux::sing_mux_uot(self.serve.clone())
        }

        fn handle(
            self: Arc<Self>,
            _: BoxStream,
            _: AuthHandle,
            _: Peer,
            _: Arc<InboundCx>,
            mux: Mux,
        ) -> ServeFuture {
            self.note(Handed::Stream, &mux)
        }

        fn takes_records(&self) -> bool {
            self.records
        }

        fn handle_tls(
            self: Arc<Self>,
            _: TlsConn,
            _: Peer,
            _: Arc<InboundCx>,
            mux: Mux,
        ) -> ServeFuture {
            self.note(Handed::Records, &mux)
        }
    }

    fn tls_front() -> ((TlsServer, CertificateWatches), tokio_rustls::TlsConnector) {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certs = Certs::new(
            made.cert.pem().as_bytes(),
            made.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let certs = Arc::new(certs);
        let server = TlsServer::new(&ServerOptions {
            certs: certs.clone(),
            client_auth: ClientAuth::None,
            client_ca_pem: None,
            alpn: Vec::new(),
        })
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        ((server, CertificateWatches::default()), connector)
    }

    /// What a listener with Brutal on hands its protocol for one connection, and whether the
    /// mux it hands with it may run Brutal.
    fn brutal() -> Arc<MuxServe> {
        MuxServe::new(&MuxServer {
            brutal: Some(MuxBrutal {
                up: "10 Mbps".into(),
                down: "10 Mbps".into(),
            }),
            ..MuxServer::default()
        })
    }

    fn peer_of(served: &TcpStream) -> Peer {
        Peer {
            src: served.peer_addr().unwrap(),
            local: served.local_addr().unwrap(),
        }
    }

    async fn handed(tls: bool, records: bool) -> Vec<(Handed, bool)> {
        let got = Arc::new(Mutex::new(Vec::new()));
        let conn = Seen {
            serve: brutal(),
            records,
            got: got.clone(),
        };
        let (front_tls, connector) = if tls {
            let (front, connector) = tls_front();
            (Some(front), Some(connector))
        } else {
            (None, None)
        };
        let front = Front {
            security: front_tls.map_or(FrontSecurity::Plain, |(tls, certs)| FrontSecurity::Tls {
                server: tls,
                _cert_watches: certs,
            }),
            carriers: HttpCarriers::default(),
        };
        let service = Fronted::service(front, conn);
        let (client, served) = tcp_pair().await;
        let peer = peer_of(&served);
        let cx = inbound_cx(Arc::new(Flows::default()));
        let secure = async move {
            let connector = connector?;
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            Some(connector.connect(name, client).await.unwrap())
        };
        let (secured, ()) = tokio::join!(secure, service.serve(served, peer, cx));
        drop(secured);
        std::mem::take(&mut *lock(&got))
    }

    #[tokio::test]
    async fn only_a_bare_connection_hands_a_mux_that_may_run_brutal() {
        assert_eq!(handed(false, false).await, [(Handed::Stream, cfg!(unix))]);
        assert_eq!(handed(true, false).await, [(Handed::Stream, false)]);
    }

    #[tokio::test]
    async fn a_protocol_that_takes_records_gets_the_listeners_tls_as_records() {
        assert_eq!(handed(true, true).await, [(Handed::Records, false)]);
        assert_eq!(handed(false, true).await, [(Handed::Stream, cfg!(unix))]);
    }

    #[tokio::test]
    async fn a_connection_past_shadow_tls_hands_a_mux_that_may_run_brutal() {
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shadow_tls = ShadowFront::new(&ShadowTlsDef {
            version: 1,
            password: String::new(),
            users: Vec::new(),
            handshake: ShadowTlsHandshake {
                dest: decoy.local_addr().unwrap().to_string(),
                proxy: String::new(),
            },
            handshake_for_server_name: Default::default(),
            strict_mode: false,
            wildcard_sni: WildcardSni::Off,
        });
        let got = Arc::new(Mutex::new(Vec::new()));
        let conn = Seen {
            serve: brutal(),
            records: false,
            got: got.clone(),
        };
        let front = Front {
            security: FrontSecurity::Wrap(Wrap::WithUser(AuthFront::ShadowTls(shadow_tls))),
            carriers: HttpCarriers::default(),
        };
        let flows = Arc::new(Flows::default());
        flows.forward();
        let (mut client, served) = tcp_pair().await;
        let peer = peer_of(&served);
        let admission = Fronted::service(front, conn).serve(served, peer, inbound_cx(flows));
        tokio::time::pause();
        assert!(
            tokio::time::timeout(concord_common::serve::HANDSHAKE_TIMEOUT, admission)
                .await
                .is_err()
        );
        tokio::time::resume();
        client.write_all(&SHADOW_TLS_V1_RECORDS).await.unwrap();
        let (mut upstream, _) = decoy.accept().await.unwrap();
        let mut relayed = [0; SHADOW_TLS_V1_RECORDS.len()];
        upstream.read_exact(&mut relayed).await.unwrap();
        upstream.write_all(&SHADOW_TLS_V1_RECORDS).await.unwrap();
        client.read_exact(&mut relayed).await.unwrap();
        assert!(concord_test_support::eventually(|| !lock(&got).is_empty()).await);
        assert_eq!(*lock(&got), [(Handed::Stream, cfg!(unix))]);
    }
}
