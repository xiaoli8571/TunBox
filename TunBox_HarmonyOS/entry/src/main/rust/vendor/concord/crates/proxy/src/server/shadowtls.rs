//! A listener's `shadow-tls` in front of its protocol (`listener/shadowtls/listener.go`).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::serve::{HANDSHAKE_TIMEOUT, InboundCx, ServeFuture};
use concord_common::{Address, BoxStream};
use concord_config::listener::{
    ShadowTlsHandshake, ShadowTlsServer as ShadowTlsDef, WildcardSni as WildcardDef,
};
use concord_transport::{
    HandshakeTarget, ShadowTlsServer, ShadowTlsServerOptions, ShadowTlsUser, ShadowTlsVersion,
    WildcardSni,
};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

use super::{inner, user};

pub(super) struct ShadowFront(ShadowTlsServer);

impl ShadowFront {
    pub(super) fn new(def: &ShadowTlsDef) -> Arc<Self> {
        let target = |handshake: &ShadowTlsHandshake| HandshakeTarget {
            server: handshake.dest.clone(),
            proxy: (!handshake.proxy.is_empty()).then(|| Arc::from(handshake.proxy.as_str())),
        };
        let version = match def.version {
            1 => ShadowTlsVersion::V1,
            2 => ShadowTlsVersion::V2,
            _ => ShadowTlsVersion::V3,
        };
        Arc::new(ShadowFront(ShadowTlsServer::new(ShadowTlsServerOptions {
            version,
            password: def.password.clone(),
            users: def
                .users
                .iter()
                .map(|(name, password)| ShadowTlsUser {
                    name: name.clone(),
                    password: password.clone(),
                })
                .collect(),
            handshake: target(&def.handshake),
            handshake_for_server_name: def
                .handshake_for_server_name
                .iter()
                .map(|(name, handshake)| (name.clone(), target(handshake)))
                .collect(),
            strict_mode: def.strict_mode,
            wildcard_sni: match def.wildcard_sni {
                WildcardDef::Off => WildcardSni::Off,
                WildcardDef::Authed => WildcardSni::Authed,
                WildcardDef::All => WildcardSni::All,
            },
        })))
    }

    /// The listener's timeout ends only the wait for a decision. A relay to the
    /// handshake server may outlive it, and the inner protocol gets its own bound.
    pub(super) fn serve<F, Fut>(
        self: Arc<Self>,
        stream: TcpStream,
        src: SocketAddr,
        cx: Arc<InboundCx>,
        then: F,
    ) -> ServeFuture
    where
        F: FnOnce(BoxStream, Option<Arc<str>>, Arc<InboundCx>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (decided, settled) = oneshot::channel();
        let tasks = cx.tasks.clone();
        tasks.spawn(async move {
            let dial = |target: &HandshakeTarget| -> io::Result<BoxStream> {
                let dst = Address::parse(&target.server).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("shadow-tls: handshake server {:?}", target.server),
                    )
                })?;
                Ok(inner::dial(&cx, dst, target.proxy.clone(), Some(src)))
            };
            let accepted = match self.0.accept(stream, &dial, decided).await {
                Ok(Some(accepted)) => accepted,
                Ok(None) => return,
                Err(err) => {
                    tracing::debug!("shadow-tls: {err}");
                    return;
                }
            };
            let named = accepted.user.as_deref().and_then(user);
            let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, then(accepted.stream, named, cx)).await;
        });
        Box::pin(async move {
            let _ = settled.await;
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use concord_common::quota::Quota;
    use concord_config::listener::{ShadowTlsHandshake, WildcardSni};
    use concord_test_support::tcp_pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::front::AuthFront;
    use super::super::quic_testing::{Flows, SHADOW_TLS_V1_RECORDS as RECORDS, inbound_cx};
    use super::*;

    fn front(version: u8, decoy: &TcpListener) -> AuthFront {
        AuthFront::ShadowTls(ShadowFront::new(&ShadowTlsDef {
            version,
            password: String::new(),
            users: Vec::new(),
            handshake: ShadowTlsHandshake {
                dest: decoy.local_addr().unwrap().to_string(),
                proxy: String::new(),
            },
            handshake_for_server_name: Default::default(),
            strict_mode: false,
            wildcard_sni: WildcardSni::Off,
        }))
    }

    #[tokio::test]
    async fn shadow_tls_releases_the_only_permit_on_fallback_or_timeout() {
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flows = Arc::new(Flows::default());
        flows.forward();
        let cx = inbound_cx(flows);
        let front = front(2, &decoy);
        let quota = Arc::new(Quota::new(1));
        let admit = |stream: TcpStream| {
            let permit = quota.try_acquire_owned(1)?;
            let src = stream.peer_addr().unwrap();
            let admission = front.serve(stream, src, cx.clone(), |_, _, _| async {
                panic!("unexpected authentication")
            });
            Some(tokio::spawn(async move {
                let _permit = permit;
                tokio::time::timeout(HANDSHAKE_TIMEOUT, admission).await
            }))
        };
        let (mut client, served) = tcp_pair().await;
        let first = admit(served).unwrap();
        client.write_all(&RECORDS).await.unwrap();
        let (mut upstream, _) = decoy.accept().await.unwrap();
        let mut relayed = [0; RECORDS.len()];
        upstream.read_exact(&mut relayed).await.unwrap();
        let (_other, served) = tcp_pair().await;
        assert!(
            admit(served).is_none(),
            "an undecided handshake gave up its permit"
        );

        let unhashed = [23, 3, 3, 0, 1, 0].repeat(3);
        client.write_all(&unhashed).await.unwrap();
        first.await.unwrap().expect("fallback kept the permit");
        let (mut next, served) = tcp_pair().await;
        let second = admit(served).unwrap();
        next.write_all(&RECORDS).await.unwrap();
        let (mut next_upstream, _) = decoy.accept().await.unwrap();
        next_upstream.read_exact(&mut relayed).await.unwrap();
        assert_eq!(relayed, RECORDS);
        upstream.write_all(b"still open").await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"still open");
        tokio::time::pause();
        assert!(second.await.unwrap().is_err());
        tokio::time::resume();
        next_upstream.write_all(b"still open").await.unwrap();
        next.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"still open");
        let (last, served) = tcp_pair().await;
        let third = admit(served).expect("timeout kept the permit");
        drop(last);
        third.await.unwrap().expect("EOF kept the permit");
    }

    #[tokio::test]
    async fn a_client_past_the_handshake_has_the_listeners_bound_for_its_protocol() {
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flows = Arc::new(Flows::default());
        flows.forward();
        let cx = inbound_cx(flows);
        let front = front(1, &decoy);
        let (mut client, served) = tcp_pair().await;
        let src = served.peer_addr().unwrap();
        let (held, mut dropped) = oneshot::channel::<()>();
        let admission = front.serve(served, src, cx, move |_, _, _| async move {
            let _held = held;
            std::future::pending::<()>().await;
        });
        client.write_all(&RECORDS).await.unwrap();
        let (mut upstream, _) = decoy.accept().await.unwrap();
        let mut relayed = [0; RECORDS.len()];
        upstream.read_exact(&mut relayed).await.unwrap();
        upstream.write_all(&RECORDS).await.unwrap();
        client.read_exact(&mut relayed).await.unwrap();
        tokio::time::pause();
        admission.await;
        assert_eq!(dropped.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        let ended = tokio::time::timeout(Duration::from_secs(60), dropped).await;
        assert!(ended.expect("the protocol is still waiting").is_err());
    }
}
