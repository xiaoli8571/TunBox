use std::collections::HashMap;
use std::sync::Arc;

use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::{BoxStream, InboundInfo, InboundKind};
use concord_config::listener::AnyTlsServer;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};

use super::front::Conn;
use super::mux::Mux;
use super::{ServerError, bounded, flows, unread, user};
use crate::addr_codec::SOCKS;
use crate::anytls::{AnyTlsStream, ServerPadding};
use concord_transport::server::AuthHandle;

/// mihomo's anytls listener (`listener/anytls/server.go`): a password hash it does not know
/// closes the connection.
pub(super) struct AnyTls {
    users: HashMap<[u8; 32], Option<Arc<str>>>,
    padding: ServerPadding,
}

impl AnyTls {
    pub(super) fn new(server: &AnyTlsServer) -> Result<Self, ServerError> {
        let padding = ServerPadding::new(&server.padding_scheme)
            .ok_or_else(|| ServerError::Invalid("incorrect padding scheme format".into()))?;
        let users = server
            .users
            .iter()
            .map(|(name, password)| (Sha256::digest(password).into(), user(name)))
            .collect();
        Ok(AnyTls { users, padding })
    }

    /// The user the password hash names, once the padding after it is read.
    async fn authenticate<R: AsyncRead + Unpin>(&self, conn: &mut R) -> Option<Option<Arc<str>>> {
        let mut key = [0u8; 32];
        conn.read_exact(&mut key).await.ok()?;
        let user = self.users.get(&key)?.clone();
        let padding = u64::from(conn.read_u16().await.ok()?);
        let skipped = tokio::io::copy(&mut conn.take(padding), &mut tokio::io::sink())
            .await
            .ok()?;
        (skipped == padding).then_some(user)
    }
}

impl Conn for AnyTls {
    fn mux(&self) -> Mux {
        Mux::UotOnly
    }

    fn handle(
        self: Arc<Self>,
        stream: BoxStream,
        auth: AuthHandle,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture {
        Box::pin(async move {
            let mut buffered = BufReader::with_capacity(512, stream);
            let Some(user) = bounded(self.authenticate(&mut buffered)).await else {
                return;
            };
            auth.mark_authenticated();
            let inbound = cx.inbound(InboundKind::AnyTls, peer.local, user);
            let tasks = cx.tasks.clone();
            self.padding.serve(unread(buffered), &tasks, move |stream| {
                let relay = relay(stream, inbound.clone(), peer, cx.clone(), mux.clone());
                cx.tasks.spawn(relay);
            });
        })
    }
}

/// One stream of the session: its destination, then the flow
/// (`listener/anytls/server.go:243-258`).
async fn relay(
    mut stream: AnyTlsStream,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    mux: Mux,
) {
    let Some(dst) = bounded(async {
        let dst = SOCKS.read(&mut stream).await.ok()?;
        stream.handshake_success().await.ok()?;
        Some(dst)
    })
    .await
    else {
        return;
    };
    flows::tcp(Box::new(stream), dst, inbound, peer, &cx, &mux);
}

#[cfg(test)]
mod tests {
    use indexmap::IndexMap;

    use super::*;
    use crate::server::quic_testing::{Flows, inbound_cx_on};
    use crate::testing::Tracked;

    fn server() -> AnyTls {
        AnyTls::new(&AnyTlsServer {
            users: IndexMap::from([("alice".to_string(), "pw".to_string())]),
            padding_scheme: String::new(),
            security: concord_config::listener::TcpSecurity::Plain,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn a_carried_session_is_settled_only_for_a_known_hash() {
        for (password, clean) in [("pw", true), ("nobody", false)] {
            let mut wire = Sha256::digest(password).to_vec();
            wire.extend_from_slice(&0u16.to_be_bytes());
            // A SYN before the settings ends the session.
            wire.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0]);
            let got = super::super::front::carried_testing::session(server(), wire).await;
            assert_eq!(got, (clean, 0), "{password}");
        }
    }

    #[tokio::test]
    async fn a_known_hash_names_its_user_past_the_padding() {
        let mut wire = Sha256::digest("pw").to_vec();
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(b"padrest");
        let mut conn = wire.as_slice();
        let user = server().authenticate(&mut conn).await;
        assert_eq!(user, Some(Some(Arc::from("alice"))));
        assert_eq!(conn, b"rest");
    }

    #[tokio::test]
    async fn an_unknown_hash_or_short_padding_is_refused() {
        let mut unknown = Sha256::digest("other").to_vec();
        unknown.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(server().authenticate(&mut unknown.as_slice()).await, None);
        let mut short = Sha256::digest("pw").to_vec();
        short.extend_from_slice(&9u16.to_be_bytes());
        short.extend_from_slice(b"pad");
        assert_eq!(server().authenticate(&mut short.as_slice()).await, None);
    }

    #[test]
    fn a_scheme_that_does_not_parse_fails_the_listener() {
        let built = AnyTls::new(&AnyTlsServer {
            users: IndexMap::new(),
            padding_scheme: "0=1-2".into(),
            security: concord_config::listener::TcpSecurity::Plain,
        });
        assert!(matches!(built, Err(ServerError::Invalid(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_whose_request_and_fin_arrive_together_still_opens() {
        use std::time::Duration;

        use tokio::io::AsyncWriteExt;

        let flows = Arc::new(Flows::default());
        let tracked = Tracked::new();
        let cx = inbound_cx_on(flows.clone(), tracked.tasks.clone());
        let peer = Peer {
            src: "127.0.0.1:41000".parse().unwrap(),
            local: "127.0.0.1:8443".parse().unwrap(),
        };
        let (mut client, srv) = tokio::io::duplex(4096);
        let handle =
            Arc::new(server()).handle(Box::new(srv), AuthHandle::noop(), peer, cx, Mux::UotOnly);

        let mut request = vec![3, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&443u16.to_be_bytes());
        request.extend_from_slice(b"hello");
        let mut wire = Sha256::digest("pw").to_vec();
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(&[4, 0, 0, 0, 0, 0, 3, b'v', b'=', b'2']);
        wire.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0]);
        wire.extend_from_slice(&[2, 0, 0, 0, 1]);
        wire.extend_from_slice(&(request.len() as u16).to_be_bytes());
        wire.extend_from_slice(&request);
        wire.extend_from_slice(&[3, 0, 0, 0, 1, 0, 0]);
        client.write_all(&wire).await.unwrap();
        tokio::spawn(handle);

        let opened = tokio::time::timeout(Duration::from_secs(1), flows.wait_for(1))
            .await
            .expect("a request followed at once by its FIN must still open its flow");
        assert_eq!(opened[0].0.to_string(), "example.com:443");
        tracked.stop();
        drop(client);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_stream_closes_after_handshake_timeout() {
        use std::time::Duration;

        use concord_common::serve::HANDSHAKE_TIMEOUT;
        use tokio::io::AsyncWriteExt;

        let flows = Arc::new(Flows::default());
        let tracked = Tracked::new();
        let cx = inbound_cx_on(flows.clone(), tracked.tasks.clone());
        let peer = Peer {
            src: "127.0.0.1:41000".parse().unwrap(),
            local: "127.0.0.1:8443".parse().unwrap(),
        };
        let (mut client, srv) = tokio::io::duplex(4096);
        let handle =
            Arc::new(server()).handle(Box::new(srv), AuthHandle::noop(), peer, cx, Mux::UotOnly);
        tokio::spawn(handle);

        let mut wire = Sha256::digest("pw").to_vec();
        wire.extend_from_slice(&0u16.to_be_bytes());
        // CMD_SETTINGS (4), sid=0, "v=2"
        wire.extend_from_slice(&[4, 0, 0, 0, 0, 0, 3, b'v', b'=', b'2']);
        // CMD_SYN (1), sid=1, len=0 (silent: no SOCKS destination follows)
        wire.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0]);
        client.write_all(&wire).await.unwrap();

        // Drain initial UPDATE_PADDING + SERVER_SETTINGS before advancing time, verifying
        // the stream stays open right before HANDSHAKE_TIMEOUT and emits CMD_FIN right after.
        let mut hdr = [0u8; 7];
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut hdr))
                .await
                .expect("missing server settings frame")
                .unwrap();
            let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
            let mut body = vec![0u8; len];
            client.read_exact(&mut body).await.unwrap();
        }
        tokio::time::advance(HANDSHAKE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.read_exact(&mut hdr))
                .await
                .is_err(),
            "silent stream must not close before HANDSHAKE_TIMEOUT"
        );

        tokio::time::advance(Duration::from_millis(200)).await;
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut hdr))
            .await
            .expect("silent stream must emit CMD_FIN after HANDSHAKE_TIMEOUT")
            .unwrap();
        assert_eq!(hdr[0], 3);
        assert_eq!(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]), 1);
        assert!(
            flows.opened().is_empty(),
            "silent stream must not open a tcp flow"
        );
        tracked.stop();
        drop(client);
    }
}
