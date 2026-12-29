use std::collections::HashMap;
use std::sync::Arc;

use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::{Address, BoxStream, InboundKind, PeekedStream};
use concord_config::listener::{TrojanSsServer, TrojanUser};
use shadowsocks::config::ServerType;
use shadowsocks::context::Context as SsContext;
use tokio::io::{AsyncReadExt, BufReader};

use super::front::Conn;
use super::mux::{Mux, MuxServe};
use super::salt::SaltFilter;
use super::{ServerError, bounded, flows, packets, unread, user};
use crate::addr_codec::SOCKS;
use crate::trojan::{CMD_TCP, CMD_UDP, SsLayer, TrojanFrames, build_ss_layer, password_key};
use concord_transport::server::AuthHandle;

struct SsOption {
    layer: SsLayer,
    salts: Arc<SaltFilter>,
}

/// mihomo's trojan listener (`listener/trojan/server.go`): a key it does not know closes
/// the connection.
pub(super) struct Trojan {
    users: HashMap<[u8; 56], Option<Arc<str>>>,
    ss: Option<SsOption>,
    mux: Arc<MuxServe>,
}

impl Trojan {
    pub(super) fn new(users: &[TrojanUser]) -> Self {
        Trojan {
            users: users
                .iter()
                .map(|entry| (password_key(&entry.password), user(&entry.username)))
                .collect(),
            ss: None,
            mux: Arc::default(),
        }
    }

    pub(super) fn with_ss(
        mut self,
        ss: Option<&TrojanSsServer>,
        salts: &Arc<SaltFilter>,
    ) -> Result<Self, ServerError> {
        self.ss = ss
            .map(|ss| {
                build_ss_layer(
                    &ss.method,
                    &ss.password,
                    SsContext::new_shared(ServerType::Server),
                )
                .map(|layer| SsOption {
                    layer,
                    salts: salts.clone(),
                })
            })
            .transpose()?;
        Ok(self)
    }

    /// The listener's `mux-option`; without it, sing-mux sessions neither pad nor run Brutal.
    pub(super) fn with_mux(mut self, mux: Arc<MuxServe>) -> Self {
        self.mux = mux;
        self
    }
}

impl Trojan {
    async fn open_request(
        &self,
        mut stream: BoxStream,
    ) -> Option<(Option<Arc<str>>, u8, Address, BoxStream)> {
        let mut salt = None;
        let stream = match &self.ss {
            Some(SsOption { layer, salts }) => {
                let salt_len = layer.salt_len();
                let stream = if salt_len > 0 {
                    let mut buf = vec![0u8; salt_len];
                    stream.read_exact(&mut buf).await.ok()?;
                    salt = Some((buf.clone(), salts));
                    Box::new(PeekedStream::new(buf, stream)) as BoxStream
                } else {
                    stream
                };
                layer.wrap_server(stream).ok()?
            }
            None => stream,
        };
        let mut buffered = BufReader::with_capacity(512, stream);
        let (user, command, dst) = self.request(&mut buffered).await?;
        if let Some((salt, salts)) = salt
            && !salts.record(&salt)
        {
            return None;
        }
        Some((user, command, dst, unread(buffered)))
    }

    /// The key, command and address of a request, and the user the key names.
    async fn request(
        &self,
        buffered: &mut BufReader<BoxStream>,
    ) -> Option<(Option<Arc<str>>, u8, Address)> {
        let mut key = [0u8; 58];
        buffered.read_exact(&mut key).await.ok()?;
        let user = self.users.get(key.get(..56)?)?.clone();
        let command = buffered.read_u8().await.ok()?;
        let dst = SOCKS.read(buffered).await.ok()?;
        let mut crlf = [0u8; 2];
        buffered.read_exact(&mut crlf).await.ok()?;
        Some((user, command, dst))
    }
}

impl Conn for Trojan {
    fn mux(&self) -> Mux {
        Mux::sing_mux(self.mux.clone())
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
            let Some((user, command, dst, stream)) = bounded(self.open_request(stream)).await
            else {
                return;
            };
            auth.mark_authenticated();
            let inbound = cx.inbound(InboundKind::Trojan, peer.local, user);
            match command {
                CMD_TCP => flows::tcp(stream, dst, inbound, peer, &cx, &mux),
                CMD_UDP => {
                    cx.tasks.spawn(packets::serve(
                        stream,
                        TrojanFrames,
                        TrojanFrames,
                        dst,
                        inbound,
                        peer.src,
                        cx.clone(),
                    ));
                }
                _ => tracing::debug!("{}: trojan command {command} is not served", cx.name),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn a_carried_session_is_settled_only_for_a_known_key() {
        for (password, settled) in [("p1", (true, 1)), ("nobody", (false, 0))] {
            let server = Trojan::new(&[TrojanUser {
                username: "alice".into(),
                password: "p1".into(),
            }]);
            let mut wire = password_key(password).to_vec();
            wire.extend_from_slice(b"\r\n");
            wire.push(CMD_TCP);
            SOCKS
                .write(&Address::new("example.com", 443), &mut wire)
                .unwrap();
            wire.extend_from_slice(b"\r\n");
            let got = super::super::front::carried_testing::session(server, wire).await;
            assert_eq!(got, settled, "{password}");
        }
    }

    #[tokio::test]
    async fn a_known_key_names_its_user_and_the_rest_stays_unread() {
        let server = Trojan::new(&[
            TrojanUser {
                username: "alice".into(),
                password: "p1".into(),
            },
            TrojanUser {
                username: String::new(),
                password: "p2".into(),
            },
        ]);
        for (password, user) in [("p1", Some("alice")), ("p2", None)] {
            let (mut near, far) = tokio::io::duplex(1024);
            let mut wire = password_key(password).to_vec();
            wire.extend_from_slice(b"\r\n");
            wire.push(CMD_TCP);
            SOCKS
                .write(&Address::new("example.com", 443), &mut wire)
                .unwrap();
            wire.extend_from_slice(b"\r\nhello");
            near.write_all(&wire).await.unwrap();
            let mut buffered = BufReader::new(Box::new(far) as BoxStream);
            let (got, command, dst) = server.request(&mut buffered).await.unwrap();
            assert_eq!(got.as_deref(), user);
            assert_eq!(command, CMD_TCP);
            assert_eq!(dst, Address::new("example.com", 443));
            let mut rest = [0u8; 5];
            unread(buffered).read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest, b"hello");
        }
        let (mut near, far) = tokio::io::duplex(1024);
        near.write_all(&password_key("nobody")).await.unwrap();
        near.write_all(b"\r\n").await.unwrap();
        let mut buffered = BufReader::new(Box::new(far) as BoxStream);
        assert!(server.request(&mut buffered).await.is_none());
    }

    fn request_wire(password: &str, payload: &[u8]) -> Vec<u8> {
        let mut wire = password_key(password).to_vec();
        wire.extend_from_slice(b"\r\n");
        wire.push(CMD_TCP);
        SOCKS
            .write(&Address::new("example.com", 443), &mut wire)
            .unwrap();
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(payload);
        wire
    }

    #[tokio::test]
    async fn ss_option_unwraps_aead_and_stream_ciphers_and_rejects_wrong_password() {
        let users = [TrojanUser {
            username: "alice".into(),
            password: "p1".into(),
        }];
        for method in [
            "",
            "AEAD_AES_128_GCM",
            "AES-256-GCM",
            "AEAD_CHACHA20_POLY1305",
            "CHACHA20",
            "XCHACHA20",
            "DUMMY",
        ] {
            let kept = Arc::default();
            let ss_cfg = TrojanSsServer {
                method: method.into(),
                password: "ss-pw".into(),
            };
            let server = Trojan::new(&users).with_ss(Some(&ss_cfg), &kept).unwrap();
            let client_layer =
                build_ss_layer(method, "ss-pw", crate::ss::crypto::new_context()).unwrap();
            let (near, far) = tokio::io::duplex(4096);
            let mut client = client_layer.wrap_client(Box::new(near)).unwrap();
            client
                .write_all(&request_wire("p1", b"hello"))
                .await
                .unwrap();
            client.flush().await.unwrap();
            let (got, command, dst, mut stream) = server.open_request(Box::new(far)).await.unwrap();
            assert_eq!(got.as_deref(), Some("alice"), "method={method}");
            assert_eq!(command, CMD_TCP);
            assert_eq!(dst, Address::new("example.com", 443));
            let mut rest = [0u8; 5];
            stream.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest, b"hello");
        }

        let kept = Arc::default();
        let ss_cfg = TrojanSsServer {
            method: "AES-128-GCM".into(),
            password: "right".into(),
        };
        let server = Trojan::new(&users).with_ss(Some(&ss_cfg), &kept).unwrap();
        let wrong =
            build_ss_layer("AES-128-GCM", "wrong", crate::ss::crypto::new_context()).unwrap();
        let (near, far) = tokio::io::duplex(4096);
        let mut client = wrong.wrap_client(Box::new(near)).unwrap();
        client.write_all(&request_wire("p1", b"hi")).await.unwrap();
        client.flush().await.unwrap();
        // Keep `client` open to prove the AEAD tag failure rejects immediately without EOF.
        assert!(server.open_request(Box::new(far)).await.is_none());
        drop(client);
    }

    #[tokio::test]
    async fn ss_option_rejects_replayed_aead_salt_across_reloads() {
        let users = [TrojanUser {
            username: "alice".into(),
            password: "p1".into(),
        }];
        let ss_cfg = TrojanSsServer {
            method: "AES-128-GCM".into(),
            password: "ss-pw".into(),
        };
        let client_layer =
            build_ss_layer("AES-128-GCM", "ss-pw", crate::ss::crypto::new_context()).unwrap();
        let (near, mut capture) = tokio::io::duplex(4096);
        let mut client = client_layer.wrap_client(Box::new(near)).unwrap();
        client
            .write_all(&request_wire("p1", b"once"))
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut captured = Vec::new();
        capture.read_to_end(&mut captured).await.unwrap();

        let kept = Arc::default();
        let first = Trojan::new(&users).with_ss(Some(&ss_cfg), &kept).unwrap();

        // An unauthenticated probe reusing the same salt must not poison the filter.
        let mut forged = captured.get(..16).unwrap_or_default().to_vec();
        forged.extend_from_slice(&[0u8; 64]);
        let (mut near, far) = tokio::io::duplex(4096);
        near.write_all(&forged).await.unwrap();
        drop(near);
        assert!(first.open_request(Box::new(far)).await.is_none());

        let (mut near, far) = tokio::io::duplex(4096);
        near.write_all(&captured).await.unwrap();
        drop(near);
        assert!(first.open_request(Box::new(far)).await.is_some());

        // A reloaded server shares the salt filter and must reject the exact same AEAD salt.
        let reloaded = Trojan::new(&users).with_ss(Some(&ss_cfg), &kept).unwrap();
        let (mut near, far) = tokio::io::duplex(4096);
        near.write_all(&captured).await.unwrap();
        drop(near);
        assert!(reloaded.open_request(Box::new(far)).await.is_none());
    }

    #[test]
    fn ss_option_rejects_empty_password_and_unsupported_method() {
        let kept = Arc::default();
        assert!(
            Trojan::new(&[])
                .with_ss(
                    Some(&TrojanSsServer {
                        method: String::new(),
                        password: String::new(),
                    }),
                    &kept,
                )
                .is_err()
        );
        assert!(
            Trojan::new(&[])
                .with_ss(
                    Some(&TrojanSsServer {
                        method: "AES-192-GCM".into(),
                        password: "pw".into(),
                    }),
                    &kept,
                )
                .is_err()
        );
    }
}
