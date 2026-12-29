//! The servers whose requests come sealed, VMess, Shadowsocks and Snell, as the
//! `server_head_sealed` fuzz target drives them. The harness seals what the fuzzer chooses as
//! each server's client would, so that it reaches the parser behind the cipher.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::BoxStream;
use concord_common::fuzzing::{Input, cuts, runtime};
use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_config::listener::{SnellServer, SsServer, VmessUser};
use concord_transport::server::AuthHandle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Flow, PASSWORD, USER, UUID, opened};
use crate::server::front::Conn;
use crate::server::mux::Mux;
use crate::server::vmess::Vmess;
use crate::server::{snell, ss};
use crate::snell::{Encode, Scheme, Sealer};
use crate::trojan::build_ss_layer;
use crate::v2ray::user_id;
use crate::vmess::crypto::command_key;
use crate::vmess::header::{AuthIdCipher, Request, RequestTarget, seal_request_header};

/// A VMess header the harness seals is at most this long.
const MAX_HEADER: u16 = 1024;
const SS_CIPHERS: [&str; 3] = ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];
const SNELL: [(u8, Scheme); 3] = [(1, Scheme::Chacha), (2, Scheme::Aes), (4, Scheme::V4)];
/// A Snell stream's salt and sealed first length, which authenticate it.
const SNELL_GUARD: usize = 16 + 2 + 16;
/// A Shadowsocks AEAD chunk's sealed length, which follows the salt.
const SS_LENGTH: usize = 2 + 16;
const PSK: &str = "0123456789abcdef";
const WIRE: usize = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub(in crate::server) struct Served {
    pub(in crate::server) let_go: bool,
    pub(in crate::server) flows: Vec<Flow>,
}

/// Reads a server byte, a variant byte, a byte position and a count of cut marks with the
/// marks, then what the server's client would send in the clear: for VMess a header length,
/// the header and the body, for Shadowsocks and Snell the stream. Bits 0-1 of the server byte
/// pick VMess, Shadowsocks or Snell, and bits 2-3 what is sent:
/// - 0, the request sealed, whole and in pieces: both must open the same flows, a VMess flow
///   only to the destination its header names and the others' carrying only what followed
///   the request in the stream;
/// - 1, the request sealed and the byte at the position, within what authenticates it,
///   changed: no flow opens;
/// - 2, the request sealed and sent twice to one server: the second opens no flow, except over
///   Shadowsocks, whose AEAD ciphers the server does not guard against replay;
/// - 3, the stream unsealed, which no server may take.
pub fn server_head_sealed(data: &[u8]) {
    sealed(data);
}

pub(in crate::server) fn sealed(data: &[u8]) -> Option<Served> {
    let mut input = Input::new(data);
    let pick = input.u8();
    let variant = usize::from(input.u8());
    let position = usize::from(input.u16());
    let marks = input.marks();
    let server = match pick & 3 {
        1 => Server::Ss(variant % SS_CIPHERS.len()),
        2 => Server::Snell(variant % SNELL.len()),
        _ => Server::Vmess,
    };
    let (header, plain) = match server {
        Server::Vmess => {
            let len = input.u16() % MAX_HEADER;
            (input.take(usize::from(len)), input.rest())
        }
        _ => (&[][..], input.rest()),
    };
    let (wire, guarded) = server.seal(header, plain)?;
    let serve = |stream: BoxStream, peer: Peer, cx: Arc<InboundCx>| -> ServeFuture {
        match server.build() {
            Some(built) => built.serve(stream, peer, cx),
            None => Box::pin(async {}),
        }
    };
    let cuts = cuts(&marks, wire.len());

    let served = match (pick >> 2) & 3 {
        0 => {
            let (let_go, flows) = opened(&serve, &wire, &[])?;
            let (let_go_in_pieces, in_pieces) = opened(&serve, &wire, &cuts)?;
            assert_eq!(let_go_in_pieces, let_go, "let go apart cut at {cuts:?}");
            if !let_go {
                assert_eq!(in_pieces, flows, "flows opened apart cut at {cuts:?}");
            }
            server.check(header, plain, &flows);
            Served { let_go, flows }
        }
        1 => {
            let mut tampered = wire;
            let at = position % guarded.max(1);
            if let Some(byte) = tampered.get_mut(at) {
                *byte ^= 1;
            }
            let (let_go, flows) = opened(&serve, &tampered, &cuts)?;
            assert!(flows.is_empty(), "byte {at} changed, yet {flows:?}");
            Served { let_go, flows }
        }
        2 => {
            let built = server.build()?;
            let serve =
                |stream: BoxStream, peer: Peer, cx: Arc<InboundCx>| built.serve(stream, peer, cx);
            opened(&serve, &wire, &[])?;
            let (let_go, flows) = opened(&serve, &wire, &cuts)?;
            if !matches!(server, Server::Ss(_)) {
                assert!(flows.is_empty(), "a replay opened {flows:?}");
            }
            Served { let_go, flows }
        }
        _ => {
            let (let_go, flows) = opened(&serve, plain, &cuts)?;
            assert!(flows.is_empty(), "an unsealed stream opened {flows:?}");
            Served { let_go, flows }
        }
    };
    Some(served)
}

#[derive(Clone, Copy)]
enum Server {
    Vmess,
    Ss(usize),
    Snell(usize),
}

enum Built {
    Vmess(Arc<Vmess>),
    Ss(Arc<ss::Ss>),
    Snell(Arc<snell::Snell>),
}

impl Built {
    fn serve(&self, stream: BoxStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        match self {
            Built::Vmess(vmess) => {
                vmess
                    .clone()
                    .handle(stream, AuthHandle::noop(), peer, cx, Mux::None)
            }
            Built::Ss(ss) => Box::pin(ss.clone().serve_stream(stream, None, peer, cx, Mux::None)),
            Built::Snell(snell) => Box::pin(snell.clone().serve_stream(stream, None, peer, cx)),
        }
    }
}

impl Server {
    fn build(self) -> Option<Built> {
        Some(match self {
            Server::Vmess => {
                let user = VmessUser {
                    username: USER.to_owned(),
                    uuid: UUID.to_owned(),
                    alter_id: 0,
                };
                Built::Vmess(Arc::new(Vmess::new(
                    &[user],
                    Arc::default(),
                    Arc::default(),
                )))
            }
            Server::Ss(cipher) => {
                let server = SsServer {
                    cipher: SS_CIPHERS.get(cipher)?.to_string(),
                    password: PASSWORD.to_owned(),
                    users: Default::default(),
                    udp: false,
                    simple_obfs: None,
                    security: None,
                    mux: Default::default(),
                };
                Built::Ss(ss::build(&server, &Arc::default(), &Arc::default()).ok()?)
            }
            Server::Snell(version) => {
                let server = SnellServer {
                    psk: PSK.to_owned(),
                    version: SNELL.get(version)?.0,
                    mode: String::new(),
                    udp: true,
                    simple_obfs: None,
                    security: None,
                };
                Built::Snell(snell::build(&server, &Arc::default(), None).ok()?)
            }
        })
    }

    /// The request as the client sends it, and how many of its first bytes authenticate it.
    fn seal(self, header: &[u8], plain: &[u8]) -> Option<(Vec<u8>, usize)> {
        match self {
            Server::Vmess => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
                let user = command_key(&user_id(UUID));
                let auth_id = AuthIdCipher::new(&user).seal(i64::try_from(now).ok()?, [7; 4]);
                let mut wire = seal_request_header(&user, &auth_id, &[9; 8], header).ok()?;
                let guarded = wire.len();
                wire.extend_from_slice(plain);
                Some((wire, guarded))
            }
            Server::Ss(cipher) => {
                let layer = build_ss_layer(
                    SS_CIPHERS.get(cipher)?,
                    PASSWORD,
                    crate::ss::crypto::new_context(),
                )
                .ok()?;
                let guarded = layer.salt_len() + SS_LENGTH;
                let runtime = runtime().ok()?;
                let wire = runtime.block_on(async {
                    let (near, mut far) = tokio::io::duplex(WIRE);
                    let mut client = layer.wrap_client(Box::new(near)).ok()?;
                    client.write_all(plain).await.ok()?;
                    client.shutdown().await.ok()?;
                    drop(client);
                    let mut wire = Vec::new();
                    far.read_to_end(&mut wire).await.ok()?;
                    Some(wire)
                })?;
                Some((wire, guarded))
            }
            Server::Snell(version) => {
                let mut wire = Vec::new();
                let mut sealer = Sealer::new(SNELL.get(version)?.1, PSK.as_bytes());
                sealer.seal_stream(&mut wire, plain).ok()?;
                Some((wire, SNELL_GUARD))
            }
        }
    }

    /// What the flows opened from an honest request must agree with.
    fn check(self, header: &[u8], plain: &[u8], flows: &[Flow]) {
        let tcp = flows.iter().filter_map(|flow| match flow {
            Flow::Tcp { dst, data, .. } => Some((dst, data)),
            Flow::Udp { .. } => None,
        });
        match (self, Request::decode_header(header)) {
            (Server::Vmess, None) => {
                assert!(
                    flows.is_empty(),
                    "VMess opened {flows:?} from a header it cannot read"
                );
            }
            (Server::Vmess, Some((_, RequestTarget::Tcp(named)))) => {
                for (dst, _) in tcp {
                    assert_eq!(
                        *dst,
                        named.to_string(),
                        "VMess opened a flow its header does not name"
                    );
                }
            }
            (Server::Vmess, Some(_)) => {}
            _ => {
                for (_, data) in tcp {
                    assert!(
                        plain.ends_with(data),
                        "a flow carried what did not follow the request"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod seeds {
    //! The seed corpus `server_head_sealed` starts from: a request each server takes, sent
    //! as it is, tampered with, replayed and unsealed. `CONCORD_BLESS=1` rewrites it.

    use concord_common::Address;
    use concord_common::fuzzing::encode_marks;

    use super::*;
    use crate::addr_codec::SOCKS;
    use crate::snell::{CONNECT, PROTOCOL};
    use crate::vmess::crypto::Security;
    use crate::vmess::header::test_rng::SeqRng;
    use crate::vmess::header::{OutboundRequest, RequestOptions};

    const SITE: &str = "example.com:443";

    fn input(pick: u8, variant: u8, position: u16, marks: &[u16], rest: &[u8]) -> Vec<u8> {
        let mut out = vec![pick, variant];
        out.extend_from_slice(&position.to_be_bytes());
        out.extend(encode_marks(marks));
        out.extend_from_slice(rest);
        out
    }

    fn vmess(security: Security, body: &[u8]) -> Vec<u8> {
        let target = RequestTarget::Tcp(Address::new("example.com", 443));
        let request = OutboundRequest::new_with_rng(
            security,
            target,
            RequestOptions::default(),
            &mut SeqRng(1),
        );
        let header = request.encode_with_rng(&mut SeqRng(2)).unwrap();
        let mut out = (header.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&header);
        out.extend_from_slice(body);
        out
    }

    fn ss_stream() -> Vec<u8> {
        let mut out = Vec::new();
        SOCKS
            .write(&Address::new("example.com", 443), &mut out)
            .unwrap();
        out.extend_from_slice(b"hello");
        out
    }

    fn snell_stream() -> Vec<u8> {
        let mut out = vec![PROTOCOL, CONNECT, 0, 11];
        out.extend_from_slice(b"example.com");
        out.extend_from_slice(&443u16.to_be_bytes());
        out.extend_from_slice(b"hello");
        out
    }

    /// Each seed with whether the server lets go, and where the flows it opens go.
    fn seeds() -> Vec<(&'static str, Vec<u8>, bool, Vec<&'static str>)> {
        let plain = vmess(Security::None, b"");
        let sealed = vmess(Security::Aes128Gcm, b"");
        vec![
            (
                "vmess_none",
                input(0, 0, 0, &[16, 40], &plain),
                false,
                vec![SITE],
            ),
            (
                "vmess_aes",
                input(0, 0, 0, &[60], &sealed),
                false,
                vec![SITE],
            ),
            (
                "vmess_tampered",
                input(4, 0, 30, &[], &sealed),
                true,
                vec![],
            ),
            (
                "vmess_replayed",
                input(8, 0, 0, &[3], &sealed),
                true,
                vec![],
            ),
            (
                "ss_aes_128",
                input(1, 0, 0, &[16, 30], &ss_stream()),
                false,
                vec![SITE],
            ),
            (
                "ss_chacha",
                input(1, 2, 0, &[40], &ss_stream()),
                false,
                vec![SITE],
            ),
            (
                "ss_tampered",
                input(5, 1, 7, &[], &ss_stream()),
                true,
                vec![],
            ),
            (
                "snell_v4",
                input(2, 2, 0, &[20, 45], &snell_stream()),
                false,
                vec![SITE],
            ),
            (
                "snell_v1",
                input(2, 0, 0, &[], &snell_stream()),
                false,
                vec![SITE],
            ),
            (
                "snell_replayed",
                input(10, 2, 0, &[], &snell_stream()),
                true,
                vec![],
            ),
            (
                "snell_unsealed",
                input(14, 2, 0, &[], &snell_stream()),
                true,
                vec![],
            ),
        ]
    }

    #[test]
    fn server_head_sealed_findings_pass() {
        for (finding, bytes) in concord_test_support::fuzz_seeds::findings("server_head_sealed") {
            let passed = std::panic::catch_unwind(|| {
                sealed(&bytes);
            });
            assert!(passed.is_ok(), "{finding}");
        }
    }

    #[test]
    fn server_head_sealed_seeds_are_current_and_reach_their_point() {
        let seeds = seeds();
        for (name, bytes, let_go, dsts) in &seeds {
            let served = sealed(bytes).unwrap();
            let opened: Vec<&str> = served
                .flows
                .iter()
                .map(|flow| match flow {
                    Flow::Tcp { dst, .. } | Flow::Udp { dst, .. } => dst.as_str(),
                })
                .collect();
            assert_eq!((served.let_go, &opened), (*let_go, dsts), "{name}");
        }
        concord_test_support::fuzz_seeds::check(
            "server_head_sealed",
            seeds.into_iter().map(|(name, bytes, ..)| (name, bytes)),
        );
    }
}
