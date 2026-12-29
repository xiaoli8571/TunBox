//! What the proxy servers read from a client before they open its flows, as the `server_head`
//! fuzz target drives them.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::fuzzing::{Input, Peer as Far, Pieces, cuts, runtime};
use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::sync::lock;
use concord_common::{BoxStream, FlowHandler, FlowMeta, Tasks, UdpFlow, UdpPayload, UdpReply};
use concord_config::listener::{AnyTlsServer, TcpSecurity, TrojanUser, VlessUser};
use concord_transport::server::AuthHandle;
use tokio::io::AsyncReadExt;

use super::anytls::AnyTls;
use super::front::Conn;
use super::hysteria2::dispatch::{Route, route};
use super::mux::Mux;
use super::trojan::Trojan;
use super::vless::Vless;
use crate::hysteria2::wire::read_tcp_request;

mod sealed;

pub use sealed::server_head_sealed;

/// Below every timer a server sets before it opens a flow, so one still running at it is
/// waiting only for bytes the client never sends.
const DEADLINE: Duration = Duration::from_secs(4);
const MAX_INPUT: usize = 60_000;
const READ_SIZE: usize = 4096;
pub(super) const USER: &str = "user";
pub(super) const PASSWORD: &str = "password";
pub(super) const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// A flow a server opened: where to, for whom, and what it carried.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Flow {
    Tcp {
        dst: String,
        user: Option<String>,
        data: Vec<u8>,
        end: Option<Result<(), io::ErrorKind>>,
    },
    Udp {
        dst: String,
        user: Option<String>,
        payload: Vec<u8>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Served {
    /// The flows a server opened, and whether it let go of the connection by [`DEADLINE`].
    Flows(bool, Vec<Flow>),
    /// What Hysteria2 read of a stream, and the bytes it took.
    Routed(String, usize),
}

/// Reads a server byte, a count of cut marks and the marks, then takes the rest as what a
/// client sends: to Trojan, VLESS or AnyTLS, or as a Hysteria2 stream's head. Each must open
/// the same flows carrying the same bytes, and let go of the connection or not, whatever
/// pieces the bytes arrive in. Flows are compared only while both servers still hold the
/// connection: once one lets go, its sessions stop the flows they were still opening.
pub fn server_head(data: &[u8]) {
    serve(data);
}

pub(super) fn serve(data: &[u8]) -> Option<Served> {
    let mut input = Input::new(data);
    let server = input.u8();
    let marks = input.marks();
    let bytes = input.rest();
    let bytes = bytes.get(..MAX_INPUT).unwrap_or(bytes);
    let cuts = cuts(&marks, bytes.len());

    if server % 4 == 3 {
        let whole = runtime().ok()?.block_on(routed(bytes, &[]));
        let in_pieces = runtime().ok()?.block_on(routed(bytes, &cuts));
        assert_eq!(in_pieces, whole, "Hysteria2 read apart cut at {cuts:?}");
        return Some(Served::Routed(whole.0, whole.1));
    }
    let conn: Arc<dyn Conn> = match server % 4 {
        0 => Arc::new(trojan()),
        1 => Arc::new(vless()),
        _ => Arc::new(anytls()?),
    };
    let handle = |stream: BoxStream, peer: Peer, cx: Arc<InboundCx>| {
        conn.clone()
            .handle(stream, AuthHandle::noop(), peer, cx, Mux::None)
    };
    let (let_go, flows) = opened(&handle, bytes, &[])?;
    let (let_go_in_pieces, flows_in_pieces) = opened(&handle, bytes, &cuts)?;
    assert_eq!(let_go_in_pieces, let_go, "let go apart cut at {cuts:?}");
    if !let_go {
        assert_eq!(flows_in_pieces, flows, "flows opened apart cut at {cuts:?}");
    }
    Some(Served::Flows(let_go, flows))
}

async fn routed(bytes: &[u8], cuts: &[usize]) -> (String, usize) {
    let mut recv = Pieces::new(bytes, cuts);
    let read = match route(&mut recv).await {
        Ok(Route::Tcp) => match read_tcp_request(&mut recv).await {
            Ok(addr) => format!("tcp {addr:?}"),
            Err(err) => format!("tcp {:?}", err.kind()),
        },
        Ok(Route::H3(raw)) => format!("h3 {raw:?}"),
        Ok(Route::Ended) => "ended".to_owned(),
        Err(err) => format!("{:?}", err.kind()),
    };
    (read, recv.read())
}

/// How a harness hands a server one connection.
pub(super) type Serve<'a> = &'a dyn Fn(BoxStream, Peer, Arc<InboundCx>) -> ServeFuture;

/// Serves one connection that sends `bytes` and then goes quiet, and keeps what flows it
/// opened until [`DEADLINE`], and whether the server let go of it by then.
pub(super) fn opened(serve: Serve<'_>, bytes: &[u8], cuts: &[usize]) -> Option<(bool, Vec<Flow>)> {
    let runtime = runtime().ok()?;
    let flows = Arc::new(Mutex::new(Vec::new()));
    let far = Far::new(bytes, cuts, true);
    let dropped = far.dropped();
    let stream: BoxStream = Box::new(far);
    runtime.block_on(async {
        let start = tokio::time::Instant::now();
        let tasks = Tasks::current(Default::default(), Default::default());
        let capture = Capture {
            flows: flows.clone(),
            tasks: tasks.clone(),
        };
        let cx = Arc::new(InboundCx {
            name: "in".into(),
            special: None,
            handler: Arc::new(capture),
            tasks,
        });
        let peer = Peer {
            src: SocketAddr::from(([10, 0, 0, 2], 40_000)),
            local: SocketAddr::from(([10, 0, 0, 1], 443)),
        };
        let _ = tokio::time::timeout_at(start + DEADLINE, serve(stream, peer, cx)).await;
        tokio::time::sleep_until(start + DEADLINE).await;
    });
    let let_go = dropped.load(Ordering::Relaxed);
    let mut flows = std::mem::take(&mut *lock(&flows));
    flows.sort();
    Some((let_go, flows))
}

fn trojan() -> Trojan {
    Trojan::new(&[TrojanUser {
        username: USER.to_owned(),
        password: PASSWORD.to_owned(),
    }])
}

fn vless() -> Vless {
    Vless::new(&[VlessUser {
        username: USER.to_owned(),
        uuid: UUID.to_owned(),
        flow: String::new(),
    }])
}

fn anytls() -> Option<AnyTls> {
    AnyTls::new(&AnyTlsServer {
        users: [(USER.to_owned(), PASSWORD.to_owned())]
            .into_iter()
            .collect(),
        padding_scheme: String::new(),
        security: TcpSecurity::Plain,
    })
    .ok()
}

/// Keeps every flow it is handed, reading each TCP flow to its end and then holding it, so
/// that no flow ends because its reader happened to run first.
struct Capture {
    flows: Arc<Mutex<Vec<Flow>>>,
    tasks: Tasks,
}

impl FlowHandler for Capture {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        let at = {
            let mut flows = lock(&self.flows);
            flows.push(Flow::Tcp {
                dst: meta.dst.to_string(),
                user: meta.inbound.user.as_deref().map(str::to_owned),
                data: Vec::new(),
                end: None,
            });
            flows.len() - 1
        };
        self.tasks.spawn(hold(self.flows.clone(), at, stream));
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {
        lock(&self.flows).push(Flow::Udp {
            dst: flow.dst.to_string(),
            user: flow.inbound.user.as_deref().map(str::to_owned),
            payload: payload.as_slice().to_vec(),
        });
    }
}

async fn hold(flows: Arc<Mutex<Vec<Flow>>>, at: usize, mut stream: BoxStream) {
    let mut buf = vec![0; READ_SIZE];
    let ended = loop {
        match stream.read(&mut buf).await {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Some(Flow::Tcp { data, .. }) = lock(&flows).get_mut(at) {
                    data.extend_from_slice(buf.get(..n).unwrap_or_default());
                }
            }
            Err(err) => break Err(err.kind()),
        }
    };
    if let Some(Flow::Tcp { end, .. }) = lock(&flows).get_mut(at) {
        *end = Some(ended);
    }
    std::future::pending::<()>().await;
    drop(stream);
}

#[cfg(test)]
mod seeds {
    //! The seed corpus `server_head` starts from: a TCP and a UDP request to each server, one
    //! it refuses, and the Hysteria2 stream heads. `CONCORD_BLESS=1` rewrites it.

    use aws_lc_rs::digest::{SHA256, digest};
    use concord_common::Address;
    use concord_common::fuzzing::encode_marks;

    use super::*;
    use crate::addr_codec::{SOCKS, VMESS};
    use crate::hysteria2::wire::{FRAME_TCP_REQUEST, put_varint};
    use crate::trojan::{CMD_TCP, CMD_UDP, password_key};
    use crate::v2ray::{OPTION_DATA, STATUS_NEW, user_id};
    use crate::vless::{CMD_MUX, request_header};

    fn socks(to: &Address) -> Vec<u8> {
        let mut out = Vec::new();
        SOCKS.write(to, &mut out).unwrap();
        out
    }

    fn trojan(password: &str, command: u8, to: &Address, rest: &[u8]) -> Vec<u8> {
        let head = [&password_key(password)[..], b"\r\n", &[command]].concat();
        [head, socks(to), b"\r\n".to_vec(), rest.to_vec()].concat()
    }

    fn mux_cool_new(id: u16, to: &Address, data: &[u8]) -> Vec<u8> {
        let mut meta = id.to_be_bytes().to_vec();
        meta.extend_from_slice(&[STATUS_NEW, OPTION_DATA, 1]);
        let mut addr = vec![0; VMESS.len(to)];
        VMESS.write_into(to, &mut addr).unwrap();
        meta.extend_from_slice(&addr);
        let mut out = (meta.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&meta);
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn anytls_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
        let mut out = vec![cmd];
        out.extend_from_slice(&sid.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn input(server: u8, marks: &[u16], bytes: &[u8]) -> Vec<u8> {
        [vec![server], encode_marks(marks), bytes.to_vec()].concat()
    }

    fn tcp(dst: &str, data: &[u8]) -> Flow {
        Flow::Tcp {
            dst: dst.to_owned(),
            user: Some(USER.to_owned()),
            data: data.to_vec(),
            end: None,
        }
    }

    fn seeds() -> Vec<(&'static str, Vec<u8>, Served)> {
        let site = Address::new("example.com", 443);
        let dns = Address::new("1.1.1.1", 53);
        let datagram = [
            socks(&dns),
            3u16.to_be_bytes().to_vec(),
            b"\r\ndns".to_vec(),
        ]
        .concat();
        let vless_tcp = [
            request_header(&user_id(UUID), None, CMD_TCP, &site).unwrap(),
            b"hello".to_vec(),
        ]
        .concat();
        let vless_mux = [
            request_header(&user_id(UUID), None, CMD_MUX, &site).unwrap(),
            mux_cool_new(1, &site, b"hello"),
        ]
        .concat();
        let mut anytls = digest(&SHA256, PASSWORD.as_bytes()).as_ref().to_vec();
        anytls.extend_from_slice(&0u16.to_be_bytes());
        anytls.extend(anytls_frame(4, 0, b"v=2"));
        anytls.extend(anytls_frame(1, 1, &[]));
        anytls.extend(anytls_frame(
            2,
            1,
            &[socks(&site), b"hello".to_vec()].concat(),
        ));
        let mut hysteria2 = Vec::new();
        put_varint(&mut hysteria2, FRAME_TCP_REQUEST);
        put_varint(&mut hysteria2, 15);
        hysteria2.extend_from_slice(b"example.com:443");
        put_varint(&mut hysteria2, 4);
        hysteria2.extend_from_slice(b"pad!");
        let hello = || vec![tcp("example.com:443", b"hello")];
        let held = |flows| Served::Flows(false, flows);
        vec![
            (
                "trojan_tcp",
                input(0, &[10, 60], &trojan(PASSWORD, CMD_TCP, &site, b"hello")),
                held(hello()),
            ),
            (
                "trojan_udp",
                input(0, &[70], &trojan(PASSWORD, CMD_UDP, &dns, &datagram)),
                held(vec![Flow::Udp {
                    dst: "1.1.1.1:53".to_owned(),
                    user: Some(USER.to_owned()),
                    payload: b"dns".to_vec(),
                }]),
            ),
            (
                "trojan_unknown_key",
                input(0, &[], &trojan("other", CMD_TCP, &site, b"hello")),
                Served::Flows(true, Vec::new()),
            ),
            ("vless_tcp", input(1, &[17, 19], &vless_tcp), held(hello())),
            (
                "vless_mux_cool",
                input(1, &[30, 40], &vless_mux),
                held(hello()),
            ),
            (
                "anytls_stream",
                input(2, &[32, 44, 51], &anytls),
                held(hello()),
            ),
            (
                "hysteria2_tcp",
                input(3, &[2, 5], &hysteria2),
                Served::Routed("tcp \"example.com:443\"".to_owned(), hysteria2.len()),
            ),
            (
                "hysteria2_h3",
                input(3, &[], &[0x04, 0x00]),
                Served::Routed("h3 [4]".to_owned(), 1),
            ),
        ]
    }

    #[test]
    fn server_head_findings_pass() {
        for (finding, bytes) in concord_test_support::fuzz_seeds::findings("server_head") {
            let passed = std::panic::catch_unwind(|| {
                serve(&bytes);
            });
            assert!(passed.is_ok(), "{finding}");
        }
    }

    #[test]
    fn server_head_seeds_are_current_and_reach_their_point() {
        let seeds = seeds();
        for (name, bytes, served) in &seeds {
            assert_eq!(serve(bytes).as_ref(), Some(served), "{name}");
        }
        concord_test_support::fuzz_seeds::check(
            "server_head",
            seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
        );
    }
}
