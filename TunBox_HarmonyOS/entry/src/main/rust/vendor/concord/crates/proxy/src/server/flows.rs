//! What a protocol server hands on once it has read a request, as mihomo's sing listener
//! handler takes it (`listener/sing/sing.go`): a few destinations name a carrier for
//! datagrams or streams rather than a host.

use std::sync::Arc;

use concord_common::serve::{InboundCx, Peer};
use concord_common::{Address, BoxStream, FlowMeta, InboundInfo, Network};
use concord_transport::{SING_MUX_HOST, SING_MUX_PORT};
use tokio::io::AsyncReadExt;

use super::mux::{self, Mux};
use super::muxcool;
use super::packets::{self, LengthFrames};
use crate::addr_codec::{SOCKS, UOT};
use crate::uot::AddrFrames;
use crate::v2ray::PACKET_ADDR_MAGIC;

const UOT_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
const UOT_LEGACY_MAGIC: &str = "sp.udp-over-tcp.arpa";
const MUX_COOL: &str = "v1.mux.cool";

enum Destination {
    SingMux,
    UotV2,
    UotLegacy,
    Reserved,
    Normal,
}

fn classify(dst: &Address) -> Destination {
    match dst {
        Address::Domain(host, port) => match (host.as_str(), *port) {
            (SING_MUX_HOST, SING_MUX_PORT) => Destination::SingMux,
            (SING_MUX_HOST | MUX_COOL, _) => Destination::Reserved,
            (UOT_MAGIC, _) => Destination::UotV2,
            (UOT_LEGACY_MAGIC, _) => Destination::UotLegacy,
            _ => Destination::Normal,
        },
        Address::Socket(_) => Destination::Normal,
    }
}

/// Enters a `Mux.Cool` session from VMess `RequestTarget::Mux` or VLESS `CMD_MUX`
/// (`sing-vmess` `service.go:367-368`, `vless/service.go:92-93`).
pub(super) fn mux_cool(
    stream: BoxStream,
    inbound: InboundInfo,
    peer: Peer,
    cx: &Arc<InboundCx>,
    mux: &Mux,
) {
    cx.tasks.spawn(muxcool::serve(
        stream,
        inbound,
        peer,
        cx.clone(),
        mux.mux_cool_child(),
    ));
}

/// One request for `dst` over `stream`. What carries datagrams runs on `cx.tasks` for as
/// long as the stream lasts. Unconsumed reserved destinations are rejected and closed
/// before rule matching, as in sing-box (`route/route.go:59-68,92-101`).
pub(super) fn tcp(
    stream: BoxStream,
    dst: Address,
    inbound: InboundInfo,
    peer: Peer,
    cx: &Arc<InboundCx>,
    mux: &Mux,
) {
    match classify(&dst) {
        Destination::SingMux => {
            if let Some(entry) = mux.sing_mux_entry() {
                cx.tasks
                    .spawn(mux::serve(stream, inbound, peer, cx.clone(), entry));
                return;
            }
        }
        Destination::UotV2 if mux.allows_uot() => {
            cx.tasks.spawn(uot(stream, inbound, peer, cx.clone()));
            return;
        }
        Destination::UotLegacy if mux.allows_uot() => {
            let frames = AddrFrames(UOT);
            cx.tasks.spawn(packets::serve(
                stream,
                frames,
                frames,
                dst,
                inbound,
                peer.src,
                cx.clone(),
            ));
            return;
        }
        Destination::Normal => {
            cx.handler.handle_tcp(
                FlowMeta {
                    network: Network::Tcp,
                    inbound,
                    src: peer.src,
                    dst,
                    dscp: 0,
                },
                stream,
            );
            return;
        }
        _ => {}
    }
    tracing::debug!("{}: unconsumed reserved destination {dst}", inbound.name);
}

/// sing's UoT v2 request: whether the stream connects to one destination, then that
/// destination (`common/uot/protocol.go`).
async fn uot(mut stream: BoxStream, inbound: InboundInfo, peer: Peer, cx: Arc<InboundCx>) {
    let Some((connect, dst)) = super::bounded(async {
        let connect = stream.read_u8().await.ok()?;
        let dst = SOCKS.read(&mut stream).await.ok()?;
        Some((connect, dst))
    })
    .await
    else {
        return;
    };
    if connect != 0 {
        packets::serve(
            stream,
            LengthFrames,
            LengthFrames,
            dst,
            inbound,
            peer.src,
            cx,
        )
        .await;
    } else {
        packets::serve(
            stream,
            AddrFrames(UOT),
            AddrFrames(UOT),
            dst,
            inbound,
            peer.src,
            cx,
        )
        .await;
    }
}

/// A UDP request: datagrams to `dst`, or to the address of each when `dst` is the
/// packet-address magic name.
pub(super) fn udp(
    stream: BoxStream,
    dst: Address,
    inbound: InboundInfo,
    peer: Peer,
    cx: &Arc<InboundCx>,
) {
    let packet_addr =
        matches!(&dst, Address::Domain(host, _) if host.as_str() == PACKET_ADDR_MAGIC);
    if packet_addr {
        cx.tasks.spawn(packets::serve(
            stream,
            crate::vless::PacketAddrFrames,
            crate::vless::PacketAddrFrames,
            dst,
            inbound,
            peer.src,
            cx.clone(),
        ));
    } else {
        cx.tasks.spawn(packets::serve(
            stream,
            LengthFrames,
            LengthFrames,
            dst,
            inbound,
            peer.src,
            cx.clone(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use concord_common::sync::lock;
    use concord_common::{FlowHandler, InboundKind, UdpFlow, UdpPayload, UdpReply};
    use concord_config::listener::MuxServer;
    use concord_transport::{MuxDialFn, MuxProtocol, SingMuxClient, SingMuxOptions};
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Notify;

    use concord_transport::server::AuthHandle;

    use super::*;
    use crate::server::mux::MuxServe;
    use crate::server::quic_testing::{inbound_cx, inbound_cx_on, smux_frame};

    #[derive(Default)]
    struct SeenUdp {
        flows: Mutex<Vec<(InboundKind, bool, Address)>>,
        arrived: Notify,
    }

    impl SeenUdp {
        async fn wait_for(&self, count: usize) -> Vec<(InboundKind, bool, Address)> {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let notified = self.arrived.notified();
                {
                    let flows = lock(&self.flows);
                    if flows.len() >= count {
                        return flows.clone();
                    }
                }
                tokio::time::timeout_at(deadline, notified)
                    .await
                    .expect("expected UDP flow did not arrive");
            }
        }
    }

    impl FlowHandler for SeenUdp {
        fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}

        fn handle_udp(
            &self,
            flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
            lock(&self.flows).push((flow.inbound.kind, flow.inbound.tcp_carried, flow.dst));
            self.arrived.notify_waiters();
        }
    }

    #[tokio::test]
    async fn ss_uot_and_mux_mark_udp_flows_as_tcp_carried() {
        let peer = Peer {
            src: "127.0.0.1:41234".parse().unwrap(),
            local: "127.0.0.1:8388".parse().unwrap(),
        };
        let target = Address::Socket("1.1.1.1:53".parse().unwrap());
        let mux_serve = MuxServe::new(&MuxServer::default());

        let seen = Arc::new(SeenUdp::default());
        let cx = inbound_cx(seen.clone());

        let ss_mux = Mux::sing_mux_uot(mux_serve.clone());
        let (mut uot_v2, far) = tokio::io::duplex(4096);
        let inbound = cx.inbound(InboundKind::Shadowsocks, peer.local, None);
        tcp(
            Box::new(far),
            Address::new(UOT_MAGIC, 0),
            inbound,
            peer,
            &cx,
            &ss_mux,
        );
        let mut head = vec![1u8];
        head.resize(1 + SOCKS.len(&target), 0);
        SOCKS.write_into(&target, &mut head[1..]).unwrap();
        head.extend_from_slice(&[0, 2, b'o', b'k']);
        uot_v2.write_all(&head).await.unwrap();

        let (mut uot_legacy, far) = tokio::io::duplex(4096);
        let inbound = cx.inbound(InboundKind::Shadowsocks, peer.local, None);
        tcp(
            Box::new(far),
            Address::new(UOT_LEGACY_MAGIC, 0),
            inbound,
            peer,
            &cx,
            &ss_mux,
        );
        let mut frame = vec![0u8; UOT.len(&target)];
        UOT.write_into(&target, &mut frame).unwrap();
        frame.extend_from_slice(&[0, 2, b'h', b'i']);
        uot_legacy.write_all(&frame).await.unwrap();

        let mux_cx = cx.clone();
        let mux_for_dial = ss_mux.clone();
        let dial: MuxDialFn = Arc::new(move |_| {
            let (near, far) = tokio::io::duplex(1 << 16);
            let inbound = mux_cx.inbound(InboundKind::Shadowsocks, peer.local, None);
            tcp(
                Box::new(far),
                Address::new(SING_MUX_HOST, SING_MUX_PORT),
                inbound,
                peer,
                &mux_cx,
                &mux_for_dial,
            );
            Box::pin(async move { Ok(Box::new(near) as BoxStream) })
        });
        let smux = smux_client(dial);
        let mut smux_udp = smux
            .connect_udp(&target, &Default::default())
            .await
            .unwrap();
        smux_udp.write_all(&[0, 1, b'x']).await.unwrap();

        let got = seen.wait_for(3).await;
        assert_eq!(got.len(), 3);
        for (kind, tcp_carried, dst) in got {
            assert_eq!(kind, InboundKind::Shadowsocks);
            assert!(tcp_carried);
            assert_eq!(dst, target);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn uot_v2_half_head_closes_after_handshake_timeout() {
        use concord_common::serve::HANDSHAKE_TIMEOUT;
        use tokio::io::AsyncReadExt;

        let tracked = crate::testing::Tracked::new();
        let cx = inbound_cx_on(Arc::new(SeenUdp::default()), tracked.tasks.clone());
        let peer = Peer {
            src: "127.0.0.1:41234".parse().unwrap(),
            local: "127.0.0.1:8388".parse().unwrap(),
        };
        let (mut client, far) = tokio::io::duplex(4096);
        let inbound = cx.inbound(InboundKind::Shadowsocks, peer.local, None);
        tcp(
            Box::new(far),
            Address::new(UOT_MAGIC, 0),
            inbound,
            peer,
            &cx,
            &Mux::sing_mux_uot(MuxServe::new(&MuxServer::default())),
        );
        // Send only the 1-byte connect flag, omitting the SOCKS destination.
        client.write_all(&[1u8]).await.unwrap();
        tokio::task::yield_now().await;

        let start = tokio::time::Instant::now();
        tokio::time::advance(HANDSHAKE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(tracked.running() > 0, "UoT v2 half-head closed too early");

        tokio::time::advance(Duration::from_millis(200)).await;
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_millis(50), client.read(&mut buf))
            .await
            .expect("UoT v2 half-head did not close promptly after HANDSHAKE_TIMEOUT")
            .unwrap();
        assert_eq!(n, 0);
        assert!(start.elapsed() < HANDSHAKE_TIMEOUT + Duration::from_secs(1));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(tracked.running(), 0);
    }

    type UdpRecord = (InboundKind, bool, Address, Vec<u8>);

    #[derive(Default)]
    struct MatrixHandler {
        tcp_dsts: Mutex<Vec<Address>>,
        udp_flows: Mutex<Vec<UdpRecord>>,
        udp_arrived: Notify,
    }

    impl FlowHandler for MatrixHandler {
        fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
            lock(&self.tcp_dsts).push(meta.dst);
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }

        fn handle_udp(
            &self,
            flow: UdpFlow<'_>,
            payload: UdpPayload<'_>,
            reply: &Arc<dyn UdpReply>,
        ) {
            let dst = flow.dst.clone();
            lock(&self.udp_flows).push((
                flow.inbound.kind,
                flow.inbound.tcp_carried,
                dst.clone(),
                payload.as_slice().to_vec(),
            ));
            self.udp_arrived.notify_waiters();
            let reply = reply.clone();
            tokio::spawn(async move {
                let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, b"pong", &dst)).await;
            });
        }
    }

    /// A smux client on one connection `dial` opens, without padding.
    fn smux_client(dial: MuxDialFn) -> Arc<SingMuxClient> {
        SingMuxClient::with_windows(
            SingMuxOptions {
                protocol: MuxProtocol::Smux,
                padding: false,
                max_connections: 1,
                ..SingMuxOptions::default()
            },
            dial,
            crate::testing::test_tasks(),
            None,
        )
    }

    fn singmux_valid_echo_wire(target: &Address, payload: &[u8]) -> Vec<u8> {
        let mut req = vec![0u8, 0];
        SOCKS.write(target, &mut req).unwrap();
        req.extend_from_slice(payload);
        let mut wire = vec![0, 0]; // v0, smux
        wire.extend_from_slice(&smux_frame(0, 3, &[]));
        wire.extend_from_slice(&smux_frame(2, 3, &req));
        wire
    }

    async fn assert_rejected_eof<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        probe: &[u8],
    ) {
        let _ = stream.write_all(probe).await;
        let _ = stream.flush().await;
        let mut out = Vec::new();
        let res = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut out))
            .await
            .expect("rejected stream did not close");
        match res {
            Ok(0) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {}
            other => panic!("rejected stream returned unexpected result: {other:?}, bytes={out:?}"),
        }
        assert!(
            out.is_empty(),
            "rejected stream returned unexpected bytes: {out:?}"
        );
    }

    fn uot_v2_probe(target: &Address, payload: &[u8]) -> Vec<u8> {
        let mut head = vec![1u8];
        head.resize(1 + SOCKS.len(target), 0);
        SOCKS.write_into(target, &mut head[1..]).unwrap();
        head.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        head.extend_from_slice(payload);
        head
    }

    fn uot_legacy_probe(target: &Address, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; UOT.len(target)];
        UOT.write_into(target, &mut frame).unwrap();
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    async fn verify_uot_echo<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        stream: &mut S,
        v2: bool,
        target: &Address,
    ) {
        let probe = if v2 {
            uot_v2_probe(target, b"ping")
        } else {
            uot_legacy_probe(target, b"ping")
        };
        stream.write_all(&probe).await.unwrap();
        stream.flush().await.unwrap();
        if v2 {
            let mut len = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut len))
                .await
                .expect("UoT v2 reply timed out")
                .unwrap();
            let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
        } else {
            let from = tokio::time::timeout(Duration::from_secs(2), UOT.read(stream))
                .await
                .expect("UoT legacy reply timed out")
                .unwrap();
            assert_eq!(from, *target);
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await.unwrap();
            let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
        }
    }

    #[tokio::test]
    async fn per_inbound_mux_and_uot_matrix_enforces_reserved_names_and_port() {
        use std::time::SystemTime;

        use concord_config::listener::{AnyTlsServer, TrojanUser, VlessUser, VmessUser};
        use indexmap::IndexMap;
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncReadExt;

        use crate::server::anytls::AnyTls;
        use crate::server::front::Conn;
        use crate::server::trojan::Trojan;
        use crate::server::vless::Vless;
        use crate::server::vmess::Vmess;
        use crate::trojan::{CMD_TCP as TROJAN_TCP, password_key};
        use crate::v2ray::user_id;
        use crate::vless::CMD_TCP as VLESS_TCP;
        use crate::vmess::crypto::Security;
        use crate::vmess::header::{RequestOptions, RequestTarget, VmessCfg};
        use crate::vmess::stream::VmessStream;

        let peer = Peer {
            src: "127.0.0.1:42000".parse().unwrap(),
            local: "127.0.0.1:8443".parse().unwrap(),
        };
        let udp_target = Address::Socket("1.1.1.1:53".parse().unwrap());
        let nested_probe_dst = Address::new("nested-leak.example", 80);
        let nested_wire = singmux_valid_echo_wire(&nested_probe_dst, b"leak");

        // --- 1. Real VMess inbound (sing-mux + UoT allowed; :80 / v1.mux.cool rejected;
        //        inside sing-mux: nested sing-mux & v1.mux.cool rejected, UoT & normal allowed) ---
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let vmess_handler = Arc::new(MatrixHandler::default());
        let vmess_cx = inbound_cx(vmess_handler.clone());
        let vmess_srv = Arc::new(Vmess::new(
            &[VmessUser {
                username: "u".into(),
                uuid: uuid.into(),
                alter_id: 0,
            }],
            Arc::default(),
            Arc::default(),
        ));
        let vmess_cfg = Arc::new(VmessCfg::new(
            uuid,
            0,
            Security::Aes128Gcm,
            RequestOptions::default(),
            Arc::new(SystemTime::now),
        ));
        let open_vmess = move |dst: Address| {
            let (srv, cx, cfg) = (vmess_srv.clone(), vmess_cx.clone(), vmess_cfg.clone());
            async move {
                let (c, s) = tokio::io::duplex(1 << 16);
                let mux = srv.mux();
                tokio::spawn(srv.handle(Box::new(s), AuthHandle::noop(), peer, cx, mux));
                VmessStream::new(c, cfg, RequestTarget::Tcp(dst)).unwrap()
            }
        };

        // Positive normal TCP flow on VMess
        let mut ok_s = open_vmess(Address::new("ok-vmess.example", 443)).await;
        ok_s.write_all(b"hi").await.unwrap();
        ok_s.flush().await.unwrap();
        let mut buf = [0u8; 2];
        ok_s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");

        // Wrong port sp.mux.sing-box.arpa:80 and ordinary TCP v1.mux.cool:666 / :0 rejected
        let mut wrong_port = open_vmess(Address::new(SING_MUX_HOST, 80)).await;
        assert_rejected_eof(&mut wrong_port, &nested_wire).await;
        for port in [0, 666] {
            let mut mc = open_vmess(Address::new(MUX_COOL, port)).await;
            assert_rejected_eof(&mut mc, b"probe").await;
        }

        // Direct UoT v2 & legacy succeed on VMess with tcp_carried == true
        let mut u2 = open_vmess(Address::new(UOT_MAGIC, 0)).await;
        verify_uot_echo(&mut u2, true, &udp_target).await;
        let mut ul = open_vmess(Address::new(UOT_LEGACY_MAGIC, 0)).await;
        verify_uot_echo(&mut ul, false, &udp_target).await;

        // Real VMess sing-mux (:444): sibling normal + UoT succeed; nested sing-mux & v1.mux.cool close
        let vmess_mux_client = smux_client(Arc::new({
            let open_vmess = open_vmess.clone();
            move |_| {
                let stream = open_vmess(Address::new(SING_MUX_HOST, SING_MUX_PORT));
                Box::pin(async move { Ok(Box::new(stream.await) as BoxStream) })
            }
        }));
        let mut nested_mux = vmess_mux_client
            .connect_tcp(
                &Address::new(SING_MUX_HOST, SING_MUX_PORT),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_rejected_eof(&mut nested_mux, &nested_wire).await;
        let mut nested_mc = vmess_mux_client
            .connect_tcp(&Address::new(MUX_COOL, 0), &Default::default())
            .await
            .unwrap();
        assert_rejected_eof(&mut nested_mc, b"probe").await;
        // Same-session positive barrier + UoT inside VMess sing-mux
        let mut sib = vmess_mux_client
            .connect_tcp(&Address::new("vmess-sib.example", 443), &Default::default())
            .await
            .unwrap();
        sib.write_all(b"ok").await.unwrap();
        let mut got = [0u8; 2];
        sib.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
        let mut smux_u2 = vmess_mux_client
            .connect_tcp(&Address::new(UOT_MAGIC, 0), &Default::default())
            .await
            .unwrap();
        verify_uot_echo(&mut smux_u2, true, &udp_target).await;
        let mut smux_ul = vmess_mux_client
            .connect_tcp(&Address::new(UOT_LEGACY_MAGIC, 0), &Default::default())
            .await
            .unwrap();
        verify_uot_echo(&mut smux_ul, false, &udp_target).await;

        assert_eq!(
            *lock(&vmess_handler.tcp_dsts),
            [
                Address::new("ok-vmess.example", 443),
                Address::new("vmess-sib.example", 443),
            ]
        );
        assert!(lock(&vmess_handler.udp_flows).len() >= 4);
        assert!(
            lock(&vmess_handler.udp_flows)
                .iter()
                .all(|(k, tc, _, _)| *k == InboundKind::Vmess && *tc)
        );

        // --- 2. Real VLESS inbound: ordinary TCP v1.mux.cool rejected, normal TCP & UoT allowed ---
        let vless_handler = Arc::new(MatrixHandler::default());
        let vless_cx = inbound_cx(vless_handler.clone());
        let vless_srv = Arc::new(Vless::new(&[VlessUser {
            username: "u".into(),
            uuid: uuid.into(),
            flow: String::new(),
        }]));
        let open_vless = |dst: Address| {
            let (srv, cx) = (vless_srv.clone(), vless_cx.clone());
            async move {
                let (mut c, s) = tokio::io::duplex(1 << 16);
                let mux = srv.mux();
                tokio::spawn(srv.handle(Box::new(s), AuthHandle::noop(), peer, cx, mux));
                let mut hdr = vec![0u8];
                hdr.extend_from_slice(&user_id(uuid));
                hdr.push(0); // addons len
                hdr.push(VLESS_TCP);
                let mut addr = vec![0u8; crate::addr_codec::VMESS.len(&dst)];
                crate::addr_codec::VMESS
                    .write_into(&dst, &mut addr)
                    .unwrap();
                hdr.extend_from_slice(&addr);
                c.write_all(&hdr).await.unwrap();
                c
            }
        };
        let mut vl_mc = open_vless(Address::new(MUX_COOL, 666)).await;
        assert_rejected_eof(&mut vl_mc, b"probe").await;
        let mut vl_ok = open_vless(Address::new("ok-vless.example", 443)).await;
        vl_ok.write_all(b"vl").await.unwrap();
        let mut resp = [0u8; 4]; // 2-byte VLESS response head + "vl"
        vl_ok.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, &[0, 0, b'v', b'l']);
        assert_eq!(
            *lock(&vless_handler.tcp_dsts),
            [Address::new("ok-vless.example", 443)]
        );

        // --- 3. Real Trojan inbound (sing-mux allowed; UoT v2/legacy & v1.mux.cool rejected;
        //        inside sing-mux: nested sing-mux, v1.mux.cool, UoT v2/legacy all rejected) ---
        let trojan_handler = Arc::new(MatrixHandler::default());
        let trojan_cx = inbound_cx(trojan_handler.clone());
        let trojan_srv = Arc::new(Trojan::new(&[TrojanUser {
            username: "t".into(),
            password: "pw".into(),
        }]));
        let open_trojan = move |dst: Address| {
            let (srv, cx) = (trojan_srv.clone(), trojan_cx.clone());
            async move {
                let (mut c, s) = tokio::io::duplex(1 << 16);
                let mux = srv.mux();
                tokio::spawn(srv.handle(Box::new(s), AuthHandle::noop(), peer, cx, mux));
                let mut hdr = password_key("pw").to_vec();
                hdr.extend_from_slice(b"\r\n");
                hdr.push(TROJAN_TCP);
                SOCKS.write(&dst, &mut hdr).unwrap();
                hdr.extend_from_slice(b"\r\n");
                c.write_all(&hdr).await.unwrap();
                c
            }
        };
        let mut tr_u2 = open_trojan(Address::new(UOT_MAGIC, 0)).await;
        assert_rejected_eof(&mut tr_u2, &uot_v2_probe(&udp_target, b"no")).await;
        let mut tr_ul = open_trojan(Address::new(UOT_LEGACY_MAGIC, 0)).await;
        assert_rejected_eof(&mut tr_ul, &uot_legacy_probe(&udp_target, b"no")).await;
        let mut tr_mc = open_trojan(Address::new(MUX_COOL, 0)).await;
        assert_rejected_eof(&mut tr_mc, b"no").await;
        let mut tr_wp = open_trojan(Address::new(SING_MUX_HOST, 80)).await;
        assert_rejected_eof(&mut tr_wp, &nested_wire).await;

        let trojan_mux_client = smux_client(Arc::new({
            let open_trojan = open_trojan.clone();
            move |_| {
                let stream = open_trojan(Address::new(SING_MUX_HOST, SING_MUX_PORT));
                Box::pin(async move { Ok(Box::new(stream.await) as BoxStream) })
            }
        }));
        let mut tr_nested_mux = trojan_mux_client
            .connect_tcp(
                &Address::new(SING_MUX_HOST, SING_MUX_PORT),
                &Default::default(),
            )
            .await
            .unwrap();
        assert_rejected_eof(&mut tr_nested_mux, &nested_wire).await;
        let mut tr_nested_u2 = trojan_mux_client
            .connect_tcp(&Address::new(UOT_MAGIC, 0), &Default::default())
            .await
            .unwrap();
        assert_rejected_eof(&mut tr_nested_u2, &uot_v2_probe(&udp_target, b"no")).await;
        let mut tr_nested_ul = trojan_mux_client
            .connect_tcp(&Address::new(UOT_LEGACY_MAGIC, 0), &Default::default())
            .await
            .unwrap();
        assert_rejected_eof(&mut tr_nested_ul, &uot_legacy_probe(&udp_target, b"no")).await;
        let mut tr_sib = trojan_mux_client
            .connect_tcp(
                &Address::new("trojan-sib.example", 443),
                &Default::default(),
            )
            .await
            .unwrap();
        tr_sib.write_all(b"tr").await.unwrap();
        let mut got = [0u8; 2];
        tr_sib.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tr");

        assert_eq!(
            *lock(&trojan_handler.tcp_dsts),
            [Address::new("trojan-sib.example", 443)]
        );
        assert!(lock(&trojan_handler.udp_flows).is_empty());

        // --- 4. Real AnyTLS inbound (sing-mux & v1.mux.cool rejected; UoT v2/legacy & normal allowed) ---
        let any_handler = Arc::new(MatrixHandler::default());
        let any_cx = inbound_cx(any_handler.clone());
        let any_srv = Arc::new(
            AnyTls::new(&AnyTlsServer {
                users: IndexMap::from([("a".to_string(), "pw".to_string())]),
                padding_scheme: String::new(),
                security: concord_config::listener::TcpSecurity::Plain,
            })
            .unwrap(),
        );
        let (mut any_c, any_s) = tokio::io::duplex(1 << 16);
        let any_mux = any_srv.mux();
        tokio::spawn(any_srv.handle(Box::new(any_s), AuthHandle::noop(), peer, any_cx, any_mux));

        let mut wire = Sha256::digest("pw").to_vec();
        wire.extend_from_slice(&0u16.to_be_bytes());
        // CMD_SETTINGS(4) v=2
        wire.extend_from_slice(&[4, 0, 0, 0, 0, 0, 3, b'v', b'=', b'2']);
        let any_frame = |cmd: u8, sid: u32, body: &[u8]| -> Vec<u8> {
            let mut f = vec![cmd];
            f.extend_from_slice(&sid.to_be_bytes());
            f.extend_from_slice(&(body.len() as u16).to_be_bytes());
            f.extend_from_slice(body);
            f
        };
        // sid=1: sp.mux.sing-box.arpa:444 + valid nested sing-mux handshake + echo sub-request
        wire.extend_from_slice(&any_frame(1, 1, &[]));
        let mut b1 = Vec::new();
        SOCKS
            .write(&Address::new(SING_MUX_HOST, SING_MUX_PORT), &mut b1)
            .unwrap();
        b1.extend_from_slice(&nested_wire);
        wire.extend_from_slice(&any_frame(2, 1, &b1));
        // sid=2: v1.mux.cool:0
        wire.extend_from_slice(&any_frame(1, 2, &[]));
        let mut b2 = Vec::new();
        SOCKS.write(&Address::new(MUX_COOL, 0), &mut b2).unwrap();
        wire.extend_from_slice(&any_frame(2, 2, &b2));
        // sid=3: ordinary TCP ok-any.example:443 + "ok"
        wire.extend_from_slice(&any_frame(1, 3, &[]));
        let mut b3 = Vec::new();
        SOCKS
            .write(&Address::new("ok-any.example", 443), &mut b3)
            .unwrap();
        b3.extend_from_slice(b"ok");
        wire.extend_from_slice(&any_frame(2, 3, &b3));
        // sid=4: UoT v2
        wire.extend_from_slice(&any_frame(1, 4, &[]));
        let mut b4 = Vec::new();
        SOCKS.write(&Address::new(UOT_MAGIC, 0), &mut b4).unwrap();
        b4.extend_from_slice(&uot_v2_probe(&udp_target, b"u2"));
        wire.extend_from_slice(&any_frame(2, 4, &b4));
        any_c.write_all(&wire).await.unwrap();

        let mut got_fin_1 = false;
        let mut got_fin_2 = false;
        let mut got_ok_3 = Vec::new();
        let mut got_uot_4 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !(got_fin_1 && got_fin_2 && got_ok_3 == b"ok" && got_uot_4 == b"\x00\x04pong") {
                let mut hdr = [0u8; 7];
                any_c.read_exact(&mut hdr).await.unwrap();
                let cmd = hdr[0];
                let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let len = usize::from(u16::from_be_bytes([hdr[5], hdr[6]]));
                let mut body = vec![0u8; len];
                if len > 0 {
                    any_c.read_exact(&mut body).await.unwrap();
                }
                match (cmd, sid) {
                    (3, 1) => got_fin_1 = true,
                    (2, 1) => panic!("AnyTLS sing-mux stream unexpectedly sent payload: {body:?}"),
                    (3, 2) => got_fin_2 = true,
                    (2, 2) => {
                        panic!("AnyTLS v1.mux.cool stream unexpectedly sent payload: {body:?}")
                    }
                    (2, 3) => got_ok_3.extend_from_slice(&body),
                    (2, 4) => got_uot_4.extend_from_slice(&body),
                    _ => {}
                }
            }
        })
        .await
        .expect("AnyTLS matrix responses timed out");
        assert_eq!(
            *lock(&any_handler.tcp_dsts),
            [Address::new("ok-any.example", 443)]
        );
        assert!(
            lock(&any_handler.udp_flows)
                .iter()
                .any(|(k, tc, d, _)| *k == InboundKind::AnyTls && *tc && *d == udp_target)
        );

        // --- 5. Shadowsocks real production `Ss::serve` over TCP pair (sing-mux:444 + UoT) ---
        {
            use concord_common::serve::StreamService;
            use concord_config::listener::SsServer;
            use concord_test_support::tcp_pair;
            use shadowsocks::ProxyClientStream;
            use shadowsocks::config::{ServerConfig, ServerType};
            use shadowsocks::context::Context as SsContext;
            use shadowsocks::crypto::CipherKind;
            use shadowsocks::relay::socks5::Address as SsAddr;

            use crate::server::ss;

            struct SsClientBox(ProxyClientStream<tokio::net::TcpStream>);
            impl tokio::io::AsyncRead for SsClientBox {
                fn poll_read(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                    buf: &mut tokio::io::ReadBuf<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
                }
            }
            impl tokio::io::AsyncWrite for SsClientBox {
                fn poll_write(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                    buf: &[u8],
                ) -> std::task::Poll<std::io::Result<usize>> {
                    std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
                }
                fn poll_flush(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    std::pin::Pin::new(&mut self.0).poll_flush(cx)
                }
                fn poll_shutdown(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<std::io::Result<()>> {
                    std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
                }
            }
            impl concord_common::Stream for SsClientBox {
                concord_common::stream_policy!(default: all);
            }

            let ss_cfg = SsServer {
                cipher: "aes-128-gcm".into(),
                password: "secret".into(),
                udp: true,
                users: Default::default(),
                simple_obfs: None,
                security: None,
                mux: MuxServer::default(),
            };
            let ss_srv = ss::build(&ss_cfg, &Arc::default(), &Arc::default()).unwrap();
            let ss_handler = Arc::new(MatrixHandler::default());
            let ss_cx = inbound_cx(ss_handler.clone());
            let ss_client_cfg =
                ServerConfig::new(("127.0.0.1", 8388), "secret", CipherKind::AES_128_GCM).unwrap();
            let ss_ctx = SsContext::new_shared(ServerType::Local);

            let open_ss = move |dst: Address| {
                let ss_srv = ss_srv.clone();
                let ss_cx = ss_cx.clone();
                let ss_client_cfg = ss_client_cfg.clone();
                let ss_ctx = ss_ctx.clone();
                async move {
                    let (client_tcp, server_tcp) = tcp_pair().await;
                    tokio::spawn(ss_srv.serve(server_tcp, peer, ss_cx));
                    let ss_dst = match dst {
                        Address::Socket(s) => SsAddr::SocketAddress(s),
                        Address::Domain(h, p) => SsAddr::DomainNameAddress(h.to_string(), p),
                    };
                    ProxyClientStream::from_stream(ss_ctx, client_tcp, &ss_client_cfg, ss_dst)
                }
            };

            // Wrong port & v1.mux.cool rejected
            let mut wrong_port = open_ss(Address::new(SING_MUX_HOST, 80)).await;
            assert_rejected_eof(&mut wrong_port, &nested_wire).await;
            let mut cool_dst = open_ss(Address::new(MUX_COOL, 0)).await;
            assert_rejected_eof(&mut cool_dst, b"no").await;
            // UoT v2 & legacy accepted
            for (v2, name) in [(true, UOT_MAGIC), (false, UOT_LEGACY_MAGIC)] {
                let mut u = open_ss(Address::new(name, 0)).await;
                verify_uot_echo(&mut u, v2, &udp_target).await;
            }
            // sing-mux:444 accepted, nested sing-mux rejected, sibling normal TCP works
            let ss_client = smux_client(Arc::new({
                let open_ss = open_ss.clone();
                move |dst| {
                    let stream = open_ss(dst);
                    Box::pin(async move { Ok(Box::new(SsClientBox(stream.await)) as BoxStream) })
                }
            }));
            let mut nested = ss_client
                .connect_tcp(
                    &Address::new(SING_MUX_HOST, SING_MUX_PORT),
                    &Default::default(),
                )
                .await
                .unwrap();
            assert_rejected_eof(&mut nested, &nested_wire).await;
            let mut ok = ss_client
                .connect_tcp(&Address::new("ok-ss.example", 443), &Default::default())
                .await
                .unwrap();
            ok.write_all(b"hi").await.unwrap();
            let mut got = [0u8; 2];
            ok.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hi");
            assert_eq!(
                *lock(&ss_handler.tcp_dsts),
                [Address::new("ok-ss.example", 443)]
            );
            assert_eq!(lock(&ss_handler.udp_flows).len(), 2);
        }
    }
}
