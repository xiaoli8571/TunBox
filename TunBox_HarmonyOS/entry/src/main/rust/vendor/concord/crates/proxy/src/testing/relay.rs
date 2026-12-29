use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::{Address, Datagram, Outbound, PacketBuf, PacketSession, send_packet};
use concord_config::{Capabilities, ProxyParse, parse_proxy};
use concord_tls::TrustStore;

use crate::ctx::BuildCtx;

/// The outbound a profile's `proxy` entry builds.
pub(crate) fn outbound(proxy: &serde_json::Value) -> Arc<dyn Outbound> {
    let Some(proxy) = proxy.as_object() else {
        panic!("not a proxy entry: {proxy}");
    };
    let ProxyParse::Ok(def) = parse_proxy(proxy, &Capabilities::full()).unwrap() else {
        panic!("not parsed: {proxy:?}");
    };
    let ctx = BuildCtx::new(TrustStore::new(b"", Vec::new()), super::test_tasks());
    crate::build_outbound(&def, &ctx).unwrap()
}

/// Sends `payloads` to `dst` as one tunnel round does, together when the session batches, and
/// returns how many sends that took.
pub(crate) async fn send_round(
    session: &dyn PacketSession,
    payloads: &[Vec<u8>],
    dst: SocketAddr,
) -> usize {
    if !session.batches() {
        for payload in payloads {
            let mut packet = PacketBuf::from_slice(payload);
            send_packet(session, &mut packet, &Address::Socket(dst))
                .await
                .unwrap();
        }
        return payloads.len();
    }
    let datagrams: Vec<_> = payloads
        .iter()
        .map(|payload| Datagram { payload, dst })
        .collect();
    let mut rest = datagrams.as_slice();
    let mut sends = 0;
    while !rest.is_empty() {
        let sent = poll_fn(|cx| session.poll_send_batch(cx, rest))
            .await
            .unwrap();
        rest = rest.get(sent..).unwrap();
        sends += 1;
    }
    sends
}
