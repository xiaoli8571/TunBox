//! A server's own flows, as mihomo's `inner.HandleTcp` (`listener/inner/tcp.go:21-40`).

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};

use concord_common::serve::InboundCx;
use concord_common::{
    Address, BoxStream, FlowHandler, FlowMeta, InboundInfo, InboundKind, Network, PacketBuf,
    Special, UdpFlow, UdpPayload, UdpReply, next_conn,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const PIPE: usize = 1 << 16;
const UDP_INBOX: usize = 128;

pub(super) fn dial(
    cx: &InboundCx,
    dst: Address,
    proxy: Option<Arc<str>>,
    src: Option<SocketAddr>,
) -> BoxStream {
    let (near, far) = tokio::io::duplex(PIPE);
    cx.handler.handle_tcp(meta(dst, proxy, src), Box::new(far));
    Box::new(near)
}

/// [`dial`] for the flow of one request, which ends once `scope` is cancelled.
pub(super) fn dial_scoped(cx: &InboundCx, dst: Address, scope: CancellationToken) -> BoxStream {
    let (near, far) = tokio::io::duplex(PIPE);
    cx.handler
        .handle_tcp_scoped(meta(dst, None, None), Box::new(far), scope);
    Box::new(near)
}

fn meta(dst: Address, proxy: Option<Arc<str>>, src: Option<SocketAddr>) -> FlowMeta {
    let mut inbound = InboundInfo::new(InboundKind::Inner);
    inbound.special = proxy.map(|proxy| {
        Arc::new(Special {
            proxy: Some(proxy),
            rules: None,
        })
    });
    FlowMeta {
        dscp: 0,
        network: Network::Tcp,
        inbound,
        src: src.unwrap_or(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
        dst,
    }
}

/// A server's own UDP association routed through the tunnel, matching mihomo's
/// `inner.HandleUdp` (`listener/inner/udp.go`).
pub(super) struct InnerUdp {
    handler: Arc<dyn FlowHandler>,
    inbound: InboundInfo,
    src: SocketAddr,
    conn: u64,
    dst: Address,
    reply: Arc<dyn UdpReply>,
    inbox: mpsc::Receiver<(Vec<u8>, Address)>,
}

impl InnerUdp {
    pub(super) fn send(&self, payload: &[u8]) {
        let mut buf = PacketBuf::take();
        buf.extend_from_slice(payload);
        let flow = UdpFlow {
            inbound: &self.inbound,
            src: self.src,
            conn: self.conn,
            dst: self.dst.clone(),
            dscp: 0,
        };
        self.handler
            .handle_udp(flow, UdpPayload::Owned(buf), &self.reply);
    }

    pub(super) async fn recv(&mut self) -> Option<(Vec<u8>, Address)> {
        self.inbox.recv().await
    }
}

struct InnerUdpReply {
    tx: mpsc::Sender<(Vec<u8>, Address)>,
}

impl UdpReply for InnerUdpReply {
    fn poll_write_back(
        &self,
        _cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let _ = self.tx.try_send((payload.to_vec(), from.clone()));
        Poll::Ready(Ok(()))
    }
}

/// Checks whether a UDP reply's source matches the configured camouflage upstream, matching
/// `metacubex/jls-quic-go 732f2fc9a34d` `jls_forwarder.go:1214-1229` (`jlsResponseFromUpstream`).
pub(super) fn response_from_upstream(response: &Address, upstream: &Address) -> bool {
    match (response, upstream) {
        (Address::Socket(resp), Address::Socket(up)) => {
            SocketAddr::new(resp.ip().to_canonical(), resp.port())
                == SocketAddr::new(up.ip().to_canonical(), up.port())
        }
        // Hostname upstreams resolve to an IP at the dialer; a fresh per-flow association scopes
        // the target even when `ReadFrom` reports the resolved address (`jls_forwarder.go:1221-1226`).
        (_, Address::Domain(_, _)) => true,
        (Address::Domain(_, _), Address::Socket(_)) => false,
    }
}

pub(super) fn dial_udp(
    cx: &InboundCx,
    dst: Address,
    proxy: Option<Arc<str>>,
    src: Option<SocketAddr>,
) -> InnerUdp {
    let mut inbound = InboundInfo::new(InboundKind::Inner);
    inbound.special = proxy.map(|proxy| {
        Arc::new(Special {
            proxy: Some(proxy),
            rules: None,
        })
    });
    let (tx, inbox) = mpsc::channel(UDP_INBOX);
    InnerUdp {
        handler: cx.handler.clone(),
        inbound,
        src: src.unwrap_or(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
        conn: next_conn(),
        dst,
        reply: Arc::new(InnerUdpReply { tx }),
        inbox,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use concord_common::Address;

    use super::response_from_upstream;

    #[test]
    fn response_from_upstream_filters_spoofed_third_party_sources() {
        let up = Address::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
        assert!(response_from_upstream(&up, &up));
        let v4_mapped = Address::Socket(SocketAddr::new(
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            443,
        ));
        assert!(response_from_upstream(&v4_mapped, &up));

        // Wrong port or wrong IP rejected.
        let wrong_port = Address::Socket(SocketAddr::from((Ipv4Addr::LOCALHOST, 444)));
        let wrong_ip = Address::Socket(SocketAddr::from((Ipv4Addr::new(198, 51, 100, 9), 443)));
        let wrong_v6 = Address::Socket(SocketAddr::from((Ipv6Addr::LOCALHOST, 443)));
        assert!(!response_from_upstream(&wrong_port, &up));
        assert!(!response_from_upstream(&wrong_ip, &up));
        assert!(!response_from_upstream(&wrong_v6, &up));
        assert!(!response_from_upstream(
            &Address::Domain("evil.test".into(), 443),
            &up
        ));

        // Hostname upstream accepts resolved IP replies (matching jlsResponseFromUpstream).
        let dom_up = Address::Domain("example.test".into(), 443);
        assert!(response_from_upstream(&wrong_ip, &dom_up));
    }
}
