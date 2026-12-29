use std::future::{Future, poll_fn};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::mesh::TAILSCALE;
use concord_common::{Address, DialCx, DialEnv, Initiator};
use concord_proxy::stack::{Congestion, SessionTunnel, StackSession};
use tokio_util::sync::CancellationToken;

use crate::tunnel::Tunnel;

use super::{Carrier, STREAM_SLOTS, TAILNET_PACKET_SLOTS};

/// A connection the node asked for, opened on the runtime.
pub(super) struct Dial {
    pub(super) node: Arc<str>,
    pub(super) carry: Carry,
    pub(super) dst: Address,
}

impl Dial {
    pub(super) async fn open(
        &self,
        gone: &CancellationToken,
        timeout: Duration,
    ) -> io::Result<Carrier> {
        match gone
            .run_until_cancelled(tokio::time::timeout(timeout, self.connect()))
            .await
        {
            Some(Ok(opened)) => opened,
            Some(Err(elapsed)) => Err(elapsed.into()),
            None => Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }

    pub(super) fn datagram(&self) -> bool {
        matches!(self.carry, Carry::TailnetSession(_))
    }

    pub(super) fn slots(&self) -> usize {
        if self.datagram() {
            TAILNET_PACKET_SLOTS
        } else {
            STREAM_SLOTS
        }
    }

    pub(super) fn failed(&self, err: &io::Error) {
        let (node, dst) = (&self.node, &self.dst);
        match self.carry {
            Carry::Proxy { .. } => tracing::warn!(
                "[Tailscale]({node}) dialing {dst} through a dialer-proxy failed: {err}"
            ),
            // The node asks a resolver over UDP and TCP at once: one failing is usual.
            Carry::TailnetStream(_) | Carry::TailnetSession(_) => {
                tracing::debug!("[Tailscale]({node}) dialing {dst} in the tailnet failed: {err}");
            }
        }
    }

    async fn connect(&self) -> io::Result<Carrier> {
        Ok(match &self.carry {
            Carry::Proxy { proxy, env } => {
                let env = env.load_full();
                let cx = DialCx::new(&env, Initiator::Proxy, None).barring(TAILSCALE);
                Carrier::Stream(env.nodes.dial_via(proxy, &cx, &self.dst).await?)
            }
            Carry::TailnetStream(tunnel) => {
                let Address::Socket(dst) = self.dst else {
                    return Err(io::ErrorKind::InvalidInput.into());
                };
                let mut conn = tunnel.stack.connect_tcp(dst, Congestion::default())?;
                poll_fn(|cx| conn.poll_established(cx)).await?;
                Carrier::Stream(Box::new(conn))
            }
            Carry::TailnetSession(tunnel) => Carrier::Packets(Arc::new(StackSession::new(
                tunnel.stack.bind_udp()?,
                ByAddress(tunnel.clone()),
            ))),
        })
    }
}

/// A dialer-proxy carries streams only: the node's UDP sockets are the device's own.
pub(super) enum Carry {
    Proxy {
        proxy: Arc<str>,
        env: Arc<ArcSwap<DialEnv>>,
    },
    TailnetStream(Arc<Tunnel>),
    TailnetSession(Arc<Tunnel>),
}

/// The node names a tailnet destination by address, so its sessions resolve nothing.
struct ByAddress(Arc<Tunnel>);

impl SessionTunnel for ByAddress {
    fn resolve(&self, _: String) -> impl Future<Output = io::Result<IpAddr>> + Send + 'static {
        std::future::ready(Err(io::ErrorKind::Unsupported.into()))
    }

    fn usable(&self) -> bool {
        self.0.usable()
    }
}
