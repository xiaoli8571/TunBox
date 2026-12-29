//! What a stack takes in for the device itself: connections and datagrams peers send to the
//! stack's own addresses, on the ports it was told to admit.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use concord_common::mesh::InboundPorts;
use concord_common::packet::SendFuture;
use concord_common::waiters::{Ticket, send_future};
use concord_common::{
    Address, FlowHandler, FlowMeta, InboundInfo, InboundKind, Network, UdpAssoc, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_netstack::wire::{BuildError, L4Checksum, build_udp};
use concord_netstack::{Accepted, Admit, Egress as _, NetStream};
use tokio_util::sync::CancellationToken;

use super::{Inner, Stack};
use crate::util::lock;

/// Set in every admitted connection's tag; a listener's tag is its port, which never reaches it.
const TAG: u32 = 1 << 31;

struct TcpEntry {
    /// This entry's alone: a port admitted again gets another, so a handshake begun under the
    /// entry that was removed finds nothing.
    tag: u32,
    scope: CancellationToken,
    handler: Arc<dyn FlowHandler>,
}

pub(super) enum Arrival {
    Tcp {
        handler: Arc<dyn FlowHandler>,
        scope: CancellationToken,
        stream: NetStream,
    },
    Udp {
        assoc: Arc<dyn UdpAssoc>,
        peer: SocketAddr,
        node: SocketAddr,
        payload: Vec<u8>,
    },
}

#[derive(Default)]
pub(super) struct Admitted {
    tcp: HashMap<u16, TcpEntry>,
    udp: HashMap<u16, Arc<dyn UdpAssoc>>,
    next_tag: u32,
    pub(super) stopped: bool,
    arrivals: Vec<Arrival>,
}

fn addressed_here(dst: IpAddr, src: IpAddr, own: [Option<IpAddr>; 2]) -> bool {
    own.contains(&Some(dst)) && !own.contains(&Some(src))
}

impl Admitted {
    pub(super) fn syn(
        &self,
        local: SocketAddr,
        src: IpAddr,
        own: [Option<IpAddr>; 2],
    ) -> Option<Admit> {
        let entry = self.tcp.get(&local.port())?;
        addressed_here(local.ip(), src, own).then_some(Admit::Accept(entry.tag))
    }

    /// Queues an established connection for its handler. `false` when the entry it was admitted
    /// under is gone, which leaves the connection to the caller to reset.
    pub(super) fn established(&mut self, accepted: Accepted) -> bool {
        let Some(entry) = self
            .tcp
            .get(&accepted.local.port())
            .filter(|entry| entry.tag == accepted.tag)
        else {
            return false;
        };
        self.arrivals.push(Arrival::Tcp {
            handler: entry.handler.clone(),
            scope: entry.scope.child_token(),
            stream: accepted.stream,
        });
        true
    }

    pub(super) fn datagram(
        &mut self,
        peer: SocketAddr,
        node: SocketAddr,
        payload: &[u8],
        own: [Option<IpAddr>; 2],
    ) {
        let Some(assoc) = self.udp.get(&node.port()) else {
            return;
        };
        if !addressed_here(node.ip(), peer.ip(), own) {
            return;
        }
        self.arrivals.push(Arrival::Udp {
            assoc: assoc.clone(),
            peer,
            node,
            payload: payload.to_vec(),
        });
    }

    pub(super) fn take_arrivals(&mut self) -> Vec<Arrival> {
        std::mem::take(&mut self.arrivals)
    }

    pub(super) fn holds_udp(&self, port: u16) -> bool {
        self.udp.contains_key(&port)
    }

    pub(super) fn stop(&mut self) -> (Retired, Vec<Arrival>) {
        self.stopped = true;
        let retired = Retired {
            scopes: self.tcp.drain().map(|(_, entry)| entry.scope).collect(),
            assocs: self.udp.drain().map(|(_, assoc)| assoc).collect(),
        };
        (retired, self.take_arrivals())
    }
}

pub(super) fn is_tag(tag: u32) -> bool {
    tag & TAG != 0
}

/// Admission taken away from a stack. Dropping it ends the connections and associations that
/// were admitted under it, so a caller holding a lock drops it after the lock.
#[derive(Default)]
#[must_use]
pub struct Retired {
    scopes: Vec<CancellationToken>,
    assocs: Vec<Arc<dyn UdpAssoc>>,
}

impl Retired {
    pub fn merge(&mut self, mut other: Retired) {
        self.scopes.append(&mut other.scopes);
        self.assocs.append(&mut other.assocs);
    }
}

impl Drop for Retired {
    fn drop(&mut self) {
        for scope in &self.scopes {
            scope.cancel();
        }
        for assoc in &self.assocs {
            assoc.close();
        }
    }
}

impl Stack {
    /// Makes `ports` the ports of the stack's own addresses that lead to the same port of the
    /// device's loopback, through `handler`. A port that stays keeps its connections; what a
    /// removed port had admitted ends when the returned [`Retired`] drops. Calls for one stack
    /// must not overlap.
    pub fn admit_inbound(&self, ports: &InboundPorts, handler: &Arc<dyn FlowHandler>) -> Retired {
        let missing: Vec<u16> = {
            let inner = lock(&self.inner);
            let udp = &inner.inbound.udp;
            let new = ports.udp.iter().filter(|port| !udp.contains_key(port));
            new.copied().collect()
        };
        let made: Vec<_> = missing
            .into_iter()
            .filter_map(|port| Some((port, handler.open_udp_assoc_fixed()?)))
            .collect();
        let mut retired = Retired::default();
        let mut inner = lock(&self.inner);
        let admitted = &mut inner.inbound;
        if admitted.stopped {
            retired
                .assocs
                .extend(made.into_iter().map(|(_, assoc)| assoc));
            return retired;
        }
        admitted.tcp.retain(|port, entry| {
            let keep = ports.tcp.contains(port);
            if !keep {
                retired.scopes.push(entry.scope.clone());
            }
            keep
        });
        admitted.udp.retain(|port, assoc| {
            let keep = ports.udp.contains(port);
            if !keep {
                retired.assocs.push(assoc.clone());
            }
            keep
        });
        for port in &ports.tcp {
            if admitted.tcp.contains_key(port) {
                continue;
            }
            admitted.next_tag = admitted.next_tag.wrapping_add(1) & !TAG;
            let entry = TcpEntry {
                tag: TAG | admitted.next_tag,
                scope: CancellationToken::new(),
                handler: handler.clone(),
            };
            admitted.tcp.insert(*port, entry);
        }
        admitted.udp.extend(made);
        retired
    }
}

impl Stack {
    pub(super) fn poll_send_udp(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        data: &[u8],
        src: impl FnOnce(&Inner) -> io::Result<SocketAddr>,
        dst: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let mut guard = lock(&self.inner);
        let inner = &mut *guard;
        inner.live()?;
        let src = src(inner)?;
        if !inner.tx.has_room() {
            inner.send_wakers.register(ticket, cx.waker());
            return Poll::Pending;
        }
        let mut result = Ok(());
        inner.tx.out().send(
            &mut |buf| match build_udp(buf, src, dst, data, L4Checksum::Full) {
                Ok(len) => Some(len),
                Err(BuildError::TooLarge | BuildError::Family) => {
                    result = Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "datagram larger than the tunnel MTU",
                    ));
                    None
                }
            },
        );
        drop(guard);
        self.poke();
        Poll::Ready(result)
    }
}

fn loopback_of(node: SocketAddr) -> Address {
    let ip = match node.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    Address::Socket(SocketAddr::new(ip, node.port()))
}

pub(super) fn deliver(stack: &Arc<Stack>, arrivals: Vec<Arrival>) {
    for arrival in arrivals {
        match arrival {
            Arrival::Tcp {
                handler,
                scope,
                stream,
            } => {
                let meta = FlowMeta {
                    network: Network::Tcp,
                    inbound: InboundInfo::new(InboundKind::Tailscale),
                    src: stream.peer_addr(),
                    dst: loopback_of(stream.local_addr()),
                    dscp: 0,
                };
                handler.handle_tcp_fixed(meta, Box::new(stream), scope);
            }
            Arrival::Udp {
                assoc,
                peer,
                node,
                payload,
            } => {
                let reply: Arc<dyn UdpReply> = Arc::new(Reply {
                    stack: Arc::downgrade(stack),
                    node,
                    peer,
                });
                let flow = UdpFlow {
                    inbound: &InboundInfo::new(InboundKind::Tailscale),
                    src: peer,
                    conn: 0,
                    dst: loopback_of(node),
                    dscp: 0,
                };
                assoc.handle(flow, UdpPayload::Borrowed(&payload), &reply);
            }
        }
    }
}

/// Answers a peer from the address and port it sent to, whatever address the answer came from
/// on this device.
struct Reply {
    stack: Weak<Stack>,
    node: SocketAddr,
    peer: SocketAddr,
}

impl Reply {
    fn poll_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
    ) -> Poll<io::Result<()>> {
        let Some(stack) = self.stack.upgrade() else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        stack.poll_send_udp(cx, ticket, payload, |_| Ok(self.node), self.peer)
    }
}

impl UdpReply for Reply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        _from: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_with(cx, None, payload)
    }

    fn write_back<'a>(&'a self, payload: &'a [u8], _from: &'a Address) -> SendFuture<'a> {
        send_future(move |cx, ticket| self.poll_with(cx, ticket, payload))
    }
}

#[cfg(test)]
mod tests;
