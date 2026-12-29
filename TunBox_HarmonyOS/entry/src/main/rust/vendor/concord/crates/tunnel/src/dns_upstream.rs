//! How a config's resolver reaches an upstream it is told to reach through an outbound or by
//! the rules. The resolver is built before its runtime and outlives the config's time in
//! force. A query takes what it routes with when it begins to dial, the runtime of the
//! resolver's config and the options that runtime runs under, and keeps both until it has
//! dialed: a config that takes over meanwhile changes nothing for it.

use std::io;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use async_trait::async_trait;
use concord_common::packet::PacketSession;
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, InboundKind, io_error};
use concord_dns::{RESPECT_RULES, UpstreamDialer, UpstreamLookup, UpstreamTunnel};

use crate::flow::{FlowState, MeshUse};
use crate::route::Decision;
use crate::runtime::{Inner, LiveOptions, Runtime};
use crate::target::stream_target;
use crate::tcp;

/// The runtime a config's dialers dial in. While the config is being built it has none,
/// and they dial in the one in force.
struct Seat {
    inner: Weak<Inner>,
    runtime: Mutex<Option<Weak<Runtime>>>,
}

struct DnsUpstream {
    seat: Arc<Seat>,
    mesh_use: MeshUse,
}

/// The dialers of one config's resolver. They go into the runtime built of that config,
/// which is the one they dial in from then on.
pub struct DnsUpstreams {
    seat: Arc<Seat>,
    general: Arc<DnsUpstream>,
    own: OnceLock<Arc<DnsUpstream>>,
}

impl DnsUpstreams {
    pub(crate) fn new(inner: &Arc<Inner>) -> DnsUpstreams {
        let seat = Arc::new(Seat {
            inner: Arc::downgrade(inner),
            runtime: Mutex::new(None),
        });
        DnsUpstreams {
            general: Arc::new(DnsUpstream {
                seat: seat.clone(),
                mesh_use: MeshUse::Allowed,
            }),
            own: OnceLock::new(),
            seat,
        }
    }

    /// What the resolver dials its upstreams through.
    pub fn general(&self) -> Weak<dyn UpstreamTunnel> {
        let dialer: Arc<dyn UpstreamTunnel> = self.general.clone();
        Arc::downgrade(&dialer)
    }

    /// What the lookups a joined network makes for itself dial their upstreams through.
    pub fn own(&self) -> Weak<dyn UpstreamTunnel> {
        let dialer: Arc<dyn UpstreamTunnel> = self
            .own
            .get_or_init(|| {
                Arc::new(DnsUpstream {
                    seat: self.seat.clone(),
                    mesh_use: MeshUse::Barred,
                })
            })
            .clone();
        Arc::downgrade(&dialer)
    }

    pub(crate) fn seat(&self, runtime: &Weak<Runtime>) {
        *lock(&self.seat.runtime) = Some(runtime.clone());
    }
}

/// What a query routes with, taken when it begins to dial.
struct Held {
    inner: Arc<Inner>,
    runtime: Arc<Runtime>,
    live: LiveOptions,
}

impl Seat {
    fn hold(&self) -> Option<Held> {
        let inner = self.inner.upgrade()?;
        if !inner.handles(InboundKind::Inner) {
            return None;
        }
        let runtime = match &*lock(&self.runtime) {
            Some(seated) => seated.upgrade(),
            None => inner.runtime_for(InboundKind::Inner),
        }?;
        let live = runtime.live();
        Some(Held {
            inner,
            runtime,
            live,
        })
    }
}

impl UpstreamTunnel for DnsUpstream {
    fn begin(self: Arc<Self>) -> Arc<dyn UpstreamDialer> {
        Arc::new(Dialing {
            held: self.seat.hold(),
            mesh_use: self.mesh_use,
        })
    }
}

struct Dialing {
    held: Option<Held>,
    mesh_use: MeshUse,
}

impl Dialing {
    fn own<'a>(
        &'a self,
        via: &'a str,
        target: &'a Address,
        lookup: Option<&'a dyn UpstreamLookup>,
    ) -> io::Result<(&'a Held, tcp::Own<'a>)> {
        let held = self
            .held
            .as_ref()
            .ok_or_else(|| io_error("the core is not running"))?;
        let own = tcp::Own {
            target,
            proxy: (via != RESPECT_RULES).then_some(via),
            mesh_use: self.mesh_use,
            live: held.live,
            lookup,
        };
        Ok((held, own))
    }
}

#[async_trait]
impl UpstreamDialer for Dialing {
    fn knows(&self, via: &str) -> bool {
        self.held
            .as_ref()
            .is_some_and(|held| held.runtime.outbounds.node(via).is_some())
    }

    async fn connect(
        &self,
        via: &str,
        target: &Address,
        lookup: &dyn UpstreamLookup,
    ) -> io::Result<BoxStream> {
        // The rules would look a name up with this resolver, so they are given its address.
        let ruled;
        let target = if via == RESPECT_RULES {
            ruled = lookup.lookup(target).await?;
            &ruled
        } else {
            target
        };
        let (held, own) = self.own(via, target, Some(lookup))?;
        let dialed = tcp::dial_inner(&held.inner, &held.runtime, own).await;
        dialed.map(|(stream, _)| stream)
    }

    async fn exchange_node(&self, node: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        let held = self
            .held
            .as_ref()
            .ok_or_else(|| io_error("the core is not running"))?;
        let not_dns = || io_error(format!("proxy {node:?} does not provide EasyTier DNS"));
        let Some(concord_group::Node::Leaf(leaf)) = held.runtime.outbounds.node(node) else {
            return Err(not_dns());
        };
        let env = held.runtime.outbounds.env();
        let cx = concord_common::DialCx::new(&env, concord_common::Initiator::Other, None);
        let cx = self.mesh_use.admit(cx, node)?;
        leaf.outbound()
            .exchange_dns(&cx, query)
            .await
            .unwrap_or_else(|| Err(not_dns()))
    }

    async fn bind_udp(&self, via: &str, target: &Address) -> io::Result<Arc<dyn PacketSession>> {
        let (held, own) = self.own(via, target, None)?;
        tcp::associate_inner(&held.inner, &held.runtime, own).await
    }
}

pub(crate) struct Upstream<'a> {
    pub lookup: &'a dyn UpstreamLookup,
    pub selected: Option<Address>,
}

impl Upstream<'_> {
    /// None asks for bootstrap. Only the hosts pick is shared across different exits.
    pub fn aim(&mut self, rt: &Runtime, flow: &mut FlowState, via: &Decision) -> Option<Address> {
        if let Some(claimed) = via.claimed_target(flow) {
            return Some(claimed);
        }
        let l3 = via.leaf.info().kind.is_l3();
        if l3 && matches!(flow.meta.dst, Address::Socket(_)) {
            return Some(flow.meta.dst.clone());
        }
        let dst = self
            .selected
            .get_or_insert_with(|| stream_target(rt, flow, via));
        (!l3 || dst.ip().is_some()).then(|| dst.clone())
    }
}

#[cfg(test)]
mod tests;
