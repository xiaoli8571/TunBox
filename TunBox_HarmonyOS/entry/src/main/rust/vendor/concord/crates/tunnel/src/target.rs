use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use concord_common::mesh::TAILSCALE;
use concord_common::packet::{PacketSession, UdpIp, UdpTarget};
use concord_common::{
    Address, CoreError, DialCx, DialEnv, DnsMode, Found, Initiator, Network, Outbound, candidates,
};
use concord_group::Touch;
use tokio::time::Instant;

use crate::flow::FlowState;
use crate::route::{Decision, MeshClaim, take_ip};
use crate::runtime::Runtime;

/// One attempt's target, where it came from, and the environment it is dialed in.
pub(crate) struct Prepared {
    aim: Aim,
    /// Whose socket a datagram session to the target is; a stream's leaf forwards itself.
    pub via: Via,
    env: Arc<DialEnv>,
}

enum Aim {
    /// The target as the attempt was given it, or the one address a datagram to a name was
    /// looked up to.
    Given(Address),
    /// A name, with the addresses its dial is handed.
    Found(Found),
}

impl Prepared {
    pub(crate) fn dst(&self) -> &Address {
        match &self.aim {
            Aim::Given(dst) => dst,
            Aim::Found(found) => found.target(),
        }
    }

    pub(crate) fn udp_target(&self, decision: &Decision) -> UdpTarget<&Address> {
        UdpTarget {
            addr: self.dst(),
            exit: decision.claimed_ip().is_none(),
        }
    }

    pub(crate) fn dial_cx<'a>(
        &'a self,
        flow: &'a FlowState,
        decision: &'a Decision,
        deadline: Instant,
    ) -> io::Result<DialCx<'a>> {
        let found = match &self.aim {
            Aim::Found(found) => Some(found),
            _ => None,
        };
        Ok(flow
            .dial_cx(&self.env, decision, deadline)?
            .with_trace(Some(&flow.timing))
            .with_found(found))
    }
}

/// Whose socket a datagram session of a leaf is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Via {
    /// A socket of the device, which the leaf opens ([Outbound::dials_here]).
    Device,
    /// A session of the leaf's own protocol.
    Leaf,
    /// The joined network's node carries it on the leaf's behalf.
    Tailscale,
}

impl Via {
    pub(crate) async fn associate<'a>(
        self,
        leaf: &dyn Outbound,
        cx: &DialCx<'_>,
        target: UdpTarget<&'a Address>,
    ) -> io::Result<(Arc<dyn PacketSession>, UdpTarget<&'a Address>)> {
        if self != Via::Tailscale {
            return leaf.associate_target(cx, target).await;
        }
        let mut inner = cx.enter(&leaf.info().name)?;
        inner.carrier = cx.carrier;
        let nodes = &cx.env.nodes;
        let wire = nodes.associate_via(TAILSCALE, &inner, target.addr).await?;
        Ok((wire, target))
    }
}

/// The address a flow is dialed at: what the joined network took it for, else a hosts entry
/// picked again as mihomo's `handleTCPConn` does, else its name.
pub(crate) fn stream_target(
    runtime: &Runtime,
    flow: &mut FlowState,
    decision: &Decision,
) -> Address {
    if let Some(claimed) = decision.claimed_target(flow) {
        return claimed;
    }
    if let Some(host) = &flow.host
        && let Some(ip) = hosts_address(runtime, host)
    {
        flow.dst_ip = Some(ip);
        flow.dns_mode = Some(DnsMode::Hosts);
        return flow.pure_address();
    }
    flow.remote_address()
}

fn hosts_address(runtime: &Runtime, host: &str) -> Option<IpAddr> {
    let (Some(node), true) = runtime.dns.hosts().search(host, false) else {
        return None;
    };
    node.rand_ip().filter(|ip| !runtime.dns.is_fake_ip(*ip))
}

/// Where a forwarded datagram flow's session is sent: always an address.
pub(crate) async fn datagram_target(
    runtime: &Runtime,
    state: &FlowState,
    decision: &mut Decision,
    deadline: Instant,
) -> io::Result<(UdpTarget, Via)> {
    let pure = decision.aim(state);
    let prepared = prepare(runtime, state, decision, pure).await?;
    let UdpTarget { addr, exit } = prepared.udp_target(decision);
    let target = match addr {
        Address::Socket(addr) => UdpTarget { addr: *addr, exit },
        Address::Domain(host, port) => {
            let cx = state.dial_cx(&prepared.env, decision, deadline)?;
            let own = decision.leaf.resolve_udp(&cx, host).await;
            let UdpIp { addr: ip, exit } = match (own, state.dst_ip) {
                (Some(ip), _) => ip?,
                (None, Some(ip)) => ip.into(),
                (None, None) => {
                    let version = decision.leaf.info().ip_version;
                    let lookup = runtime.dns_lookup(state, host, version, Initiator::Other);
                    let first = lookup.await?.first(version);
                    let ip = first.ok_or_else(|| CoreError::IpNotFound(host.to_string()))?;
                    ip.into()
                }
            };
            let addr = SocketAddr::new(ip, *port);
            UdpTarget { addr, exit }
        }
    };
    Ok((target, prepared.via))
}

enum Target {
    Send(Aim, Via),
    Carried(SocketAddr),
    /// The joined network holds this address of the attempt's target, for this owner.
    Mesh(IpAddr, Arc<str>),
}

/// What an attempt through `decision`'s leaf to `dst` is sent to. When the joined network
/// holds that target the attempt becomes the network's.
pub(crate) async fn prepare(
    runtime: &Runtime,
    flow: &FlowState,
    decision: &mut Decision,
    dst: Address,
) -> io::Result<Prepared> {
    let env = runtime.env_for(flow);
    let (aim, via) = match judge(runtime, flow, &env, decision.leaf.as_ref(), dst).await? {
        Target::Send(aim, via) => (aim, via),
        Target::Carried(addr) => {
            decision.claim = Some(MeshClaim::Addr(addr.ip()));
            (Aim::Given(Address::Socket(addr)), Via::Tailscale)
        }
        Target::Mesh(ip, owner) => {
            let taken = take_ip(flow, runtime, flow.host.as_deref(), Touch::No, ip, owner)?;
            *decision = taken.pending(decision.http_pending);
            let aim = Aim::Given(Address::Socket(SocketAddr::new(ip, flow.port)));
            (aim, Via::Leaf)
        }
    };
    Ok(Prepared { aim, via, env })
}

/// Only a leaf that dials from the device ([Outbound::dials_here]) is judged, on the addresses
/// it is then sent to: a literal one against every address the network holds, a name's answer
/// against its accepted subnet routes only. A datagram goes to one address: the rules' when
/// they asked the servers DIRECT asks, else DIRECT's own answer, as mihomo's `ResolveUDP`. A
/// stream's name is looked up here as its dial would and the dial is handed that answer; the
/// network takes the attempt when a subnet route holds any of those addresses, since the dial
/// falls back through all of them. A name is judged only when the network has subnet routes.
async fn judge(
    runtime: &Runtime,
    flow: &FlowState,
    env: &DialEnv,
    leaf: &dyn Outbound,
    dst: Address,
) -> io::Result<Target> {
    let version = leaf.info().ip_version;
    if !leaf.dials_here(flow.meta.network) {
        return Ok(Target::Send(Aim::Given(dst), Via::Leaf));
    }
    let mesh = runtime.mesh_for(flow);
    if let Address::Socket(addr) = dst {
        if let Some(owner) = mesh.and_then(|mesh| mesh.addr(addr.ip())) {
            return Ok(Target::Mesh(addr.ip(), owner));
        }
        // A datagram the network does not take on its own is still carried by it when the
        // proxy it was given is DIRECT and the network holds its address.
        if mesh.is_none() && flow.meta.network == Network::Udp && env.mesh_policy(&dst).is_some() {
            return Ok(Target::Carried(addr));
        }
        return Ok(Target::Send(Aim::Given(dst), Via::Device));
    }
    let subnets = mesh.filter(|mesh| mesh.has_subnets());
    let routed = |ip| Some((ip, subnets?.subnet(ip)?));
    let cx = DialCx::new(env, Initiator::Direct, None).with_trace(Some(&flow.timing));
    if flow.meta.network == Network::Udp {
        let ip = match flow
            .dst_ip
            .filter(|_| runtime.dns.asks_alike(Initiator::Rule, Initiator::Direct))
        {
            Some(ip) => ip,
            None => candidates(&cx, &dst, version).await?.first(),
        };
        if let Some((ip, owner)) = routed(ip) {
            return Ok(Target::Mesh(ip, owner));
        }
        let dst = Address::Socket(SocketAddr::new(ip, dst.port()));
        return Ok(Target::Send(Aim::Given(dst), Via::Device));
    }
    if subnets.is_none() {
        return Ok(Target::Send(Aim::Given(dst), Via::Device));
    }
    let found = candidates(&cx, &dst, version).await?;
    let mut every = found.ips().v4.iter().chain(&found.ips().v6).copied();
    if let Some((ip, owner)) = every.find_map(routed) {
        return Ok(Target::Mesh(ip, owner));
    }
    Ok(Target::Send(Aim::Found(found), Via::Device))
}
