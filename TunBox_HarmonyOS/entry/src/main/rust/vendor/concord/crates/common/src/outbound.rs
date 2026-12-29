use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::addr::{Address, IpVersion, Network};
use crate::dns_relay::DnsHijack;
use crate::error::CoreError;
use crate::event::{EventSink, Initiator};
use crate::packet::{PacketSession, UdpIp, UdpTarget};
use crate::stream::BoxStream;
use crate::stream::RawSocket;
use crate::timing::{ConnStep, ConnTiming};

/// `wire_name` is mihomo's `AdapterType.String()`, which Dart compares literally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundKind {
    Direct,
    Reject,
    RejectDrop,
    Compatible,
    Pass,
    PassRule,
    Dns,
    Rematch,
    Shadowsocks,
    ShadowsocksR,
    Snell,
    Socks5,
    GostRelay,
    Http,
    Vmess,
    Vless,
    Trojan,
    Hysteria,
    Hysteria2,
    WireGuard,
    Masque,
    OpenVpn,
    Tailscale,
    Tuic,
    Ssh,
    Mieru,
    AnyTls,
    ShadowQuic,
    Naive,
    EasyTier,
}

impl OutboundKind {
    pub fn wire_name(self) -> &'static str {
        match self {
            OutboundKind::Direct => "Direct",
            OutboundKind::Reject => "Reject",
            OutboundKind::RejectDrop => "RejectDrop",
            OutboundKind::Compatible => "Compatible",
            OutboundKind::Pass => "Pass",
            OutboundKind::PassRule => "PassRule",
            OutboundKind::Dns => "Dns",
            OutboundKind::Rematch => "Rematch",
            OutboundKind::Shadowsocks => "Shadowsocks",
            OutboundKind::ShadowsocksR => "ShadowsocksR",
            OutboundKind::Snell => "Snell",
            OutboundKind::Socks5 => "Socks5",
            OutboundKind::GostRelay => "GostRelay",
            OutboundKind::Http => "Http",
            OutboundKind::Vmess => "Vmess",
            OutboundKind::Vless => "Vless",
            OutboundKind::Trojan => "Trojan",
            OutboundKind::Hysteria => "Hysteria",
            OutboundKind::Hysteria2 => "Hysteria2",
            OutboundKind::WireGuard => "WireGuard",
            OutboundKind::Masque => "Masque",
            OutboundKind::OpenVpn => "OpenVPN",
            OutboundKind::Tailscale => "Tailscale",
            OutboundKind::Tuic => "Tuic",
            OutboundKind::Ssh => "Ssh",
            OutboundKind::Mieru => "Mieru",
            OutboundKind::AnyTls => "AnyTLS",
            OutboundKind::ShadowQuic => "ShadowQuic",
            OutboundKind::Naive => "Naive",
            OutboundKind::EasyTier => "EasyTier",
        }
    }

    pub fn is_direct(self) -> bool {
        matches!(self, OutboundKind::Direct | OutboundKind::Compatible)
    }

    /// mihomo's `IsL3Protocol`: a DNS upstream's connection through such an outbound is given
    /// an address, as the outbound would look a name up itself, maybe through that upstream.
    pub fn is_l3(self) -> bool {
        match self {
            OutboundKind::Direct
            | OutboundKind::Compatible
            | OutboundKind::WireGuard
            | OutboundKind::Masque
            | OutboundKind::OpenVpn
            | OutboundKind::Tailscale
            | OutboundKind::EasyTier => true,
            OutboundKind::Reject
            | OutboundKind::RejectDrop
            | OutboundKind::Pass
            | OutboundKind::PassRule
            | OutboundKind::Dns
            | OutboundKind::Rematch
            | OutboundKind::Shadowsocks
            | OutboundKind::ShadowsocksR
            | OutboundKind::Snell
            | OutboundKind::Socks5
            | OutboundKind::GostRelay
            | OutboundKind::Http
            | OutboundKind::Vmess
            | OutboundKind::Vless
            | OutboundKind::Trojan
            | OutboundKind::Hysteria
            | OutboundKind::Hysteria2
            | OutboundKind::Tuic
            | OutboundKind::Ssh
            | OutboundKind::Mieru
            | OutboundKind::AnyTls
            | OutboundKind::ShadowQuic
            | OutboundKind::Naive => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct OutboundInfo {
    pub name: Arc<str>,
    pub kind: OutboundKind,
    /// Part of the exit identity, so a provider swapping the node behind a name shows.
    pub addr: Arc<str>,
    pub udp: bool,
    pub provider: Option<Arc<str>>,
    /// The node's `ip-version`, which also picks the address a UDP destination resolves to.
    pub ip_version: IpVersion,
}

#[derive(Clone, Debug)]
pub struct Rematch {
    pub name: Option<Arc<str>>,
    pub sub_rule: Option<Arc<str>>,
}

/// What a node is configured to have the device send its traffic through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Underlay<'a> {
    /// The node itself, so its kind says whether that is direct.
    Own,
    Device,
    /// A policy by name.
    Policy(&'a str),
    /// A policy by name that carries the node to its server; what it sends counts as the node's.
    Dialer,
}

#[async_trait]
pub trait Outbound: Send + Sync + 'static {
    fn info(&self) -> &OutboundInfo;

    fn rematch(&self) -> Option<&Rematch> {
        None
    }

    fn underlay(&self) -> Underlay<'_> {
        Underlay::Own
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream>;

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>>;

    async fn associate_target<'a>(
        &self,
        cx: &DialCx<'_>,
        target: UdpTarget<&'a Address>,
    ) -> io::Result<(Arc<dyn PacketSession>, UdpTarget<&'a Address>)> {
        Ok((self.associate(cx, target.addr).await?, target))
    }

    /// False for protocols that bind a UDP session to one destination, such as
    /// plain vmess. The tunnel then keeps one session per destination.
    fn multi_destination_udp(&self) -> bool {
        true
    }

    /// Whether this outbound looks a named target up on the device and sends from the
    /// device's own socket, so the tunnel may judge and hand over the addresses it reaches.
    fn dials_here(&self, _network: Network) -> bool {
        false
    }

    fn reset_sessions(&self) {}

    /// The device's network changed under the core, or the TUN came up and sockets opened before
    /// it would follow its routes. A node that keeps sockets of its own (Tailscale) opens its UDP
    /// sockets again; `reset_sessions` comes too, for pooled sessions.
    fn link_changed(&self) {}

    /// The node's own answer for a UDP destination name, mihomo's per-adapter
    /// `ResolveUDP`; `None` leaves it to the engine's resolver.
    async fn resolve_udp(&self, _cx: &DialCx<'_>, _host: &str) -> Option<io::Result<UdpIp>> {
        None
    }

    /// The node's own answer to a DNS query, for a nameserver that names the node, as
    /// `easytier://` does; `None` when the node has no DNS of its own.
    async fn exchange_dns(&self, _cx: &DialCx<'_>, _query: &[u8]) -> Option<io::Result<Vec<u8>>> {
        None
    }
}

#[derive(Clone, Debug, Default)]
pub struct SockOpts {
    pub interface: Option<Arc<str>>,
    pub routing_mark: Option<u32>,
    pub tfo: bool,
    pub mptcp: bool,
    pub keep_alive_idle_secs: u32,
    pub keep_alive_interval_secs: u32,
    pub disable_keep_alive: bool,
    /// For a socket carrying a whole tunnel, whose bursts overflow the default buffers.
    pub tunnel_udp_buffers: bool,
}

/// The one way sockets are created, which is what makes `protect`, interface
/// binding and fd-pressure checks impossible to skip.
#[async_trait]
pub trait SocketFactory: Send + Sync {
    async fn connect_tcp(&self, target: SocketAddr, opts: &SockOpts) -> io::Result<TcpStream>;

    /// `connect_tcp` for a caller that keeps only a `Stream`, where `tfo` may also defer the
    /// handshake to the first write.
    async fn connect_stream(&self, target: SocketAddr, opts: &SockOpts) -> io::Result<BoxStream> {
        Ok(Box::new(self.connect_tcp(target, opts).await?))
    }

    /// `connect_stream` to exactly `endpoint`, for a caller that applied `ip4p` itself and
    /// decided something on the result.
    async fn connect_endpoint(
        &self,
        endpoint: SocketAddr,
        opts: &SockOpts,
    ) -> io::Result<BoxStream> {
        let _ = (endpoint, opts);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn bind_udp(&self, peer: IpAddr, opts: &SockOpts) -> io::Result<UdpSocket>;

    /// A UDP socket on a chosen local address, for a node that sends to many peers from one port.
    /// On an IPv6 address it takes IPv6 traffic only, as does `listen_tcp`.
    fn bind_udp_at(&self, local: SocketAddr, opts: &SockOpts) -> io::Result<UdpSocket> {
        let _ = (local, opts);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// A TCP listener for a node's own peers. With `shared`, other sockets may bind its port.
    fn listen_tcp(
        &self,
        local: SocketAddr,
        shared: bool,
        opts: &SockOpts,
    ) -> io::Result<TcpListener> {
        let _ = (local, shared, opts);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Routes a socket another library opened the way this factory routes its own: `protect`, the
    /// interface binding and the routing mark. `dest` is where it connects; a socket bound for
    /// many peers passes `None` and is routed as for a global address of its family.
    fn prepare_foreign(
        &self,
        socket: RawSocket,
        ipv6: bool,
        dest: Option<IpAddr>,
        opts: &SockOpts,
    ) -> io::Result<()> {
        let _ = (socket, ipv6, dest, opts);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Where a UDP server address really points once `dialer-ip4p-convert` is on.
    fn ip4p(&self, addr: SocketAddr) -> SocketAddr {
        addr
    }
}

#[derive(Clone, Debug, Default)]
pub struct LookupIps {
    pub v4: Vec<IpAddr>,
    pub v6: Vec<IpAddr>,
}

impl LookupIps {
    pub fn first(&self, version: IpVersion) -> Option<IpAddr> {
        match version {
            IpVersion::Dual | IpVersion::Ipv4Prefer => self.v4.first().or(self.v6.first()).copied(),
            IpVersion::Ipv4 => self.v4.first().copied(),
            IpVersion::Ipv6 => self.v6.first().copied(),
            IpVersion::Ipv6Prefer => self.v6.first().or(self.v4.first()).copied(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

/// The addresses a dial to a target tries. Only [candidates] makes one, so a dial handed it
/// tries them as they are.
#[derive(Clone)]
pub struct Found {
    target: Address,
    ips: LookupIps,
    first: IpAddr,
}

impl Found {
    pub fn target(&self) -> &Address {
        &self.target
    }

    pub fn ips(&self) -> &LookupIps {
        &self.ips
    }

    pub fn first(&self) -> IpAddr {
        self.first
    }

    pub fn into_ips(self) -> LookupIps {
        self.ips
    }
}

/// The addresses a dial to `target` tries: a literal target's own, else the ones the dial was
/// handed for that name ([DialCx::with_found]), else a lookup.
pub async fn candidates(
    cx: &DialCx<'_>,
    target: &Address,
    version: IpVersion,
) -> io::Result<Found> {
    let ipv6 = cx.env.ipv6;
    ip_version_allowed(version, ipv6)?;
    let found = match target {
        Address::Socket(addr) => LookupIps {
            v4: vec![addr.ip()],
            v6: Vec::new(),
        },
        Address::Domain(host, _) => {
            if let Some(found) = cx.found().filter(|f| f.target == *target) {
                return Ok(found.clone());
            }
            cx.mark(ConnStep::DnsStart);
            let found = cx.env.resolver.lookup(host, version, cx.initiator).await;
            cx.mark(ConnStep::DnsEnd);
            found?
        }
    };
    let (ips, first) = sorted(found, target, version, ipv6)?;
    let target = target.clone();
    Ok(Found { target, ips, first })
}

/// `found` sorted by each address's own family, mapped IPv4 as IPv4, with the family `version`
/// leaves out, or IPv6 when it is off, taken away.
pub fn arrange(
    found: LookupIps,
    target: &Address,
    version: IpVersion,
    ipv6_enabled: bool,
) -> io::Result<LookupIps> {
    ip_version_allowed(version, ipv6_enabled)?;
    Ok(sorted(found, target, version, ipv6_enabled)?.0)
}

/// [arrange], with the address a datagram goes to.
fn sorted(
    found: LookupIps,
    target: &Address,
    version: IpVersion,
    ipv6_enabled: bool,
) -> io::Result<(LookupIps, IpAddr)> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for ip in found.v4.into_iter().chain(found.v6) {
        match ip.to_canonical() {
            ip @ IpAddr::V4(_) => v4.push(ip),
            ip => v6.push(ip),
        }
    }
    match version {
        IpVersion::Ipv4 => v6.clear(),
        IpVersion::Ipv6 => v4.clear(),
        _ => {}
    }
    let had_v6 = !v6.is_empty();
    if !ipv6_enabled {
        v6.clear();
    }
    let ips = LookupIps { v4, v6 };
    match ips.first(version) {
        Some(first) => Ok((ips, first)),
        None if had_v6 => Err(CoreError::Ipv6Disabled.into()),
        None => Err(CoreError::IpNotFound(target.host_string()).into()),
    }
}

fn ip_version_allowed(version: IpVersion, ipv6_enabled: bool) -> io::Result<()> {
    if version == IpVersion::Ipv6 && !ipv6_enabled {
        return Err(CoreError::Ipv6Disabled.into());
    }
    Ok(())
}

/// Names for proxy servers go to `proxy-server-nameserver`; the initiator decides that.
#[async_trait]
pub trait HostResolver: Send + Sync {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> io::Result<LookupIps>;

    /// What `lookup` would answer from what is already held, or `None` where it would have to ask.
    fn cached(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> Option<io::Result<LookupIps>> {
        let _ = (host, version, initiator);
        None
    }

    /// The `ECHConfigList` of the HTTPS record for `host`.
    async fn resolve_ech(&self, host: &str, initiator: Initiator) -> io::Result<Vec<u8>> {
        let _ = (host, initiator);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this resolver does not look up ECH configs",
        ))
    }
    /// The resolver to use after the dial, if subsequent queries follow configuration changes.
    fn for_session(&self) -> Option<&Arc<dyn HostResolver>> {
        None
    }

    /// The core's own DNS server answers, mihomo's `resolver.ServeMsg`, for the `dns` outbound.
    fn dns_server(&self) -> Option<&dyn DnsHijack> {
        None
    }
}

/// `dialer-proxy` targets by name: a group, or a provider node an update replaces.
#[async_trait]
pub trait NodeDialer: Send + Sync {
    async fn dial_via(&self, name: &str, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream>;

    async fn associate_via(
        &self,
        name: &str,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>>;
}

#[derive(Clone)]
pub struct DialEnv {
    pub sockets: Arc<dyn SocketFactory>,
    pub resolver: Arc<dyn HostResolver>,
    pub nodes: Arc<dyn NodeDialer>,
    pub events: Arc<dyn EventSink>,
    /// A node's own value overrides these.
    pub sock_opts: SockOpts,
    pub tcp_concurrent: bool,
    pub ipv6: bool,
    /// The network the device joined, when this config can carry what the network holds.
    pub mesh: Option<Arc<dyn crate::mesh::MeshClaims>>,
}

impl DialEnv {
    pub fn session_resolver(&self) -> &Arc<dyn HostResolver> {
        self.resolver.for_session().unwrap_or(&self.resolver)
    }

    /// The policy that carries `peer` when the joined network holds it: no socket of the
    /// device's own reaches it. `None` for every other peer, and when no network is joined.
    pub fn mesh_policy(&self, peer: &Address) -> Option<&'static str> {
        crate::mesh::policy_for(self.mesh.as_deref(), peer)
    }
}

pub struct DialCx<'a> {
    pub env: &'a DialEnv,
    pub initiator: Initiator,
    pub deadline: Option<Instant>,
    source: Option<SocketAddr>,
    parent: Option<&'a DialCx<'a>>,
    node: Option<&'a Arc<str>>,
    barred: Option<&'a str>,
    trace: Option<&'a ConnTiming>,
    found: Option<&'a Found>,
    mesh_name: Option<&'a str>,
    /// The inbound's source and arrival address, for DIRECT's own socket to refuse a loop.
    pub inbound: Option<(SocketAddr, Option<SocketAddr>)>,
    /// Where the attempt's target was reached, told by the dialer that reached it; a remote
    /// resolution leaves it unset. A dial on its way through another node does not see it.
    pub reached: Option<&'a OnceLock<IpAddr>>,
    /// When a dialer hands the attempt to another node, whoever resolves that node says here
    /// whether what it dials counts as direct.
    pub carrier: Option<&'a OnceLock<bool>>,
}

impl<'a> DialCx<'a> {
    pub fn new(env: &'a DialEnv, initiator: Initiator, deadline: Option<Instant>) -> Self {
        DialCx {
            env,
            initiator,
            deadline,
            source: None,
            parent: None,
            node: None,
            barred: None,
            trace: None,
            found: None,
            mesh_name: None,
            inbound: None,
            reached: None,
            carrier: None,
        }
    }

    /// Keeps the dial, and every dial made on its way, off `node`.
    pub fn barring(mut self, node: &'a str) -> Self {
        self.barred = Some(node);
        self
    }

    pub fn barred(&self) -> Option<&'a str> {
        self.barred
    }

    pub fn with_trace(mut self, trace: Option<&'a ConnTiming>) -> Self {
        self.trace = trace;
        self
    }

    pub fn trace(&self) -> Option<&'a ConnTiming> {
        self.trace
    }

    /// The addresses a name was already looked up to and arranged for this dial, to try instead
    /// of asking again. They must come from a lookup under this dial's environment, initiator
    /// and IP version; only the name is compared. A dial made on its way through another node
    /// does not see them.
    pub fn with_found(mut self, found: Option<&'a Found>) -> Self {
        self.found = found;
        self
    }

    pub fn found(&self) -> Option<&'a Found> {
        self.found
    }

    /// The name the joined network claimed when the flow was routed: only the network may
    /// answer it, so a dial that finds the claim withdrawn fails instead of asking elsewhere.
    pub fn with_mesh_name(mut self, name: Option<&'a str>) -> Self {
        self.mesh_name = name;
        self
    }

    pub fn mesh_name(&self) -> Option<&'a str> {
        self.mesh_name
    }

    pub fn reach(&self, ip: IpAddr) {
        if let Some(reached) = self.reached {
            let _ = reached.set(ip);
        }
    }

    pub fn mark(&self, step: ConnStep) {
        if let Some(trace) = self.trace {
            trace.mark(step);
        }
    }

    /// The client the dial is for, as mihomo's metadata source.
    pub fn with_source(mut self, source: SocketAddr) -> Self {
        self.source = Some(source);
        self
    }

    pub fn source(&self) -> Option<SocketAddr> {
        self.source
    }

    /// Whether the dial may go through `node`.
    pub fn admits(&self, node: &str) -> io::Result<()> {
        match self.barred {
            Some(barred) if barred == node => Err(CoreError::BarredNode(node.to_string()).into()),
            _ => Ok(()),
        }
    }

    /// A `dialer-proxy` loop through a group only shows at run time, when the
    /// group's pick closes the circle. A node shares its name allocation with its dialer,
    /// while nodes of different providers may have the same name.
    pub fn enter(&'a self, node: &'a Arc<str>) -> io::Result<DialCx<'a>> {
        self.admits(node)?;
        let mut seen = Some(self);
        while let Some(cx) = seen {
            if cx.node.is_some_and(|seen| Arc::ptr_eq(seen, node)) {
                return Err(CoreError::DialerLoop(node.to_string()).into());
            }
            seen = cx.parent;
        }
        Ok(DialCx {
            env: self.env,
            initiator: self.initiator,
            deadline: self.deadline,
            source: self.source,
            parent: Some(self),
            node: Some(node),
            barred: self.barred,
            trace: self.trace,
            found: None,
            mesh_name: self.mesh_name,
            inbound: None,
            reached: None,
            carrier: None,
        })
    }

    pub fn remaining(&self) -> Option<std::time::Duration> {
        self.deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }
}

#[cfg(test)]
mod tests {
    use super::OutboundKind::{Compatible, Direct, Masque, OpenVpn, Tailscale, WireGuard};

    #[test]
    fn direct_and_the_tunnel_outbounds_are_l3() {
        for kind in [Direct, Compatible, WireGuard, Masque, OpenVpn, Tailscale] {
            assert!(kind.is_l3(), "{kind:?}");
        }
    }
}
