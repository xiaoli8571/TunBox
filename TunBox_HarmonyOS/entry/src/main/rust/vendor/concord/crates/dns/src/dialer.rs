use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, Weak};

use async_trait::async_trait;
use concord_common::dial::{DnsHop, THROUGH};
use concord_common::mesh::{MeshClaims, policy_for};
use concord_common::packet::PacketBuf;
use concord_common::{
    Address, BoxStream, CoreError, Initiator, PacketSession, SockOpts, SocketFactory, Tasks,
    recv_packet, send_packet,
};
use concord_quic::SessionSocket;
use hickory_proto::op::Message;
use quinn::{AsyncUdpSocket, Runtime, TokioRuntime};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::engine::Resolver;
use crate::msg::MAX_MESSAGE_BYTES;
use crate::resolver::{DNS_TIMEOUT, Group};

/// The name `respect-rules` hands to `UpstreamDialer`: the route the rules pick
/// for the upstream's own address.
pub const RESPECT_RULES: &str = "RULES";

/// The tunnel as a config's resolver sees it. The tunnel implements it; the resolver holds it
/// weakly because the tunnel owns the resolver.
pub trait UpstreamTunnel: Send + Sync {
    /// The dialer of one query, which takes it before anything it waits for. The dialer keeps
    /// what the query is routed with, so a config that takes over while the query waits
    /// neither ends it nor routes it.
    fn begin(self: Arc<Self>) -> Arc<dyn UpstreamDialer>;
}

/// Reaches an upstream through the tunnel, over its outbound table and rules.
#[async_trait]
pub trait UpstreamDialer: Send + Sync {
    /// Whether `via` names an outbound. A name that is not one is taken as an
    /// interface to bind the upstream's socket to, as `#en0` does.
    fn knows(&self, via: &str) -> bool;

    /// A connection to `target`, which may be a name: where it has to be an address, `lookup`
    /// gives one.
    async fn connect(
        &self,
        via: &str,
        target: &Address,
        lookup: &dyn UpstreamLookup,
    ) -> io::Result<BoxStream>;

    async fn bind_udp(&self, via: &str, target: &Address) -> io::Result<Arc<dyn PacketSession>>;

    /// A query answered by the node `node` itself, for `easytier://node`.
    async fn exchange_node(&self, node: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        let _ = query;
        Err(io::Error::other(format!(
            "proxy {node:?} does not provide EasyTier DNS"
        )))
    }
}

/// How the name of an upstream is looked up: with default-nameserver, never the upstream.
#[async_trait]
pub trait UpstreamLookup: Send + Sync {
    /// `target` with an address in place of its name.
    async fn lookup(&self, target: &Address) -> io::Result<Address>;
}

pub(crate) fn through() -> Arc<[DnsHop]> {
    THROUGH
        .try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::from(Vec::new()))
}

pub(crate) fn spawn<F>(tasks: &Tasks, task: F) -> JoinHandle<Option<F::Output>>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tasks.spawn_returning(THROUGH.scope(through(), task))
}

async fn via_outbound<T>(name: &str, dial: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    passing(DnsHop::Outbound(Arc::from(name)), dial).await
}

pub(crate) async fn passing<T>(
    hop: DnsHop,
    dial: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let mut path = through().to_vec();
    path.push(hop);
    THROUGH.scope(Arc::from(path), dial).await
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Via {
    Direct,
    Named(String),
    Rules,
}

impl Via {
    pub(crate) fn from_fragment(proxy: Option<&str>, respect_rules: bool) -> Via {
        match proxy {
            Some(name) if name == RESPECT_RULES => Via::Rules,
            Some(name) if !name.is_empty() => Via::Named(name.to_string()),
            _ if respect_rules => Via::Rules,
            _ => Via::Direct,
        }
    }
}

type Dialer = Option<Arc<dyn UpstreamDialer>>;

pub(crate) type BoundListener = Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync>;

pub(crate) enum Opened<T> {
    Link(T),
    Reply(Message),
}

pub(crate) struct Shared {
    // Clients belong to the resolver whose view must handle a loopback query.
    pub listener: OnceLock<(BoundListener, Weak<Resolver>)>,
    pub sockets: Arc<dyn SocketFactory>,
    pub dialer: Weak<dyn UpstreamTunnel>,
    pub sock_opts: SockOpts,
    pub trust: Arc<concord_tls::TrustStore>,
    pub ipv6: bool,
    pub tasks: Tasks,
    pub mesh: Option<Arc<dyn MeshClaims>>,
}

impl Shared {
    pub(crate) fn of(deps: &crate::ResolverDeps) -> Shared {
        Shared {
            listener: OnceLock::new(),
            sockets: deps.sockets.clone(),
            dialer: deps.dialer.clone(),
            sock_opts: deps.sock_opts.clone(),
            trust: deps.trust.clone(),
            ipv6: deps.ipv6,
            tasks: deps.tasks.clone(),
            mesh: deps.mesh.clone(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Cx {
    pub initiator: Initiator,
    pub deadline: Instant,
}

impl Cx {
    pub(crate) fn new(initiator: Initiator) -> Self {
        Self {
            initiator,
            deadline: Instant::now() + DNS_TIMEOUT,
        }
    }
}

pub(crate) enum UdpLink {
    Socket(UdpSocket),
    Session {
        session: Arc<dyn PacketSession>,
        peer: SocketAddr,
    },
}

impl UdpLink {
    pub(crate) async fn send(&self, data: &[u8]) -> io::Result<()> {
        match self {
            UdpLink::Socket(sock) => sock.send(data).await.map(|_| ()),
            UdpLink::Session { session, peer } => {
                let mut packet = PacketBuf::with_headroom(session.headroom());
                packet.extend_from_slice(data);
                send_packet(session.as_ref(), &mut packet, &Address::Socket(*peer)).await
            }
        }
    }

    /// One datagram into `buf`, replacing what it holds.
    pub(crate) async fn recv(&self, buf: &mut Vec<u8>) -> io::Result<()> {
        buf.clear();
        match self {
            UdpLink::Socket(sock) => {
                buf.reserve(MAX_MESSAGE_BYTES);
                sock.recv_buf(buf).await.map(drop)
            }
            UdpLink::Session { session, peer } => loop {
                let (packet, src) = recv_packet(session.as_ref()).await?;
                if !same_peer(&src, *peer) {
                    continue;
                }
                let data = packet.as_slice();
                let n = data.len().min(MAX_MESSAGE_BYTES);
                buf.extend_from_slice(data.get(..n).unwrap_or_default());
                return Ok(());
            },
        }
    }
}

fn same_peer(got: &Address, expected: SocketAddr) -> bool {
    matches!(
        got,
        Address::Socket(addr)
            if concord_common::addr::unmap(addr.ip())
                == concord_common::addr::unmap(expected.ip())
                && addr.port() == expected.port()
    )
}

/// Opens the sockets of one upstream: directly, bound to an interface, or
/// through the tunnel. A name that is not an IP is resolved with the
/// default-nameserver group.
pub(crate) struct Connector {
    shared: Arc<Shared>,
    via: Via,
    bootstrap: Option<Arc<Group>>,
}

impl Connector {
    pub(crate) fn tasks(&self) -> &Tasks {
        &self.shared.tasks
    }

    pub(crate) fn new(shared: Arc<Shared>, via: Via, bootstrap: Option<Arc<Group>>) -> Self {
        Connector {
            shared,
            via,
            bootstrap,
        }
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    pub(crate) async fn resolve(&self, host: &str, cx: Cx) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return Ok(vec![concord_common::addr::unmap(ip)]);
        }
        if let Some(mesh) = crate::mesh::holder(self.shared.mesh.as_deref(), host).await? {
            let found = crate::mesh::lookup(mesh, host, true, self.shared.ipv6).await?;
            return Ok(found.v4.into_iter().chain(found.v6).collect());
        }
        let Some(group) = &self.bootstrap else {
            return Err(CoreError::IpNotFound(host.to_string()).into());
        };
        let ips = group.lookup_ips(host, self.shared.ipv6, cx).await?;
        if ips.is_empty() {
            return Err(CoreError::IpNotFound(host.to_string()).into());
        }
        Ok(ips)
    }

    /// The outbound that carries this upstream, if one does. An upstream reached directly is
    /// carried by the network the device joined when `peer` is one of its own.
    fn tunnel(
        &self,
        dialer: &Dialer,
        peer: Option<SocketAddr>,
    ) -> io::Result<Option<(Arc<dyn UpstreamDialer>, String)>> {
        let mesh = self.shared.mesh.as_deref();
        let held = |peer| policy_for(mesh, &Address::Socket(peer));
        let name = match &self.via {
            Via::Direct => match peer.and_then(held) {
                Some(policy) => policy.to_string(),
                None => return Ok(None),
            },
            Via::Rules => RESPECT_RULES.to_string(),
            Via::Named(name) => name.clone(),
        };
        let dialer = dialer.clone();
        if let (Via::Named(_), Some(dialer)) = (&self.via, &dialer)
            && !dialer.knows(&name)
        {
            return Ok(None);
        }
        if through()
            .iter()
            .any(|via| matches!(via, DnsHop::Outbound(n) if **n == *name))
        {
            return Err(CoreError::DialerLoop(name).into());
        }
        let dialer = dialer.ok_or_else(|| io::Error::other("the tunnel is gone"))?;
        Ok(Some((dialer, name)))
    }

    /// The query's dialer through the tunnel, if any of its sockets can go that way.
    fn dialer(&self) -> Dialer {
        if matches!(self.via, Via::Direct) && self.shared.mesh.is_none() {
            return None;
        }
        self.shared.dialer.upgrade().map(UpstreamTunnel::begin)
    }

    fn opts(&self) -> SockOpts {
        let mut opts = self.shared.sock_opts.clone();
        if let Via::Named(name) = &self.via {
            opts.interface = Some(Arc::from(name.as_str()));
        }
        opts
    }

    fn bootstrap_lookup(&self, cx: Cx) -> Bootstrap<'_> {
        Bootstrap {
            connector: self,
            cx,
            through: through(),
        }
    }

    async fn local(&self, peer: SocketAddr, req: &Message, cx: Cx) -> Option<io::Result<Message>> {
        let (bound, resolver) = self.shared.listener.get()?;
        if self.via != Via::Direct {
            return None;
        }
        let addr = bound()?;
        let ip = concord_common::addr::unmap(peer.ip());
        let listen = concord_common::addr::unmap(addr.ip());
        let wildcard =
            listen.is_unspecified() && ip.is_loopback() && (listen.is_ipv6() || ip.is_ipv4());
        if addr.port() != peer.port() || !(ip == listen || wildcard) {
            return None;
        }
        if Instant::now() >= cx.deadline {
            return Some(Err(crate::client::timed_out()));
        }
        let Some(resolver) = resolver.upgrade() else {
            return Some(Err(io::ErrorKind::NotConnected.into()));
        };
        Some(Box::pin(resolver.serve(req, crate::enhance::Origin::Upstream(cx))).await)
    }

    pub(crate) async fn tcp(&self, host: &str, port: u16, cx: Cx) -> io::Result<BoxStream> {
        let server = Address::new(host, port);
        self.tcp_with(&server, cx, std::convert::identity, |_| {
            std::future::ready(None)
        })
        .await
    }

    pub(crate) async fn plain_tcp(
        &self,
        server: &Address,
        cx: Cx,
        req: &Message,
    ) -> io::Result<Opened<BoxStream>> {
        self.tcp_with(server, cx, Opened::Link, |peer| async move {
            self.local(peer, req, cx)
                .await
                .map(|r| r.map(Opened::Reply))
        })
        .await
    }

    /// Where `server` is dialed. An address keeps its scope id, without which a link-local
    /// one reaches nothing.
    async fn peers(&self, server: &Address, cx: Cx) -> io::Result<Vec<SocketAddr>> {
        match server {
            Address::Socket(addr) => Ok(vec![match concord_common::addr::unmap(addr.ip()) {
                IpAddr::V4(ip) => SocketAddr::new(ip.into(), addr.port()),
                IpAddr::V6(_) => *addr,
            }]),
            Address::Domain(host, port) => {
                let ips = self.resolve(host, cx).await?;
                Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, *port))
                    .collect())
            }
        }
    }

    async fn tcp_with<T, F: Future<Output = Option<io::Result<T>>>>(
        &self,
        server: &Address,
        cx: Cx,
        link: fn(BoxStream) -> T,
        local: impl Fn(SocketAddr) -> F,
    ) -> io::Result<T> {
        let dialer = self.dialer();
        let lookup = self.bootstrap_lookup(cx);
        if let Some((dialer, name)) = self.tunnel(&dialer, None)? {
            return via_outbound(&name, dialer.connect(&name, server, &lookup))
                .await
                .map(link);
        }
        let opts = self.opts();
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        for peer in self.peers(server, cx).await? {
            let dialed = match self.tunnel(&dialer, Some(peer))? {
                Some((dialer, name)) => {
                    let target = Address::Socket(peer);
                    via_outbound(&name, dialer.connect(&name, &target, &lookup))
                        .await
                        .map(link)
                }
                None => {
                    if let Some(result) = local(peer).await {
                        return result;
                    }
                    self.shared
                        .sockets
                        .connect_tcp(peer, &opts)
                        .await
                        .map(|stream| link(Box::new(stream)))
                }
            };
            match dialed {
                Ok(stream) => return Ok(stream),
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// The socket of a QUIC endpoint, which names the peer on every send: a local
    /// socket, or a UDP session through the outbound, as mihomo's `ListenPacket` gives.
    pub(crate) async fn quic_socket(
        &self,
        host: &str,
        port: u16,
        cx: Cx,
    ) -> io::Result<(Arc<dyn AsyncUdpSocket>, SocketAddr)> {
        let dialer = self.dialer();
        let ips = self.resolve(host, cx).await?;
        let peer = SocketAddr::new(first_ip(&ips)?, port);
        if let Some((dialer, name)) = self.tunnel(&dialer, Some(peer))? {
            let session =
                via_outbound(&name, dialer.bind_udp(&name, &Address::Socket(peer))).await?;
            let socket: Arc<dyn AsyncUdpSocket> =
                SessionSocket::new(session, peer, &self.shared.tasks);
            return Ok((socket, peer));
        }
        let sock = self.shared.sockets.bind_udp(peer.ip(), &self.opts())?;
        Ok((TokioRuntime.wrap_udp_socket(sock.into_std()?)?, peer))
    }

    pub(crate) async fn udp(
        &self,
        server: &Address,
        cx: Cx,
        req: &Message,
    ) -> io::Result<Opened<UdpLink>> {
        let dialer = self.dialer();
        let peers = self.peers(server, cx).await?;
        let peer = *peers
            .first()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        if let Some((dialer, name)) = self.tunnel(&dialer, Some(peer))? {
            let dest = Address::Socket(peer);
            let session = via_outbound(&name, dialer.bind_udp(&name, &dest)).await?;
            return Ok(Opened::Link(UdpLink::Session { session, peer }));
        }
        if let Some(result) = self.local(peer, req, cx).await {
            return result.map(Opened::Reply);
        }
        let sock = self.shared.sockets.bind_udp(peer.ip(), &self.opts())?;
        // Connected, so a server that is down answers with a refusal at once rather
        // than the whole query timeout, and the next upstream gets its turn.
        sock.connect(peer).await?;
        Ok(Opened::Link(UdpLink::Socket(sock)))
    }
}

struct Bootstrap<'a> {
    connector: &'a Connector,
    cx: Cx,
    /// What the query had gone through before the outbound that asks: the lookup is not
    /// made through that one.
    through: Arc<[DnsHop]>,
}

#[async_trait]
impl UpstreamLookup for Bootstrap<'_> {
    async fn lookup(&self, target: &Address) -> io::Result<Address> {
        let Address::Domain(host, port) = target else {
            return Ok(target.clone());
        };
        let resolved = self.connector.resolve(host, self.cx);
        let ips = THROUGH.scope(self.through.clone(), resolved).await?;
        Ok(Address::Socket(SocketAddr::new(first_ip(&ips)?, *port)))
    }
}

fn first_ip(ips: &[IpAddr]) -> io::Result<IpAddr> {
    ips.first()
        .copied()
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
}
