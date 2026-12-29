//! The `easytier` outbound. The node itself runs in `libconcord_easytier`; here are its sockets,
//! its user-space stack and its lifetime.

mod config;
mod dns;
mod generation;
mod handles;
mod lifecycle;
mod overlay;
mod underlay;

#[cfg(test)]
mod tests;

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, HostResolver, Initiator, IpVersion, Outbound, OutboundInfo,
    OutboundKind, PacketSession, UdpIp,
};
use concord_config::proxy::{EasyTierOpts, ProxyDef};
use tokio::time::timeout;

use self::generation::Generation;
use self::lifecycle::{Runs, Spec};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::stack::{Congestion, IpStream, SessionTunnel, StackSession};

fn unspecified(v6: bool) -> SocketAddr {
    let ip: IpAddr = if v6 {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    SocketAddr::new(ip, 0)
}

struct EasyTier {
    info: OutboundInfo,
    zone: Arc<str>,
    runs: Runs,
}

fn ipv4_only(ip: IpAddr) -> io::Result<Ipv4Addr> {
    match ip.to_canonical() {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "easytier: overlay dial supports IPv4 only",
        )),
    }
}

/// mihomo's `resolveIPv4`: an address must be IPv4, a name is first an overlay node's, and a name
/// in the overlay zone never falls through to `proxy-server-nameserver`.
async fn resolve(
    node: &Generation,
    zone: &str,
    resolver: &dyn HostResolver,
    host: &str,
) -> io::Result<Ipv4Addr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ipv4_only(ip);
    }
    if let Some(ip) = overlay::lookup(host, zone, &node.peers()) {
        return Ok(ip);
    }
    if overlay::in_zone(host, zone) {
        return Err(io::Error::other(format!(
            "easytier: overlay hostname {host:?} was not found"
        )));
    }
    let found = resolver
        .lookup(host, IpVersion::Ipv4, Initiator::Proxy)
        .await?;
    match found.v4.first() {
        Some(IpAddr::V4(ip)) => Ok(*ip),
        _ => Err(io::Error::other(format!(
            "easytier: resolve {host:?}: no IPv4 address"
        ))),
    }
}

async fn addressed(node: &Generation, cx: &DialCx<'_>) -> io::Result<()> {
    let unassigned = || {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "easytier: no overlay address assigned yet",
        )
    };
    let mut address = node.address().ok_or_else(unassigned)?;
    let assigned = address.wait_for(Option::is_some);
    let assigned = match cx.remaining() {
        Some(wait) => timeout(wait, assigned).await.ok().and_then(Result::ok),
        None => assigned.await.ok(),
    };
    if assigned.is_none() {
        return Err(unassigned());
    }
    Ok(())
}

#[async_trait]
impl Outbound for EasyTier {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let node = self.runs.current(cx).await?;
        let (ip, port) = match dst {
            Address::Socket(addr) => (ipv4_only(addr.ip())?, addr.port()),
            Address::Domain(host, port) => (
                resolve(&node, &self.zone, &*cx.env.resolver, host).await?,
                *port,
            ),
        };
        addressed(&node, cx).await?;
        let mut conn = node
            .stack
            .connect_tcp(SocketAddr::from((ip, port)), Congestion::default())?;
        let established = poll_fn(|cx| conn.poll_established(cx));
        match cx.remaining() {
            Some(wait) => timeout(wait, established).await.map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "easytier connect timed out")
            })??,
            None => established.await?,
        }
        Ok(Box::new(IpStream::new(conn, node)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let node = self.runs.current(cx).await?;
        if let Address::Socket(addr) = hint {
            ipv4_only(addr.ip())?;
        }
        addressed(&node, cx).await?;
        let session = StackSession::new(
            node.stack.bind_udp()?,
            Udp {
                node,
                zone: self.zone.clone(),
                resolver: cx.env.resolver.clone(),
            },
        );
        if let Address::Domain(host, _) = hint {
            session
                .seed(host)
                .await
                .map_err(|err| io::Error::other(format!("can't resolve ip: {err}")))?;
        }
        Ok(Arc::new(session))
    }

    fn link_changed(&self) {
        self.runs.link_changed();
    }

    async fn exchange_dns(&self, cx: &DialCx<'_>, query: &[u8]) -> Option<io::Result<Vec<u8>>> {
        let answered = async {
            let node = self.runs.current(cx).await?;
            dns::answer(query, &self.zone, &node.peers())
        };
        Some(answered.await)
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        let resolved = async {
            let node = self.runs.current(cx).await?;
            resolve(&node, &self.zone, &*cx.env.resolver, host).await
        };
        Some(
            resolved
                .await
                .map(|ip| IpAddr::V4(ip).into())
                .map_err(|err| io::Error::other(format!("can't resolve ip: {err}"))),
        )
    }
}

struct Udp {
    node: Arc<Generation>,
    zone: Arc<str>,
    resolver: Arc<dyn HostResolver>,
}

impl SessionTunnel for Udp {
    fn resolve(
        &self,
        host: String,
    ) -> impl std::future::Future<Output = io::Result<IpAddr>> + Send + 'static {
        let (node, zone, resolver) = (self.node.clone(), self.zone.clone(), self.resolver.clone());
        async move {
            resolve(&node, &zone, &*resolver, &host)
                .await
                .map(IpAddr::V4)
        }
    }

    fn usable(&self) -> bool {
        self.node.is_live()
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &EasyTierOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let instance_name = if opts.instance_name.is_empty() {
        def.name.as_str()
    } else {
        opts.instance_name.as_str()
    };
    let state = match ctx.home {
        Some(ref home) => {
            let dir = home
                .confine_profile_subdir(opts.state_dir_or_default(&def.name))
                .map_err(|err| BuildError::invalid(err.to_string()))?;
            Some((home.clone(), dir))
        }
        None => None,
    };
    let server = if opts.network_name.is_empty() {
        "easytier"
    } else {
        opts.network_name.as_str()
    };
    let egress = Egress::new(&def.name, &def.common);
    let info = egress.info(OutboundKind::EasyTier, server, 0, def.common.udp);
    Ok(Arc::new(EasyTier {
        info: OutboundInfo {
            addr: Arc::from(server),
            ..info
        },
        zone: Arc::from(overlay::zone(&opts.tld_dns_zone)),
        runs: Runs::new(spec(opts, instance_name, egress, state, ctx)),
    }))
}

fn spec(
    opts: &EasyTierOpts,
    instance_name: &str,
    egress: Egress,
    state: Option<(Arc<concord_platform::HomeDir>, std::path::PathBuf)>,
    ctx: &BuildCtx,
) -> Spec {
    Spec {
        egress,
        underlay: ctx.underlay.clone(),
        toml: config::render(opts, instance_name),
        mtu: config::mtu(opts),
        ipv4: config::static_ipv4(opts),
        state,
        buffers: ctx.tcp_buffers,
        tasks: ctx.tasks.clone(),
    }
}
