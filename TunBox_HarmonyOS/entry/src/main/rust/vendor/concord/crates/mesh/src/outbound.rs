use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::addr::{unmap, unmap_socket};
use concord_common::error::context;
use concord_common::mesh::{Refused, TAILSCALE, same_name};
use concord_common::packet::{UdpIp, UdpTarget};
use concord_common::{
    Address, BoxStream, CoreError, DialCx, HostResolver, Initiator, IpVersion, LookupIps, Outbound,
    OutboundInfo, PacketSession, Underlay,
};
use concord_net::dial_found;
use concord_platform::Platform;
use concord_proxy::stack::{Congestion, IpStream, SessionTunnel, StackSession, TcpConn};
use tokio::time::Instant;

use crate::service::START_TIMEOUT;
use crate::slot::{
    AddrVerdict, HeldName, NameErr, PublishedView, TailnetSlot, TunnelGenErr, ViewPermit,
};
use crate::tunnel::Tunnel;

pub(crate) struct TailscaleOutbound {
    pub(crate) slot: TailnetSlot,
    pub(crate) platform: Arc<dyn Platform>,
    pub(crate) info: OutboundInfo,
    pub(crate) dialer_proxy: Option<Arc<str>>,
}

/// Tailscale's service addresses (`net/tsaddr`), which only netstack answered. An exit node must
/// never be sent them.
const SERVICE_ADDRS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
    IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53)),
];

#[derive(Clone, Copy)]
enum Denied {
    Refused,
    Outside,
    Service,
}

impl Denied {
    fn error(self, dst: &Address) -> io::Error {
        let why = match self {
            Self::Refused => "is refused during mesh handover",
            Self::Outside => "is outside the tailnet and no exit node is set",
            Self::Service => "is Tailscale's service address, which Concord does not serve",
        };
        Refused::error(
            io::ErrorKind::AddrNotAvailable,
            format!("tailscale: {dst} {why}"),
        )
    }
}

enum Admit {
    Mesh(ViewPermit),
    Exit,
    Wait(u64),
}

/// `exit` says whether this dial may still leave through the exit node.
fn judge(view: &PublishedView, ip: IpAddr, exit: bool) -> Result<Admit, Denied> {
    match view.judge_addr(ip) {
        AddrVerdict::Dial(permit) => Ok(Admit::Mesh(permit)),
        AddrVerdict::Wait(rev) => Ok(Admit::Wait(rev)),
        AddrVerdict::Refuse => Err(Denied::Refused),
        AddrVerdict::NotMine if SERVICE_ADDRS.contains(&unmap(ip)) => Err(Denied::Service),
        AddrVerdict::NotMine if exit && !view.snapshot.digest.exit_node.is_empty() => {
            Ok(Admit::Exit)
        }
        AddrVerdict::NotMine => Err(Denied::Outside),
    }
}

fn remaining(deadline: Instant) -> io::Result<std::time::Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(left)
}

fn dial_deadline(cx: &DialCx<'_>) -> Instant {
    let cap = Instant::now() + START_TIMEOUT;
    cx.deadline.map_or(cap, |deadline| deadline.min(cap))
}

async fn borrow_tunnel(
    slot: &TailnetSlot,
    permit: ViewPermit,
    deadline: Instant,
) -> Result<Option<Arc<Tunnel>>, io::Error> {
    let left = remaining(deadline)?;
    match slot.tunnel_for_gen(permit.generation, left).await {
        Ok(tunnel) => {
            if permit
                .ready_stack_id
                .is_some_and(|id| id != tunnel.stack_id())
            {
                slot.wait_view_after(permit.rev, deadline).await?;
                return Ok(None);
            }
            Ok(Some(tunnel))
        }
        Err(TunnelGenErr::GenChanged) => {
            slot.wait_view_after(permit.rev, deadline).await?;
            Ok(None)
        }
        Err(TunnelGenErr::Io(err)) => Err(err),
    }
}

#[derive(Clone, Copy)]
enum DialClaims {
    Unclaimed,
    MeshName,
    Waited,
}

impl DialClaims {
    fn routed(cx: &DialCx<'_>, dst: &Address) -> Self {
        match dst {
            Address::Domain(host, _)
                if cx.mesh_name().is_some_and(|name| same_name(name, host)) =>
            {
                Self::MeshName
            }
            _ => Self::Unclaimed,
        }
    }

    fn can_query_profile(self) -> bool {
        matches!(self, Self::Unclaimed)
    }

    fn claim_name(&mut self) {
        if self.can_query_profile() {
            *self = Self::MeshName;
        }
    }

    fn uses_exit(self, view: &PublishedView, ip: IpAddr) -> bool {
        matches!(judge(view, ip, self.exit_ok()), Ok(Admit::Exit))
    }

    fn exit_ok(self) -> bool {
        !matches!(self, Self::Waited)
    }
}

async fn wait_for_ready_view(
    slot: &TailnetSlot,
    view: &PublishedView,
    deadline: Instant,
) -> io::Result<()> {
    let _ = borrow_tunnel(slot, view.permit(), deadline).await?;
    if slot.view().rev == view.rev {
        slot.wait_view_after(view.rev, deadline).await?;
    }
    Ok(())
}

/// Returns the permit to dial `ip` under and whether it leaves through the exit node.
async fn admit_addr(
    slot: &TailnetSlot,
    ip: IpAddr,
    dst: &Address,
    deadline: Instant,
    claims: &mut DialClaims,
) -> io::Result<(ViewPermit, bool)> {
    let ip = unmap(ip);
    loop {
        let view = slot.view();
        if view.ready_stack_id.is_none() && view.judge_addr(ip) == AddrVerdict::NotMine {
            wait_for_ready_view(slot, &view, deadline).await?;
            continue;
        }
        match judge(&view, ip, claims.exit_ok()).map_err(|denied| denied.error(dst))? {
            Admit::Mesh(permit) => return Ok((permit, false)),
            Admit::Exit => return Ok((view.permit(), true)),
            Admit::Wait(rev) => {
                *claims = DialClaims::Waited;
                slot.wait_view_after(rev, deadline).await?;
            }
        }
    }
}

enum Publish {
    Deliver,
    Retry,
    RetryAfter(u64),
}

/// Gate 3: whether a connection opened on `tunnel` may be handed out; `Ok(false)` retries.
async fn admit_publish(
    slot: &TailnetSlot,
    tunnel: &Tunnel,
    permit: ViewPermit,
    ip: IpAddr,
    exit: bool,
    dst: &Address,
    deadline: Instant,
) -> io::Result<bool> {
    #[cfg(test)]
    slot.run_before_outbound_publish();
    loop {
        let verdict = tunnel
            .while_open(|| {
                let view = slot.view();
                if view.generation != permit.generation {
                    return Ok(Publish::Retry);
                }
                Ok(match judge(&view, ip, exit)? {
                    Admit::Wait(_) => Publish::Retry,
                    _ if view.ready_stack_id == Some(tunnel.stack_id()) => Publish::Deliver,
                    _ if view.ready_stack_id.is_some() => Publish::Retry,
                    // The slot can hand out a ready stack before publishing the view that names it.
                    _ => Publish::RetryAfter(view.rev),
                })
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "tailscale mesh generation was revoked",
                )
            })?
            .map_err(|denied: Denied| denied.error(dst))?;
        match verdict {
            Publish::Deliver => return Ok(true),
            Publish::Retry => return Ok(false),
            Publish::RetryAfter(rev) => slot.wait_view_after(rev, deadline).await?,
        }
    }
}

async fn filter_ips_with_judge(
    slot: &TailnetSlot,
    raw: &LookupIps,
    dst: &Address,
    deadline: Instant,
    claims: &mut DialClaims,
) -> io::Result<(Arc<PublishedView>, LookupIps)> {
    'view: loop {
        let view = slot.view();
        let mut ips = LookupIps::default();
        let mut denied = Denied::Outside;
        for &raw_ip in raw.v4.iter().chain(raw.v6.iter()) {
            let ip = unmap(raw_ip);
            match judge(&view, ip, claims.exit_ok()) {
                Ok(Admit::Wait(rev)) => {
                    *claims = DialClaims::Waited;
                    slot.wait_view_after(rev, deadline).await?;
                    continue 'view;
                }
                Ok(_) if ip.is_ipv4() => ips.v4.push(ip),
                Ok(_) => ips.v6.push(ip),
                Err(Denied::Outside) => {}
                Err(Denied::Service) if matches!(denied, Denied::Refused) => {}
                Err(why) => denied = why,
            }
        }
        if ips.is_empty() {
            return Err(denied.error(dst));
        }
        return Ok((view, ips));
    }
}

async fn lookup_held_name(
    slot: &TailnetSlot,
    host: &str,
    deadline: Instant,
    claims: &mut DialClaims,
    first: HeldName,
    refused: impl FnOnce() -> io::Error,
) -> io::Result<LookupIps> {
    claims.claim_name();
    slot.ask_name(
        host,
        deadline,
        first,
        || *claims = DialClaims::Waited,
        |tunnel, view| async move {
            let completions = view.snapshot.claims.completions(host);
            tunnel.lookup_admitted(view.rev, host, &completions).await
        },
    )
    .await
    .map_err(|err| match err {
        NameErr::Refused => refused(),
        NameErr::Withdrawn => {
            Refused::error(io::ErrorKind::AddrNotAvailable, "tailnet name withdrawn")
        }
        NameErr::Io(err) => err,
    })
}

// The profile resolver is available only until mesh first claims the name, including across dials.
fn resolve_domain_for_dial(
    slot: &TailnetSlot,
    (resolver, initiator): (&dyn HostResolver, Initiator),
    host: &str,
    dst: &Address,
    deadline: Instant,
    claims: &mut DialClaims,
) -> impl Future<Output = io::Result<(Arc<PublishedView>, LookupIps)>> {
    let mut first = slot.view().held_name(host);
    async move {
        let raw = loop {
            let view = match first {
                Ok(held) => {
                    break lookup_held_name(slot, host, deadline, claims, held, || {
                        Denied::Refused.error(dst)
                    })
                    .await?;
                }
                Err(view) => view,
            };
            if !claims.can_query_profile() {
                return Err(Denied::Refused.error(dst));
            }
            if view.ready_stack_id.is_some() {
                break resolver.lookup(host, IpVersion::Dual, initiator).await?;
            }
            wait_for_ready_view(slot, &view, deadline).await?;
            first = slot.view().held_name(host);
        };
        filter_ips_with_judge(slot, &raw, dst, deadline, claims).await
    }
}

async fn open_tcp(tunnel: &Tunnel, deadline: Instant, target: SocketAddr) -> io::Result<TcpConn> {
    let mut conn = tunnel.stack.connect_tcp(target, Congestion::default())?;
    let left = remaining(deadline)?;
    tokio::time::timeout(left, poll_fn(|c| conn.poll_established(c)))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    Ok(conn)
}

#[async_trait]
impl Outbound for TailscaleOutbound {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> Underlay<'_> {
        match &self.dialer_proxy {
            None => Underlay::Device,
            Some(policy) => Underlay::Policy(policy),
        }
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        cx.admits(TAILSCALE)?;
        let deadline = dial_deadline(cx);
        let mut claims = DialClaims::routed(cx, dst);
        loop {
            let (tunnel, permit, ip, exit, conn) = match dst {
                Address::Socket(addr) => {
                    let addr = unmap_socket(*addr);
                    let ip = addr.ip();
                    let (permit, exit) =
                        admit_addr(&self.slot, ip, dst, deadline, &mut claims).await?;
                    let Some(tunnel) = borrow_tunnel(&self.slot, permit, deadline).await? else {
                        continue;
                    };
                    let conn = open_tcp(&tunnel, deadline, addr).await?;
                    (tunnel, permit, ip, exit, conn)
                }
                Address::Domain(host, _) => {
                    let (view, ips) = resolve_domain_for_dial(
                        &self.slot,
                        (&*cx.env.resolver, cx.initiator),
                        host,
                        dst,
                        deadline,
                        &mut claims,
                    )
                    .await?;
                    let permit = view.permit();
                    let Some(tunnel) = borrow_tunnel(&self.slot, permit, deadline).await? else {
                        continue;
                    };
                    let open = |target: SocketAddr| {
                        let tunnel = &tunnel;
                        async move {
                            let conn = open_tcp(tunnel, deadline, target).await?;
                            Ok((target.ip(), conn))
                        }
                    };
                    let (chosen_ip, conn) = dial_found(cx, ips, dst, IpVersion::Dual, open).await?;
                    let ip = unmap(chosen_ip);
                    let exit = claims.uses_exit(&view, ip);
                    (tunnel, permit, ip, exit, conn)
                }
            };
            if admit_publish(&self.slot, &tunnel, permit, ip, exit, dst, deadline).await? {
                cx.reach(ip);
                return Ok(Box::new(IpStream::new(conn, tunnel)));
            }
        }
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        // Only callers without a target of their own need the session to retain it.
        let peer = match hint {
            Address::Socket(addr) => Some(*addr),
            Address::Domain(..) => None,
        };
        let (wire, _) = self.open_udp(cx, hint.into(), peer).await?;
        Ok(wire)
    }

    async fn associate_target<'a>(
        &self,
        cx: &DialCx<'_>,
        target: UdpTarget<&'a Address>,
    ) -> io::Result<(Arc<dyn PacketSession>, UdpTarget<&'a Address>)> {
        self.open_udp(cx, target, None).await
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        let held = self.slot.view().held_name(host);
        let dst = Address::Domain(host.into(), 0);
        if held.is_err() && DialClaims::routed(cx, &dst).can_query_profile() {
            return None;
        }
        let deadline = dial_deadline(cx);
        let resolved = async {
            cx.admits(TAILSCALE)?;
            let first = held.map_err(|_| Denied::Refused.error(&dst))?;
            let mut claims = DialClaims::MeshName;
            let raw = lookup_held_name(&self.slot, host, deadline, &mut claims, first, || {
                self.slot.refuse_error("tailscale DNS claim refused")
            })
            .await?;
            let (view, ips) =
                filter_ips_with_judge(&self.slot, &raw, &dst, deadline, &mut claims).await?;
            let ip = ips
                .first(IpVersion::Dual)
                .ok_or_else(|| CoreError::IpNotFound(host.to_string()))?;
            let exit = claims.uses_exit(&view, ip);
            Ok(UdpIp { addr: ip, exit })
        };
        Some(
            resolved
                .await
                .map_err(|err: io::Error| context(err, "can't resolve ip")),
        )
    }

    fn link_changed(&self) {
        self.slot.link_changed(&*self.platform);
    }
}

impl TailscaleOutbound {
    async fn open_udp<'a>(
        &self,
        cx: &DialCx<'_>,
        mut target: UdpTarget<&'a Address>,
        peer: Option<SocketAddr>,
    ) -> io::Result<(Arc<dyn PacketSession>, UdpTarget<&'a Address>)> {
        let hint = target.addr;
        let mut claims = DialClaims::routed(cx, hint);
        cx.admits(TAILSCALE)?;
        let deadline = dial_deadline(cx);
        let (mut permit, ip, exit) = match hint {
            Address::Socket(addr) => {
                let ip = unmap(addr.ip());
                let (permit, exit) =
                    admit_addr(&self.slot, ip, hint, deadline, &mut claims).await?;
                (permit, ip, exit)
            }
            Address::Domain(host, _) => {
                let (view, ips) = resolve_domain_for_dial(
                    &self.slot,
                    (&*cx.env.resolver, cx.initiator),
                    host,
                    hint,
                    deadline,
                    &mut claims,
                )
                .await
                .map_err(|err| context(err, "can't resolve ip"))?;
                let ip = ips.first(IpVersion::Dual).ok_or_else(|| {
                    let err = CoreError::IpNotFound(host.to_string());
                    io::Error::new(io::ErrorKind::NotFound, format!("can't resolve ip: {err}"))
                })?;
                let exit = claims.uses_exit(&view, ip);
                (view.permit(), ip, exit)
            }
        };
        let exit = exit && target.exit;
        loop {
            if let Some(tunnel) = borrow_tunnel(&self.slot, permit, deadline).await? {
                let exit = exit && claims.exit_ok();
                let session = StackSession::new(
                    tunnel.stack.bind_udp()?,
                    TailscaleUdp {
                        peer: peer.map(|addr| UdpTarget { addr, exit }),
                        tunnel: tunnel.clone(),
                        slot: self.slot.clone(),
                        resolver: cx.env.session_resolver().clone(),
                        initiator: cx.initiator,
                    },
                );
                if let Some(host) = hint.domain() {
                    session.seed_resolved(host, UdpTarget { addr: ip, exit });
                }
                if admit_publish(&self.slot, &tunnel, permit, ip, exit, hint, deadline).await? {
                    target.exit = exit;
                    return Ok((Arc::new(session), target));
                }
            }
            (permit, _) = admit_addr(&self.slot, ip, hint, deadline, &mut claims).await?;
        }
    }
}

struct TailscaleUdp {
    peer: Option<UdpTarget>,
    tunnel: Arc<Tunnel>,
    slot: TailnetSlot,
    resolver: Arc<dyn HostResolver>,
    initiator: Initiator,
}

impl SessionTunnel<UdpIp> for TailscaleUdp {
    fn socket_target(&self, addr: SocketAddr) -> UdpTarget {
        self.peer
            .filter(|peer| peer.addr == addr)
            .unwrap_or_else(|| addr.into())
    }

    fn resolve(&self, host: String) -> impl Future<Output = io::Result<UdpIp>> + Send + 'static {
        let slot = self.slot.clone();
        let resolver = self.resolver.clone();
        let initiator = self.initiator;
        async move {
            let dst = Address::Domain(host.as_str().into(), 0);
            let deadline = Instant::now() + START_TIMEOUT;
            let mut claims = DialClaims::Unclaimed;
            let (view, ips) = resolve_domain_for_dial(
                &slot,
                (&*resolver, initiator),
                &host,
                &dst,
                deadline,
                &mut claims,
            )
            .await?;
            let ip = ips
                .first(IpVersion::Dual)
                .ok_or(CoreError::IpNotFound(host))?;
            let exit = claims.uses_exit(&view, ip);
            Ok(UdpTarget { addr: ip, exit })
        }
    }

    fn usable(&self) -> bool {
        self.tunnel.usable()
    }

    fn admit_udp(&self, target: UdpTarget) -> io::Result<UdpTarget> {
        match judge(&self.slot.view(), target.addr.ip(), target.exit) {
            Ok(Admit::Wait(_)) => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale claims are still settling",
            )),
            Ok(admit) => {
                let exit = matches!(admit, Admit::Exit);
                Ok(UdpTarget { exit, ..target })
            }
            Err(denied) => Err(denied.error(&Address::Socket(target.addr))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;

    use concord_common::sync::lock;
    use concord_common::{
        DialEnv, HostResolver, Initiator, LookupIps, OutboundInfo, OutboundKind, PacketBuf,
        SockOpts, Tasks,
    };
    use concord_proxy::stack::DirectRx;
    use concord_tsnet::Host;
    use hickory_proto::rr::RecordType;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::launch::{Attempt, AttemptExit, ManagedNode};
    use crate::slot::{
        ApplyResult, ClosingTarget, DirReceipts, ExitReason, GenerationEnv, SlotEvent, StartLease,
        StartRequest, TeardownEvent, TunnelUpdate,
    };
    use crate::tailnet::Tailnet;
    use crate::testing::{test_env, test_platform};
    use crate::tunnel::{Bridge, Start};
    use concord_common::PacketSessionExt as _;

    struct IdleRx(Arc<Notify>);

    impl DirectRx for IdleRx {
        fn open(&mut self) {}
        fn close(&mut self) {}
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.0.clone()
        }
    }

    fn test_outbound_info() -> OutboundInfo {
        OutboundInfo {
            name: Arc::from(TAILSCALE),
            kind: OutboundKind::Tailscale,
            addr: Arc::from("tailscale"),
            udp: true,
            provider: None,
            ip_version: IpVersion::Dual,
        }
    }

    struct FixedResolver(LookupIps);

    #[async_trait]
    impl HostResolver for FixedResolver {
        async fn lookup(
            &self,
            _host: &str,
            _version: IpVersion,
            _initiator: Initiator,
        ) -> io::Result<LookupIps> {
            Ok(self.0.clone())
        }
    }

    fn wire_tunnel_for_attempt(
        slot: &TailnetSlot,
        attempt: &Attempt,
        node_tasks: &Tasks,
        stop: &CancellationToken,
    ) -> Arc<Tunnel> {
        wire_tunnel(slot, attempt, node_tasks, stop, None)
    }

    fn wire_tunnel(
        slot: &TailnetSlot,
        attempt: &Attempt,
        node_tasks: &Tasks,
        stop: &CancellationToken,
        resolver: Option<crate::launch::StubDnsHandler>,
    ) -> Arc<Tunnel> {
        let exit = AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone());
        let start = Start {
            name: Arc::from(TAILSCALE),
            config: "{}".into(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: test_platform(),
        };
        let (bridge, _) = Bridge::new(start, node_tasks);
        if let Some(resolver) = resolver {
            attempt
                .node
                .launch(|| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: Some((bridge.clone(), resolver)),
                    })
                })
                .unwrap();
        }
        let rx: Box<dyn DirectRx> = Box::new(IdleRx(Arc::new(Notify::new())));
        let (tunnel, _send, _send_done, _rx_return) = Tunnel::wire(
            bridge,
            attempt.node.clone(),
            rx,
            vec![IpAddr::from([100, 64, 0, 1])],
            node_tasks,
            stop,
        );
        tunnel
    }

    #[tokio::test]
    async fn tcp_and_udp_dials_keep_a_withdrawn_name_off_profile_dns() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Poll;

        for udp in [false, true] {
            let tasks = Tasks::current(Default::default(), Default::default());
            let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
            let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
            attempt
                .node
                .launch(|| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .unwrap();
            assert!(matches!(
                slot.apply(SlotEvent::Start(StartRequest {
                    attempt: attempt.clone(),
                    gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                    lease: StartLease::Current,
                })),
                ApplyResult::Started { generation: 1 }
            ));
            let claimed = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"dns":{"forward":["mesh.test"]}}"#;
            let withdrawn = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]}}"#;
            let netmap = |json| {
                slot.apply(SlotEvent::Netmap {
                    generation: 1,
                    json,
                    links: &[],
                })
            };
            assert!(matches!(netmap(claimed), ApplyResult::Applied));
            let resolver = Arc::new(SequenceResolver {
                calls: AtomicUsize::new(0),
                answers: vec![],
            });
            let mut env = test_env();
            env.resolver = resolver.clone();
            let cx = DialCx::new(&env, Initiator::Direct, None);
            let dst = Address::new("private.mesh.test", 80);
            let outbound = TailscaleOutbound {
                slot: slot.clone(),
                dialer_proxy: None,
                platform: test_platform(),
                info: test_outbound_info(),
            };
            let dial = || async {
                if udp {
                    outbound.associate(&cx, &dst).await.map(drop)
                } else {
                    outbound.connect(&cx, &dst).await.map(drop)
                }
            };
            let mut claimed_dial = std::pin::pin!(dial());
            assert!(poll_fn(|cx| Poll::Ready(claimed_dial.as_mut().poll(cx).is_pending())).await);

            assert!(matches!(netmap(withdrawn), ApplyResult::Applied));
            let stop = CancellationToken::new();
            let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
            assert!(matches!(
                slot.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 0,
                    update: TunnelUpdate::Ready(tunnel),
                }),
                ApplyResult::Applied
            ));
            let err = tokio::time::timeout(Duration::from_secs(2), claimed_dial)
                .await
                .expect("claimed dial did not settle")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 0, "udp={udp}");

            assert!(
                dial().await.is_err(),
                "the profile fixture has no addresses"
            );
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1, "udp={udp}");
            stop.cancel();
        }
    }

    /// A dial or a DNS query of a name the network holds waits for its first stack. When the
    /// same generation withdraws the name, the wait ends refused at that view, without the stack
    /// coming up and without asking the profile's resolver; when nothing changes, it gives up at
    /// its deadline saying the node is not running.
    #[tokio::test]
    async fn a_claimed_name_awaiting_the_first_stack_ends_at_its_withdrawal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Poll;

        for withdraw in [true, false] {
            for entry in ["connect", "associate", "resolve_udp", "answer"] {
                let tasks = Tasks::current(Default::default(), Default::default());
                let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
                let (attempt, _node_tasks) = Attempt::new_for_unit(1, &tasks);
                attempt
                    .node
                    .launch(|| {
                        Ok(ManagedNode::Stub {
                            _guard: Box::new(()),
                            sent_packets: None,
                            dns: None,
                        })
                    })
                    .unwrap();
                assert!(matches!(
                    slot.apply(SlotEvent::Start(StartRequest {
                        attempt: attempt.clone(),
                        gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                        lease: StartLease::Current,
                    })),
                    ApplyResult::Started { generation: 1 }
                ));
                let netmap = |json| {
                    slot.apply(SlotEvent::Netmap {
                        generation: 1,
                        json,
                        links: &[],
                    })
                };
                let claimed = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"dns":{"forward":["mesh.test"]}}"#;
                assert!(matches!(netmap(claimed), ApplyResult::Applied));
                let host = "private.mesh.test";

                let resolver = Arc::new(SequenceResolver {
                    calls: AtomicUsize::new(0),
                    answers: vec![],
                });
                let mut env = test_env();
                env.resolver = resolver.clone();
                let outbound = TailscaleOutbound {
                    slot: slot.clone(),
                    dialer_proxy: None,
                    platform: test_platform(),
                    info: test_outbound_info(),
                };
                let dst = Address::new(host, 80);
                let deadline = (!withdraw).then(|| Instant::now() + Duration::from_millis(200));
                let cx = DialCx::new(&env, Initiator::Other, deadline).with_mesh_name(Some(host));
                let (_, query) = concord_proxy::stack::dns::query(host, RecordType::A).unwrap();
                let dial = async {
                    match entry {
                        "connect" => outbound.connect(&cx, &dst).await.map(drop),
                        "associate" => outbound.associate(&cx, &dst).await.map(drop),
                        "resolve_udp" => outbound.resolve_udp(&cx, host).await.unwrap().map(drop),
                        _ => slot.answer(host, &query).await.map(drop),
                    }
                };
                let mut dial = std::pin::pin!(dial);
                assert!(poll_fn(|cx| Poll::Ready(dial.as_mut().poll(cx).is_pending())).await);

                if withdraw {
                    let withdrawn =
                        r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]}}"#;
                    assert!(matches!(netmap(withdrawn), ApplyResult::Applied));
                }
                // A query's deadline is the resolver's own, so the clock jumps to it.
                if entry == "answer" && !withdraw {
                    tokio::time::pause();
                }
                let err = tokio::time::timeout(Duration::from_secs(10), dial)
                    .await
                    .unwrap_or_else(|_| panic!("{entry} waited on past its view"))
                    .unwrap_err();
                if entry == "answer" && !withdraw {
                    tokio::time::resume();
                }
                let withdrawn_kind = match entry {
                    "answer" => io::ErrorKind::NotConnected,
                    _ => io::ErrorKind::AddrNotAvailable,
                };
                match withdraw {
                    true => assert_eq!(err.kind(), withdrawn_kind, "{entry}: {err}"),
                    false => assert!(
                        err.to_string()
                            .contains("tailscale node is not running yet"),
                        "{entry}: {err}"
                    ),
                }
                assert_eq!(resolver.calls.load(Ordering::SeqCst), 0, "{entry}");
                assert_eq!(slot.view().ready_stack_id, None);
            }
        }
    }

    fn answer_with([a, b, c, d]: [u8; 4]) -> crate::launch::StubDnsHandler {
        use hickory_proto::op::{Message, MessageType};
        use hickory_proto::rr::{RData, Record, rdata::A};

        Arc::new(move |id, query, bridge| {
            let mut message = Message::from_vec(query).unwrap();
            message.metadata.message_type = MessageType::Response;
            let asked = message.queries[0].clone();
            if asked.query_type == RecordType::A {
                message.add_answer(Record::from_rdata(
                    asked.name,
                    60,
                    RData::A(A::new(a, b, c, d)),
                ));
            }
            bridge.dns_answer(id, Ok(&message.to_vec().unwrap()));
            true
        })
    }

    #[tokio::test(start_paused = true)]
    async fn forwarded_udp_waited_name_and_socket_keep_their_admission() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let old = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (previous, _) = Attempt::new_for_unit(1, &tasks);
        let start = |attempt| {
            SlotEvent::Start(StartRequest {
                attempt,
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                lease: StartLease::Current,
            })
        };
        let _ = old.apply(start(previous));
        let _ = old.apply(SlotEvent::Netmap {
            generation: 1,
            json: ROUTED,
            links: &[],
        });
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let _ = slot.apply(SlotEvent::Adopt(Arc::new(crate::slot::FrozenClaims {
            layers: vec![old.view().snapshot.clone()],
            names: vec!["corp.test".into()],
        })));
        let (attempt, node_tasks) = Attempt::new_for_unit(2, &tasks);
        let stop = CancellationToken::new();
        let ip = [10, 99, 0, 11];
        let tunnel = wire_tunnel(&slot, &attempt, &node_tasks, &stop, Some(answer_with(ip)));
        let _ = slot.apply(start(attempt.clone()));
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let addr = SocketAddr::from((ip, 53));
        let hint = Address::Socket(addr);
        let mut name = std::pin::pin!(outbound.resolve_udp(&cx, "first.corp.test"));
        let mut socket = std::pin::pin!(outbound.associate_target(&cx, (&hint).into()));
        let mut carrier = std::pin::pin!(outbound.associate(&cx, &hint));
        assert!(poll_fn(|c| std::task::Poll::Ready(carrier.as_mut().poll(c).is_pending())).await);
        assert!(poll_fn(|c| std::task::Poll::Ready(name.as_mut().poll(c).is_pending())).await);
        assert!(poll_fn(|c| std::task::Poll::Ready(socket.as_mut().poll(c).is_pending())).await);
        let publish = |json| {
            slot.apply(SlotEvent::Netmap {
                generation: 1,
                json,
                links: &[],
            })
        };
        publish(
            r#"{"state":"Running","self":{"addrs":["100.64.0.1"]},"dns":{"forward":["corp.test"]},"exit_node":"exit","peers":[{"id":"p","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
        );
        let named = name.await.unwrap().unwrap();
        assert_eq!(named.addr, addr.ip());
        let (wire, bound) = socket.await.unwrap();
        let node = carrier.await.unwrap();
        let raw = UdpTarget {
            addr,
            exit: bound.exit,
        };
        let resolved = UdpTarget {
            addr,
            exit: named.exit,
        };
        let reused = wire.admit_udp(addr.into()).unwrap();
        let send = async |target| {
            let mut pkt = PacketBuf::from_slice(b"ping");
            poll_fn(|c| wire.poll_target_with(c, None, &mut pkt, target)).await
        };
        for target in [resolved, raw, reused] {
            send(target).await.unwrap();
        }
        publish(
            r#"{"state":"Running","self":{"addrs":["100.64.0.1"]},"dns":{"forward":["corp.test"]},"exit_node":"exit"}"#,
        );
        let allowed = outbound
            .resolve_udp(&cx, "other.corp.test")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(allowed.addr, addr.ip());
        let other = wire
            .admit_udp(UdpTarget {
                addr,
                exit: allowed.exit,
            })
            .unwrap();
        send(other).await.unwrap();
        for (entry, target) in [("name", resolved), ("socket", raw), ("reuse", reused)] {
            assert_eq!(
                send(target).await.unwrap_err().kind(),
                io::ErrorKind::AddrNotAvailable,
                "{entry}"
            );
        }
        assert_eq!(
            outbound
                .associate_target(
                    &cx,
                    UdpTarget {
                        addr: &hint,
                        exit: named.exit
                    }
                )
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AddrNotAvailable
        );
        send(other).await.unwrap();
        let mut pkt = PacketBuf::from_slice(b"node");
        let first = poll_fn(|cx| node.poll_send_with(cx, None, &mut pkt, &hint)).await;
        let retry = node.send(&mut PacketBuf::from_slice(b"retry"), &hint).await;
        assert_eq!(
            [first, retry].map(|r| r.err().map(|e| e.kind())),
            [Some(io::ErrorKind::AddrNotAvailable); 2]
        );
        node.send(&mut PacketBuf::from_slice(b"port"), &hint.with_port(54))
            .await
            .unwrap();
        node.send(
            &mut PacketBuf::from_slice(b"name"),
            &Address::new("other.corp.test", 53),
        )
        .await
        .unwrap();
        wire.send(&mut PacketBuf::from_slice(b"shared"), &hint)
            .await
            .unwrap();
        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    #[tokio::test(start_paused = true)]
    async fn cached_udp_names_keep_their_admission_when_a_subnet_is_withdrawn() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let stop = CancellationToken::new();
        let ip = [10, 99, 0, 11];
        let tunnel = wire_tunnel(&slot, &attempt, &node_tasks, &stop, Some(answer_with(ip)));
        let _ = slot.apply(SlotEvent::Adopt(Arc::new(crate::slot::FrozenClaims {
            names: vec!["corp.test".into()],
            ..Default::default()
        })));
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let first = Address::new("first.corp.test", 53);
        let later = Address::new("later.corp.test", 53);
        let mut dial = std::pin::pin!(outbound.associate(&cx, &first));
        assert!(poll_fn(|c| std::task::Poll::Ready(dial.as_mut().poll(c).is_pending())).await);
        let publish = |json| {
            slot.apply(SlotEvent::Netmap {
                generation: 1,
                json,
                links: &[],
            })
        };
        publish(
            r#"{"state":"Running","self":{"addrs":["100.64.0.1"]},"dns":{"forward":["corp.test"]},"exit_node":"exit","peers":[{"id":"p","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
        );
        let session = dial.await.unwrap();
        let send = async |dst: &Address| {
            let mut pkt = PacketBuf::from_slice(b"ping");
            poll_fn(|cx| session.poll_send_with(cx, None, &mut pkt, dst)).await
        };
        send(&first).await.unwrap();
        send(&later).await.unwrap();
        publish(
            r#"{"state":"Running","self":{"addrs":["100.64.0.1"]},"dns":{"forward":["corp.test"]},"exit_node":"exit"}"#,
        );
        let via_exit = Address::new("exit.corp.test", 53);
        send(&via_exit).await.unwrap();
        let rejected = [send(&first).await, send(&later).await];
        assert_eq!(
            rejected.map(|result| result.err().map(|err| err.kind())),
            [Some(io::ErrorKind::AddrNotAvailable); 2]
        );
        send(&via_exit).await.unwrap();
        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_name_verdict_survives_an_answer_published_before_poll() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let stop = CancellationToken::new();
        let handler = answer_with([203, 0, 113, 9]);
        let tunnel = wire_tunnel(&slot, &attempt, &node_tasks, &stop, Some(handler));
        let host = "app.corp.test";
        let _ = slot.apply(SlotEvent::Adopt(Arc::new(crate::slot::FrozenClaims {
            names: vec!["corp.test".into()],
            ..Default::default()
        })));
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt,
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        assert_eq!(slot.name(host), concord_common::mesh::NameClaim::Guarded);
        let env = test_env();
        let resolver = (&*env.resolver, Initiator::Direct);
        let dst = Address::new(host, 80);
        let deadline = Instant::now() + START_TIMEOUT;
        let mut claims = DialClaims::Unclaimed;
        let dial = resolve_domain_for_dial(&slot, resolver, host, &dst, deadline, &mut claims);
        let other = "new.other.test";
        let (_, query) = concord_proxy::stack::dns::query(other, RecordType::A).unwrap();
        let dns = slot.answer(other, &query);
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"addrs":["100.64.0.1"]},"dns":{"forward":["corp.test","other.test"]},"exit_node":"exit"}"#,
            links: &[],
        });
        assert_eq!(
            dial.await.err().unwrap().kind(),
            io::ErrorKind::AddrNotAvailable
        );
        assert!(!claims.exit_ok());
        assert_eq!(dns.await.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert!(slot.answer(other, &query).await.is_ok());
        let (_, ips) = resolve_domain_for_dial(
            &slot,
            resolver,
            host,
            &dst,
            deadline,
            &mut DialClaims::Unclaimed,
        )
        .await
        .unwrap();
        assert_eq!(
            ips.first(IpVersion::Dual),
            Some(IpAddr::from([203, 0, 113, 9]))
        );
        stop.cancel();
    }

    #[tokio::test]
    async fn a_dial_asks_a_single_label_as_a_query_does() {
        use hickory_proto::op::{Message, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record};

        let netmap = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},
            "peers":[{"id":"p","addrs":["100.64.0.9","100.64.0.99"]}],
            "dns":{"search":["first.test","second.test"],"forward":["first.test","second.test"]}}"#;
        let second = Some(IpAddr::from([100, 64, 0, 9]));
        for (first_exists, second_exists, want) in [
            (false, true, second),
            (true, true, None),
            (false, false, None),
        ] {
            let tasks = Tasks::current(Default::default(), Default::default());
            let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
            let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
            let handler: crate::launch::StubDnsHandler = Arc::new(move |id, query, bridge| {
                let mut message = Message::from_vec(query).unwrap();
                let asked = message.queries[0].clone();
                message.metadata.message_type = hickory_proto::op::MessageType::Response;
                let (exists, ip) = match asked.name.to_ascii().as_str() {
                    "app.first.test." => (first_exists, None),
                    "app.second.test." => (second_exists, Some([100, 64, 0, 9])),
                    _ => (true, Some([100, 64, 0, 99])),
                };
                if !exists {
                    message.metadata.response_code = ResponseCode::NXDomain;
                } else if let Some([a, b, c, d]) = ip
                    && asked.query_type == RecordType::A
                {
                    let data = RData::A(A::new(a, b, c, d));
                    message.add_answer(Record::from_rdata(asked.name, 60, data));
                }
                bridge.dns_answer(id, Ok(&message.to_vec().unwrap()));
                true
            });
            let stop = CancellationToken::new();
            let tunnel = wire_tunnel(&slot, &attempt, &node_tasks, &stop, Some(handler));
            assert!(matches!(
                slot.apply(SlotEvent::Start(StartRequest {
                    attempt: attempt.clone(),
                    gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                    lease: StartLease::Current,
                })),
                ApplyResult::Started { generation: 1 }
            ));
            assert!(matches!(
                slot.apply(SlotEvent::Netmap {
                    generation: 1,
                    json: netmap,
                    links: &[],
                }),
                ApplyResult::Applied
            ));
            assert!(matches!(
                slot.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 0,
                    update: TunnelUpdate::Ready(tunnel),
                }),
                ApplyResult::Applied
            ));
            let env = test_env();
            let cx = DialCx::new(&env, Initiator::Direct, None);
            let outbound = TailscaleOutbound {
                slot: slot.clone(),
                dialer_proxy: None,
                platform: test_platform(),
                info: test_outbound_info(),
            };
            let dialled = outbound.resolve_udp(&cx, "app").await.unwrap();
            assert_eq!(
                dialled.ok().map(|t| t.addr),
                want,
                "first exists: {first_exists}, second exists: {second_exists}"
            );
            stop.cancel();
        }
    }

    #[tokio::test]
    async fn a_name_the_route_claimed_fails_without_profile_dns_once_withdrawn() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        attempt
            .node
            .launch(|| {
                Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                })
            })
            .unwrap();
        assert!(matches!(
            slot.apply(SlotEvent::Start(StartRequest {
                attempt: attempt.clone(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                lease: StartLease::Current,
            })),
            ApplyResult::Started { generation: 1 }
        ));
        for json in [
            r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"dns":{"forward":["mesh.test"]}}"#,
            r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]}}"#,
        ] {
            let netmap = SlotEvent::Netmap {
                generation: 1,
                json,
                links: &[],
            };
            assert!(matches!(slot.apply(netmap), ApplyResult::Applied));
        }
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
        let ready = SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        };
        assert!(matches!(slot.apply(ready), ApplyResult::Applied));
        let host = "private.mesh.test";
        assert!(slot.view().held_name(host).is_err());

        let resolver = Arc::new(SequenceResolver {
            calls: AtomicUsize::new(0),
            answers: vec![],
        });
        let mut env = test_env();
        env.resolver = resolver.clone();
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let dst = Address::new(host, 80);
        let claimed = DialCx::new(&env, Initiator::Other, None).with_mesh_name(Some(host));
        let refused = [
            outbound
                .connect(&claimed, &dst)
                .await
                .map(drop)
                .unwrap_err(),
            outbound
                .associate(&claimed, &dst)
                .await
                .map(drop)
                .unwrap_err(),
            outbound
                .resolve_udp(&claimed, host)
                .await
                .unwrap()
                .unwrap_err(),
        ];
        for err in refused {
            assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable, "{err}");
        }
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);

        let unclaimed = DialCx::new(&env, Initiator::Other, None);
        assert!(outbound.resolve_udp(&unclaimed, host).await.is_none());
        assert!(outbound.connect(&unclaimed, &dst).await.is_err());
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
        stop.cancel();
    }

    struct Rejecting;

    #[async_trait]
    impl HostResolver for Rejecting {
        async fn lookup(
            &self,
            _host: &str,
            _version: IpVersion,
            _initiator: Initiator,
        ) -> io::Result<LookupIps> {
            Err(CoreError::Rejected("REJECT".into()).into())
        }
    }

    #[tokio::test]
    async fn a_profile_lookup_concord_rejected_is_not_a_peer_refusing() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        attempt
            .node
            .launch(|| {
                Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                })
            })
            .unwrap();
        assert!(matches!(
            slot.apply(SlotEvent::Start(StartRequest {
                attempt: attempt.clone(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                lease: StartLease::Current,
            })),
            ApplyResult::Started { generation: 1 }
        ));
        let running = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]}}"#;
        assert!(matches!(
            slot.apply(SlotEvent::Netmap {
                generation: 1,
                json: running,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 0,
                update: TunnelUpdate::Ready(tunnel),
            }),
            ApplyResult::Applied
        ));
        let mut env = test_env();
        env.resolver = Arc::new(Rejecting);
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let err = outbound
            .associate(&cx, &Address::new("public.test", 53))
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err}");
        assert!(!concord_common::is_refused(&err), "{err}");
        stop.cancel();
    }

    /// §13.7 ⑤.8 (f) (三审 4): Gate 3 checks `ready_stack_id` on same-generation stack swap
    /// `v -> v'`. Both direct TCP Gate 3 verification and real UDP `associate` drop the resource
    /// bound to `v` and deliver a resource actually bound to `v'`.
    #[tokio::test]
    async fn gate3_stack_swap_rejects_old_stack_and_rebinds_udp_session_to_new_stack_v5_8f() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/v5-8f"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        assert!(matches!(
            slot.apply(SlotEvent::Start(StartRequest {
                attempt: attempt.clone(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                lease: StartLease::Current,
            })),
            ApplyResult::Started { .. }
        ));
        let digest = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"phone","addrs":["100.64.0.2"]}]}"#;
        assert!(matches!(
            slot.apply(SlotEvent::Netmap {
                generation: 1,
                json: digest,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let v1 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop1);
        let v2 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop2);
        assert_ne!(v1.stack_id(), v2.stack_id());
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 0,
                update: TunnelUpdate::Ready(v1.clone()),
            }),
            ApplyResult::Applied
        ));

        // 1. Direct Gate 3 check (TCP path): permit minted on `v1`, then stack swaps `v1 -> v2`
        //    on the same generation while `100.64.0.2` remains `Dial` under both stacks.
        let dst = Address::Socket("100.64.0.2:80".parse().unwrap());
        let permit_v1 = slot.view().permit();
        assert_eq!(permit_v1.ready_stack_id, Some(v1.stack_id()));
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            }),
            ApplyResult::Applied
        ));
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Ready(v2.clone()),
            }),
            ApplyResult::Applied
        ));
        let ip = IpAddr::from([100, 64, 0, 2]);
        let deadline = Instant::now() + Duration::from_secs(2);
        assert!(
            matches!(
                admit_publish(&slot, &v1, permit_v1, ip, false, &dst, deadline).await,
                Ok(false)
            ),
            "Gate 3 must reject a TCP/UDP resource bound to old stack v1 after swap to v2"
        );
        let permit_v2 = slot.view().permit();
        assert!(matches!(
            admit_publish(&slot, &v2, permit_v2, ip, false, &dst, deadline).await,
            Ok(true)
        ));

        // 2. End-to-end UDP `associate`: pause right before Gate 3 on stack `v2`, swap to `v3`,
        //    release, and prove the returned PacketSession is bound to `v3` (stopping `v2` leaves
        //    it usable; stopping `v3` renders it unusable).
        let stop3 = CancellationToken::new();
        let v3 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop3);
        let slot_swap = slot.clone();
        let v3_swap = v3.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 2,
                    update: TunnelUpdate::Cleared,
                }),
                ApplyResult::Applied
            ));
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 2,
                    update: TunnelUpdate::Ready(v3_swap),
                }),
                ApplyResult::Applied
            ));
        })));
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let udp_dst = Address::Socket("100.64.0.2:53".parse().unwrap());
        let session = outbound
            .associate(&cx, &udp_dst)
            .await
            .expect("associate should retry and succeed on v3");
        v2.request_stop();
        let mut pkt1 = PacketBuf::from_slice(b"ping");
        poll_fn(|c| session.poll_send_with(c, None, &mut pkt1, &udp_dst))
            .await
            .expect("delivered UDP session must NOT be bound to replaced stack v2");
        v3.request_stop();
        let mut pkt2 = PacketBuf::from_slice(b"ping");
        let err = poll_fn(|c| session.poll_send_with(c, None, &mut pkt2, &udp_dst))
            .await
            .expect_err("delivered UDP session must break when new stack v3 stops");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        stop1.cancel();
        stop2.cancel();
        stop3.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// §13.7 ⑤.11 (复审 5): A non-tailnet domain that resolves to an IP inside a frozen subnet
    /// MUST be refused with `AddrNotAvailable` (never dialed via `exit_node`).
    #[tokio::test]
    async fn domain_resolving_into_frozen_subnet_is_refused_even_with_exit_node_v5_11() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot_a = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/v5-11"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (a_attempt, _) = Attempt::new_for_unit(1, &tasks);
        let _ = slot_a.apply(SlotEvent::Start(StartRequest {
            attempt: a_attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let digest_a = r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.2"],"routes":["10.99.0.0/24"]}]}"#;
        let _ = slot_a.apply(SlotEvent::Netmap {
            generation: 1,
            json: digest_a,
            links: &[],
        });
        let frozen_a = slot_a.retire();

        // Slot B adopts A's subnet, has an exit_node configured in its own digest, and is Ready
        // on a different tailnet (without 10.99.0.0/24) while B is still Guarded & NeedsLogin
        // (or Sealed), OR directly Guarded with NeedsLogin + exit_node.
        let slot_b = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/v5-11"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot_b.apply(SlotEvent::Adopt(frozen_a));
        let (b_attempt, node_tasks) = Attempt::new_for_unit(2, &tasks);
        assert!(
            b_attempt
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        let _ = slot_b.apply(SlotEvent::Start(StartRequest {
            attempt: b_attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop_b = CancellationToken::new();
        let tunnel_b = wire_tunnel_for_attempt(&slot_b, &b_attempt, &node_tasks, &stop_b);
        let _ = slot_b.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel_b),
        });
        // NeedsLogin digest with exit_node set (simulating exit_node present on Guarded/Refuse):
        let _ = slot_b.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"NeedsLogin","exit_node":"p"}"#,
            links: &[],
        });

        let outbound = TailscaleOutbound {
            slot: slot_b.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let mut env: DialEnv = test_env();
        env.resolver = Arc::new(FixedResolver(LookupIps {
            v4: vec![IpAddr::from([10, 99, 0, 42])],
            v6: Vec::new(),
        }));
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let err = outbound
            .connect(&cx, &Address::Domain("app.public.test".into(), 80))
            .await
            .err()
            .expect("frozen subnet IP must be refused even when exit_node is set");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        // Also test Sealed slot with empty snapshot:
        slot_b.fail_active_for_test(ExitReason::GoFailed("sealed".into()));
        assert!(slot_b.is_sealed_terminal());
        assert!(slot_b.has_subnets());
        let err_sealed = outbound
            .connect(&cx, &Address::Socket("10.99.0.42:80".parse().unwrap()))
            .await
            .err()
            .expect("sealed frozen subnet IP must be refused with AddrNotAvailable");
        assert_eq!(err_sealed.kind(), io::ErrorKind::AddrNotAvailable);

        stop_b.cancel();
        a_attempt.revoke();
        slot_a.finish_close(1);
    }

    struct SequenceResolver {
        calls: std::sync::atomic::AtomicUsize,
        answers: Vec<LookupIps>,
    }

    #[async_trait]
    impl HostResolver for SequenceResolver {
        async fn lookup(
            &self,
            _host: &str,
            _version: IpVersion,
            _initiator: Initiator,
        ) -> io::Result<LookupIps> {
            let idx = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self
                .answers
                .get(idx)
                .or_else(|| self.answers.last())
                .cloned()
                .unwrap_or_default())
        }
    }

    struct QueueRx {
        wake: Arc<Notify>,
        frames: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>,
    }

    impl DirectRx for QueueRx {
        fn open(&mut self) {}
        fn close(&mut self) {}
        fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
            let batch: Vec<Vec<u8>> = lock(&self.frames).drain(..).collect();
            if !batch.is_empty() {
                let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
                visit(&refs);
            }
        }
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    fn ones_complement_checksum(words: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (pairs, rem) = words.as_chunks::<2>();
        for &pair in pairs {
            sum += u32::from(u16::from_be_bytes(pair));
        }
        if let Some(&last) = rem.first() {
            sum += u32::from(u16::from_be_bytes([last, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn craft_ipv4_tcp_syn_ack(pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if pkt.len() < ihl + 20 {
            return None;
        }
        let tcp = &pkt[ihl..];
        if (tcp[13] & 0x12) != 0x02 {
            return None;
        }
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack = seq.wrapping_add(1).to_be_bytes();
        let mut out = vec![0u8; 40];
        out[0] = 0x45;
        out[3] = 40;
        out[5] = 1;
        out[6] = 0x40;
        out[8] = 64;
        out[9] = 6;
        out[12..16].copy_from_slice(&pkt[16..20]);
        out[16..20].copy_from_slice(&pkt[12..16]);
        let ip_sum = ones_complement_checksum(&out[..20]).to_be_bytes();
        out[10..12].copy_from_slice(&ip_sum);

        out[20..22].copy_from_slice(&tcp[2..4]);
        out[22..24].copy_from_slice(&tcp[0..2]);
        out[24..28].copy_from_slice(&100u32.to_be_bytes());
        out[28..32].copy_from_slice(&ack);
        out[32] = 0x50;
        out[33] = 0x12; // SYN | ACK
        out[34] = 0xff;
        out[35] = 0xff;
        let mut pseudo = Vec::with_capacity(32);
        pseudo.extend_from_slice(&out[12..20]);
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&out[20..40]);
        let tcp_sum = ones_complement_checksum(&pseudo).to_be_bytes();
        out[36..38].copy_from_slice(&tcp_sum);
        Some(out)
    }

    fn wire_tunnel_with_rx(
        slot: &TailnetSlot,
        attempt: &Attempt,
        node_tasks: &Tasks,
        stop: &CancellationToken,
        rx: Box<dyn DirectRx>,
    ) -> Arc<Tunnel> {
        let bridge = outbound_test_bridge(slot, attempt, node_tasks);
        let (tunnel, _send, _send_done, _rx_return) = Tunnel::wire(
            bridge,
            attempt.node.clone(),
            rx,
            vec![IpAddr::from([100, 64, 0, 1])],
            node_tasks,
            stop,
        );
        tunnel
    }

    fn outbound_test_bridge(
        slot: &TailnetSlot,
        attempt: &Attempt,
        node_tasks: &Tasks,
    ) -> Arc<Bridge> {
        let exit = AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone());
        let start = Start {
            name: Arc::from(TAILSCALE),
            config: "{}".into(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: test_platform(),
        };
        Bridge::new(start, node_tasks).0
    }

    /// §13.7 ⑤.8 (r16 #3): domain UDP `associate` resolves & filters ONCE, seeds the exact resolved
    /// IP (never calling resolver a second time), and Gate 3 re-judges that actual IP on same-gen
    /// view changes (refusing when the actual IP leaves the mesh, even with an exit node set).
    #[tokio::test]
    async fn domain_udp_resolves_once_and_gate3_refuses_actual_ip_on_same_gen_change_r16_3() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot_a = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (a_attempt, _) = Attempt::new_for_unit(1, &tasks);
        let _ = slot_a.apply(SlotEvent::Start(StartRequest {
            attempt: a_attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot_a.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let frozen_a = slot_a.retire();

        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot.apply(SlotEvent::Adopt(frozen_a));
        let (attempt, node_tasks) = Attempt::new_for_unit(2, &tasks);
        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        let sent_dsts: Arc<Mutex<Vec<[u8; 4]>>> = Arc::new(Mutex::new(Vec::new()));
        *lock(&mock_state.on_send) = Some(Box::new({
            let sent_dsts = sent_dsts.clone();
            move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent_dsts).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };

        // (a) Resolver returns IP #1 (`10.99.0.11`) on call 1 and IP #2 (`10.99.0.22`) on call 2.
        //     `associate` MUST resolve ONCE and seed IP #1 (never calling resolver a second time).
        let seq_res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 11])],
                    v6: Vec::new(),
                },
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 22])],
                    v6: Vec::new(),
                },
            ],
        });
        let mut env = test_env();
        env.resolver = seq_res.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let hint = Address::Domain("svc.public.test".into(), 5353);
        let session = outbound
            .associate(&cx, &hint)
            .await
            .expect("domain UDP associate must succeed on first resolved IP");
        assert_eq!(
            seq_res.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "associate must resolve and filter domain ONCE without re-resolving in seed"
        );
        let mut pkt = PacketBuf::from_slice(b"hello");
        poll_fn(|c| session.poll_send_with(c, None, &mut pkt, &hint))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&sent_dsts).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(lock(&sent_dsts)[0], [10, 99, 0, 11]);
        drop(session);

        // (b) Same-gen netmap revision before Gate 3 drops subnet `10.99.0.0/24` and sets an exit
        //     node: `10.99.0.11` was admitted by the mesh, not the exit node, so Gate 3 MUST reject
        //     it rather than let it leave through the exit node.
        let slot_g = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp-g"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot_g.apply(SlotEvent::Adopt(slot.retire()));
        let (attempt_g, node_tasks_g) = Attempt::new_for_unit(3, &tasks);
        assert!(
            attempt_g
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        let _ = slot_g.apply(SlotEvent::Start(StartRequest {
            attempt: attempt_g.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        // Running digest claims `10.99.0.0/24`, Ready tunnel NOT yet confirmed until both arrive:
        let stop_g = CancellationToken::new();
        let tunnel_g = wire_tunnel_for_attempt(&slot_g, &attempt_g, &node_tasks_g, &stop_g);
        let _ = slot_g.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel_g),
        });
        let _ = slot_g.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"g","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let frozen_g = slot_g.retire();
        let slot_refuse = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp-refuse"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot_refuse.apply(SlotEvent::Adopt(frozen_g));
        let (attempt_r, node_tasks_r) = Attempt::new_for_unit(4, &tasks);
        assert!(
            attempt_r
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        let _ = slot_refuse.apply(SlotEvent::Start(StartRequest {
            attempt: attempt_r.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop_r = CancellationToken::new();
        let tunnel_r = wire_tunnel_for_attempt(&slot_refuse, &attempt_r, &node_tasks_r, &stop_r);
        // Publish Running digest with subnet `10.99.0.0/24` and Ready tunnel, then drop the
        // subnet right before Gate 3 so `10.99.0.11` transitions from Dial to NotMine.
        let _ = slot_refuse.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel_r),
        });
        let _ = slot_refuse.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"r","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let slot_flip = slot_refuse.clone();
        slot_refuse.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_flip.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"r","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
        })));
        let seq_res2 = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![LookupIps {
                v4: vec![IpAddr::from([10, 99, 0, 11])],
                v6: Vec::new(),
            }],
        });
        let mut env2 = test_env();
        env2.resolver = seq_res2.clone();
        let cx2 = DialCx::new(&env2, Initiator::Direct, None);
        let outbound_r = TailscaleOutbound {
            slot: slot_refuse.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let err =
            outbound_r.associate(&cx2, &hint).await.err().expect(
                "Gate 3 must reject domain UDP session when actual resolved IP is withdrawn",
            );
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert_eq!(seq_res2.calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        stop.cancel();
        stop_g.cancel();
        stop_r.cancel();
        attempt.revoke();
        attempt_g.revoke();
        attempt_r.revoke();
        slot_refuse.finish_close(4);
    }

    fn stub_node() -> io::Result<ManagedNode> {
        Ok(ManagedNode::Stub {
            _guard: Box::new(()),
            sent_packets: None,
            dns: None,
        })
    }

    const ROUTED: &str = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#;
    const BEHIND_EXIT: &str = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#;

    #[tokio::test]
    async fn the_service_addresses_are_refused_rather_than_sent_to_the_exit_node() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        assert!(attempt.node.launch(stub_node).is_ok());
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: BEHIND_EXIT,
            links: &[],
        });
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot,
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let wait = Duration::from_secs(2);
        for service in ["100.100.100.100:53", "[fd7a:115c:a1e0::53]:53"] {
            let dst = Address::Socket(service.parse().unwrap());
            let tcp = tokio::time::timeout(wait, outbound.connect(&cx, &dst))
                .await
                .expect("refused at once")
                .err()
                .expect("no stream to the exit node");
            let udp = tokio::time::timeout(wait, outbound.associate(&cx, &dst))
                .await
                .expect("refused at once")
                .err()
                .expect("no session to the exit node");
            for err in [tcp, udp] {
                assert!(err.to_string().contains("service address"), "{err}");
            }
        }
        stop.cancel();
    }

    fn start_generation(slot: &TailnetSlot, attempt: &mut Attempt, generation: u64) {
        let result = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        assert!(matches!(result, ApplyResult::Started { generation: g } if g == generation));
        attempt.generation = generation;
    }

    fn publish_generation(
        slot: &TailnetSlot,
        attempt: &Attempt,
        tasks: &Tasks,
        json: &str,
    ) -> Arc<Tunnel> {
        attempt.node.launch(stub_node).unwrap();
        let tunnel = wire_tunnel_for_attempt(slot, attempt, tasks, &attempt.stop);
        let generation = attempt.generation;
        for event in [
            SlotEvent::Tunnel {
                generation,
                target_ver: 0,
                update: TunnelUpdate::Ready(tunnel.clone()),
            },
            SlotEvent::Netmap {
                generation,
                json,
                links: &[],
            },
        ] {
            assert!(matches!(slot.apply(event), ApplyResult::Applied));
        }
        tunnel
    }

    fn stop_generation(slot: &TailnetSlot) {
        let attempt = slot
            .declare_teardown(TeardownEvent::Admin {
                target: ClosingTarget::Stopped,
                reason: None,
            })
            .unwrap();
        attempt.revoke();
        slot.finish_close(attempt.id);
    }

    #[tokio::test]
    async fn domain_udp_restart_before_delivery_refuses_the_revoked_generation() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (mut attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        start_generation(&slot, &mut attempt, 1);
        let _old = publish_generation(&slot, &attempt, &node_tasks, ROUTED);
        let (mut next, _next_tasks) = Attempt::new_for_unit(2, &tasks);
        slot.set_before_outbound_publish(Some(Box::new({
            let slot = slot.clone();
            move || {
                stop_generation(&slot);
                start_generation(&slot, &mut next, 2);
            }
        })));

        let resolver = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![LookupIps {
                v4: vec![IpAddr::from([10, 99, 0, 11])],
                v6: Vec::new(),
            }],
        });
        let mut env = test_env();
        env.resolver = resolver.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Domain("svc.public.test".into(), 5353);
        let err = outbound
            .associate(&cx, &hint)
            .await
            .err()
            .expect("old session delivered");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
        assert_eq!(slot.view().generation, 2);
        assert!(attempt.node.while_open(|| ()).is_err());
        assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        stop_generation(&slot);
    }

    #[tokio::test]
    async fn domain_udp_retry_after_a_generation_change_does_not_move_a_mesh_target_to_the_exit_node()
     {
        use crate::slot_view::AdmitResult;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ClearOnLookup(TailnetSlot, AtomicUsize);

        #[async_trait]
        impl HostResolver for ClearOnLookup {
            async fn lookup(&self, _: &str, _: IpVersion, _: Initiator) -> io::Result<LookupIps> {
                assert_eq!(self.1.fetch_add(1, Ordering::SeqCst), 0);
                assert!(matches!(
                    self.0.apply(SlotEvent::Tunnel {
                        generation: 1,
                        target_ver: 1,
                        update: TunnelUpdate::Cleared,
                    }),
                    ApplyResult::Applied
                ));
                Ok(LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 11])],
                    v6: Vec::new(),
                })
            }
        }

        let tasks = Tasks::current(Default::default(), Default::default());
        let receipts = DirReceipts::default();
        let dir = PathBuf::from("/tmp/udp-restart");
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            dir.clone(),
            receipts.clone(),
            tasks.clone(),
        );
        let (mut attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        start_generation(&slot, &mut attempt, 1);
        let old = publish_generation(&slot, &attempt, &node_tasks, ROUTED);
        let resolver = Arc::new(ClearOnLookup(slot.clone(), AtomicUsize::new(0)));
        let mut env = test_env();
        env.resolver = resolver.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Domain("svc.public.test".into(), 5353);
        let mut dial = std::pin::pin!(outbound.associate(&cx, &hint));
        assert!(poll_fn(|cx| std::task::Poll::Ready(dial.as_mut().poll(cx).is_pending())).await);
        let ip = IpAddr::from([10, 99, 0, 11]);
        assert_eq!(resolver.1.load(Ordering::SeqCst), 1);
        let view = slot.view();
        assert_eq!(view.judge_addr(ip), AddrVerdict::Dial(view.permit()));
        assert!(view.ready_stack_id.is_none());
        stop_generation(&slot);
        drop(old);
        let (mut next, next_tasks) = Attempt::new_for_unit(2, &tasks);
        start_generation(&slot, &mut next, 2);
        assert_eq!(receipts.admit(&dir, &next.stop).await, AdmitResult::Ready);
        assert!(attempt.receipt.is_empty());
        let _new = publish_generation(&slot, &next, &next_tasks, BEHIND_EXIT);
        assert!(matches!(judge(&slot.view(), ip, true), Ok(Admit::Exit)));
        let err = dial
            .await
            .err()
            .expect("mesh target moved to the exit node");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert_eq!(resolver.1.load(Ordering::SeqCst), 1);
        stop_generation(&slot);
    }

    /// Gate 3 refuses to hand out a session once the node it was opened on is revoked.
    #[tokio::test]
    async fn udp_session_is_not_handed_out_from_a_revoked_node() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/svc2-gate3-revoked"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        assert!(attempt.node.launch(stub_node).is_ok());
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: ROUTED,
            links: &[],
        });
        slot.set_before_outbound_publish(Some(Box::new({
            let attempt = attempt.clone();
            move || attempt.revoke()
        })));

        let env = test_env();
        let cx = DialCx::new(
            &env,
            Initiator::Direct,
            Some(Instant::now() + Duration::from_millis(500)),
        );
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Socket(SocketAddr::new(IpAddr::from([10, 99, 0, 11]), 5353));
        let err = outbound
            .associate(&cx, &hint)
            .await
            .err()
            .expect("a session from a revoked node must not be handed out");
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);

        stop.cancel();
        slot.finish_close(1);
    }

    /// The slot hands out a ready stack before it publishes the view naming that stack. Gate 3
    /// then waits for the view instead of dialling again on the same stack.
    #[tokio::test]
    async fn gate3_waits_for_the_view_that_names_a_stack_already_handed_out() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/svc2-gate3-view-lag"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        assert!(attempt.node.launch(stub_node).is_ok());
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: ROUTED,
            links: &[],
        });
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);

        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        slot.set_after_drain_hook(Some(Box::new(move || {
            let _ = paused_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        })));
        let publisher = std::thread::spawn({
            let slot = slot.clone();
            let tunnel = tunnel.clone();
            move || {
                slot.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 0,
                    update: TunnelUpdate::Ready(tunnel),
                })
            }
        });
        paused_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the publisher did not reach the hook");
        let handed_out = slot
            .tunnel_for_gen(1, Duration::from_secs(1))
            .await
            .unwrap_or_else(|_| panic!("the slot must already hand out the new stack"));
        assert_eq!(handed_out.stack_id(), tunnel.stack_id());
        assert_eq!(slot.view().ready_stack_id, None);

        let env = test_env();
        let cx = DialCx::new(
            &env,
            Initiator::Direct,
            Some(Instant::now() + Duration::from_millis(500)),
        );
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Socket(SocketAddr::new(IpAddr::from([10, 99, 0, 11]), 5353));
        let mut dial = std::pin::pin!(outbound.associate(&cx, &hint));
        assert!(
            poll_fn(|c| std::task::Poll::Ready(dial.as_mut().poll(c).is_pending())).await,
            "Gate 3 must wait for the view instead of retrying the dial"
        );

        release_tx.send(()).unwrap();
        assert!(matches!(publisher.join().unwrap(), ApplyResult::Applied));
        assert!(
            tokio::time::timeout(Duration::from_secs(2), dial)
                .await
                .expect("the dial did not settle")
                .is_ok(),
            "the dial is handed out once the view names the stack"
        );

        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// A TCP connection made on a stack the slot handed out before publishing the view naming it
    /// is delivered once that view arrives, without a second handshake.
    #[tokio::test]
    async fn tcp_on_a_stack_handed_out_before_its_view_is_delivered_after_one_handshake() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/svc2-gate3-view-lag-tcp"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let frames = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let wake = Arc::new(Notify::new());
        let syns = Arc::new(AtomicUsize::new(0));
        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        *lock(&mock_state.on_send) = Some(Box::new({
            let frames = frames.clone();
            let wake = wake.clone();
            let syns = syns.clone();
            move |pkt| {
                if let Some(reply) = craft_ipv4_tcp_syn_ack(pkt) {
                    syns.fetch_add(1, Ordering::SeqCst);
                    lock(&frames).push_back(reply);
                    wake.notify_one();
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: ROUTED,
            links: &[],
        });
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop,
            Box::new(QueueRx { wake, frames }),
        );

        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        slot.set_after_drain_hook(Some(Box::new(move || {
            let _ = paused_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        })));
        let publisher = std::thread::spawn({
            let slot = slot.clone();
            let tunnel = tunnel.clone();
            move || {
                slot.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 0,
                    update: TunnelUpdate::Ready(tunnel),
                })
            }
        });
        paused_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the publisher did not reach the hook");
        assert_eq!(slot.view().ready_stack_id, None);

        let (at_gate_tx, at_gate_rx) = tokio::sync::oneshot::channel();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = at_gate_tx.send(());
        })));
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let dst = Address::Socket(SocketAddr::new(IpAddr::from([100, 64, 0, 9]), 80));
        let mut dial = std::pin::pin!(outbound.connect(&cx, &dst));
        tokio::select! {
            biased;
            res = &mut dial => panic!("the dial settled before its view: {:?}", res.err()),
            reached = tokio::time::timeout(Duration::from_secs(2), at_gate_rx) => reached
                .expect("the dial did not reach Gate 3")
                .expect("the Gate 3 hook was dropped"),
        }
        assert_eq!(syns.load(Ordering::SeqCst), 1);
        assert_eq!(slot.view().ready_stack_id, None);

        release_tx.send(()).unwrap();
        assert!(matches!(publisher.join().unwrap(), ApplyResult::Applied));
        assert_eq!(slot.view().ready_stack_id, Some(tunnel.stack_id()));
        let delivered = tokio::time::timeout(Duration::from_secs(2), dial)
            .await
            .expect("the dial did not settle");
        assert!(
            delivered.is_ok(),
            "the connection on the named stack is delivered"
        );
        assert_eq!(
            syns.load(Ordering::SeqCst),
            1,
            "the connection made before the view arrived is the one delivered"
        );

        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// A UDP dial that waited out a handover stays refused when the confirmed node no longer
    /// routes its target but has an exit node.
    #[tokio::test]
    async fn udp_dial_that_waited_on_a_handover_is_refused_when_its_route_ends_behind_an_exit_node()
    {
        let tasks = Tasks::current(Default::default(), Default::default());
        let state_dir = PathBuf::from("/tmp/svc2-udp-waited-handover");
        let old = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            state_dir.clone(),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (old_attempt, _) = Attempt::new_for_unit(1, &tasks);
        let _ = old.apply(SlotEvent::Start(StartRequest {
            attempt: old_attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = old.apply(SlotEvent::Netmap {
            generation: 1,
            json: ROUTED,
            links: &[],
        });
        let frozen = old.retire();

        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            state_dir,
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot.apply(SlotEvent::Adopt(frozen));
        let (attempt, node_tasks) = Attempt::new_for_unit(2, &tasks);
        assert!(attempt.node.launch(stub_node).is_ok());
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let target = IpAddr::from([10, 99, 0, 11]);
        assert!(matches!(
            slot.view().judge_addr(target),
            AddrVerdict::Wait(_)
        ));

        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Socket(SocketAddr::new(target, 5353));
        let mut dial = std::pin::pin!(outbound.associate(&cx, &hint));
        assert!(
            poll_fn(|c| std::task::Poll::Ready(dial.as_mut().poll(c).is_pending())).await,
            "the dial must wait for the handover"
        );

        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: BEHIND_EXIT,
            links: &[],
        });
        assert_eq!(slot.view().judge_addr(target), AddrVerdict::NotMine);
        assert!(slot.view().ready_stack_id.is_some());

        let err = tokio::time::timeout(Duration::from_secs(2), dial)
            .await
            .expect("the waited dial did not settle")
            .err()
            .expect("a dial that waited on the handover must not leave through the exit node");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        stop.cancel();
        attempt.revoke();
        slot.finish_close(2);
    }

    /// §13.7 ⑤.8 (r16 #3): TCP multi-IP uses the winning IP's own admission (not batch
    /// `any_via_exit`), AND a real TCP 3-way handshake over userspace `NetStack` v1 followed by
    /// same-gen stack swap `v1 -> v2` before Gate 3 drops the v1 stream and re-handshakes on v2.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_winning_ip_uses_own_admission_and_handshake_stack_swap_retries_on_new_stack_r16_3()
    {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-tcp"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);

        let frames_v1 = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let wake_v1 = Arc::new(Notify::new());
        let frames_v2 = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let wake_v2 = Arc::new(Notify::new());
        let active_rx_target = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let syns_v1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let syns_v2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        *lock(&mock_state.on_send) = Some(Box::new({
            let frames_v1 = frames_v1.clone();
            let wake_v1 = wake_v1.clone();
            let frames_v2 = frames_v2.clone();
            let wake_v2 = wake_v2.clone();
            let active_rx_target = active_rx_target.clone();
            let syns_v1 = syns_v1.clone();
            let syns_v2 = syns_v2.clone();
            move |pkt| {
                if let Some(reply) = craft_ipv4_tcp_syn_ack(pkt) {
                    if active_rx_target.load(std::sync::atomic::Ordering::SeqCst) == 1 {
                        syns_v1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        lock(&frames_v1).push_back(reply);
                        wake_v1.notify_one();
                    } else {
                        syns_v2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        lock(&frames_v2).push_back(reply);
                        wake_v2.notify_one();
                    }
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        // Peer `100.64.0.9` + exit_node configured -> multi-IP batch has [Mesh, ExitNode].
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop1,
            Box::new(QueueRx {
                wake: wake_v1,
                frames: frames_v1,
            }),
        );
        let v2 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop2,
            Box::new(QueueRx {
                wake: wake_v2,
                frames: frames_v2,
            }),
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });

        // (a) Multi-IP domain `[100.64.0.9 (Mesh), 203.0.113.9 (ExitNode)]`: winning IP `100.64.0.9`
        //     was admitted as `Admit::Mesh`, NOT `Admit::Exit`. When same-gen view drops
        //     `100.64.0.9` while keeping `exit_node`, Gate 3 MUST reject `100.64.0.9`!
        let mut claims = DialClaims::Unclaimed;
        let (view, ips) = filter_ips_with_judge(
            &slot,
            &LookupIps {
                v4: vec![
                    IpAddr::from([100, 64, 0, 9]),
                    IpAddr::from([203, 0, 113, 9]),
                ],
                v6: Vec::new(),
            },
            &Address::Domain("multi.test".into(), 80),
            Instant::now() + Duration::from_secs(2),
            &mut claims,
        )
        .await
        .unwrap();
        assert_eq!(
            ips.v4,
            [
                IpAddr::from([100, 64, 0, 9]),
                IpAddr::from([203, 0, 113, 9])
            ]
        );
        assert!(matches!(
            judge(&view, IpAddr::from([100, 64, 0, 9]), claims.exit_ok()),
            Ok(Admit::Mesh(_))
        ));
        assert!(matches!(
            judge(&view, IpAddr::from([203, 0, 113, 9]), claims.exit_ok()),
            Ok(Admit::Exit)
        ));

        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let mut env_drop = test_env();
        env_drop.resolver = Arc::new(FixedResolver(LookupIps {
            v4: vec![
                IpAddr::from([100, 64, 0, 9]),
                IpAddr::from([203, 0, 113, 9]),
            ],
            v6: Vec::new(),
        }));
        let slot_drop = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_drop.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
        })));
        let dial_drop = DialCx::new(&env_drop, Initiator::Direct, None);
        let err = outbound
            .connect(&dial_drop, &Address::Domain("multi.test".into(), 80))
            .await
            .err()
            .expect("winning Mesh IP withdrawn before Gate 3 must NOT pass via batch exit_node");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        // (b) Restore peer `100.64.0.9`, complete REAL TCP 3-way handshake on `v1`, swap Ready
        //     tunnel `v1 -> v2` right before Gate 3 -> Gate 3 drops v1 stream, retries real TCP
        //     handshake on `v2`, and delivers stream bound to `v2`!
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]}]}"#,
            links: &[],
        });
        let slot_swap = slot.clone();
        let v2_swap = v2.clone();
        let rx_switch = active_rx_target.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            rx_switch.store(2, std::sync::atomic::Ordering::SeqCst);
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 1,
                    update: TunnelUpdate::Cleared,
                }),
                ApplyResult::Applied
            ));
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 1,
                    update: TunnelUpdate::Ready(v2_swap),
                }),
                ApplyResult::Applied
            ));
        })));
        let env_tcp = test_env();
        let dial_tcp = DialCx::new(&env_tcp, Initiator::Direct, None);
        let mut stream = outbound
            .connect(
                &dial_tcp,
                &Address::Socket("100.64.0.9:80".parse().unwrap()),
            )
            .await
            .expect("TCP connect must retry real handshake on v2 after Gate 3 rejects v1");
        assert!(
            syns_v1.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "first TCP handshake must have occurred on v1"
        );
        assert!(
            syns_v2.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "retried TCP handshake must have occurred on v2"
        );
        // Stopping replaced stack v1 does not break the delivered stream on v2.
        v1.request_stop();
        use tokio::io::AsyncWriteExt;
        stream
            .write_all(b"ok")
            .await
            .expect("delivered TCP stream must survive stopping replaced stack v1");
        v2.request_stop();
        drop(stream);

        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_stack_retry_keeps_a_withdrawn_name_off_profile_dns() {
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use hickory_proto::op::Message;
        use hickory_proto::rr::{RData, Record, RecordType, rdata::A};

        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let bridge = outbound_test_bridge(&slot, &attempt, &node_tasks);
        let state = Arc::new(crate::launch::tests::MockState::default());
        let host = "private.mesh.test";
        let peer = Ipv4Addr::new(100, 64, 0, 9);

        let dns_queries = Arc::new(AtomicUsize::new(0));
        let queries = dns_queries.clone();
        let reply_bridge = Arc::downgrade(&bridge);
        *lock(&state.on_dns) = Some(Box::new(move |id, wire| {
            let query = Message::from_vec(wire).unwrap();
            let question = query.queries.first().unwrap();
            assert_eq!(question.name.to_utf8(), "private.mesh.test.");
            let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
            reply.add_query(question.clone());
            if question.query_type() == RecordType::A {
                reply.add_answer(Record::from_rdata(
                    question.name.clone(),
                    60,
                    RData::A(A(peer)),
                ));
            }
            queries.fetch_add(1, Ordering::SeqCst);
            reply_bridge
                .upgrade()
                .unwrap()
                .dns_answer(id, Ok(&reply.to_vec().unwrap()));
            true
        }));

        let syns = Arc::new(AtomicUsize::new(0));
        let tcp_syns = syns.clone();
        let rx = QueueRx {
            frames: Arc::default(),
            wake: Arc::default(),
        };
        let (frames, wake) = (rx.frames.clone(), rx.wake.clone());
        *lock(&state.on_send) = Some(Box::new(move |packet| {
            if let Some(reply) = craft_ipv4_tcp_syn_ack(packet) {
                tcp_syns.fetch_add(1, Ordering::SeqCst);
                lock(&frames).push_back(reply);
                wake.notify_one();
            }
        }));
        attempt
            .node
            .launch(|| {
                Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state,
                    rx_taken: false,
                }))
            })
            .unwrap();
        assert!(matches!(
            slot.apply(SlotEvent::Start(StartRequest {
                attempt: attempt.clone(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                lease: StartLease::Current,
            })),
            ApplyResult::Started { generation: 1 }
        ));
        assert!(matches!(slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]}],"dns":{"forward":["mesh.test"]}}"#,
            links: &[],
        }), ApplyResult::Applied));
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let (v1, _send, _sent, _returned) = Tunnel::wire(
            bridge,
            attempt.node.clone(),
            Box::new(rx),
            vec![Ipv4Addr::new(100, 64, 0, 1).into()],
            &node_tasks,
            &stop1,
        );
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 0,
                update: TunnelUpdate::Ready(v1),
            }),
            ApplyResult::Applied
        ));
        let v2 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop2);
        let v2_id = v2.stack_id();
        let slot_swap = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            assert!(matches!(slot_swap.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]}]}"#,
                links: &[],
            }), ApplyResult::Applied));
            for update in [TunnelUpdate::Cleared, TunnelUpdate::Ready(v2)] {
                assert!(matches!(slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1, target_ver: 1, update,
                }), ApplyResult::Applied));
            }
            let view = slot_swap.view();
            assert!(matches!(view.judge_name(host), crate::slot_view::NameVerdict::NotMine));
            assert!(matches!(view.judge_addr(peer.into()), AddrVerdict::Dial(_)));
        })));

        let resolver = Arc::new(SequenceResolver {
            calls: AtomicUsize::new(0),
            answers: vec![],
        });
        let mut env = test_env();
        env.resolver = resolver.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let dst = Address::Domain(host.into(), 80);
        let dial = outbound.connect(&cx, &dst);
        let result = tokio::time::timeout(Duration::from_secs(3), dial)
            .await
            .unwrap();

        assert_eq!(
            dns_queries.load(Ordering::SeqCst),
            2,
            "the A and AAAA queries reached mesh"
        );
        assert!(
            syns.load(Ordering::SeqCst) > 0,
            "the first stack accepted a real TCP handshake"
        );
        assert_eq!(
            slot.view().ready_stack_id,
            Some(v2_id),
            "Gate 3 swapped the stack"
        );
        assert_eq!(
            resolver.calls.load(Ordering::SeqCst),
            0,
            "profile resolver called for the mesh-owned TCP retry"
        );
        let err = result
            .err()
            .expect("the retry must fail after mesh withdraws the name");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r17 Item 1 (§13.7 ⑤.8): UDP associate resolves domain ONCE before Gate 3; if Gate 3
    /// retries due to a same-gen stack swap (`v1 -> v2`), it re-judges the SAME concrete IP `X`
    /// without re-invoking the resolver (so answer `Y` is never observed and query count stays 1).
    #[tokio::test]
    async fn domain_udp_gate3_stack_swap_retries_same_resolved_ip_without_reresolving_r17_1() {
        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r17-1-udp-swap"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let sent_v1: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let sent_v2: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let state_v1 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v1.clone();
            *lock(&state_v1.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: state_v1.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop1 = CancellationToken::new();
        let v1 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop1);
        let stop2 = CancellationToken::new();
        let state_v2 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v2.clone();
            *lock(&state_v2.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        let node_v2 = crate::attempt::NodeSlot::new_for_test(ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state: state_v2,
                rx_taken: false,
            },
        ));
        let (bridge2, _desired2) = Bridge::new(
            Start {
                name: Arc::from("ts"),
                config: String::new(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                slot: slot.clone(),
                attempt: attempt.clone(),
                exit: Arc::new(std::sync::Mutex::new(None)),
                platform: test_platform(),
            },
            &node_tasks,
        );
        let (v2, _send2, _send_done2, _rx_ret2) = Tunnel::wire(
            bridge2.clone(),
            node_v2.clone(),
            Box::new(IdleRx(bridge2.readable_wake())),
            vec![IpAddr::from([100, 64, 0, 1])],
            &node_tasks,
            &stop2,
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        node_v2.set_rev(slot.view().rev + 2);

        let slot_swap = slot.clone();
        let v2_swap = v2.clone();
        let node_v2_swap = node_v2.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            });
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Ready(v2_swap),
            });
            node_v2_swap.set_rev(slot_swap.view().rev);
        })));

        let seq_res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 11])],
                    v6: Vec::new(),
                },
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 22])],
                    v6: Vec::new(),
                },
            ],
        });
        let mut env = test_env();
        env.resolver = seq_res.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Domain("svc.example".into(), 5353);
        let session = outbound
            .associate(&cx, &hint)
            .await
            .expect("UDP associate must retry on v2 using the same resolved IP X");
        assert_eq!(
            seq_res.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "Gate 3 stack-swap retry must NOT re-resolve the domain"
        );
        let mut pkt = concord_common::PacketBuf::from_slice(b"ping-x");
        poll_fn(|c| session.poll_send_with(c, None, &mut pkt, &hint))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&sent_v2).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("UDP packet must be sent on swapped stack v2");
        assert!(
            lock(&sent_v1).is_empty(),
            "old stack v1 must not receive packet after swap"
        );
        assert_eq!(
            lock(&sent_v2)[0],
            [10, 99, 0, 11],
            "swapped stack v2 must send to original resolved IP X, not Y"
        );

        drop(session);
        v1.request_stop();
        v2.request_stop();
        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r17 Item 2 (§13.7 ⑤.8): IPv4-mapped IPv6 (`::ffff:203.0.113.9`) admitted via exit node is
    /// unmapped during filtering so the dialer and the admission judgement agree on canonical
    /// IPv4; a same-gen netmap revision keeping the exit node before Gate 3 commits cleanly.
    #[tokio::test]
    async fn tcp_mapped_aaaa_exit_node_preserves_admission_across_same_gen_rev_r17_2() {
        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r17-2-mapped-aaaa"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let frames_v1: Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>> = Arc::default();
        let wake_v1 = Arc::new(Notify::new());
        let syns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        *lock(&mock_state.on_send) = Some(Box::new({
            let frames_v1 = frames_v1.clone();
            let wake_v1 = wake_v1.clone();
            let syns = syns.clone();
            move |pkt| {
                if let Some(reply) = craft_ipv4_tcp_syn_ack(pkt) {
                    syns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    lock(&frames_v1).push_back(reply);
                    wake_v1.notify_one();
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop,
            Box::new(QueueRx {
                wake: wake_v1,
                frames: frames_v1,
            }),
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });

        let slot_rev = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            // Same-gen revision keeping `exit_node` advances `rev` so Gate 3 re-judges `target.ip`
            // with `target.admission`.
            let _ = slot_rev.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"q","name":"peer2","addrs":["100.64.0.10"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
        })));

        let mapped_v6: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        let res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![LookupIps {
                v4: Vec::new(),
                v6: vec![mapped_v6],
            }],
        });
        let mut env = test_env();
        env.resolver = res;
        let reached = std::sync::OnceLock::new();
        let mut cx = DialCx::new(&env, Initiator::Direct, None);
        cx.reached = Some(&reached);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let stream = outbound
            .connect(&cx, &Address::Domain("mapped.example".into(), 80))
            .await
            .expect("mapped AAAA admitted via exit node must commit across same-gen rev");
        assert_eq!(reached.get(), Some(&IpAddr::from([203, 0, 113, 9])));
        assert!(
            syns.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "real TCP handshake must have occurred on stack v1"
        );

        drop(stream);
        v1.request_stop();
        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r18 Item 1 (§13.7 ⑤.8): UDP initially admitted via exit node retains its original
    /// `ExitNode` permission through Gate 3 even if a swapped stack temporarily claims X as `Mesh`
    /// and a subsequent same-stack revision withdraws that claim while the exit node remains.
    #[tokio::test]
    async fn domain_udp_exit_node_survives_stack_swap_and_claim_withdrawal_r18_1() {
        use std::future::poll_fn;
        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r18-1-udp-exit-retry"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let sent_v1: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let sent_v2: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let state_v1 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v1.clone();
            *lock(&state_v1.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: state_v1,
                    rx_taken: false,
                })))
                .is_ok()
        );
        let state_v2 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v2.clone();
            *lock(&state_v2.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        let node_v2 = crate::attempt::NodeSlot::new_for_test(ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state: state_v2,
                rx_taken: false,
            },
        ));
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop1,
            Box::new(IdleRx(Arc::new(Notify::new()))),
        );
        let (bridge2, _) = crate::tunnel::Bridge::new(
            crate::tunnel::Start {
                name: "ts-v2".into(),
                config: String::new(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                slot: slot.clone(),
                attempt: attempt.clone(),
                exit: Arc::new(std::sync::Mutex::new(None)),
                platform: test_platform(),
            },
            &node_tasks,
        );
        let (v2, _send2, _send_done2, _rx_ret2) = Tunnel::wire(
            bridge2.clone(),
            node_v2.clone(),
            Box::new(IdleRx(bridge2.readable_wake())),
            vec![IpAddr::from([100, 64, 0, 1])],
            &node_tasks,
            &stop2,
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });

        let slot_swap = slot.clone();
        let v2_swap = v2.clone();
        let node_v2_swap = node_v2.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            });
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Ready(v2_swap),
            });
            // Stack 2 temporarily claims 10.99.0.0/24 while keeping exit1.
            let _ = slot_swap.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
            node_v2_swap.set_rev(slot_swap.view().rev);

            // Before Gate 3 on stack 2, withdraw 10.99.0.0/24 while keeping exit1.
            let slot_withdraw = slot_swap.clone();
            let node_v2_withdraw = node_v2_swap.clone();
            slot_swap.set_before_outbound_publish(Some(Box::new(move || {
                let _ = slot_withdraw.apply(SlotEvent::Netmap {
                    generation: 1,
                    json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                    links: &[],
                });
                node_v2_withdraw.set_rev(slot_withdraw.view().rev);
            })));
        })));

        let seq_res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 11])],
                    v6: Vec::new(),
                },
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 22])],
                    v6: Vec::new(),
                },
            ],
        });
        let mut env = test_env();
        env.resolver = seq_res.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Domain("svc.example".into(), 5353);
        let session = outbound
            .associate(&cx, &hint)
            .await
            .expect("initial ExitNode admission must survive stack swap + claim withdrawal");
        assert_eq!(
            seq_res.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "stack-swap retry must not re-resolve the domain"
        );
        let mut pkt = concord_common::PacketBuf::from_slice(b"ping-exit");
        poll_fn(|c| session.poll_send_with(c, None, &mut pkt, &hint))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&sent_v2).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("UDP packet must be sent on swapped stack v2");
        assert!(lock(&sent_v1).is_empty());
        assert_eq!(lock(&sent_v2)[0], [10, 99, 0, 11]);

        drop(session);
        v1.request_stop();
        v2.request_stop();
        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r18 Item 2: Bare `Address::Socket([::ffff:a.b.c.d]:p)` is normalized once at TCP entry so
    /// admission, `open_tcp`, and Gate 3 all see the same IPv4 `SocketAddr`, while native IPv6
    /// preserves port, flowinfo, and scope_id.
    #[tokio::test]
    async fn tcp_bare_mapped_socket_normalizes_once_for_admit_dial_and_gate3_r18_2() {
        let mapped = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped(),
            443,
            0,
            0,
        ));
        assert_eq!(
            unmap_socket(mapped),
            SocketAddr::new(IpAddr::from([203, 0, 113, 9]), 443)
        );
        let native_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            8443,
            12,
            7,
        ));
        assert_eq!(unmap_socket(native_v6), native_v6);

        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r18-2-bare-mapped-socket"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks) = Attempt::new_for_unit(1, &tasks);
        let frames_v1: Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>> = Arc::default();
        let wake_v1 = Arc::new(Notify::new());
        let syns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        *lock(&mock_state.on_send) = Some(Box::new({
            let frames_v1 = frames_v1.clone();
            let wake_v1 = wake_v1.clone();
            let syns = syns.clone();
            move |pkt| {
                if let Some(reply) = craft_ipv4_tcp_syn_ack(pkt) {
                    syns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    lock(&frames_v1).push_back(reply);
                    wake_v1.notify_one();
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop,
            Box::new(QueueRx {
                wake: wake_v1,
                frames: frames_v1,
            }),
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });

        let slot_rev = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_rev.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
        })));

        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            dialer_proxy: None,
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let stream = outbound
            .connect(&cx, &Address::Socket(mapped))
            .await
            .expect("bare mapped SocketAddr must dial canonical IPv4 and commit");
        assert!(
            syns.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "normalized IPv4 SYN must have reached the IPv4-only stack"
        );

        drop(stream);
        v1.request_stop();
        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }
}
