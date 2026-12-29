use std::collections::HashMap;
use std::io;
use std::num::NonZeroUsize;
use std::pin::pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use concord_common::dns_relay::DnsHijack;
use concord_common::mesh::MeshClaims;
use concord_common::packet::PacketSession;
use concord_common::scripts::ScriptHooks;
use concord_common::{
    Address, Answer, BoxStream, DialEnv, FindProcessMode, FlowHandler, FlowKey, FlowMeta,
    HostResolver, InboundKind, Initiator, IpVersion, LookupIps, ProcessInfo, Tasks, TunnelMode,
    UdpFlow, UdpPayload, UdpReply,
};
use concord_dns::Resolver;
use concord_group::{Outbounds, Touch};
use concord_net::LoopbackGuard;
use concord_platform::Platform;
use concord_rules::RouteProgram;
use concord_rules::geo::GeoStore;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::dns_upstream::DnsUpstreams;
use crate::flow::{FlowState, MeshUse};
use crate::intercept::{ConnInterceptor, UpstreamDialer};
use crate::route::route;
use crate::sniff::Dispatcher;
use crate::table::ConnTable;
use crate::tcp;
use crate::udp::UdpNat;
use crate::upstream::TunnelUpstream;

/// The routing program and services for one applied config.
pub struct Runtime {
    pub program: RouteProgram,
    pub outbounds: Arc<Outbounds>,
    pub dns: Arc<Resolver>,
    pub sniffer: Arc<Dispatcher>,
    pub geo: Arc<GeoStore>,
    pub platform: Arc<dyn Platform>,
    pub scripts: Arc<dyn ScriptHooks>,
    pub mesh: Option<Arc<dyn MeshClaims>>,
    /// What the core's own connections resolve with: `dns` without its scripts.
    inner_dns: Arc<dyn HostResolver>,
    /// What the joined network's own connections resolve with, which asks the network nothing.
    own_dns: Option<Arc<dyn HostResolver>>,
    pub upstreams: DnsUpstreams,
    /// The options the config runs under: the ones it was installed with, then each change
    /// made while it was in force. What it dials for itself after another took over is still
    /// routed by these.
    live: ArcSwap<LiveOptions>,
    pub(crate) owner_cache: OwnerCache,
    refuse_all: bool,
}

pub struct Parts {
    pub program: RouteProgram,
    pub outbounds: Arc<Outbounds>,
    pub dns: Arc<Resolver>,
    pub sniffer: Arc<Dispatcher>,
    pub geo: Arc<GeoStore>,
    pub platform: Arc<dyn Platform>,
    pub scripts: Arc<dyn ScriptHooks>,
    /// What `dns` dials its upstreams through.
    pub upstreams: DnsUpstreams,
    /// The options that come into force with the config.
    pub live: LiveOptions,
    /// Whether every flow but the core's own is refused.
    pub refuse_all: bool,
}

impl Runtime {
    pub fn new(parts: Parts) -> Arc<Self> {
        Arc::new_cyclic(|seated| Runtime::seated(parts, seated))
    }

    fn seated(parts: Parts, seated: &Weak<Runtime>) -> Runtime {
        parts.upstreams.seat(seated);
        let mesh = parts.outbounds.env().mesh.clone();
        Runtime {
            program: parts.program,
            outbounds: parts.outbounds,
            inner_dns: parts.dns.unscripted(),
            own_dns: mesh.as_ref().map(|_| parts.dns.outside_mesh()),
            dns: parts.dns,
            sniffer: parts.sniffer,
            geo: parts.geo,
            platform: parts.platform,
            scripts: parts.scripts,
            mesh,
            upstreams: parts.upstreams,
            live: ArcSwap::from_pointee(parts.live),
            owner_cache: OwnerCache::default(),
            refuse_all: parts.refuse_all,
        }
    }

    /// The core's own flows stay open: what the next config downloads goes through this one.
    pub(crate) fn refuses(&self, kind: InboundKind) -> bool {
        self.refuse_all && kind != InboundKind::Inner
    }

    pub(crate) fn live(&self) -> LiveOptions {
        **self.live.load()
    }

    pub(crate) fn dns_lookup<'a>(
        &'a self,
        flow: &FlowState,
        host: &'a str,
        version: IpVersion,
        initiator: Initiator,
    ) -> impl Future<Output = io::Result<LookupIps>> + Send + 'a {
        if flow.is_inner() {
            self.inner_resolver(flow).lookup(host, version, initiator)
        } else {
            self.dns.lookup(host, version, initiator)
        }
    }

    pub(crate) fn dns_cached(
        &self,
        flow: &FlowState,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> Option<io::Result<LookupIps>> {
        if flow.is_inner() {
            self.inner_resolver(flow).cached(host, version, initiator)
        } else {
            self.dns.cached(host, version, initiator)
        }
    }

    /// The joined network, when it may take `flow` on its own: not when the inbound names the
    /// proxy the flow goes through, which is taken as written.
    pub(crate) fn mesh_for(&self, flow: &FlowState) -> Option<&dyn MeshClaims> {
        self.usable_mesh(flow)
            .filter(|_| flow.special_proxy.is_none())
            .map(|mesh| mesh.as_ref())
    }

    /// The joined network, when `flow` may be dialed through it at all.
    pub(crate) fn usable_mesh(&self, flow: &FlowState) -> Option<&Arc<dyn MeshClaims>> {
        self.mesh
            .as_ref()
            .filter(|_| flow.mesh_use == MeshUse::Allowed)
    }

    /// The outbounds' dial environment, resolving without `dns` scripts for the core's own flows.
    pub(crate) fn env_for(&self, flow: &FlowState) -> Arc<DialEnv> {
        let env = self.outbounds.env();
        let mesh = self.usable_mesh(flow);
        if !flow.is_inner() && mesh.is_some() == env.mesh.is_some() {
            return env;
        }
        Arc::new(DialEnv {
            resolver: Arc::clone(self.inner_resolver(flow)),
            mesh: mesh.cloned(),
            ..(*env).clone()
        })
    }

    fn inner_resolver(&self, flow: &FlowState) -> &Arc<dyn HostResolver> {
        match flow.mesh_use {
            MeshUse::Barred => self.own_dns.as_ref().unwrap_or(&self.inner_dns),
            MeshUse::Allowed => &self.inner_dns,
        }
    }
}

const OWNER_CACHE_CAPACITY: usize = 256;
const OWNER_LIFETIME: Duration = Duration::from_millis(200);

struct Owned {
    owner: Option<Arc<ProcessInfo>>,
    added: Instant,
    used: u64,
}

/// sing-box's process cache: answers, misses included, keyed by the flow and kept briefly, so
/// a burst of flows from one socket costs one platform lookup.
#[derive(Default)]
pub(crate) struct OwnerCache {
    entries: Mutex<OwnerEntries>,
}

#[derive(Default)]
struct OwnerEntries {
    map: HashMap<FlowKey, Owned>,
    clock: u64,
}

impl OwnerCache {
    pub fn get(&self, key: &FlowKey, now: Instant) -> Option<Option<Arc<ProcessInfo>>> {
        let mut entries = concord_common::sync::lock(&self.entries);
        entries.clock += 1;
        let clock = entries.clock;
        let entry = entries.map.get_mut(key)?;
        if now.duration_since(entry.added) >= OWNER_LIFETIME {
            entries.map.remove(key);
            return None;
        }
        entry.used = clock;
        Some(entry.owner.clone())
    }

    pub fn put(&self, key: FlowKey, owner: Option<Arc<ProcessInfo>>, now: Instant) {
        let mut entries = concord_common::sync::lock(&self.entries);
        if entries.map.len() >= OWNER_CACHE_CAPACITY && !entries.map.contains_key(&key) {
            entries
                .map
                .retain(|_, entry| now.duration_since(entry.added) < OWNER_LIFETIME);
            if entries.map.len() >= OWNER_CACHE_CAPACITY
                && let Some(oldest) = entries
                    .map
                    .iter()
                    .min_by_key(|(_, entry)| entry.used)
                    .map(|(key, _)| *key)
            {
                entries.map.remove(&oldest);
            }
        }
        entries.clock += 1;
        let used = entries.clock;
        entries.map.insert(
            key,
            Owned {
                owner,
                added: now,
                used,
            },
        );
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LiveOptions {
    pub mode: TunnelMode,
    pub find_process_mode: FindProcessMode,
}

impl Default for LiveOptions {
    fn default() -> Self {
        LiveOptions {
            mode: TunnelMode::Rule,
            find_process_mode: FindProcessMode::Off,
        }
    }
}

/// mihomo's tunnel status. `Inner` lets the core's own traffic through before the
/// listeners are open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TunnelStatus {
    Suspended = 0,
    Inner = 1,
    Running = 2,
}

/// `ArcSwap` holds thin pointers only.
pub(crate) struct InterceptorSlot(pub Arc<dyn ConnInterceptor>);

pub(crate) struct Inner {
    pub table: Arc<ConnTable>,
    pub loopback: Arc<LoopbackGuard>,
    pub nat: UdpNat,
    pub tasks: Tasks,
    pub interceptor: ArcSwapOption<InterceptorSlot>,
    runtime: ArcSwapOption<Runtime>,
    status: AtomicU8,
    status_changed: Notify,
}

impl Inner {
    /// The options of the config in force, for work that began in no config of its own; a
    /// flow reads its runtime's.
    pub fn live(&self) -> LiveOptions {
        self.runtime
            .load()
            .as_deref()
            .map_or_else(LiveOptions::default, Runtime::live)
    }

    pub fn runtime_for(&self, kind: InboundKind) -> Option<Arc<Runtime>> {
        if self.handles(kind) {
            self.runtime.load_full()
        } else {
            None
        }
    }

    /// The runtime the core's own connections are made in.
    pub(crate) fn own_runtime(&self) -> io::Result<Arc<Runtime>> {
        self.runtime_for(InboundKind::Inner)
            .ok_or_else(|| concord_common::io_error("the core is not running"))
    }

    pub(crate) fn handles(&self, kind: InboundKind) -> bool {
        let status = self.status.load(Ordering::Acquire);
        status == TunnelStatus::Running as u8
            || (status == TunnelStatus::Inner as u8 && kind == InboundKind::Inner)
    }
}

#[derive(Clone)]
pub struct Tunnel {
    inner: Arc<Inner>,
}

struct ActiveDns(Arc<Runtime>);

impl AsRef<Resolver> for ActiveDns {
    fn as_ref(&self) -> &Resolver {
        &self.0.dns
    }
}

impl Tunnel {
    pub fn live_dns(&self) -> Arc<impl HostResolver + DnsHijack + use<>> {
        let inner = Arc::downgrade(&self.inner);
        Resolver::live(move || inner.upgrade()?.runtime.load_full().map(ActiveDns))
    }

    /// Flows run on `tasks`; they end when the connection table closes them, not when the engine
    /// stops. `udp_flows` is how many UDP flows it holds at once; unset keeps its own.
    pub fn with_udp_flows(
        table: Arc<ConnTable>,
        loopback: Arc<LoopbackGuard>,
        tasks: Tasks,
        udp_flows: Option<NonZeroUsize>,
    ) -> Self {
        let nat =
            udp_flows.map_or_else(UdpNat::default, |flows| UdpNat::with_max_flows(flows.get()));
        Tunnel {
            inner: Arc::new(Inner {
                table,
                loopback,
                nat,
                tasks,
                interceptor: ArcSwapOption::empty(),
                runtime: ArcSwapOption::empty(),
                status: AtomicU8::new(TunnelStatus::Suspended as u8),
                status_changed: Notify::new(),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &Arc<Inner> {
        &self.inner
    }

    pub fn set_interceptor(&self, interceptor: Arc<dyn ConnInterceptor>) {
        self.inner
            .interceptor
            .store(Some(Arc::new(InterceptorSlot(interceptor))));
    }

    /// What an interceptor dials its upstream connections with.
    pub fn upstream_dialer(&self) -> Arc<dyn UpstreamDialer> {
        Arc::new(TunnelUpstream {
            inner: Arc::downgrade(&self.inner),
        })
    }

    /// Puts a config in force, and its options with it.
    pub fn install(&self, runtime: Arc<Runtime>) {
        self.inner.runtime.store(Some(runtime));
    }

    pub fn clear(&self) {
        self.inner.runtime.store(None);
    }

    pub fn runtime(&self) -> Option<Arc<Runtime>> {
        self.inner.runtime.load_full()
    }

    /// What a config's resolver dials its upstreams through, for the runtime built of it.
    pub fn dns_upstreams(&self) -> DnsUpstreams {
        DnsUpstreams::new(&self.inner)
    }

    pub fn set_status(&self, status: TunnelStatus) {
        self.inner.status.store(status as u8, Ordering::Release);
        self.inner.status_changed.notify_waiters();
    }

    /// Returns once the status is anything but `Suspended`.
    pub async fn resumed(&self) {
        loop {
            let mut changed = pin!(self.inner.status_changed.notified());
            changed.as_mut().enable();
            if self.inner.status.load(Ordering::Acquire) != TunnelStatus::Suspended as u8 {
                return;
            }
            changed.await;
        }
    }

    pub fn live(&self) -> LiveOptions {
        self.inner.live()
    }

    /// Changes the options of the config in force.
    pub fn set_live(&self, live: LiveOptions) {
        if let Some(runtime) = &*self.inner.runtime.load() {
            runtime.live.store(Arc::new(live));
        }
    }

    pub fn tasks(&self) -> &Tasks {
        &self.inner.tasks
    }

    pub fn connection_memory(&self) -> crate::ConnectionMemory {
        self.inner.nat.memory_usage(self.table().len())
    }

    pub fn table(&self) -> &Arc<ConnTable> {
        &self.inner.table
    }

    pub async fn dial_inner(&self, target: &Address, proxy: Option<&str>) -> io::Result<BoxStream> {
        let runtime = self.inner.own_runtime()?;
        let own = Self::own(&runtime, target, proxy);
        let (stream, _) = tcp::dial_inner(&self.inner, &runtime, own).await?;
        Ok(stream)
    }

    /// As `dial_inner`, with the chains the connection took (exit first, then the groups
    /// above it) and what `probe_route` has to repeat for an answer read over it to stand.
    pub async fn dial_probe(
        &self,
        target: &Address,
        proxy: Option<&str>,
    ) -> io::Result<(BoxStream, Box<[Arc<str>]>, Option<String>)> {
        let runtime = self.inner.own_runtime()?;
        tcp::dial_probe(&self.inner, &runtime, Self::own(&runtime, target, proxy)).await
    }

    /// The route `dial_probe` would take now, with nothing dialled.
    pub async fn probe_route(&self, target: &Address, proxy: Option<&str>) -> Option<String> {
        let runtime = self.inner.own_runtime().ok()?;
        let own = Self::own(&runtime, target, proxy);
        let mut flow = own.flow(concord_common::Network::Tcp, &runtime).ok()?;
        flow.cached_only = true;
        let decision = route(&mut flow, &runtime, &own.live, Touch::No)
            .await
            .ok()?;
        decision.reuse_key(&runtime, &flow)
    }

    pub async fn associate_inner(
        &self,
        target: &Address,
        proxy: Option<&str>,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let runtime = self.inner.own_runtime()?;
        tcp::associate_inner(&self.inner, &runtime, Self::own(&runtime, target, proxy)).await
    }

    fn own<'a>(runtime: &Runtime, target: &'a Address, proxy: Option<&'a str>) -> tcp::Own<'a> {
        tcp::Own {
            target,
            proxy,
            mesh_use: MeshUse::Allowed,
            live: runtime.live(),
            lookup: None,
        }
    }
}

impl FlowHandler for Tunnel {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        self.inner
            .tasks
            .spawn_to_end(tcp::handle(self.inner.clone(), meta, stream, None, None));
    }

    fn handle_tcp_scoped(&self, meta: FlowMeta, stream: BoxStream, scope: CancellationToken) {
        let task = tcp::handle(self.inner.clone(), meta, stream, Some(scope), None);
        self.inner.tasks.spawn_to_end(task);
    }

    fn handle_tcp_answering(&self, meta: FlowMeta, stream: BoxStream, answer: Box<dyn Answer>) {
        let task = tcp::handle(self.inner.clone(), meta, stream, None, Some(answer));
        self.inner.tasks.spawn_to_end(task);
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        crate::udp::handle(&self.inner, flow, payload, reply);
    }

    fn udp_round(&self, round: &mut dyn FnMut()) {
        let _round = crate::udp::BatchRound::begin(&self.inner);
        round();
    }

    fn open_udp_assoc(&self) -> Option<Arc<dyn concord_common::UdpAssoc>> {
        Some(crate::udp::open_assoc(&self.inner))
    }

    fn handle_tcp_fixed(&self, meta: FlowMeta, stream: BoxStream, scope: CancellationToken) {
        let task = crate::fixed::tcp(self.inner.clone(), meta, stream, scope);
        self.inner.tasks.spawn_to_end(task);
    }

    fn open_udp_assoc_fixed(&self) -> Option<Arc<dyn concord_common::UdpAssoc>> {
        Some(crate::fixed::open_udp(&self.inner))
    }
}

use std::future::Future;

#[cfg(test)]
mod owner_cache_tests {
    use std::net::SocketAddr;

    use super::*;

    fn owner() -> Arc<ProcessInfo> {
        Arc::new(ProcessInfo {
            uid: None,
            name: "app".to_string(),
            path: String::new(),
        })
    }

    fn key(port: u16) -> FlowKey {
        FlowKey {
            network: concord_common::Network::Udp,
            src: SocketAddr::from(([10, 0, 0, 1], port)),
            dst: SocketAddr::from(([1, 1, 1, 1], 53)),
        }
    }

    #[test]
    fn answers_and_misses_last_their_lifetime() {
        let cache = OwnerCache::default();
        let now = Instant::now();
        cache.put(key(1), Some(owner()), now);
        cache.put(key(2), None, now);
        assert!(matches!(cache.get(&key(1), now), Some(Some(_))));
        assert!(matches!(cache.get(&key(2), now), Some(None)));
        let later = now + OWNER_LIFETIME;
        assert!(cache.get(&key(1), later).is_none());
        assert!(cache.get(&key(2), later).is_none());
    }

    #[test]
    fn a_full_cache_drops_the_least_recently_used() {
        let cache = OwnerCache::default();
        let now = Instant::now();
        for port in 0..OWNER_CACHE_CAPACITY as u16 {
            cache.put(key(port), Some(owner()), now);
        }
        assert!(cache.get(&key(0), now).is_some());
        cache.put(key(u16::MAX), Some(owner()), now);
        assert!(cache.get(&key(0), now).is_some());
        assert!(cache.get(&key(1), now).is_none());
        assert!(cache.get(&key(u16::MAX), now).is_some());
    }
}

#[cfg(test)]
mod status_tests {
    use concord_common::NullSink;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_waiter_resumes_on_the_status_change_and_not_before() {
        let table = ConnTable::new(Arc::new(NullSink), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let waiter = tokio::spawn({
            let tunnel = tunnel.clone();
            async move {
                tunnel.resumed().await;
                tokio::time::Instant::now()
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiter.is_finished());
        let changed_at = tokio::time::Instant::now();
        tunnel.set_status(TunnelStatus::Inner);
        let resumed_at = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("the waiter heard the change")
            .unwrap();
        assert_eq!(resumed_at, changed_at);
    }
}
