use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use concord_common::dns_relay::DnsHijack;
use concord_common::mesh::{MeshClaims, NameClaim};
use concord_common::{
    CoreError, DnsMode, EventSink, Host, HostResolver, Initiator, IpVersion, LookupIps, SockOpts,
    SocketFactory,
};
use concord_platform::Platform;
use concord_tls::TrustStore;
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;

use crate::RuleEnv;
use crate::client::ClientRef;
use crate::dialer::UpstreamTunnel;
use crate::enhance::Enhancer;
use crate::fakeip::FakeIpPool;
use crate::hosts::Hosts;
use crate::msg;
use crate::resolver::Group;
use crate::system::SystemServers;

const SAFE_UDP_PACKET_SIZE: usize = 2048;

pub struct ResolverDeps {
    pub sockets: Arc<dyn SocketFactory>,
    pub trust: Arc<TrustStore>,
    pub events: Arc<dyn EventSink>,
    pub platform: Arc<dyn Platform>,
    pub rules: Arc<dyn RuleEnv>,
    pub dialer: Weak<dyn UpstreamTunnel>,
    pub sock_opts: SockOpts,
    pub ipv6: bool,
    pub store_fake_ip: bool,
    /// Answers each group caches where the profile sets no `cache-max-size`; unset keeps the
    /// resolver's own.
    pub cache_entries: Option<std::num::NonZeroUsize>,
    /// Where the resolver's queries, connection drivers and QUIC endpoints run.
    pub tasks: concord_common::Tasks,
    pub scripts: Arc<dyn concord_common::scripts::ScriptHooks>,
    pub mesh: Option<Arc<dyn MeshClaims>>,
    /// Reaches an upstream for the network's own lookups: no flow it opens is the network's.
    /// Nothing dials through it without `mesh`.
    pub own_dialer: Weak<dyn UpstreamTunnel>,
}

impl ResolverDeps {
    /// What the resolver for the joined network's own lookups is built from: no network, and
    /// the dialer that keeps its flows out of it.
    pub(crate) fn for_own_lookups(&self) -> ResolverDeps {
        ResolverDeps {
            sockets: self.sockets.clone(),
            trust: self.trust.clone(),
            events: self.events.clone(),
            platform: self.platform.clone(),
            rules: self.rules.clone(),
            dialer: self.own_dialer.clone(),
            sock_opts: self.sock_opts.clone(),
            ipv6: self.ipv6,
            store_fake_ip: false,
            cache_entries: self.cache_entries,
            tasks: self.tasks.clone(),
            scripts: self.scripts.clone(),
            mesh: None,
            own_dialer: self.own_dialer.clone(),
        }
    }
}

pub struct Resolver {
    pub(crate) main: Arc<Group>,
    pub(crate) proxy: Option<Arc<Group>>,
    pub(crate) direct: Option<Arc<Group>>,
    pub(crate) default: Arc<Group>,
    pub(crate) hosts: Hosts,
    pub(crate) enhancer: Enhancer,
    pub(crate) ipv6: AtomicBool,
    pub(crate) clients: Vec<ClientRef>,
    pub(crate) system: Arc<SystemServers>,
    pub(crate) scripts: crate::scripted::ScriptAnswers,
    pub(crate) dial: Arc<crate::dialer::Shared>,
    pub(crate) mesh: Option<Arc<dyn MeshClaims>>,
    /// The resolver for the joined network's own lookups, built when there is a network. It
    /// has its own upstream connections and answers, so nothing the network carries serves
    /// what the network needs to come up. The two share the system servers.
    pub(crate) own: Option<Arc<Resolver>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsMemory {
    pub main_cache: (u64, u64),
    pub cache_entries: Option<u64>,
    pub cache_storage_bytes: Option<u64>,
    pub fake_ip_v4: Option<(u64, u64)>,
    pub fake_ip_v6: Option<(u64, u64)>,
    pub fake_ip_storage_bytes: Option<u64>,
}

impl Resolver {
    pub fn memory_usage(&self) -> DnsMemory {
        let (used, limit, bytes) = self.main.cache_usage();
        let mut groups = std::collections::HashSet::from([Arc::as_ptr(&self.main)]);
        let resolvers = std::iter::once(self).chain(self.own.as_deref());
        let cache = resolvers
            .clone()
            .flat_map(Self::groups)
            .filter(|group| groups.insert(Arc::as_ptr(group)))
            .try_fold((used, bytes), |(entries, bytes), group| {
                let (n, _, size) = group.try_cache_usage()?;
                Some((entries.checked_add(n)?, bytes.checked_add(size)?))
            });
        let mut pools = std::collections::HashSet::new();
        let mut storage = Some(0u64);
        let mut family = |v6| {
            let mut total = None;
            for resolver in resolvers.clone() {
                let enhancer = &resolver.enhancer;
                let pool = if v6 { &enhancer.pool6 } else { &enhancer.pool4 };
                let Some(pool) = pool else { continue };
                if !pools.insert(Arc::as_ptr(pool)) {
                    continue;
                }
                let Some((n, limit, size)) = pool.memory_usage() else {
                    storage = None;
                    return None;
                };
                storage = storage.and_then(|bytes| bytes.checked_add(size));
                let (used, capacity) = total.unwrap_or((0u64, 0u64));
                total = Some((used.checked_add(n)?, capacity.checked_add(limit)?));
            }
            total
        };
        let fake_ip_v4 = family(false);
        let fake_ip_v6 = family(true);
        DnsMemory {
            main_cache: (used, limit),
            cache_entries: cache.map(|(entries, _)| entries),
            cache_storage_bytes: cache.map(|(_, bytes)| bytes),
            fake_ip_v4,
            fake_ip_v6,
            fake_ip_storage_bytes: storage.filter(|_| !pools.is_empty()),
        }
    }

    pub fn set_ipv6(&self, enabled: bool) {
        self.ipv6.store(enabled, Ordering::Relaxed);
        if let Some(own) = &self.own {
            own.set_ipv6(enabled);
        }
    }

    pub fn mode(&self) -> DnsMode {
        self.enhancer.mode
    }

    pub fn hosts(&self) -> &Hosts {
        &self.hosts
    }

    pub fn fake_ip_enabled(&self) -> bool {
        self.enhancer.fake_ip_enabled()
    }

    pub fn mapping_enabled(&self) -> bool {
        self.enhancer.mode != DnsMode::Normal
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.enhancer.fake_ip_enabled() && self.enhancer.pools().any(|pool| pool.is_fake(ip))
    }

    pub fn fake_ip_reverse(&self, ip: IpAddr) -> Option<Host> {
        self.fake_ip_host(ip)
    }

    pub fn find_host_by_ip(&self, ip: IpAddr) -> Option<Host> {
        self.host_for(ip).map(|(host, _)| host)
    }

    pub fn find_answer_by_ip(&self, ip: IpAddr) -> Option<(Host, Option<u64>)> {
        self.host_for(ip)
    }

    pub fn insert_host_by_ip(&self, ip: IpAddr, host: &str) {
        self.enhancer.insert_mapping(ip, host, None);
    }

    pub fn flush_fake_ip(&self) {
        self.enhancer.pools().for_each(|pool| pool.flush());
    }

    /// `store-fake-ip`: each pool under its file name.
    pub fn fake_ip_pools(&self) -> impl Iterator<Item = (&'static str, &FakeIpPool)> {
        let v4 = self
            .enhancer
            .pool4
            .as_deref()
            .map(|pool| ("fake-ip.cache", pool));
        let v6 = self
            .enhancer
            .pool6
            .as_deref()
            .map(|pool| ("fake-ip6.cache", pool));
        v4.into_iter().chain(v6)
    }

    pub async fn fake_ip_changed(&self) {
        tokio::select! {
            () = pool_changed(self.enhancer.pool4.as_deref()) => {}
            () = pool_changed(self.enhancer.pool6.as_deref()) => {}
        }
    }

    /// Takes over what `old` holds; returns the fake-ip pools it handed nothing to.
    pub fn patch_from(&self, old: &Resolver) -> Vec<(&'static str, &FakeIpPool)> {
        let cold = self.enhancer.patch_from(&old.enhancer);
        self.fake_ip_pools()
            .filter(|(_, pool)| cold.iter().any(|other| std::ptr::eq(*other, *pool)))
            .collect()
    }

    /// An answer to a raw DNS message, going through hosts, fake-ip and the
    /// mapping the way the DNS server of mihomo does, for TUN `dns-hijack` over
    /// TCP. `None` only when the bytes are not a DNS message.
    pub async fn handle_query(&self, query: &[u8], initiator: Initiator) -> Option<Vec<u8>> {
        let req = msg::decode(query).ok()?;
        let resp = self.answer(&req, initiator).await;
        msg::encode(&resp)
    }

    /// As `handle_query`, cut to what a UDP reply may carry: the size the client
    /// advertised, at most `SAFE_UDP_PACKET_SIZE` bytes.
    pub async fn handle_query_udp(&self, query: &[u8], initiator: Initiator) -> Option<Vec<u8>> {
        let req = msg::decode(query).ok()?;
        let resp = self.answer(&req, initiator).await;
        msg::fit_udp(resp, msg::request_udp_size(&req).min(SAFE_UDP_PACKET_SIZE))
    }

    pub async fn exchange(&self, req: &Message, initiator: Initiator) -> io::Result<Message> {
        if let Some(answer) = self.mesh_answer(req).await {
            return answer;
        }
        self.main.exchange(req, initiator).await
    }

    pub fn clear_cache(&self) {
        self.system.flush();
        self.clear_groups();
    }

    pub fn reset_connections(&self) {
        self.system.flush();
        self.reset_clients();
    }

    pub fn reset_connections_and_clear_cache(&self) {
        self.system.flush();
        self.reset_clients();
        self.clear_groups();
    }

    fn clear_groups(&self) {
        for group in self.groups() {
            group.clear_cache();
        }
        if let Some(own) = &self.own {
            own.clear_groups();
        }
    }

    fn reset_clients(&self) {
        for client in &self.clients {
            client.reset();
        }
        if let Some(own) = &self.own {
            own.reset_clients();
        }
    }

    pub fn set_system_servers(&self, servers: Vec<SocketAddr>) {
        self.system.set(servers);
        self.reset_connections_and_clear_cache();
    }

    fn groups(&self) -> impl Iterator<Item = &Arc<Group>> {
        [&self.main, &self.default]
            .into_iter()
            .chain(self.proxy.iter())
            .chain(self.direct.iter())
    }

    /// Whether a lookup for `one` and a lookup for `other` ask the same servers. Which records
    /// each asks for, and how long it waits, is not part of this.
    pub fn asks_alike(&self, one: Initiator, other: Initiator) -> bool {
        Arc::ptr_eq(self.group_for(one), self.group_for(other))
    }

    fn group_for(&self, initiator: Initiator) -> &Arc<Group> {
        match initiator {
            Initiator::Proxy => self.proxy.as_ref().unwrap_or(&self.main),
            Initiator::Direct => self.direct.as_ref().unwrap_or(&self.main),
            _ => &self.main,
        }
    }
}

fn split(ips: Vec<IpAddr>) -> LookupIps {
    let (v4, v6) = ips.into_iter().partition(IpAddr::is_ipv4);
    LookupIps { v4, v6 }
}

fn version_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "ip version error")
}

impl Resolver {
    /// A view that never asks a `dns` script, for the core's own connections: a script's
    /// requests among them would otherwise wait on a run of the script itself.
    pub fn unscripted(self: &Arc<Self>) -> Arc<dyn HostResolver> {
        self.for_dial(None)
    }

    /// The joined network cannot ask itself about the servers it needs to come up.
    pub fn outside_mesh(self: &Arc<Self>) -> Arc<dyn HostResolver> {
        self.own.as_ref().unwrap_or(self).unscripted()
    }

    pub fn for_dial(
        self: &Arc<Self>,
        session: Option<Arc<dyn HostResolver>>,
    ) -> Arc<dyn HostResolver> {
        let dns = Arc::downgrade(self);
        let scope = session.map_or(Scope::Inner, Scope::Dial);
        Arc::new(View(move || dns.upgrade(), scope))
    }

    pub fn live<T: AsRef<Resolver> + Send + Sync + 'static>(
        load: impl Fn() -> Option<T> + Send + Sync + 'static,
    ) -> Arc<impl HostResolver + DnsHijack> {
        Arc::new(View(load, Scope::Live))
    }

    async fn lookup_with(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
        view: &Scope,
    ) -> io::Result<LookupIps> {
        if version == IpVersion::Ipv6 && !self.ipv6.load(Ordering::Relaxed) {
            return Err(CoreError::Ipv6Disabled.into());
        }
        let lookup = self.hosts.lookup(host);
        if !matches!(view, Scope::Inner)
            && let Some(script) = lookup.script()
            && let Some(found) = self
                .scripted_lookup(script, host, version, initiator)
                .await?
        {
            return Ok(found);
        }
        if let Some(found) = local(lookup.ips(), host, version)? {
            return Ok(found);
        }
        if self.mesh.is_some()
            && let ipv6 = self.ipv6.load(Ordering::Relaxed)
            && let Some(found) = self.mesh_lookup(host, version, ipv6).await
        {
            return found;
        }
        let group = self.group_for(initiator);
        match version {
            IpVersion::Ipv4 => group.lookup_v4(host, initiator).await,
            IpVersion::Ipv6 => group.lookup_v6(host, initiator).await,
            _ if self.ipv6.load(Ordering::Relaxed) => group.lookup_dual(host, initiator).await,
            _ => group.lookup_v4(host, initiator).await,
        }
    }
}

impl Resolver {
    fn cached_with(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
        view: &Scope,
    ) -> Option<io::Result<LookupIps>> {
        let ipv6 = self.ipv6.load(Ordering::Relaxed);
        if version == IpVersion::Ipv6 && !ipv6 {
            return Some(Err(CoreError::Ipv6Disabled.into()));
        }
        let lookup = self.hosts.lookup(host);
        if !matches!(view, Scope::Inner) && lookup.script().is_some() {
            return None;
        }
        match local(lookup.ips(), host, version) {
            Ok(None) => {}
            answered => return answered.transpose(),
        }
        if let Some(mesh) = self.mesh.as_deref()
            && mesh.name(host) != NameClaim::No
        {
            return None;
        }
        let v4 = version != IpVersion::Ipv6;
        let v6 = version == IpVersion::Ipv6 || (version != IpVersion::Ipv4 && ipv6);
        self.group_for(initiator).cached_ips(host, v4, v6)
    }
}

fn local(
    hosts: Option<Vec<IpAddr>>,
    host: &str,
    version: IpVersion,
) -> io::Result<Option<LookupIps>> {
    if let Some(ips) = hosts {
        let found = split(ips);
        match version {
            IpVersion::Ipv4 if !found.v4.is_empty() => {
                return Ok(Some(LookupIps {
                    v4: found.v4,
                    v6: Vec::new(),
                }));
            }
            IpVersion::Ipv6 if !found.v6.is_empty() => {
                return Ok(Some(LookupIps {
                    v4: Vec::new(),
                    v6: found.v6,
                }));
            }
            IpVersion::Ipv4 | IpVersion::Ipv6 => {}
            _ => return Ok(Some(found)),
        }
    }
    let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() else {
        return Ok(None);
    };
    let ip = concord_common::addr::unmap(ip);
    match (version, ip.is_ipv4()) {
        (IpVersion::Ipv4, false) | (IpVersion::Ipv6, true) => Err(version_error()),
        _ => Ok(Some(split(vec![ip]))),
    }
}

enum Scope {
    Inner,
    Dial(Arc<dyn HostResolver>),
    Live,
}

struct View<F>(F, Scope);

#[async_trait]
impl<T, F> HostResolver for View<F>
where
    T: AsRef<Resolver> + Send + Sync,
    F: Fn() -> Option<T> + Send + Sync + 'static,
{
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        let held = (self.0)().ok_or(io::ErrorKind::NotConnected)?;
        held.as_ref()
            .lookup_with(host, version, initiator, &self.1)
            .await
    }

    fn cached(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> Option<io::Result<LookupIps>> {
        (self.0)()?
            .as_ref()
            .cached_with(host, version, initiator, &self.1)
    }

    async fn resolve_ech(&self, host: &str, initiator: Initiator) -> io::Result<Vec<u8>> {
        let held = (self.0)().ok_or(io::ErrorKind::NotConnected)?;
        held.as_ref().resolve_ech(host, initiator).await
    }

    fn for_session(&self) -> Option<&Arc<dyn HostResolver>> {
        match &self.1 {
            Scope::Dial(session) => Some(session),
            _ => None,
        }
    }

    fn dns_server(&self) -> Option<&dyn DnsHijack> {
        Some(self)
    }
}

#[async_trait]
impl<T, F> DnsHijack for View<F>
where
    T: AsRef<Resolver> + Send + Sync,
    F: Fn() -> Option<T> + Send + Sync + 'static,
{
    async fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        let held = (self.0)()?;
        held.as_ref().handle_query_udp(query, Initiator::App).await
    }

    async fn answer_stream(&self, query: &[u8]) -> Option<Vec<u8>> {
        let held = (self.0)()?;
        held.as_ref().handle_query(query, Initiator::App).await
    }
}

#[async_trait]
impl HostResolver for Resolver {
    async fn lookup(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        self.lookup_with(host, version, initiator, &Scope::Live)
            .await
    }

    fn cached(
        &self,
        host: &str,
        version: IpVersion,
        initiator: Initiator,
    ) -> Option<io::Result<LookupIps>> {
        self.cached_with(host, version, initiator, &Scope::Live)
    }

    async fn resolve_ech(&self, host: &str, initiator: Initiator) -> io::Result<Vec<u8>> {
        let query = msg::build_query(host, RecordType::HTTPS)
            .ok_or_else(|| io::Error::from(CoreError::IpNotFound(host.to_string())))?;
        let resp = match self.mesh_answer(&query).await {
            Some(answer) => answer?,
            None => {
                self.group_for(initiator)
                    .exchange(&query, initiator)
                    .await?
            }
        };
        msg::ech_config_list(&resp)
            .ok_or_else(|| io::Error::other("no ECH config found in DNS records"))
    }

    fn dns_server(&self) -> Option<&dyn DnsHijack> {
        Some(self)
    }
}

#[async_trait]
impl DnsHijack for Resolver {
    async fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.handle_query_udp(query, Initiator::App).await
    }

    async fn answer_stream(&self, query: &[u8]) -> Option<Vec<u8>> {
        self.handle_query(query, Initiator::App).await
    }
}

pub(crate) fn rcode_of(code: concord_config::dns::Rcode) -> ResponseCode {
    use concord_config::dns::Rcode;
    match code {
        Rcode::Success => ResponseCode::NoError,
        Rcode::FormatError => ResponseCode::FormErr,
        Rcode::ServerFailure => ResponseCode::ServFail,
        Rcode::NameError => ResponseCode::NXDomain,
        Rcode::NotImplemented => ResponseCode::NotImp,
        Rcode::Refused => ResponseCode::Refused,
    }
}

async fn pool_changed(pool: Option<&FakeIpPool>) {
    match pool {
        Some(pool) => pool.changed().await,
        None => std::future::pending().await,
    }
}
