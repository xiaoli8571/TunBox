use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::{ArcSwap, ArcSwapOption};
use concord_common::mesh::MeshClaims;
use concord_common::{ClockOffset, CoreOptions, EventSink, SockOpts};
use concord_config::general::General;
use concord_config::ntp::NtpConfig;
use concord_config::sniffer::{SniffProtocol, SnifferConfig};
use concord_config::tun::TunConfig;
use concord_config::{Capabilities, ConfigError, Profile};
use concord_dns::{
    DnsError, DomainMatch, GeoIpLookup, Resolver, ResolverDeps, RuleEnv, RuleError,
    domain_matchers, ip_matchers,
};
use concord_group::{
    EnvFactory, GroupDeps, GroupError, Outbounds, ProxyFactory, SelectionStore, TestDefaults,
};
use concord_inbound::ListenSpec;
use concord_net::{LoopbackGuard, Sockets};
use concord_platform::{HomeDir, Platform};
use concord_proxy::BuildCtx;
use concord_rules::geo::{GeoError, GeoFile, GeoStore};
use concord_rules::{CompileEnv, CompileError, RouteProgram, RuleSetStore};
use concord_tls::TrustStore;
use concord_tun::Prefix;
use concord_tunnel::sniff::{Dispatcher, DispatcherConfig, SnifferEntry, SnifferKind};
use concord_tunnel::{DnsUpstreams, LiveOptions, Runtime, Tunnel};
use tokio_util::sync::CancellationToken;

use crate::engine::same_home;
use crate::error::{Failure, GeoUpdateError, RuleLoadError};
use crate::fake_ip_store::FakeIpStore;
use crate::ops::on_parse_stack;
use crate::resources::{GeoUpdater, GeoUrls, Identity, RuleProviders, TunnelFetcher};
use crate::route::RouteCounters;
use crate::trust::TrustCache;
use crate::views::{ConfigWarnings, log_warnings};

pub(crate) struct Options {
    pub current: Arc<ArcSwap<CoreOptions>>,
    pub unified_delay: AtomicBool,
}

impl TestDefaults for Options {
    fn delay_timeout(&self) -> Option<std::time::Duration> {
        let millis = self.current.load().delay_test_timeout;
        u64::try_from(millis)
            .ok()
            .filter(|millis| *millis > 0)
            .map(std::time::Duration::from_millis)
    }

    fn unified_delay(&self) -> bool {
        self.unified_delay.load(Ordering::Relaxed)
    }
}

/// What DNS matchers ask of geo data and rule sets. A geo error goes back as the
/// `DnsError` source, so the apply can fetch a missing file and build again.
struct DnsRules {
    geo: Arc<GeoStore>,
    rule_sets: Arc<RuleSetStore>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum GeoProblem {
    Missing(GeoFile),
    Invalid(GeoFile),
}

impl GeoProblem {
    fn of(err: &GeoError) -> Option<GeoProblem> {
        match err {
            GeoError::Missing { file, .. } => Some(GeoProblem::Missing(*file)),
            other => other.invalid_file().map(GeoProblem::Invalid),
        }
    }

    fn in_dns(err: &DnsError) -> Option<GeoProblem> {
        let mut source = std::error::Error::source(err);
        while let Some(err) = source {
            if let Some(geo) = err.downcast_ref::<GeoError>() {
                return GeoProblem::of(geo);
            }
            source = err.source();
        }
        None
    }
}

struct SiteMatch(Arc<concord_rules::geo::SiteSlot>);

impl DomainMatch for SiteMatch {
    fn matches(&self, domain: &str) -> bool {
        self.0.matches(domain)
    }
}

struct RuleSetMatch(Arc<concord_rules::RuleSetHandle>, Arc<GeoStore>);

impl DomainMatch for RuleSetMatch {
    fn matches(&self, domain: &str) -> bool {
        self.0.match_domain(domain, &self.1)
    }
}

struct RuleSetIp(Arc<concord_rules::RuleSetHandle>, Arc<GeoStore>);

impl concord_dns::IpMatch for RuleSetIp {
    fn matches(&self, ip: IpAddr) -> bool {
        self.0.match_ip(ip, &self.1)
    }
}

struct GeoMatch(Arc<GeoStore>);

impl GeoIpLookup for GeoMatch {
    fn country_codes(&self, ip: IpAddr) -> Vec<String> {
        self.0.country_codes(ip)
    }
}

impl RuleEnv for DnsRules {
    fn geosite(&self, name: &str) -> Result<Arc<dyn DomainMatch>, RuleError> {
        match self.geo.site_slot(name) {
            Ok(slot) => Ok(Arc::new(SiteMatch(slot))),
            Err(err) => Err(err.into()),
        }
    }

    fn domain_rule_set(&self, name: &str) -> Result<Arc<dyn DomainMatch>, RuleError> {
        let handle = self
            .rule_sets
            .get(name)
            .ok_or_else(|| format!("rule-set {name} not found"))?;
        Ok(Arc::new(RuleSetMatch(handle, self.geo.clone())))
    }

    fn geoip(&self) -> Result<Arc<dyn GeoIpLookup>, RuleError> {
        match self.geo.ensure(GeoFile::Mmdb) {
            Ok(()) => Ok(Arc::new(GeoMatch(self.geo.clone()))),
            Err(err) => Err(err.into()),
        }
    }

    fn ip_rule_set(&self, name: &str) -> Result<Arc<dyn concord_dns::IpMatch>, RuleError> {
        let handle = self
            .rule_sets
            .get(name)
            .ok_or_else(|| format!("not found rule-set: {name}"))?;
        if handle.declared() == Some(concord_rules::Behavior::Domain) {
            return Err(format!(
                "rule provider type error, expect ipcidr,actual {}",
                concord_rules::Behavior::Domain.name()
            )
            .into());
        }
        handle.use_for_ip();
        Ok(Arc::new(RuleSetIp(handle, self.geo.clone())))
    }
}

fn sniffer_of(config: &SnifferConfig, rules: &dyn RuleEnv) -> Result<Dispatcher, ApplyError> {
    let domains = |entries: &[String], what: &str| {
        domain_matchers(entries, what, rules).map_err(ApplyError::Dns)
    };
    let ips = |items: &concord_config::sniffer::SniffIps, what: &'static str| {
        ip_matchers(items.cidrs.clone(), &items.geoip, &items.rule_sets, rules)
            .map_err(|source| ApplyError::SnifferIps { what, source })
    };
    Ok(Dispatcher::new(DispatcherConfig {
        enable: config.enable,
        sniffers: config
            .sniff
            .iter()
            .map(|entry| SnifferEntry {
                kind: match entry.protocol {
                    SniffProtocol::Tls => SnifferKind::Tls,
                    SniffProtocol::Http => SnifferKind::Http,
                    SniffProtocol::Quic => SnifferKind::Quic,
                },
                ports: entry
                    .ports
                    .iter()
                    .map(|range| (range.start, range.end))
                    .collect(),
                override_dest: entry.override_destination,
            })
            .collect(),
        force_domain: domains(&config.force_domain, "sniffer.force-domain")?,
        skip_domain: domains(&config.skip_domain, "sniffer.skip-domain")?,
        skip_src: ips(&config.skip_src_address, "sniffer.skip-src-address")?,
        skip_dst: ips(&config.skip_dst_address, "sniffer.skip-dst-address")?,
        force_dns_mapping: config.force_dns_mapping,
        parse_pure_ip: config.parse_pure_ip,
    }))
}

/// mihomo turns keep-alive off on Android for dialed and accepted sockets alike.
fn keep_alive_disabled(general: &General) -> bool {
    !concord_platform::KEEP_ALIVE || general.disable_keep_alive
}

pub(crate) fn sock_opts(general: &General) -> SockOpts {
    SockOpts {
        interface: (!general.interface_name.is_empty())
            .then(|| Arc::from(general.interface_name.as_str())),
        routing_mark: (general.routing_mark != 0).then_some(general.routing_mark),
        tfo: false,
        mptcp: false,
        keep_alive_idle_secs: general.keep_alive_idle,
        keep_alive_interval_secs: general.keep_alive_interval,
        disable_keep_alive: keep_alive_disabled(general),
        tunnel_udp_buffers: false,
    }
}

pub(crate) fn listen_spec(general: &General) -> ListenSpec {
    let port = |port: u16| (port != 0).then_some(port);
    ListenSpec {
        mixed_port: port(general.mixed_port),
        http_port: port(general.port),
        socks_port: port(general.socks_port),
        redir_port: port(general.redir_port),
        tproxy_port: port(general.tproxy_port),
        allow_lan: general.allow_lan,
        bind_address: general.bind_address.clone(),
        lan_allowed_ips: general.lan_allowed_ips.clone(),
        lan_disallowed_ips: general.lan_disallowed_ips.clone(),
        authentication: general
            .authentication
            .iter()
            .map(|credential| (credential.user.clone(), credential.pass.clone()))
            .collect(),
        skip_auth: general.skip_auth_prefixes.clone(),
        tcp_keepalive: !keep_alive_disabled(general),
        keepalive_idle_secs: general.keep_alive_idle,
        keepalive_interval_secs: general.keep_alive_interval,
        ..ListenSpec::default()
    }
}

/// What one config needs for as long as it is in force.
pub(crate) struct Applied {
    pub general: General,
    /// The directory the profile serves under `/ui/`; only a core that owns its profile has one.
    pub external_ui: Option<concord_platform::file_server::ServedDir>,
    pub ntp: NtpConfig,
    pub tun: TunConfig,
    pub tun_inet4: Option<Prefix>,
    pub dns_listen: String,
    pub dns_listen_mark: u32,
    pub store_fake_ip: bool,
    pub sniffing: bool,
    pub fell_back: bool,
    pub inbounds: crate::inbounds::Inbounds,
    pub inbound_tls: Option<Arc<dyn concord_inbound::TlsDialer>>,
    pub mesh: Option<concord_mesh::TailscaleSpec>,
    /// The ports of the node's addresses that lead to the device's loopback.
    pub peer_ports: concord_common::mesh::InboundPorts,
    pub stop: CancellationToken,
    /// What the listeners' servers keep across reloads; the next config builds from it.
    pub carried: crate::inbounds::Carried,
    pub recipe: Option<Arc<crate::compose::InForce>>,
    /// What patches set over the profile since it was accepted.
    pub(crate) patch: crate::accepted::GeneralPatch,
}

/// A built config, not yet in force.
pub(crate) struct Built {
    pub runtime: Arc<Runtime>,
    pub applied: Applied,
    pub outbounds: Arc<Outbounds>,
    pub rule_providers: Arc<RuleProviders>,
    pub deferred_geo: Vec<GeoFile>,
    pub warnings: ConfigWarnings,
    pub mitm: concord_config::MitmDef,
    pub modules: Vec<concord_config::mitm::modules::AppliedModule>,
    pub trust: Arc<TrustStore>,
    pub globals: Globals,
    /// Whether the install restores the selections the home has kept.
    pub restore_selections: bool,
}

/// What a config sets on the engine outside its runtime. A build downloads with its own geo URLs
/// and identity before they are in force, so a config that fails to build leaves them as they were.
pub(crate) struct Globals {
    geo_urls: Arc<GeoUrls>,
    identity: Arc<Identity>,
    skip_cert_verify: bool,
    ip4p: bool,
    unified_delay: bool,
    pub(super) mesh: Option<Arc<dyn MeshClaims>>,
}

impl Globals {
    fn of(
        profile: &Profile,
        options: &CoreOptions,
        trust: &Arc<TrustStore>,
        mesh: Option<Arc<dyn MeshClaims>>,
    ) -> Self {
        Globals {
            geo_urls: Arc::new(GeoUrls::from_config(&profile.geo)),
            identity: Arc::new(Identity {
                user_agent: user_agent(&profile.general),
                trust: trust.clone(),
            }),
            skip_cert_verify: options.skip_cert_verify,
            ip4p: profile.dialer_ip4p_convert,
            unified_delay: profile.general.unified_delay,
            mesh,
        }
    }

    pub(crate) fn put_in_force(self, shared: &Shared) {
        shared.geo.urls.store(self.geo_urls);
        shared.fetcher.identity.store(self.identity);
        shared.sockets.set_ip4p(self.ip4p);
        shared
            .options
            .unified_delay
            .store(self.unified_delay, Ordering::Relaxed);
    }
}

pub(crate) struct Shared {
    pub platform: Arc<dyn Platform>,
    pub sockets: Arc<Sockets>,
    pub loopback: Option<Arc<LoopbackGuard>>,
    pub tunnel: Tunnel,
    /// Takes what a node's peer ports admit. A mesh slot holds it weakly.
    pub peer_handler: Arc<dyn concord_common::FlowHandler>,
    pub route: Arc<RouteCounters>,
    pub options: Arc<Options>,
    pub trust: TrustCache,
    pub clock: Arc<ClockOffset>,
    pub events: Arc<dyn EventSink>,
    pub geo: Arc<GeoUpdater>,
    pub fetcher: Arc<TunnelFetcher>,
    /// Those of the config in force; the next config starts its rule sets from them.
    pub rule_providers: Arc<ArcSwapOption<RuleProviders>>,
    pub dns_endpoint: Arc<ArcSwapOption<std::net::SocketAddr>>,
    pub fake_ip_store: Arc<FakeIpStore>,
    pub host: crate::HostProfile,
    pub proxy_tasks: Arc<crate::proxy_tasks::ProxyTasks>,
    pub scripts: Arc<concord_common::scripts::ScriptSlot>,
    pub mesh: Arc<concord_mesh::Mesh>,
    pub test_mesh: Option<Arc<dyn MeshClaims>>,
}

/// Why a config could not be applied. Only the text reaches the host, as the failure message.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ApplyError {
    #[error("open {path}: {source}")]
    Open { path: String, source: io::Error },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Compose(crate::compose::ComposeError),
    #[error(transparent)]
    Save(io::Error),
    #[error(transparent)]
    Parse(Failure),
    #[error(transparent)]
    Providers(#[from] RuleLoadError),
    #[error(transparent)]
    RouteSets(#[from] crate::tun::redirect::UnknownProvider),
    #[error(transparent)]
    Redirect(#[from] concord_tun::Refusal),
    #[error(transparent)]
    Rules(#[from] CompileError),
    #[error(transparent)]
    GeoFetch(#[from] GeoUpdateError),
    #[error(transparent)]
    Dns(#[from] DnsError),
    #[error("{what}: {source}")]
    SnifferIps {
        what: &'static str,
        source: DnsError,
    },
    #[error(transparent)]
    Outbounds(#[from] GroupError),
    #[error(transparent)]
    OutboundsTask(tokio::task::JoinError),
}

impl ApplyError {
    pub(crate) fn rejection(&self) -> crate::error::Rejection {
        let ApplyError::Compose(err) = self else {
            return Default::default();
        };
        crate::error::Rejection {
            stage: Some(err.stage),
            path: err.error.path.clone(),
            line: err.error.line,
        }
    }
}

async fn compile_program(
    shared: &Shared,
    globals: &Globals,
    profile: &mut Profile,
    env: &Arc<CompileEnv>,
) -> Result<RouteProgram, ApplyError> {
    let rules = Arc::new(std::mem::take(&mut profile.rules));
    let sub_rules = Arc::new(std::mem::take(&mut profile.sub_rules));
    // As mihomo, each geo file is downloaded at most once while missing and once while invalid.
    let mut fetched = HashSet::new();
    loop {
        let rules = rules.clone();
        let sub_rules = sub_rules.clone();
        let env_for_parse = env.clone();
        let compiled =
            on_parse_stack(move || RouteProgram::compile_lines(&rules, &sub_rules, &env_for_parse))
                .await
                .map_err(ApplyError::Parse)?;
        match compiled {
            Ok(program) => return Ok(program),
            Err(err) => match geo_problem(&err) {
                Some(problem) if fetched.insert(problem) => {
                    fetch_geo(shared, globals, problem).await?;
                }
                _ => return Err(err.into()),
            },
        }
    }
}

fn geo_problem(err: &CompileError) -> Option<GeoProblem> {
    err.missing_geo_file()
        .map(GeoProblem::Missing)
        .or_else(|| err.invalid_geo_file().map(GeoProblem::Invalid))
}

async fn fetch_geo(
    shared: &Shared,
    globals: &Globals,
    problem: GeoProblem,
) -> Result<(), ApplyError> {
    let urls = &globals.geo_urls;
    let fetcher = shared
        .fetcher
        .fetch_as_with_skip(&globals.identity, globals.skip_cert_verify);
    match problem {
        GeoProblem::Missing(file) => shared.geo.fetch_missing(file, urls, &fetcher).await,
        GeoProblem::Invalid(file) => shared.geo.replace_invalid(file, urls, &fetcher).await,
    }
    .map_err(ApplyError::from)
}

/// What this build can run: nodes outside it are quarantined, and a rule outside it
/// refuses the config. mihomo reads a UID only on Linux and Android.
pub(crate) fn capabilities() -> Capabilities {
    let mut capabilities = Capabilities::full();
    if !concord_platform::owner::READS_UID {
        capabilities.rule_types.retain(|name| *name != "UID");
    }
    capabilities
}

fn rule_providers_of(
    shared: &Shared,
    home: &Arc<HomeDir>,
    profile: &mut Profile,
    store: &Arc<RuleSetStore>,
) -> Result<Arc<RuleProviders>, ApplyError> {
    let rule_providers = Arc::new(
        RuleProviders::new(
            std::mem::take(&mut profile.rule_providers),
            store,
            &shared.geo,
            home.clone(),
            shared.fetcher.clone(),
            shared.events.clone(),
            shared.route.clone(),
        )?
        .with_etag_support(profile.general.etag_support),
    );
    crate::tun::redirect::RouteSets::of(&profile.tun, Some(&rule_providers))?;
    crate::tun::redirect::admit(&profile.tun, profile.general.routing_mark)?;
    if let Some(previous) = shared.rule_providers.load().as_deref() {
        rule_providers.carry_from(previous);
    }
    Ok(rule_providers)
}

/// Builds without touching anything in force, so a failure leaves the running
/// config as it is until the caller decides what replaces it. The listeners carry on from
/// `previous`, the config in force, only read.
pub(crate) async fn build(
    shared: &Shared,
    previous: Option<&Applied>,
    home: &Arc<HomeDir>,
    mut profile: Profile,
    selections: &Arc<SelectionStore>,
    options: &CoreOptions,
) -> Result<Built, ApplyError> {
    let trust = shared
        .trust
        .for_custom(profile.tls.custom_certificates.clone());
    let (staged_mesh, mesh_claims) = stage_mesh(shared, home, &profile, &trust).await?;
    let globals = Globals::of(&profile, options, &trust, mesh_claims);

    let store = Arc::new(RuleSetStore::new());
    let rule_providers = rule_providers_of(shared, home, &mut profile, &store)?;
    let env = Arc::new(CompileEnv::new(shared.geo.store.clone(), store.clone()));
    let program = compile_program(shared, &globals, &mut profile, &env).await?;

    let rules = Arc::new(DnsRules {
        geo: shared.geo.store.clone(),
        rule_sets: store,
    });
    let opts = sock_opts(&profile.general);
    let (dns, upstreams) =
        build_dns(shared, &globals, home, &profile, &rules, &trust, &opts).await?;

    let sniffer = Arc::new(sniffer_of(&profile.sniffer, rules.as_ref())?);
    let env = dial_env(shared, &globals, &profile, &dns, &opts);
    let mesh_outbound = staged_mesh.as_ref().map(|staged| staged.outbound.clone());
    let (profile, outbounds) = build_outbounds(
        shared,
        home,
        profile,
        selections.clone(),
        env,
        dns.outside_mesh(),
        &trust,
        mesh_outbound,
        options.default_test_url(),
    )
    .await?;
    let nodes = outbounds.env().nodes.clone();
    let mesh_spec = tailscale_spec(shared, home, &profile, staged_mesh, &dns, nodes)?;

    let warnings = ConfigWarnings::new(&profile, &outbounds);
    log_warnings(&warnings.read());
    let deferred_geo = program.deferred_geo().to_vec();

    let runtime = Runtime::new(concord_tunnel::RuntimeParts {
        program,
        outbounds: outbounds.clone(),
        dns: dns.clone(),
        sniffer,
        geo: shared.geo.store.clone(),
        platform: shared.platform.clone(),
        scripts: shared.scripts.clone(),
        upstreams,
        live: LiveOptions {
            mode: profile.general.mode,
            find_process_mode: profile.general.find_process_mode,
        },
        refuse_all: profile.refuse_all,
    });
    let (inbounds, carried) =
        build_inbounds(shared, previous, home, &trust, dns, &profile.inbounds);
    let applied = Applied {
        inbounds,
        inbound_tls: None,
        tun_inet4: crate::tun::inet4_of(profile.dns.fake_ip_range),
        dns_listen: if profile.dns.enable {
            profile.dns.listen.clone()
        } else {
            String::new()
        },
        dns_listen_mark: profile.dns.listen_routing_mark,
        store_fake_ip: profile.store_fake_ip,
        sniffing: profile.sniffer.enable,
        fell_back: profile.refuse_all,
        tun: profile.tun,
        ntp: profile.ntp,
        general: profile.general,
        mesh: mesh_spec,
        external_ui: None,
        peer_ports: Default::default(),
        stop: CancellationToken::new(),
        carried,
        recipe: None,
        patch: Default::default(),
    };
    Ok(Built {
        runtime,
        applied,
        outbounds,
        rule_providers,
        deferred_geo,
        warnings,
        mitm: shared.host.mitm_section(profile.mitm),
        modules: profile.modules,
        trust,
        globals,
        restore_selections: profile.store_selected,
    })
}

fn build_inbounds(
    shared: &Shared,
    previous: Option<&Applied>,
    home: &Arc<HomeDir>,
    trust: &Arc<TrustStore>,
    dns: Arc<Resolver>,
    inbounds: &concord_config::listener::InboundDefs,
) -> (crate::inbounds::Inbounds, crate::inbounds::Carried) {
    let resolver: Arc<dyn concord_common::HostResolver> = dns;
    let proxy_tasks = shared.proxy_tasks.tasks();
    let none = crate::inbounds::Carried::default();
    let mut carried = crate::inbounds::Carried::default();
    let inbounds = crate::inbounds::build(
        inbounds,
        &mut crate::inbounds::BuildEnv {
            home,
            installed: previous.map_or(&none, |applied| &applied.carried),
            carried: &mut carried,
            clock: &shared.clock,
            tasks: &proxy_tasks,
            resolver: &resolver,
            trust,
        },
    );
    (inbounds, carried)
}

async fn build_dns(
    shared: &Shared,
    globals: &Globals,
    home: &Arc<HomeDir>,
    profile: &Profile,
    rules: &Arc<DnsRules>,
    trust: &Arc<TrustStore>,
    opts: &SockOpts,
) -> Result<(Arc<Resolver>, DnsUpstreams), ApplyError> {
    let upstreams = shared.tunnel.dns_upstreams();
    let weak = upstreams.general();
    let own = match &globals.mesh {
        Some(_) => upstreams.own(),
        None => weak.clone(),
    };
    let previous = shared.tunnel.runtime();
    let previous = previous.as_ref().map(|runtime| &runtime.dns);
    // A resolver of another home hands on copies: a pool shared with it would go on changing
    // after the switch.
    let installed = shared.rule_providers.load();
    let shareable = previous.filter(|_| {
        installed
            .as_ref()
            .is_some_and(|installed| same_home(installed.home(), home))
    });
    drop(installed);
    let mut fetched = HashSet::new();
    let dns = loop {
        let deps = ResolverDeps {
            sockets: shared.sockets.clone(),
            trust: trust.clone(),
            events: shared.events.clone(),
            platform: shared.platform.clone(),
            rules: rules.clone(),
            dialer: weak.clone(),
            sock_opts: opts.clone(),
            ipv6: profile.general.ipv6,
            store_fake_ip: profile.store_fake_ip,
            cache_entries: shared.host.resources.dns_cache_entries,
            tasks: shared.proxy_tasks.tasks(),
            scripts: shared.scripts.clone(),
            mesh: globals.mesh.clone(),
            own_dialer: own.clone(),
        };
        let old = shareable.map(|dns| &**dns);
        let endpoint = shared.dns_endpoint.clone();
        let bound = Arc::new(move || endpoint.load().as_deref().copied());
        match Resolver::replacing(&profile.dns, &profile.hosts, deps, old, Some(bound)) {
            Ok(resolver) => break resolver,
            Err(err) => match GeoProblem::in_dns(&err) {
                Some(problem) if fetched.insert(problem) => {
                    fetch_geo(shared, globals, problem).await?;
                }
                _ => return Err(err.into()),
            },
        }
    };
    let cold = match previous {
        Some(previous) => dns.patch_from(previous),
        None => dns.fake_ip_pools().collect(),
    };
    if profile.store_fake_ip {
        shared.fake_ip_store.restore(home, cold);
    }
    Ok((dns, upstreams))
}

#[expect(
    clippy::too_many_arguments,
    reason = "inputs for building an isolated outbound snapshot"
)]
async fn build_outbounds(
    shared: &Shared,
    home: &Arc<HomeDir>,
    mut profile: Profile,
    selections: Arc<SelectionStore>,
    env_factory: EnvFactory,
    outside_mesh: Arc<dyn concord_common::HostResolver>,
    trust: &Arc<TrustStore>,
    mesh_outbound: Option<Arc<dyn concord_common::Outbound>>,
    default_url: concord_common::TestUrl,
) -> Result<(Profile, Arc<Outbounds>), ApplyError> {
    let clock = shared.clock.clone();
    let mut ctx = BuildCtx::new(trust.clone(), shared.proxy_tasks.tasks())
        .with_home(home.clone())
        .with_outside_mesh(outside_mesh)
        .with_clock(Arc::new(move || clock.now()));
    ctx.loopback = shared.loopback.clone();
    ctx.quic_windows = shared.host.resources.quic_windows;
    ctx.naive_h2_windows = shared.host.resources.naive_h2_windows;
    ctx.h2_windows = shared.host.resources.h2_windows;
    ctx.tcp_buffers = shared.host.resources.tcp_buffers;
    let extra_builtins: Vec<_> = mesh_outbound.into_iter().collect();
    let deps = GroupDeps {
        selections,
        env: env_factory,
        fetcher: shared.fetcher.clone(),
        events: shared.events.clone(),
        route: shared.route.clone(),
        options: shared.options.clone(),
        default_url,
        home: home.clone(),
        trust: trust.clone(),
        tasks: ctx.tasks.clone(),
        factory: Arc::new(ProxyFactory::new(ctx, capabilities())),
        extra_builtins,
        etag_support: profile.general.etag_support,
    };
    tokio::task::spawn_blocking(move || {
        let outbounds = Outbounds::build(&mut profile, deps)?;
        Ok((profile, outbounds))
    })
    .await
    .map_err(ApplyError::OutboundsTask)?
}

fn user_agent(general: &General) -> String {
    if general.global_ua.is_empty() {
        "clash.meta".to_string()
    } else {
        general.global_ua.clone()
    }
}

mod env;
pub(crate) mod external_ui;
mod profile;
use env::{dial_env, stage_mesh, tailscale_spec};
pub(crate) use profile::{
    Read, Source, ToSave, host_text, load, profile_digest, read_profile, save_profile,
};

#[cfg(test)]
mod tests {
    use concord_config::net::IpCidr;

    use super::*;

    #[test]
    fn keep_alive_settings_reach_dialed_and_accepted_sockets() {
        let mut general = General {
            keep_alive_idle: 120,
            keep_alive_interval: 30,
            ..General::default()
        };
        let enabled = !cfg!(target_os = "android");
        let spec = listen_spec(&general);
        assert_eq!(spec.tcp_keepalive, enabled);
        assert_eq!(
            (spec.keepalive_idle_secs, spec.keepalive_interval_secs),
            (120, 30)
        );
        assert_eq!(sock_opts(&general).disable_keep_alive, !enabled);

        general.disable_keep_alive = true;
        assert!(!listen_spec(&general).tcp_keepalive);
        assert!(sock_opts(&general).disable_keep_alive);
    }

    #[test]
    fn the_lan_keys_reach_the_listen_spec() {
        let mut general = General {
            allow_lan: true,
            bind_address: "192.168.1.2".into(),
            lan_disallowed_ips: vec![IpCidr::parse("192.168.1.1/32").unwrap()],
            ..General::default()
        };
        let spec = listen_spec(&general);
        assert!(spec.allow_lan);
        assert_eq!(spec.bind_address, "192.168.1.2");
        assert_eq!(spec.lan_allowed_ips.len(), 2);
        assert_eq!(spec.lan_disallowed_ips.len(), 1);
        general.lan_allowed_ips.clear();
        assert!(listen_spec(&general).lan_allowed_ips.is_empty());
    }
}
