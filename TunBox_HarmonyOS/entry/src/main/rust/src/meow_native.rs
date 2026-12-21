//! TunBox's HarmonyOS lifecycle around the pinned Paws TUN adapter and Meow.
//! The OS owns routing and the original descriptor. Meow receives packets via
//! Paws' TunSession/MeowTunnel, not the desktop listener which creates a TUN.

use crate::meow_start_diagnostics::{self, BUILD_CONFIG, LOAD_CONFIG};
use crate::paws_network::{
    clear_physical_network, configure_physical_network, current_physical_network,
};
use anyhow::{anyhow, bail, Context, Result};
use dashmap::DashMap;
use meow_api::log_stream::{LogBroadcastLayer, LogMessage};
use meow_api::routes::{DnsServerHandle, CONFIG_MUTATION};
use meow_config::raw::RawConfig;
use meow_config::{Config, ListenerSpec};
use meow_dns::{DnsServer, ResolverHostHook};
use meow_listener::{MixedListener, SnifferRuntime};
use meow_tunnel::tunnel::TrackedTcp;
use meow_tunnel::Tunnel;
use parking_lot::{Mutex, RwLock};
use paws_engine_meow::MeowTunnel;
use paws_model::{VpnEngine, VpnOptions, VpnStack};
use paws_vpn::TunSession;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::{broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing_subscriber::layer::SubscriberExt;

#[path = "../vendor/meow/crates/meow-app/src/ntp.rs"]
mod ntp;

pub const VERSION: &str = "meow-rs 0.32.0+13c5191 (TunBox Smart)";
/// Upper bound on synchronous startup/hot-reload waits for uncached remote
/// providers. Cached providers load immediately from disk; any slow or
/// unreachable feed detaches after this budget and finishes in the background
/// (hot-installing rules and persisting its cache once it lands).
const PROVIDER_FETCH_DEADLINE: Duration = Duration::from_secs(2);
type ProxyProviders = Arc<DashMap<String, Arc<meow_config::proxy_provider::ProxyProvider>>>;
type RuleProviders = Arc<RwLock<HashMap<String, Arc<meow_config::rule_provider::RuleProvider>>>>;
type DnsListener = Arc<RwLock<Option<DnsServerHandle>>>;

static ENGINE: Mutex<Option<Active>> = Mutex::new(None);
static LAST_ERROR: Mutex<String> = Mutex::new(String::new());
static OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static NETWORK: Mutex<()> = Mutex::new(());
static NETWORK_REVISION: AtomicU64 = AtomicU64::new(0);

fn runtime() -> Result<&'static Runtime> {
    static RT: OnceLock<std::result::Result<Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(meow_worker_threads())
            .enable_all()
            .thread_name("tunbox-meow")
            .build()
            .map_err(|error| error.to_string())
    })
    .as_ref()
    .map_err(|error| anyhow!("Meow runtime: {error}"))
}

/// Tokio defaults to one worker per logical CPU (8-12 on current phones). The
/// on-device core is I/O bound, and every extra worker adds a thread stack and
/// more cross-thread wake-ups, so use half the cores, clamped to 2..=4.
fn meow_worker_threads() -> usize {
    const MIN_WORKERS: usize = 2;
    const MAX_WORKERS: usize = 4;
    std::thread::available_parallelism()
        .map(|cores| cores.get() / 2)
        .unwrap_or(MAX_WORKERS)
        .clamp(MIN_WORKERS, MAX_WORKERS)
}

pub(crate) fn block_on<F: std::future::Future>(fut: F) -> Result<F::Output> {
    Ok(runtime()?.block_on(fut))
}

fn logs() -> broadcast::Sender<LogMessage> {
    static LOGS: OnceLock<broadcast::Sender<LogMessage>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let (tx, _) = broadcast::channel(256);
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(LogBroadcastLayer { tx: tx.clone() }),
        );
        // Mirror meow-app/src/main.rs: cap the `log` facade at Debug (or Off
        // when `silent`) so quiche's per-packet TRACE records are filtered
        // before crossing into `tracing-log`, while keeping GET /logs?level=debug.
        log::set_max_level(log::LevelFilter::Debug);
        meow_api::log_stream::install_log_reloader(|level| {
            let max_level = if level.eq_ignore_ascii_case("silent") {
                log::LevelFilter::Off
            } else {
                log::LevelFilter::Debug
            };
            log::set_max_level(max_level);
            Ok(())
        });
        tx
    })
    .clone()
}

fn epoch() -> &'static watch::Sender<u64> {
    static EPOCH: OnceLock<watch::Sender<u64>> = OnceLock::new();
    EPOCH.get_or_init(|| watch::channel(0).0)
}

/// Reserve on the JS thread, not when the N-API worker eventually begins.
pub fn begin_operation() -> u64 {
    let mut ticket = 0;
    epoch().send_modify(|generation| {
        *generation = generation.wrapping_add(1);
        ticket = *generation;
    });
    ticket
}

pub fn last_error() -> String {
    LAST_ERROR.lock().clone()
}

pub fn set_physical_network(net_id: i32, servers: Vec<String>) -> bool {
    let _guard = NETWORK.lock();
    let net_id = net_id.max(0);
    let handoff = current_physical_network() != net_id;
    if handoff {
        // Device-visible proof that a Wi-Fi/cellular handoff was observed and
        // that the same TUN keeps running (no rebuild, only a new binding).
        crate::napi_sys::hilog_info(&format!(
            "Meow network handoff: net={net_id} dns={}", servers.len()
        ));
    }
    if handoff {
        clear_physical_network();
        // Invalidate earlier samples before the new physical link admits a dial.
        meow_tunnel::advance_smart_network_scope();
    }
    let mut dns = NETWORK_DNS.lock();
    if handoff || *dns != servers {
        *dns = servers;
        meow_config::dns_parser::set_ohos_nameservers(&dns);
        NETWORK_REVISION.fetch_add(1, Ordering::AcqRel);
    }
    net_id == 0 || !handoff || configure_physical_network(net_id).is_ok()
}

fn take_session() -> Option<Active> {
    ENGINE.lock().take()
}

pub fn alive() -> bool {
    ENGINE.lock().as_ref().is_some_and(Active::alive)
}

#[derive(serde::Serialize)]
pub(crate) struct StartResult {
    pub(crate) ok: bool,
    pub(crate) diagnostic: String,
}

pub(crate) fn start(path: &str, fd: Option<OwnedFd>, mtu: Option<u16>, ticket: u64) -> StartResult {
    let outcome = runtime().and_then(|rt| {
        rt.block_on(async {
            let mut changed = epoch().subscribe();
            let _guard = OPERATION.lock().await;
            if *changed.borrow_and_update() != ticket {
                return Ok(false);
            }
            if let Some(old) = take_session() {
                old.shutdown().await;
            }
            if current_physical_network() <= 0 {
                bail!("Meow requires a verified physical network before startup");
            }
            let network_revision = NETWORK_REVISION.load(Ordering::Acquire);
            let ready = tokio::select! {
                biased;
                _ = changed.changed() => return Ok(false),
                ready = Prepared::load(path, mtu) => ready?,
            };
            if network_revision != NETWORK_REVISION.load(Ordering::Acquire) || current_physical_network() <= 0 {
                bail!("physical network changed during Meow startup");
            }
            let has_tun = fd.is_some();
            let active = ready.start(fd).await?;
            if *changed.borrow() != ticket {
                active.shutdown().await;
                return Ok(false);
            }
            if network_revision != NETWORK_REVISION.load(Ordering::Acquire) {
                active.shutdown().await;
                bail!("physical network changed while attaching Meow");
            }
            *ENGINE.lock() = Some(active);
            crate::napi_sys::hilog_info(&format!(
                "Meow started: tun={} mtu={} net={}",
                has_tun,
                mtu.unwrap_or(0),
                current_physical_network()
            ));
            Ok(true)
        })
    });
    // Do not publish a cancelled/stale attempt as the latest launch error.
    if *epoch().borrow() != ticket {
        return StartResult { ok: false, diagnostic: String::new() };
    }
    let mut result = StartResult { ok: false, diagnostic: String::new() };
    let mut last_error = LAST_ERROR.lock();
    match outcome {
        Ok(ok) => {
            last_error.clear();
            result.ok = ok;
        }
        Err(error) => {
            // Keep raw YAML/secrets out of UI messages; expose only the safe
            // redacted diagnostic reason alongside the summary.
            let summary = error.to_string();
            result.diagnostic = meow_start_diagnostics::describe(&summary, &format!("{error:#}"));
            crate::napi_sys::hilog_error(&format!(
                "Meow start failed: {summary} | {}",
                result.diagnostic
            ));
            *last_error = if summary == BUILD_CONFIG || summary == LOAD_CONFIG {
                format!("{summary} [{}]", result.diagnostic)
            } else {
                summary
            };
        }
    }
    result
}

pub fn stop(ticket: u64) {
    if let Ok(rt) = runtime() {
        rt.block_on(async {
            let _guard = OPERATION.lock().await;
            if *epoch().borrow() != ticket {
                return;
            }
            if let Some(active) = take_session() {
                active.shutdown().await;
                crate::napi_sys::hilog_info("Meow stopped");
            }
            // Do not retire a newer start's physical binding.
            if *epoch().borrow() == ticket {
                set_physical_network(0, Vec::new());
            }
        });
    }
}

/// Advance the same TUN's routing generation. The OS-observed physical
/// binding is installed first by the ArkTS watcher (including when offline).
pub fn update_network(payload: &str, reset_flows: bool) -> bool {
    let Ok(servers) = serde_json::from_str::<Vec<String>>(payload) else {
        return false;
    };
    let Ok(rt) = runtime() else { return false };
    rt.block_on(async {
        let _operation = OPERATION.lock().await;
        let Some(session) = ENGINE.lock().as_ref().map(|active| active.network.clone()) else {
            return false;
        };
        if current_physical_network() <= 0 {
            return false;
        }
        let result = session.update(&servers, reset_flows).await;
        match &result {
            Ok(()) => crate::napi_sys::hilog_info(&format!(
                "Meow network refresh: reset_flows={reset_flows} dns={}", servers.len()
            )),
            Err(error) => {
                crate::napi_sys::hilog_error(&format!("Meow network refresh failed: {error}"));
                tracing::warn!("Meow network refresh failed: {}", error);
            }
        }
        result.is_ok()
    })
}

struct Prepared {
    config: Config,
    path: String,
    api_socket: TcpListener,
    mixed: Vec<(meow_config::NamedListener, TcpListener)>,
    dns: Option<(SocketAddr, DnsServer)>,
    vpn_options: VpnOptions,
    provider_cache: PathBuf,
    disk_baseline: Arc<meow_config::DiskConfigBaseline>,
}

fn controller_backing_path(path: &str) -> String {
    let input = std::path::Path::new(path);
    let session_generation = input.file_name().and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("mihomo_config.session-"))
        .and_then(|name| name.strip_suffix(".yaml"))
        .filter(|id| !id.is_empty() && !id.starts_with('0') && id.bytes().all(|b| b.is_ascii_digit()));
    if session_generation.is_some() {
        input.with_file_name("mihomo_config.yaml").to_string_lossy().into_owned()
    } else {
        path.strip_suffix(".next").unwrap_or(path).to_owned()
    }
}

fn loopback_addr(address: SocketAddr, purpose: &'static str) -> Result<SocketAddr> {
    if !address.ip().is_loopback() {
        bail!("{purpose} must bind to loopback in TunBox");
    }
    Ok(address)
}

impl Prepared {
    async fn load(path: &str, mtu: Option<u16>) -> Result<Self> {
        let _log = logs();
        // Like the Paws embedded runtime, a subscription has no authority to
        // launch a SIP003 subprocess in the application sandbox.
        meow_config::set_external_plugins_allowed(false);
        meow_config::set_provider_fetch_deadline(Some(PROVIDER_FETCH_DEADLINE));
        let provider_root = std::path::Path::new("/data/storage/el2/base/haps/entry/files/profiles/providers");
        meow_config::set_platform_provider_root(provider_root).map_err(anyhow::Error::msg)?;
        let (mut raw, startup_disk_sha256) = meow_config::load_raw_config_with_hash(path)
            .await.context(LOAD_CONFIG)?;
        // Third-party subscriptions frequently include benign legacy/non-ASCII rules.
        // Keep omitted `strict` lenient unless a config explicitly requests strict mode.
        if raw.strict.is_none() {
            raw.strict = Some(false);
        }
        let compat_notes = meow_config::compat_sanitize::sanitize_for_mihomo_compat(&mut raw);
        if !compat_notes.is_empty() {
            crate::napi_sys::hilog_info(&format!(
                "Meow mihomo-compat sanitized: {}",
                compat_notes.join(", ")
            ));
        }

        if std::env::var_os("RUST_LOG").is_none() {
            let level = raw.log_level.as_deref().unwrap_or("info");
            if meow_api::log_stream::is_valid_log_level(level) {
                if let Err(e) = meow_api::log_stream::reload_log_level(level) {
                    tracing::warn!("failed to apply log-level '{level}': {e}");
                }
            }
        }

        let provider_cache = meow_config::resource_cache_dir_for_config_path(path);
        // Use the app's existing downloaded GeoIP, ASN and GEOSITE resources,
        // and fall back to the writable provider cache directory rather than
        // unconfigured $HOME/.config/meow defaults.
        {
            let resolve_existing = |candidates: &[&str], default_name: &str| -> PathBuf {
                candidates
                    .iter()
                    .map(|name| provider_cache.join(name))
                    .find(|candidate| candidate.is_file())
                    .unwrap_or_else(|| provider_cache.join(default_name))
            };
            let geodata = raw.geodata.get_or_insert_with(Default::default);
            if geodata.mmdb_path.is_none() {
                let target = resolve_existing(
                    &["geoip.metadb", "Country.mmdb", "country.mmdb"],
                    "geoip.metadb",
                );
                geodata.mmdb_path = target.to_str().map(str::to_owned);
            }
            if geodata.geosite_path.is_none() {
                let target = resolve_existing(&["geosite.dat", "GeoSite.dat"], "geosite.dat");
                geodata.geosite_path = target.to_str().map(str::to_owned);
            }
            if geodata.asn_path.is_none() {
                let target = resolve_existing(&["GeoLite2-ASN.mmdb", "ASN.mmdb"], "GeoLite2-ASN.mmdb");
                geodata.asn_path = target.to_str().map(str::to_owned);
            }
        }
        meow_common::set_global_ua(
            meow_config::validate_global_ua(raw.global_ua.as_deref()).context(BUILD_CONFIG)?,
        );
        meow_common::dial::set_tcp_concurrent(meow_config::effective_tcp_concurrent(
            raw.tcp_concurrent,
        ));
        meow_common::set_outbound_tcp_keepalive(
            meow_config::resolve_outbound_tcp_keepalive(&raw).context(BUILD_CONFIG)?,
        );
        let config = meow_config::build_config(raw, Some(&provider_cache)).await.context(BUILD_CONFIG)?;
        let controller = config.api.external_controller.context("no Meow controller address")?;
        if config.api.secret.as_deref().is_none_or(str::is_empty) {
            bail!("Meow controller requires the TunBox session secret");
        }
        let api_socket = TcpListener::bind(loopback_addr(controller, "controller")?)
            .await.context("Meow controller listen failed")?;
        let mut mixed = Vec::new();
        for listener in &config.listeners.named {
            if !matches!(listener.spec, ListenerSpec::Mixed) {
                bail!("TunBox Meow accepts only local mixed listeners; remove additional inbounds");
            }
            let address = SocketAddr::new(listener.listen.parse().context("invalid mixed bind IP")?, listener.port);
            let socket = TcpListener::bind(loopback_addr(address, "mixed")?)
                .await.context("Meow mixed listener bind failed")?;
            mixed.push((listener.clone(), socket));
        }
        let dns = config.dns.listen_addr.map(|addr| -> Result<_> {
            let addr = loopback_addr(addr, "DNS")?;
            Ok((addr, DnsServer::new(Arc::clone(&config.dns.resolver), addr)))
        }).transpose()?;
        let stack = config.raw.tun.as_ref().and_then(|tun| tun.stack.as_ref()).and_then(|value| value.as_str());
        let stack = match stack.unwrap_or("lwip").to_ascii_lowercase().as_str() {
            "lwip" | "mips" | "gvisor" => VpnStack::Lwip,
            "netstack-smoltcp" | "smoltcp" => VpnStack::Smoltcp,
            _ if mtu.is_none() => VpnStack::Lwip,
            _ => bail!("configured TUN stack is not compatible with the Paws userspace packet adapter"),
        };
        let vpn_options = VpnOptions {
            engine: VpnEngine::Meow,
            mtu: mtu.unwrap_or(config.tun.mtu),
            ipv6: config.general.ipv6,
            dns_hijacking: config.tun.dns_hijack,
            stack: stack.as_str().to_owned(),
            ..Default::default()
        };
        // Track the exact startup input. A session snapshot can differ from the
        // controller backing file, which must then take the upstream merge path
        // on the first write so independent ArkTS changes survive.
        let disk_baseline = Arc::new(meow_config::DiskConfigBaseline::from_loaded(
            config.raw.clone(), startup_disk_sha256,
        ));
        Ok(Self { config, path: path.to_owned(), api_socket, mixed, dns, vpn_options, provider_cache, disk_baseline })
    }

    async fn start(self, fd: Option<OwnedFd>) -> Result<Active> {
        let Self { config, path, api_socket, mixed, dns, vpn_options, provider_cache, disk_baseline } = self;
        if config.tun.enable != fd.is_some() {
            bail!("Meow TUN configuration does not match the platform descriptor");
        }
        // Bind before creating any session or publishing a resolver.
        let bound_dns = match dns {
            Some((addr, dns)) => Some((addr, dns.bind().await.context("Meow DNS listen failed")?, dns.resolver_slot())),
            None => None,
        };
        // From Paws paws_core/controller.rs and lib.rs: build the routing table
        // and publish the provider/dialer registry before any packet is read.
        let tunnel = Tunnel::new_with_slot(Arc::clone(&config.dns.resolver_slot));
        tunnel.set_selection_backing(Arc::clone(&config.selection));
        tunnel.set_dialer_registry(config.provider_dialer_registry.clone());
        tunnel.set_dns_outbound_cell(Arc::clone(&config.provider_dns_cell));
        *tunnel.dns_outbound_cell().write() = Some(tunnel.resolver_slot());
        tunnel.set_mode(config.general.mode);
        tunnel.set_connection_notes(config.general.connection_notes);
        tunnel.set_tcp_idle_timeout(config.general.tcp_idle_timeout);
        tunnel.set_process_lookup_mode(config.general.find_process_mode);
        tunnel.update_routing(config.proxies, config.rules, config.sub_rules, config.dialer_registry);
        let vpn = TunSession::default();
        tunnel.set_external_tun(vpn.running_probe());
        let flush_dns = vpn.dns_cache_flush_handle();
        let close_udp = vpn.udp_close_handle();
        tunnel.set_external_tun_control(move |operation| {
            use meow_tunnel::tunnel::ExternalTunControl;
            match operation {
                ExternalTunControl::FlushDns => flush_dns(),
                ExternalTunControl::CloseUdp => close_udp(),
            }
        });
        let mut tun = MeowTunnel::new(tunnel.clone(), config.sniffer.clone());
        if vpn_options.dns_hijacking { tun = tun.with_dns_hijack(); }
        let tun = Arc::new(tun);
        install_host_resolver(&config.dns);
        if let Some(fd) = fd.as_ref() {
            // Paws duplicates this descriptor again for its packet task. Keep
            // this generation's descriptor until TunSession::stop joins it.
            if let Err(error) = vpn.start(fd.as_raw_fd(), vpn_options, tun).await {
                meow_common::clear_host_resolver();
                let _ = vpn.stop().await;
                return Err(anyhow!("Meow packet engine could not attach to the TUN: {error}"));
            }
        }
        meow_common::dial::set_tcp_concurrent(config.general.tcp_concurrent);
        if let Ok(keepalive) = meow_config::resolve_outbound_tcp_keepalive(&config.raw) {
            meow_common::set_outbound_tcp_keepalive(keepalive);
        }
        // Global like mihomo's: every delay probe (API, groups, providers).
        // Set once the config built; PUT /configs re-applies it on commit.
        meow_proxy::health::set_unified_delay(config.raw.unified_delay.unwrap_or(false));
        tunnel.reconcile_health_checks(&meow_config::extract_health_check_specs(
            config.raw.proxy_groups.as_deref().unwrap_or(&[]),
        ));
        let proxy_providers: ProxyProviders = Arc::new(config.proxy_providers.into_iter().collect());
        let rule_providers = Arc::new(RwLock::new(config.rule_providers));
        let rule_refresh = Arc::new(meow_config::rule_provider_refresh::RefreshSupervisor::default());
        rule_refresh.reconcile(&rule_providers);
        let proxy_refresh = Arc::new(meow_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor::default());
        proxy_refresh.reconcile(&proxy_providers, config.raw.proxy_providers.as_ref());
        config.dropped_providers.record();

        let dns = Arc::new(RwLock::new(None));
        if let Some((listen, bound, resolver_slot)) = bound_dns {
            let socket = bound.socket_weak();
            let task = tokio::spawn(async move {
                if bound.run().await.is_err() { tracing::warn!("Meow DNS listener stopped"); }
            });
            *dns.write() = Some(DnsServerHandle { listen, task, resolver_slot, socket: Some(socket) });
        }
        let raw = Arc::new(RwLock::new(config.raw));
        let ntp_supervisor = Arc::new(ntp::NtpSupervisor::new(&tunnel));
        let ntp_reconcile: meow_api::routes::NtpReconcile = {
            let supervisor = Arc::clone(&ntp_supervisor);
            Arc::new(move |cfg| supervisor.reconcile(cfg))
        };
        // Only ArkTS promotes accepted configurations into the session recovery file.
        // Controller persistence targets the compatibility file, never that snapshot.
        let controller_path = controller_backing_path(&path);
        let controller = meow_api::ApiServer::new(
            tunnel.clone(), config.api.external_controller, config.api.secret, config.api.cors,
            Some(controller_path), Arc::clone(&raw), disk_baseline, logs(), Arc::clone(&proxy_providers),
            Arc::clone(&rule_providers), rule_refresh, proxy_refresh,
            config.listeners.named, None, None, Arc::clone(&dns), config.provider_dialer_registry,
            Some(ntp_reconcile), Arc::clone(&config.listeners.lan_acl_slot),
        );
        let api = tokio::spawn(async move {
            if controller.run_on(api_socket).await.is_err() { tracing::warn!("Meow controller stopped"); }
        });
        ntp_supervisor.settle();
        match meow_config::resolve_ntp(&raw.read()) {
            Ok(ntp) => ntp_supervisor.reconcile(ntp),
            Err(e) => tracing::warn!("startup ntp resolution failed; worker left stopped: {e}"),
        }
        let mut tasks = JoinSet::new();
        let mut listeners = Vec::new();
        for provider in proxy_providers.iter() {
            if provider.take_deferred_initial() {
                let provider = Arc::clone(provider.value());
                tasks.spawn(async move {
                    if provider.acquire_initial().await.is_err() { tracing::warn!("Meow proxy-provider initial load failed"); }
                });
            }
        }
        let sniffer = Arc::new(SnifferRuntime::new(config.sniffer));
        for (spec, socket) in mixed {
            let address = socket.local_addr().expect("bound mixed socket");
            let listener = MixedListener::new(tunnel.clone(), address, spec.name)
                .with_sniffer(sniffer.clone())
                .with_auth(config.auth.clone())
                .with_max_connections(spec.max_connections)
                .with_tcp_keepalive(config.listeners.tcp_keepalive)
                .with_lan_acl_slot(Arc::clone(&config.listeners.lan_acl_slot))
                .with_route_override(spec.route_override);
            listeners.push(tasks.spawn(async move {
                if listener.run_on(socket).await.is_err() { tracing::warn!("Meow mixed listener stopped"); }
            }));
        }
        let network = Arc::new(ActiveNetwork { tunnel, vpn, dns, raw, proxy_providers, rule_providers, provider_cache });
        Ok(Active { network, fd, api, tasks, listeners, ntp: ntp_supervisor })
    }
}

fn install_host_resolver(dns: &meow_config::DnsConfig) {
    meow_common::set_host_resolver(Arc::new(ResolverHostHook::new_with_proxy_resolver(
        Arc::clone(&dns.resolver), dns.proxy_resolver.clone(),
    )));
}

static NETWORK_DNS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct ActiveNetwork {
    tunnel: Tunnel,
    vpn: TunSession,
    dns: DnsListener,
    raw: Arc<RwLock<RawConfig>>,
    proxy_providers: ProxyProviders,
    rule_providers: RuleProviders,
    provider_cache: PathBuf,
}

impl ActiveNetwork {
    async fn update(&self, servers: &[String], reset_flows: bool) -> Result<()> {
        let network_revision = {
            let _network = NETWORK.lock();
            if current_physical_network() <= 0 || NETWORK_DNS.lock().as_slice() != servers {
                bail!("physical DNS snapshot is no longer current");
            }
            NETWORK_REVISION.load(Ordering::Acquire)
        };
        let _config = CONFIG_MUTATION.lock().await;
        if NETWORK_REVISION.load(Ordering::Acquire) != network_revision {
            bail!("physical network changed before refresh");
        }
        if reset_flows {
            // Also advances when addresses/interfaces change without a new netId.
            meow_tunnel::advance_smart_network_scope();
            self.tunnel.flush_for_outbound_interface_change(
                TrackedTcp::Cancel,
                self.proxy_providers.iter().flat_map(|provider| provider.proxies()).collect::<Vec<_>>(),
            );
            self.vpn.close_udp_sessions()?;
        }
        let raw = self.raw.read().clone();
        let has_system_dns = raw.dns.as_ref().is_some_and(|dns| {
            [&dns.nameserver, &dns.fallback, &dns.default_nameserver,
             &dns.proxy_server_nameserver, &dns.direct_nameserver]
                .into_iter().flatten().flatten().any(|server| server == "system://")
                || [&dns.nameserver_policy, &dns.proxy_server_nameserver_policy]
                    .into_iter()
                    .flatten()
                    .flat_map(|map| map.values())
                    .flat_map(|v| v.as_urls())
                    .any(|server| server == "system://")
        });
        if has_system_dns {
            let old = self.tunnel.resolver();
            let route = self.tunnel.route_snapshot();
            let rules = self.rule_providers.read().clone();
            let fresh = meow_config::parse_dns_from_raw(
                &raw, Some(self.provider_cache.as_path()), &route.proxies, Some(&rules),
                None, Some(&old), Some(&route.dialer_registry),
            ).await.map_err(|_| anyhow!("Meow could not reload physical DNS servers"))?;
            let _network = NETWORK.lock();
            if NETWORK_REVISION.load(Ordering::Acquire) != network_revision {
                bail!("physical DNS changed before resolver publication");
            }
            meow_api::routes::install_resolver_everywhere(&self.tunnel, &self.dns, &fresh);
        }
        self.tunnel.resolver().clear_cache();
        self.vpn.flush_dns_cache()?;
        Ok(())
    }
}

struct Active {
    network: Arc<ActiveNetwork>,
    fd: Option<OwnedFd>,
    api: JoinHandle<()>,
    tasks: JoinSet<()>,
    listeners: Vec<tokio::task::AbortHandle>,
    ntp: Arc<ntp::NtpSupervisor>,
}

impl Active {
    fn alive(&self) -> bool {
        !self.api.is_finished()
            && self.listeners.iter().all(|listener| !listener.is_finished())
            && self.network.dns.read().as_ref().is_none_or(|dns| !dns.task.is_finished())
            && (self.fd.is_none() || self.network.vpn.is_running())
    }

    async fn shutdown(mut self) {
        self.api.abort();
        let _ = self.api.await;
        self.tasks.shutdown().await;
        // Meow owns detached config commits until they publish. Drain that
        // lane before clearing DNS globals or a retiring controller can
        // publish its old resolver into a new session.
        let _config = CONFIG_MUTATION.lock().await;
        self.ntp.shutdown().await;
        let dns = self.network.dns.write().take();
        if let Some(dns) = dns {
            dns.task.abort();
            let _ = dns.task.await;
        }
        self.network.tunnel.reconcile_health_checks(&[]);
        self.network.tunnel.flush_for_outbound_interface_change(TrackedTcp::Cancel, std::iter::empty());
        if let Err(error) = self.network.vpn.stop().await {
            tracing::warn!("Meow TUN stop: {}", error);
        }
        meow_common::clear_host_resolver();
        meow_common::set_global_ua(None);
        // self.fd closes only after the packet task has joined.
    }
}
