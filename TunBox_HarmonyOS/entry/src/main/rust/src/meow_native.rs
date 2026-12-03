//! TunBox's HarmonyOS lifecycle around the pinned Paws TUN adapter and Meow.
//! The OS owns routing and the original descriptor. Meow receives packets via
//! Paws' TunSession/MeowTunnel, not the desktop listener which creates a TUN.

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
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::{broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing_subscriber::layer::SubscriberExt;

pub const VERSION: &str = "meow-rs 0.30.0 (TunBox Smart)";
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
        // Bound worker & blocking pools for HarmonyOS :vpn big.LITTLE SoCs:
        // 2..=4 workers saturate mobile/Wi-Fi VPN throughput without 8-12 thread
        // stack/allocator overhead or cross-cluster cache thrashing.
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(4);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .max_blocking_threads(32)
            .enable_all()
            .thread_name("tunbox-meow")
            .build()
            .map_err(|error| error.to_string())
    })
    .as_ref()
    .map_err(|error| anyhow!("Meow runtime: {error}"))
}

fn logs() -> broadcast::Sender<LogMessage> {
    static LOGS: OnceLock<broadcast::Sender<LogMessage>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let (tx, _) = broadcast::channel(256);
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(LogBroadcastLayer { tx: tx.clone() }),
        );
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

pub fn start(path: &str, fd: Option<OwnedFd>, mtu: Option<u16>, ticket: u64) -> bool {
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
    if *epoch().borrow() == ticket {
        let mut error = LAST_ERROR.lock();
        *error = match &outcome {
            Err(e) => e.to_string(),
            Ok(_) => String::new(),
        };
    }
    if let Err(error) = &outcome {
        crate::napi_sys::hilog_error(&format!("Meow start failed: {error}"));
    }
    matches!(outcome, Ok(true))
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
        let provider_root = std::path::Path::new("/data/storage/el2/base/haps/entry/files/profiles/providers");
        meow_config::set_platform_provider_root(provider_root).map_err(anyhow::Error::msg)?;
        let mut raw = meow_config::load_raw_config(path).await
            .map_err(|error| {
                // Surface the parse/IO cause on the device log; the launch status
                // keeps the generic text so a node or secret cannot leak into UI.
                crate::napi_sys::hilog_error(&format!("Meow config load failed ({path}): {error}"));
                anyhow!("Meow could not read or parse this configuration")
            })?;

        let provider_cache = meow_config::resource_cache_dir_for_config_path(path);
        // Use the app's existing downloaded GeoIP and GEOSITE resources.
        for (file, is_mmdb) in [("geoip.metadb", true), ("geosite.dat", false)] {
            let candidate = provider_cache.join(file);
            if candidate.is_file() {
                let geodata = raw.geodata.get_or_insert_with(Default::default);
                let slot = if is_mmdb { &mut geodata.mmdb_path } else { &mut geodata.geosite_path };
                if slot.is_none() { *slot = candidate.to_str().map(str::to_owned); }
            }
        }
        let config = meow_config::build_config(raw, Some(&provider_cache)).await
            .map_err(|error| {
                // An upstream cause can contain a password, node or provider URL.
                // Keep it out of the launch status; log it for device diagnosis.
                crate::napi_sys::hilog_error(&format!("Meow config build failed: {error}"));
                anyhow!("Meow rejected this configuration; check protocols, DNS and rule resources")
            })?;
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
        Ok(Self { config, path: path.to_owned(), api_socket, mixed, dns, vpn_options, provider_cache })
    }

    async fn start(self, fd: Option<OwnedFd>) -> Result<Active> {
        let Self { config, path, api_socket, mixed, dns, vpn_options, provider_cache } = self;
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
        // Only ArkTS promotes accepted configurations into the session recovery file.
        // Controller persistence targets the compatibility file, never that snapshot.
        let controller_path = controller_backing_path(&path);
        let controller = meow_api::ApiServer::new(
            tunnel.clone(), config.api.external_controller, config.api.secret, config.api.cors,
            Some(controller_path), Arc::clone(&raw), logs(), Arc::clone(&proxy_providers),
            Arc::clone(&rule_providers), rule_refresh, proxy_refresh,
            config.listeners.named, None, Arc::clone(&dns), config.provider_dialer_registry, None,
        );
        let api = tokio::spawn(async move {
            if controller.run_on(api_socket).await.is_err() { tracing::warn!("Meow controller stopped"); }
        });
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
                .with_lan_acl(config.listeners.lan_acl.clone())
                .with_route_override(spec.route_override);
            listeners.push(tasks.spawn(async move {
                if listener.run_on(socket).await.is_err() { tracing::warn!("Meow mixed listener stopped"); }
            }));
        }
        let network = Arc::new(ActiveNetwork { tunnel, vpn, dns, raw, proxy_providers, rule_providers, provider_cache });
        Ok(Active { network, fd, api, tasks, listeners })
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
