use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::mesh::{MeshClaims, MeshControl};
use concord_common::sync::lock;
use concord_common::{Change, ClockOffset, CoreOptions, EventSink, Origin, RouteView, Tasks};
use concord_config::Profile;
use concord_dns::{QueryError, QueryView};
use concord_group::{Outbounds, SelectionStore};
use concord_inbound::Listeners;
use concord_net::{LoopbackGuard, Sockets};
use concord_platform::{CallerScope, HomeDir, Platform};
use concord_rules::geo::GeoStore;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel, TunnelStatus};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use crate::apply::{self, Applied, Options, Shared};
use crate::dns_server::DnsServer;
use crate::error::Failure;
use crate::faults::Faults;
use crate::oom::{MemoryWatchdog, PressureArbiter};
use crate::ops;
use crate::probe::Prober;
use crate::probe_env::TunnelProbes;
use crate::proxy_tasks::ProxyTasks;
use crate::resources::{BoundedGeoOpener, GeoUpdater, Identity, TunnelFetcher};
use crate::route::RouteCounters;
use crate::trust::TrustCache;
use crate::views::*;

mod candidate;
mod commit;
#[cfg(test)]
pub(crate) mod commit_tests;
mod connections;
#[cfg(test)]
mod dns_reload_tests;
mod events;
#[cfg(test)]
mod fetch_tests;
mod lifecycle;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod mesh_tests;
mod mitm;
mod peer_ports;
mod providers;
mod proxies;
mod reconcile;
mod resource_ops;
#[cfg(test)]
mod saved_tests;
mod selected_file;
mod setup;
mod source;
#[cfg(any(test, feature = "test-support"))]
mod test_support;
#[cfg(test)]
pub(crate) mod tests;
mod tun;
#[cfg(all(test, unix))]
mod tun_tests;
use setup::Save;
use tun::TunSlot;
mod update;
mod views;

pub use crate::accepted::{ControllerPatch, GeneralPatch, SavedController, TunPatch};
pub use peer_ports::PeerAdmission;
pub use providers::ListedProxyProvider;
pub use update::is_geox_key;

pub use commit::LifeTicket;
pub(crate) use commit::{Claim, Lifetime};
pub use mitm::{
    ConnectionExchanges, FailureReason, FetchFailure, MitmService, ModuleStatus, ResourceState,
    ResourceStatus,
};
pub use providers::Providers;
pub use proxies::SelectFailure;
pub use update::UpdateRequest;
pub(crate) use update::same_home;

pub struct EngineConfig {
    pub sink: Arc<dyn EventSink>,
    pub host: crate::HostProfile,
    pub platform: Arc<dyn Platform>,
}

#[derive(Clone, Default)]
pub struct StartedFrom {
    pub file: Option<(CallerScope, PathBuf)>,
    pub compose: Option<PathBuf>,
}

/// Where an apply reads its profile.
pub enum ProfileSource {
    /// The working profile; one that cannot be read or loaded leaves the built-in default.
    Working,
    /// A recipe set at run time, else what the core [started from](StartedFrom).
    Started,
    /// A whole profile that replaces the working one once installed. One that is empty or does
    /// not load changes nothing.
    Text(Vec<u8>),
    File(ProfileFile),
    /// A file that is a host's whole profile, inside the home for a core running elevated. One
    /// that does not load leaves the built-in default.
    Whole {
        path: String,
    },
    Recipe(crate::compose::Recipe),
    Compose(crate::compose::RecipeUpdate),
    /// The built-in default, for a profile a host could not make; `reason` says why.
    Fallback {
        reason: String,
    },
    /// What the home's saved apply holds, as it was accepted. While the home holds none that
    /// reads, `legacy` runs the working profile with the parameters a host kept for it, and
    /// saves nothing.
    Replay {
        legacy: Option<Legacy>,
    },
}

/// The parameters a host kept for the working profile before its applies were saved, checked
/// only for a replay that runs them.
pub struct Legacy {
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
    /// The TCP and UDP ports of the table tailnet peers may reach, as the host sent them.
    pub tailscale_inbound: (Vec<i64>, Vec<i64>),
    pub controller: crate::accepted::ControllerPatch,
}

/// A profile file read before its apply waited for the config, and the home it was read in.
pub struct ProfileFile {
    pub(crate) bytes: Vec<u8>,
    home: Arc<HomeDir>,
    pub(crate) path: PathBuf,
}

pub struct Installed {
    pub warnings: Vec<crate::views::WarningView>,
    pub compose: Option<crate::compose::ComposeReport>,
    pub digest: Option<String>,
}

pub struct SetupRequest {
    pub source: ProfileSource,
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
}

type LifecycleObserver = Arc<dyn Fn() + Send + Sync>;

fn keep_listener_settings(
    next: &mut concord_config::general::General,
    current: &concord_config::general::General,
) {
    next.port = current.port;
    next.socks_port = current.socks_port;
    next.mixed_port = current.mixed_port;
    next.redir_port = current.redir_port;
    next.tproxy_port = current.tproxy_port;
    next.allow_lan = current.allow_lan;
    next.bind_address.clone_from(&current.bind_address);
    next.lan_allowed_ips.clone_from(&current.lan_allowed_ips);
    next.lan_disallowed_ips
        .clone_from(&current.lan_disallowed_ips);
    next.skip_auth_prefixes
        .clone_from(&current.skip_auth_prefixes);
}

/// How a commit a request handed over ended.
pub enum Outcome<'a> {
    Installed {
        general: &'a concord_config::general::General,
        external_ui: Option<&'a concord_platform::file_server::ServedDir>,
    },
    /// The commit stopped before it installed anything.
    Failed(&'a Failure),
}

/// Run by the task that commits a config once its outcome is settled: a setup's as soon as the
/// config is in force, while the service handover may still be going on; an update's after its
/// own reconcile. The config guard is still held, so callbacks run in commit order whether or
/// not their request still waits. It may change its caller's own state and make synchronous
/// engine calls; an engine method that waits for the config guard never returns.
pub type OnCommitted = Box<dyn FnOnce(Outcome<'_>) + Send>;

/// What a host sets on whichever runtime is in force. The lock is held while a value is
/// written there and while a committed config's runtime is installed, so that one misses no
/// change.
#[derive(Default)]
struct RuntimeSettings {
    system_dns: Option<Vec<SocketAddr>>,
    /// True while the external controller is configured; gates per-rule stats allocation.
    rule_stats: bool,
}

pub struct Engine {
    initialized: AtomicBool,
    configured: AtomicBool,
    running: AtomicBool,
    lifecycle_observer: StdMutex<Option<LifecycleObserver>>,
    sdk_version: AtomicI32,
    route: Arc<RouteCounters>,
    pub(crate) shared: Shared,
    pub(crate) table: Arc<ConnTable>,
    listeners: Listeners,
    /// `configMu`: one apply or update at a time, with what is in force.
    pub(crate) state: Arc<AsyncMutex<Option<Applied>>>,
    /// What the config in force was accepted as, under a host. Taken after `state` and before
    /// `intent`, and alone by a pick, which an apply in flight must not hold up. A replay's
    /// guard outlives the request that takes it.
    accepted: Arc<AsyncMutex<Option<crate::accepted::Target>>>,
    /// Taken after `state`, never the other way round.
    tun: AsyncMutex<TunSlot>,
    tun_config: StdMutex<Option<tun::DesiredTun>>,
    dns_server: AsyncMutex<Option<DnsServer>>,
    faults: Faults,
    warnings: ArcSwap<ConfigWarnings>,
    runtime_settings: StdMutex<RuntimeSettings>,
    dns_update_seq: AtomicU64,
    pub(crate) mitm: Arc<MitmService>,
    pub(crate) ordered_events: events::OrderedEvents,
    pub(super) lifetime: Arc<Lifetime>,
    pub(crate) pressure: Arc<PressureArbiter>,
    pub(crate) watchdog: MemoryWatchdog,
    pub(super) cli_watchdog: ArcSwap<CoreOptions>,
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) pause_after_setup_read_before_prepare: StdMutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    /// The engine's own tasks on its tracker, which only the end of the work they do stops.
    pub(crate) own: Tasks,
    prober: Prober,
    /// Every background task the engine starts; shutdown ends them and waits, so nothing
    /// outlives the engine.
    tasks: TaskTracker,
    /// The last change of state a host keeps. Taken after `state`; held only to
    /// set a value and publish its change, never across a probe or a load.
    pub(crate) intent: Arc<AsyncMutex<u64>>,
    /// Whether the profile's `external-controller` and `secret` count, as they do
    /// when the core runs on its own; a host sets them through `config.patch`.
    profile_controller: AtomicBool,
    selected_file: selected_file::SelectedFile,
    usage: Arc<crate::usage::UsageStore>,
    pub(crate) started_from: std::sync::Mutex<StartedFrom>,
    /// The credential the host's own requests carry through the proxy listeners. A host
    /// sets it through `config.patch` and an apply keeps it, as with the controller.
    host_credential: StdMutex<Option<(String, String)>>,
    /// Released once the apply in progress has answered; until then each
    /// provider's first load keeps its outcome to itself. Released when no
    /// apply holds it.
    answered: StdMutex<CancellationToken>,
}

pub(crate) const NOT_INITIALIZED: &str = "not initialized";

/// Past this, shutdown reports the tasks still running and returns rather than hang on one.
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

impl Engine {
    /// Call inside the runtime that should carry the flows.
    pub fn new(config: EngineConfig) -> Arc<Self> {
        Self::build(config, None)
    }

    /// For integration tests only: like [`Engine::new`], joined to a network whose claims the
    /// test writes.
    #[doc(hidden)]
    pub fn with_mesh(config: EngineConfig, mesh: Arc<dyn MeshClaims>) -> Arc<Self> {
        Self::build(config, Some(mesh))
    }

    /// The device's mesh controller for `mesh.*` status, watch, and runtime controls.
    /// Always available: reports `Stopped` when `mesh.tailscale` is not enabled.
    pub fn mesh_control(&self) -> Arc<dyn MeshControl> {
        self.shared.mesh.clone()
    }

    fn build(config: EngineConfig, mesh: Option<Arc<dyn MeshClaims>>) -> Arc<Self> {
        Self::build_with(config, mesh, concord_mesh::Mesh::new)
    }

    pub(crate) fn build_with(
        config: EngineConfig,
        mesh: Option<Arc<dyn MeshClaims>>,
        make_mesh: impl FnOnce(Arc<dyn Platform>, Tasks) -> Arc<concord_mesh::Mesh>,
    ) -> Arc<Self> {
        let events = config.sink;
        let route = Arc::new(RouteCounters::new(events.clone()));
        let loopback_guard = LoopbackGuard::new(config.host.loopback_guard);
        let loopback = config.host.loopback_guard.then(|| loopback_guard.clone());
        let sockets = Sockets::new(config.platform.clone());
        let sockets = Arc::new(sockets.with_udp_buffer(config.host.resources.udp_socket_buffer));
        let tasks = TaskTracker::new();
        let own = Tasks::current(tasks.clone(), CancellationToken::new());
        let table = ConnTable::new(events.clone(), own.clone());
        let udp_flows = config.host.resources.udp_flows;
        let tunnel = Tunnel::with_udp_flows(table.clone(), loopback_guard, own.clone(), udp_flows);
        let options = Arc::new(ArcSwap::from_pointee(CoreOptions::default()));
        let fetcher = Arc::new(TunnelFetcher {
            tunnel: tunnel.clone(),
            options: options.clone(),
            identity: ArcSwap::from_pointee(Identity {
                user_agent: "clash.meta".to_string(),
                trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            }),
        });
        let geo_store = Arc::new(GeoStore::new(".").with_opener(BoundedGeoOpener::direct()));
        let proxy_tasks = Arc::new(ProxyTasks::new(own.clone()));
        let prober = Prober::new(Arc::new(TunnelProbes {
            tunnel: tunnel.clone(),
            tasks: proxy_tasks.clone(),
            route: route.clone(),
            fetcher: fetcher.clone(),
        }));
        let clock = Arc::new(ClockOffset::default());
        let ordered_events = events::OrderedEvents::new(events.clone(), own.clone());
        let mitm = Arc::new(MitmService::new(
            table.clone(),
            fetcher.clone(),
            ordered_events.clone(),
        ));
        let lifetime = Arc::<Lifetime>::default();
        let pressure = Arc::new(PressureArbiter::new(
            mitm.clone(),
            own.clone(),
            lifetime.clone(),
        ));
        let watchdog = MemoryWatchdog::for_engine(
            table.clone(),
            tunnel.clone(),
            pressure.clone(),
            own.clone(),
        );
        let trust = TrustCache::new(clock.clone());
        let shared = Shared {
            mesh: make_mesh(config.platform.clone(), own.clone()),
            platform: config.platform,
            sockets,
            loopback,
            peer_handler: Arc::new(tunnel.clone()),
            tunnel,
            route: route.clone(),
            options: Arc::new(Options {
                current: options,
                unified_delay: AtomicBool::new(false),
            }),
            trust,
            clock,
            geo: GeoUpdater::new(geo_store, events.clone(), route.clone(), tasks.clone()),
            events,
            fetcher,
            rule_providers: Arc::default(),
            dns_endpoint: Arc::default(),
            fake_ip_store: Arc::default(),
            host: config.host,
            proxy_tasks,
            scripts: Arc::default(),
            test_mesh: mesh,
        };
        let startup_options = shared.host.resources.startup_options();
        Arc::new_cyclic(|owner| Engine {
            initialized: AtomicBool::new(false),
            configured: AtomicBool::new(false),
            running: AtomicBool::new(false),
            lifecycle_observer: StdMutex::new(None),
            sdk_version: AtomicI32::new(0),
            route,
            shared,
            table: table.clone(),
            listeners: Listeners::native(),
            state: Arc::new(AsyncMutex::new(None)),
            accepted: Arc::new(AsyncMutex::new(None)),
            tun: AsyncMutex::new(TunSlot::new(owner.clone())),
            tun_config: StdMutex::new(None),
            dns_server: AsyncMutex::new(None),
            faults: Faults::default(),
            warnings: ArcSwap::default(),
            runtime_settings: StdMutex::default(),
            dns_update_seq: AtomicU64::new(0),
            mitm,
            ordered_events,
            lifetime,
            pressure,
            watchdog,
            cli_watchdog: ArcSwap::from_pointee(startup_options),
            #[cfg(any(test, feature = "test-support"))]
            pause_after_setup_read_before_prepare: StdMutex::new(None),
            own,
            prober,
            tasks,
            intent: Arc::new(AsyncMutex::new(0)),
            profile_controller: AtomicBool::new(false),
            selected_file: Default::default(),
            usage: Default::default(),
            started_from: Default::default(),
            host_credential: StdMutex::new(None),
            answered: StdMutex::new(released()),
        })
    }

    /// Reads a regular file inside the home directory for
    /// [`ProfileSource::File`]. The apply waits for no file under the config guard, and refuses
    /// the file if the home has changed since.
    pub async fn read_profile_file(&self, path: String) -> Result<ProfileFile, Failure> {
        let (home, bytes) = self
            .read_in_home(move |home| {
                let read = home
                    .confine(&path)
                    .and_then(|at| Ok((home.read_bounded(&at, ops::PROFILE_FILE_LIMIT)?, at)));
                read.map_err(|source| (path, source))
            })
            .await?;
        let (bytes, path) = bytes.map_err(|(path, source)| Failure::Open { path, source })?;
        Ok(ProfileFile { bytes, home, path })
    }

    /// What `read` returns, and the home that was in force when it was asked.
    pub(crate) async fn read_in_home<T: Send + 'static>(
        &self,
        read: impl FnOnce(&HomeDir) -> T + Send + 'static,
    ) -> Result<(Arc<HomeDir>, T), Failure> {
        let home = self
            .home()
            .ok_or_else(|| Failure::core("the engine is not initialized"))?;
        let reader = home.clone();
        let read = self
            .shared
            .proxy_tasks
            .tasks()
            .spawn_blocking_independent(move || read(&reader))
            .await
            .map_err(|err| Failure::core(err.to_string()))?;
        Ok((home, read))
    }

    /// The context a profile this engine applies is loaded in.
    pub fn load_context(&self) -> crate::ops::LoadContext {
        crate::ops::LoadContext {
            home: self.home(),
            platform: self.shared.host.platform,
        }
    }

    fn runtime(&self) -> Option<Arc<concord_tunnel::Runtime>> {
        self.shared.tunnel.runtime()
    }

    pub(crate) fn outbounds(&self) -> Option<Arc<Outbounds>> {
        self.runtime().map(|runtime| runtime.outbounds.clone())
    }

    pub fn mitm(&self) -> &MitmService {
        &self.mitm
    }
    #[cfg(test)]
    pub(crate) fn task_count(&self) -> usize {
        self.tasks.len()
    }
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Whether a config, the one applied or the fallback for one rejected, is in force.
    pub fn is_configured(&self) -> bool {
        self.configured.load(Ordering::SeqCst)
    }

    fn set_applied(&self, state: &mut Option<Applied>, applied: Option<Applied>) {
        *state = applied;
        self.configured.store(state.is_some(), Ordering::SeqCst);
    }

    pub fn sdk_version(&self) -> i32 {
        self.sdk_version.load(Ordering::SeqCst)
    }

    /// The first download a config needs goes through the tunnel, so there must be
    /// a route before the first config is in force.
    async fn ensure_bootstrap(&self, home: &Arc<HomeDir>) -> Result<(), Failure> {
        if self.runtime().is_some() {
            return Ok(());
        }
        let built = apply::build(
            &self.shared,
            None,
            home,
            Profile::rejected_empty(),
            &Arc::new(SelectionStore::new()),
            &CoreOptions::default(),
        )
        .await
        .map_err(|err| Failure::core(err.to_string()))?;
        built.globals.put_in_force(&self.shared);
        self.install_runtime(&built.runtime);
        self.shared.tunnel.set_status(TunnelStatus::Inner);
        Ok(())
    }

    /// Where work the host starts for the engine runs, such as a delay run; shutdown stops it.
    pub fn tasks(&self) -> Tasks {
        self.shared.proxy_tasks.tasks()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// `handleUpdateDns`: the newest value wins however the tasks interleave, and a config
    /// installed meanwhile starts with it.
    pub fn update_system_dns(self: &Arc<Self>, value: String) {
        let seq = self.dns_update_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let engine = self.clone();
        let update = async move {
            let servers: Vec<SocketAddr> = value
                .split(',')
                .filter(|server| !server.is_empty())
                .filter_map(|server| {
                    let parsed = server.parse().ok();
                    if parsed.is_none() {
                        tracing::warn!("[DNS] updateDns: invalid address {server}");
                    }
                    parsed
                })
                .collect();
            let mut held = lock(&engine.runtime_settings);
            if engine.dns_update_seq.load(Ordering::SeqCst) != seq {
                return;
            }
            tracing::info!("[DNS] updateDns {value}");
            held.system_dns = Some(servers.clone());
            if let Some(runtime) = engine.runtime() {
                runtime.dns.set_system_servers(servers);
            }
        };
        self.own.spawn_to_end(update);
    }

    fn publish_change(&self, seq: &mut u64, origin: Origin, change: Change) {
        self.ordered_events.enqueue_state(seq, origin, change);
    }

    /// Holds back the outcome of the first load of every provider the next
    /// apply makes until the guard drops, so a host that answers its own caller
    /// after the apply hears of a provider only once it knows of it.
    pub fn hold_first_loads(&self) -> DropGuard {
        let token = CancellationToken::new();
        {
            let mut answered = lock(&self.answered);
            answered.cancel();
            *answered = token.clone();
        }
        token.drop_guard()
    }

    pub fn set_profile_controller(&self, owned: bool) {
        self.profile_controller.store(owned, Ordering::Relaxed);
    }

    pub async fn dns_query(&self, name: &str, qtype: &str) -> Result<QueryView, Failure> {
        let runtime = self
            .runtime()
            .ok_or_else(|| Failure::core("config is not applied"))?;
        runtime
            .dns
            .query(name, qtype)
            .await
            .map_err(|err| match err {
                QueryError::Exchange(err) => Failure::Io(err),
                other => Failure::InvalidQuery(other),
            })
    }

    pub fn flush_fake_ip(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.flush_fake_ip();
        }
    }

    pub fn clear_effect(&self, profile_id: i64) -> Result<(), Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        ops::clear_effect(&home, profile_id)
    }

    pub fn providers(&self) -> Providers<'_> {
        Providers { engine: self }
    }

    pub fn reset_resolver_connections(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.reset_connections();
        }
    }

    pub fn clear_dns_cache(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.clear_cache();
        }
    }

    /// A DNS connection opened over the network the device left may stay open and never answer,
    /// so the upstream connections go with the cached answers.
    pub fn network_changed(&self) {
        self.shared.platform.network_changed();
        self.reset_resolver_connections();
        self.clear_dns_cache();
        self.mitm.network_changed();
        if let Some(outbounds) = self.outbounds() {
            outbounds.network_changed();
        }
    }

    /// `handleResetNetwork`: connections over a network the device has left would
    /// hang until TCP gives up on them, the probes among them, so the epoch moves.
    pub fn reset_network(&self) {
        self.close_all_connections();
        self.network_changed();
        if let Some(outbounds) = self.outbounds() {
            outbounds.reset_sessions();
            outbounds.link_changed();
        }
        self.route.reset(self.is_running());
    }

    pub fn route_watch_handle(&self) -> crate::RouteWatch {
        self.route.watch_handle()
    }

    pub fn watch_route(&self, watched: bool) -> RouteView {
        self.route.watch(watched)
    }
}

fn released() -> CancellationToken {
    let token = CancellationToken::new();
    token.cancel();
    token
}
