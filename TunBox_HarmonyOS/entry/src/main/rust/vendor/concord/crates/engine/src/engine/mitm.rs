use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use concord_common::Tasks;
use concord_common::exchange_query::ExchangeQuery;
use concord_config::MitmDef;
use concord_config::mitm::module::{Environment, ModuleInput};
use concord_config::mitm::modules::AppliedModule;
use concord_download::Fetcher;
use concord_mitm::{
    Body, CaError, CertificateInfo, EVENT_NETWORK_CHANGED, Exchange, ExchangeList, Limits,
    LocalClock, Mitm, MitmEnv, ModuleView, QueryAnswer, RawConfig as MitmConfig, ScriptOutput,
    Validation,
};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel};
use serde_json::Value;

#[cfg(not(all(test, unix)))]
use self::store::StoreHandles;
use self::store::{Applied, Refetch, ResourceStore};
pub(crate) use self::store::{PostCommitWork, PreparedApply};
#[cfg(all(test, unix))]
pub(crate) use self::store::{ResourceStore as ModuleResources, StoreHandles};
use super::NOT_INITIALIZED;
use super::events::OrderedEvents;
use crate::error::Failure;

mod disk;
mod index;
mod status;
mod store;

pub use self::status::{FailureReason, FetchFailure, ModuleStatus, ResourceState, ResourceStatus};

/// The exchanges of one connection, and whether it had closed when they were read.
pub struct ConnectionExchanges {
    pub list: ExchangeList,
    pub closed: bool,
}

struct ActiveMitm {
    mitm: Arc<Mitm>,
    store: Arc<ResourceStore>,
}

/// Captured active MITM term bound to its own `HomeDir` snapshot at `setup_as` entry.
pub(crate) struct ActiveTerm(Arc<ActiveMitm>);

impl ActiveTerm {
    pub(crate) fn home(&self) -> &Arc<HomeDir> {
        self.0.store.home()
    }

    /// Reads, once, the local resource files the section and the modules in force name; a
    /// read that blocks, to run where one may.
    pub(crate) fn pin_reader(
        &self,
        section: &MitmDef,
        modules: &[AppliedModule],
    ) -> impl FnOnce() -> Vec<(
        concord_mitm::PinKey,
        Result<concord_mitm::PinRead, concord_mitm::LineError>,
    )> + Send
    + 'static {
        let composed = section
            .enable
            .then(|| concord_config::mitm::modules::compose(section, modules, |_| None));
        let (mitm, inline) = (self.0.mitm.clone(), store::inline_files(modules));
        move || composed.map_or_else(Vec::new, |composed| mitm.read_pins(&composed, &inline))
    }
}

#[derive(Default)]
struct HostSettings {
    capture: bool,
    trusted_ca: Option<String>,
    running: bool,
}

/// The MITM engine and the host settings that outlive it.
pub struct MitmService {
    settings: std::sync::Mutex<HostSettings>,
    active: ArcSwapOption<ActiveMitm>,
    table: Arc<ConnTable>,
    fetcher: Arc<dyn Fetcher>,
    events: OrderedEvents,
    /// Shared with each resource store: setups, refresh publishes and closes take it in turn.
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl MitmService {
    pub(crate) fn new(
        table: Arc<ConnTable>,
        fetcher: Arc<dyn Fetcher>,
        events: OrderedEvents,
    ) -> Self {
        MitmService {
            settings: std::sync::Mutex::new(HostSettings::default()),
            active: ArcSwapOption::empty(),
            table,
            fetcher,
            events,
            gate: Arc::default(),
        }
    }

    pub(crate) fn current_home(&self) -> Option<Arc<HomeDir>> {
        self.active
            .load()
            .as_ref()
            .map(|active| Arc::clone(active.store.home()))
    }

    pub(crate) fn script_hooks(&self) -> Option<Arc<dyn concord_common::scripts::ScriptHooks>> {
        self.active
            .load()
            .as_ref()
            .map(|active| active.mitm.script_hooks())
    }

    async fn close_active_async(active: &ActiveMitm) {
        active.store.close_async(&active.mitm).await;
        active.mitm.flush_scripts();
    }

    /// Two-step home switch: (1) prepares target home B (store open, Mitm construction) BEFORE
    /// touching active home A so any failure preserves A intact; (2) once B is ready, closes A
    /// under `gate` and atomically publishes B.
    pub(crate) async fn start(
        &self,
        home: &Arc<HomeDir>,
        tunnel: &Tunnel,
        tasks: Tasks,
        pressure: &crate::oom::PressureArbiter,
    ) -> Result<(), Failure> {
        let handles = StoreHandles {
            home: home.clone(),
            fetcher: self.fetcher.clone(),
            events: self.events.clone(),
            table: self.table.clone(),
            io_tasks: tasks.clone(),
            gate: self.gate.clone(),
        };
        let new_store = tasks
            .spawn_blocking_independent(move || ResourceStore::open(handles))
            .await
            .map_err(|err| Failure::core(format!("MITM store open aborted: {err}")))?;

        let mitm = Arc::new(Mitm::new(MitmEnv {
            home: home.clone(),
            trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            dialer: tunnel.upstream_dialer(),
            clock: Arc::new(DeviceClock),
            runtime: None,
            events: self.events.sink().clone(),
            tasks,
        }));

        let prev = self.active.load_full();
        if let Some(prev) = prev.as_deref() {
            prev.store.close_async(&prev.mitm).await;
        }

        // Read capture/trusted_ca/running inside the same mutex boundary as publishing `active`,
        // so concurrent host setting updates either precede this snapshot or observe the new `mitm`.
        let settings = concord_common::sync::lock(&self.settings);
        mitm.set_capture(settings.capture);
        mitm.set_trusted_ca(settings.trusted_ca.clone());
        mitm.set_running(settings.running);
        tunnel.set_interceptor(mitm.interceptor());
        pressure.install_mitm(|effective| {
            mitm.set_pressure(effective);
            self.active.store(Some(Arc::new(ActiveMitm {
                mitm,
                store: new_store,
            })));
        });
        drop(settings);
        drop(prev);
        Ok(())
    }

    pub(crate) fn snapshot_active(&self) -> Result<ActiveTerm, Failure> {
        self.active
            .load_full()
            .map(ActiveTerm)
            .ok_or_else(|| Failure::core("MITM resource store is closed"))
    }

    fn active(&self) -> Result<Arc<ActiveMitm>, Failure> {
        self.active
            .load_full()
            .ok_or_else(|| Failure::core(NOT_INITIALIZED))
    }

    pub(super) fn memory_usage(&self, detail: bool) -> Option<concord_mitm::MemoryUsage> {
        self.started().ok()?.memory_usage(detail)
    }

    fn started(&self) -> Result<Arc<Mitm>, Failure> {
        Ok(self.active()?.mitm.clone())
    }

    pub fn certificate(&self) -> Result<Option<CertificateInfo>, Failure> {
        self.started()?.certificate().map_err(ca_failure)
    }

    pub fn generate_certificate(&self) -> Result<CertificateInfo, Failure> {
        self.started()?.generate_certificate().map_err(ca_failure)
    }

    pub fn issue_certificate(&self, host: &str) -> Result<String, Failure> {
        if host.is_empty() {
            return Err(Failure::InvalidArguments("missing host".to_string()));
        }
        self.started()?.issue_certificate(host).map_err(ca_failure)
    }

    pub fn validate(&self, raw: Value) -> Result<Validation, Failure> {
        let raw: MitmConfig = serde_json::from_value(raw)
            .map_err(|err| Failure::InvalidArguments(err.to_string()))?;
        Ok(self.started()?.validate(&raw))
    }

    pub fn read_module(
        &self,
        text: &str,
        arguments: &BTreeMap<String, String>,
        attachments: &BTreeMap<String, String>,
        language: String,
    ) -> Result<ModuleView, Failure> {
        let environment = Environment::current(language);
        let input = ModuleInput {
            arguments,
            attachments,
            environment: &environment,
        };
        let active = self.active()?;
        Ok(active
            .mitm
            .read_module(text, &input, |url| active.store.stored(url)))
    }

    pub async fn run_script(&self, name: &str) -> Result<ScriptOutput, Failure> {
        self.started()?
            .run_script(name)
            .await
            .map_err(|err| Failure::core(err.to_string()))
    }

    pub fn exchanges(&self, id: &str) -> Result<ConnectionExchanges, Failure> {
        let closed = !self.table.is_open(id);
        let list = self.started()?.exchanges(id);
        Ok(ConnectionExchanges { list, closed })
    }

    pub fn query(&self, query: &ExchangeQuery) -> Result<QueryAnswer, Failure> {
        Ok(self.started()?.query(query))
    }

    pub fn exchange(&self, id: i64) -> Result<Option<Exchange>, Failure> {
        Ok(self.started()?.exchange(id))
    }

    pub fn body(&self, id: i64, response: bool) -> Result<Option<Body>, Failure> {
        Ok(self.started()?.body(id, response))
    }

    /// Waits for `gate` and compiles the section before any profile state is published.
    /// Cancelling this future leaves active MITM state, trust and status intact.
    #[expect(
        clippy::too_many_arguments,
        reason = "the section, what it loads and what it is compiled under"
    )]
    pub(crate) async fn prepare_apply(
        &self,
        term: ActiveTerm,
        section: &MitmDef,
        modules: Vec<AppliedModule>,
        limits: Limits,
        trust: Arc<TrustStore>,
        pins: Arc<concord_mitm::Pins>,
        tasks: Tasks,
    ) -> Result<PreparedApply, Failure> {
        let active = term.0;
        let applied = Arc::new(Applied {
            section: section.clone(),
            modules,
            limits,
            trust,
            pins,
            tasks,
        });
        active
            .store
            .prepare_apply(active.mitm.clone(), applied)
            .await
    }

    /// Commits the candidate in memory alongside the main profile, still under its `gate`.
    ///
    /// `trusted_ca` is published in the same step as the section, and remembered.
    pub(crate) fn commit_apply_locked(
        &self,
        prepared: PreparedApply,
        trusted_ca: Option<String>,
    ) -> PostCommitWork {
        concord_common::sync::lock(&self.settings)
            .trusted_ca
            .clone_from(&trusted_ca);
        prepared.commit(trusted_ca)
    }

    pub(crate) async fn finish_post_commit(&self, work: PostCommitWork) {
        work.finish().await;
    }

    /// `mitm.moduleStatus`: the modules of the profile in force, in the order it names them.
    pub fn module_status(&self) -> Result<Vec<ModuleStatus>, Failure> {
        let active = self.active()?;
        let applied = active.store.applied();
        Ok(applied
            .iter()
            .flat_map(|applied| &applied.modules)
            .map(|module| status::module_status(module, &active.store))
            .collect())
    }

    /// Fetches again the remote files of the module `name`, or of every module.
    pub fn fetch_module(&self, name: Option<String>) -> Result<(), Failure> {
        let active = self.active()?;
        let which = name.map_or(Refetch::All, Refetch::Module);
        active.store.fill(active.mitm.clone(), which)
    }

    pub(crate) fn set_running(&self, running: bool) {
        let mut settings = concord_common::sync::lock(&self.settings);
        settings.running = running;
        if let Some(active) = self.active.load_full() {
            active.mitm.set_running(running);
        }
    }

    pub(crate) fn apply_effective_pressure(&self, level: u8) {
        if let Some(active) = self.active.load_full() {
            active.mitm.set_pressure(level);
        }
    }

    #[cfg(test)]
    pub(crate) fn pressure(&self) -> i32 {
        i32::from(
            self.active
                .load()
                .as_ref()
                .map_or(0, |active| active.mitm.pressure_level()),
        )
    }

    pub(crate) fn set_capture(&self, on: bool) {
        let mut settings = concord_common::sync::lock(&self.settings);
        settings.capture = on;
        if let Some(active) = self.active.load_full() {
            active.mitm.set_capture(on);
        }
    }

    pub(crate) fn set_trusted_ca(&self, fingerprint: Option<String>) {
        let mut settings = concord_common::sync::lock(&self.settings);
        settings.trusted_ca.clone_from(&fingerprint);
        if let Some(active) = self.active.load_full() {
            active.mitm.set_trusted_ca(fingerprint);
        }
    }

    #[cfg(test)]
    pub(crate) fn interceptor(
        &self,
    ) -> Option<Arc<dyn concord_common::intercept::ConnInterceptor>> {
        self.active
            .load_full()
            .map(|active| active.mitm.interceptor())
    }

    #[cfg(test)]
    pub(crate) fn resource_store(&self) -> Option<Arc<ResourceStore>> {
        self.active.load_full().map(|active| active.store.clone())
    }

    #[cfg(test)]
    pub(crate) fn gate(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.gate.clone()
    }

    #[cfg(test)]
    pub(crate) fn current_mitm(&self) -> Option<Arc<Mitm>> {
        self.active.load_full().map(|active| active.mitm.clone())
    }

    #[cfg(test)]
    pub(crate) fn capture_option(&self) -> bool {
        concord_common::sync::lock(&self.settings).capture
    }

    #[cfg(test)]
    pub(crate) fn trusted_ca_option(&self) -> Option<String> {
        concord_common::sync::lock(&self.settings)
            .trusted_ca
            .clone()
    }

    pub(crate) fn network_changed(&self) {
        if let Some(active) = self.active.load_full() {
            active.mitm.notify(EVENT_NETWORK_CHANGED);
        }
    }

    /// Closes `store` and `mitm` once the apply or publish in flight has finished, and releases
    /// `MitmService`'s strong refs to both.
    pub(crate) async fn shutdown(&self) {
        let active = self.active.load_full();
        if let Some(active) = active.as_deref() {
            Self::close_active_async(active).await;
        }
        self.active.store(None);
        drop(active);
    }
}

struct DeviceClock;

impl LocalClock for DeviceClock {
    fn offset_at(&self, unix: i64) -> i32 {
        concord_platform::local_utc_offset(unix)
    }
}

fn ca_failure(err: CaError) -> Failure {
    Failure::core(err.to_string())
}

#[cfg(test)]
#[path = "mitm/service_tests.rs"]
mod tests;
