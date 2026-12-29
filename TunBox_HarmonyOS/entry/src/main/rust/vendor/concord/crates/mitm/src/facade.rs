use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use concord_common::exchange_query::ExchangeQuery;
use concord_common::intercept::{ConnInterceptor, InterceptFlow, Offer, UpstreamDialer};
use concord_common::{BoxStream, EventSink, Tasks};
use concord_config::mitm::MitmDef;
use concord_config::mitm::module::ModuleInput;
use concord_platform::HomeDir;
use concord_tls::TrustStore;

use crate::ca::{Authority, CaError, CertificateInfo, PreparedCa};
use crate::capture::{Body, CaptureStore, Exchange, ExchangeList, QueryAnswer};
use crate::config::{
    Applied, CompiledSection, ParseEnv, PreparedCandidate, RawConfig, SectionError, Validation,
    check_def,
};
use crate::cron::LocalClock;
use crate::engine::{MitmEngine, Shared};
use crate::leave::{HostPin, Section};
use crate::limits::{JQ_MEMORY, JqGate, Limits, Pressure, ScriptPool};
use crate::module_view::{ModuleView, view_module};
use crate::rules::{Pins, PreparedResources};
use crate::script::{EVENT_ENGINE_STARTED, EVENT_PROFILE_RELOADED, ScriptHost, ScriptRuntime};
use crate::task::{ScriptOutput, ScriptRunError};

/// Input to the single [`Mitm::prepare`] transition path. Construct via [`PrepareTarget::from_def`]
/// so enable/disable branching has one owner and resolved [`Limits`] are supplied up front.
pub enum PrepareTarget {
    Disable,
    Enable {
        def: Box<MitmDef>,
        limits: Limits,
        trust: Arc<TrustStore>,
        inline_files: HashMap<String, Vec<u8>>,
        pins: Arc<Pins>,
    },
}

impl PrepareTarget {
    pub fn from_def(
        def: MitmDef,
        limits: Limits,
        trust: Arc<TrustStore>,
        inline_files: HashMap<String, Vec<u8>>,
        pins: Arc<Pins>,
    ) -> Self {
        if def.enable {
            PrepareTarget::Enable {
                def: Box::new(def),
                limits,
                trust,
                inline_files,
                pins,
            }
        } else {
            PrepareTarget::Disable
        }
    }
}

pub struct MitmEnv {
    pub home: Arc<HomeDir>,
    pub trust: Arc<TrustStore>,
    pub dialer: Arc<dyn UpstreamDialer>,
    pub clock: Arc<dyn LocalClock>,
    pub runtime: Option<Arc<dyn ScriptRuntime>>,
    /// Where scripts' notifications go.
    pub events: Arc<dyn EventSink>,
    /// Where the engines of the sections committed before the next `commit` run.
    pub tasks: Tasks,
}

#[derive(Default)]
struct State {
    running: bool,
    applied: Option<Arc<Applied>>,
}

/// Error returned by [`Mitm::prepare`].
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error("MITM prepare task aborted: {0}")]
    Aborted(String),
}

/// A fully validated and compiled MITM section ready for atomic [`Mitm::commit`].
/// Dropping a `PreparedMitm` without committing leaves the active engine, trust store, script
/// cache, and pools completely untouched.
pub struct PreparedMitm {
    kind: PreparedKind,
    /// The host's word on the CA it trusts, when it changes with this commit.
    trusted: Option<HostPin>,
}

enum PreparedKind {
    Disable,
    KeepUnchanged {
        applied: Arc<Applied>,
    },
    Enable {
        compiled: Box<CompiledSection>,
        trust: Arc<TrustStore>,
        prepared_ca: Option<Box<PreparedCa>>,
    },
}

impl PreparedMitm {
    pub fn disable() -> Self {
        PreparedMitm {
            kind: PreparedKind::Disable,
            trusted: None,
        }
    }

    /// Has [`Mitm::commit`] take this as [`Mitm::set_trusted_ca`] would, in the same step
    /// as the section.
    pub fn trusting(mut self, fingerprint: Option<String>) -> Self {
        self.trusted = Some(HostPin::new(fingerprint));
        self
    }

    fn errors(&self) -> Vec<SectionError> {
        match &self.kind {
            PreparedKind::Disable => Vec::new(),
            PreparedKind::KeepUnchanged { applied } => applied.section_errors(),
            PreparedKind::Enable { compiled, .. } => compiled.applied.section_errors(),
        }
    }
}

#[must_use]
pub struct CommitOutcome {
    pub errors: Vec<String>,
    pub all_errors: Vec<String>,
}

pub struct Mitm {
    #[cfg(feature = "script")]
    quickjs: Option<Arc<crate::quickjs::QuickJs>>,
    shared: Arc<Shared>,
    state: Mutex<State>,
    current: Arc<ArcSwapOption<MitmEngine>>,
}

struct Router {
    current: Arc<ArcSwapOption<MitmEngine>>,
}

#[async_trait]
impl ConnInterceptor for Router {
    async fn offer(&self, flow: &InterceptFlow, stream: BoxStream, head: Vec<u8>) -> Offer {
        let engine = self.current.load_full();
        match engine {
            Some(engine) => engine.offer(flow, stream, head).await,
            None => Offer::Declined {
                stream,
                head: head.into(),
            },
        }
    }

    fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        self.current
            .load()
            .as_ref()
            .is_some_and(|engine| engine.drop_quic(flow))
    }
}

fn lock(mutex: &Mutex<State>) -> MutexGuard<'_, State> {
    concord_common::sync::lock(mutex)
}

/// The inline files of the modules come paired with the resources an apply pinned for them.
fn prepare_blocking(
    def: MitmDef,
    limits: Limits,
    trust: Arc<TrustStore>,
    (inline_files, pins): (HashMap<String, Vec<u8>>, &Pins),
    previous: Option<(Arc<Applied>, Arc<TrustStore>)>,
    env: &ParseEnv,
    authority: &Authority,
) -> PreparedMitm {
    let prepared = PreparedResources::read(&def, &env.resources, &inline_files, pins);
    if let Some((applied, prev_trust)) = previous
        && Arc::ptr_eq(&prev_trust, &trust)
        && applied.compiles_from(&def, env, &prepared)
    {
        return PreparedMitm {
            kind: PreparedKind::KeepUnchanged { applied },
            trusted: None,
        };
    }
    let candidate = PreparedCandidate::prepare_with_resolved(def, Ok(limits), env, &prepared);
    let compiled = candidate.compiled;
    let prepared_ca = if compiled.config.enable && compiled.config.decrypt_tls {
        authority
            .prepare_ca_for(&compiled.config.ca_fingerprint)
            .map(Box::new)
    } else {
        None
    };
    PreparedMitm {
        kind: PreparedKind::Enable {
            compiled: Box::new(compiled),
            trust,
            prepared_ca,
        },
        trusted: None,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct MemoryUsage {
    pub capture_bytes: Option<(u64, u64)>,
    pub budgets: Option<PoolBudgets>,
    pub cached_leaves: Option<(usize, usize)>,
}

#[derive(Clone, Copy, Debug)]
pub struct PoolBudgets {
    pub body_bytes: (u64, u64),
    pub quick_js_slots: (u64, u64),
    pub quick_js_bytes: (u64, u64),
    pub jq_slots: (u64, u64),
    pub jq_tree_bytes: (u64, u64),
}

impl Mitm {
    pub fn memory_usage(&self, detail: bool) -> Option<MemoryUsage> {
        self.current.load_full()?;
        let shared = &self.shared;
        Some(MemoryUsage {
            capture_bytes: shared.captures.byte_usage(),
            cached_leaves: detail.then(|| shared.authority.leaf_memory()).flatten(),
            budgets: detail.then(|| {
                let (quick_js_slots, quick_js_bytes) = shared.script_pool.usage();
                PoolBudgets {
                    body_bytes: shared.bodies.usage(),
                    quick_js_slots,
                    quick_js_bytes,
                    jq_slots: shared.jq.slots.usage(),
                    jq_tree_bytes: shared.jq.memory.usage(),
                }
            }),
        })
    }

    pub fn new(env: MitmEnv) -> Mitm {
        let trust = Arc::new(ArcSwap::new(env.trust));
        let defaults = Limits::defaults();
        let script_pool =
            ScriptPool::new(defaults.script_memory as usize, defaults.script_concurrency);
        #[cfg(feature = "script")]
        let quickjs = env
            .runtime
            .is_none()
            .then(|| crate::quickjs::QuickJs::new(env.home.clone(), trust.clone()));
        #[cfg(feature = "script")]
        let runtime = env
            .runtime
            .or_else(|| quickjs.clone().map(|js| js as Arc<dyn ScriptRuntime>));
        #[cfg(not(feature = "script"))]
        let runtime = env.runtime;
        let pressure = Arc::new(Pressure::default());
        let shared = Arc::new(Shared {
            authority: Arc::new(Authority::new(env.home)),
            captures: CaptureStore::new(pressure.clone()),
            pressure,
            trust,
            dialer: env.dialer,
            scripts: Arc::new(ScriptHost::new(runtime)),
            clock: env.clock,
            events: env.events,
            script_pool,
            jq: JqGate::new(defaults.script_concurrency, JQ_MEMORY),
            bodies: crate::body_pool::BodyPool::new(
                usize::try_from(defaults.body_buffer).unwrap_or(1),
            ),
        });
        Mitm {
            #[cfg(feature = "script")]
            quickjs,
            shared,
            state: Mutex::default(),
            current: Arc::new(ArcSwapOption::empty()),
        }
    }

    pub fn current_trust(&self) -> Arc<TrustStore> {
        self.shared.trust.load_full()
    }

    pub fn interceptor(&self) -> Arc<dyn ConnInterceptor> {
        Arc::new(Router {
            current: self.current.clone(),
        })
    }

    /// Runs the `rule` and `dns` scripts of whichever section is in force.
    pub fn script_hooks(&self) -> Arc<dyn concord_common::scripts::ScriptHooks> {
        Arc::new(crate::hooks::Hooks {
            current: self.current.clone(),
        })
    }

    pub fn authority(&self) -> &Arc<Authority> {
        &self.shared.authority
    }

    fn parse_env(&self) -> ParseEnv {
        ParseEnv {
            resources: crate::rules::ResourceDir::new(
                self.shared.authority.home().clone(),
                self.shared.authority.resources_dir(),
            ),
            scripts: self.shared.scripts.clone(),
        }
    }

    /// Reads, once, every file in the resources directory `def` names, those in `inline` left
    /// out, for an apply to keep as [`Pins`].
    pub fn read_pins(
        &self,
        def: &MitmDef,
        inline: &HashMap<String, Vec<u8>>,
    ) -> Vec<(
        crate::PinKey,
        Result<crate::PinRead, concord_config::mitm::LineError>,
    )> {
        Pins::read(def, &self.parse_env().resources, inline)
    }

    pub fn certificate(&self) -> Result<Option<CertificateInfo>, CaError> {
        match self.shared.authority.current() {
            Ok(ca) => Ok(Some(ca.info())),
            Err(CaError::Missing) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn generate_certificate(&self) -> Result<CertificateInfo, CaError> {
        Ok(self.shared.authority.renew()?.info())
    }

    pub fn issue_certificate(&self, host: &str) -> Result<String, CaError> {
        self.shared.authority.current()?.issue_pem(host)
    }

    pub fn validate(&self, raw: &RawConfig) -> Validation {
        check_def(&MitmDef::read(raw), &self.parse_env())
    }

    pub fn read_module(
        &self,
        text: &str,
        input: &ModuleInput<'_>,
        stored: impl Fn(&str) -> Option<String>,
    ) -> ModuleView {
        view_module(text, input, &self.parse_env(), &stored)
    }

    fn snapshot_applied(&self) -> Option<(Arc<Applied>, Arc<TrustStore>)> {
        let state = lock(&self.state);
        let applied = state.applied.clone()?;
        let engine = self.current.load_full()?;
        Some((applied, engine.trust_store()))
    }

    /// Validates limits, reads all referenced resources once, and compiles rules and scripts on a
    /// blocking thread without mutating any live MITM state. Cancelling this future leaves the
    /// active engine, trust store, script cache, and pools untouched.
    pub async fn prepare(
        &self,
        target: PrepareTarget,
        tasks: &Tasks,
    ) -> Result<PreparedMitm, PrepareError> {
        let PrepareTarget::Enable {
            def,
            limits,
            trust,
            inline_files,
            pins,
        } = target
        else {
            return Ok(PreparedMitm::disable());
        };
        let def = *def;
        let previous = self.snapshot_applied();
        let env = self.parse_env();
        let authority = Arc::clone(&self.shared.authority);
        tasks
            .spawn_blocking(move || {
                prepare_blocking(
                    def,
                    limits,
                    trust,
                    (inline_files, &pins),
                    previous,
                    &env,
                    &authority,
                )
            })
            .await
            .map_err(|err| PrepareError::Aborted(err.to_string()))
    }

    /// The errors `prepared` reports that the section in force does not.
    pub fn new_errors(&self, prepared: &PreparedMitm) -> Vec<SectionError> {
        let current = lock(&self.state)
            .applied
            .as_ref()
            .map(|applied| applied.section_errors())
            .unwrap_or_default();
        prepared
            .errors()
            .into_iter()
            .filter(|error| !current.contains(error))
            .collect()
    }

    /// Atomically installs a prepared section (or disables MITM when given
    /// [`PreparedMitm::disable`]). Callers serialize `prepare -> commit` externally.
    pub fn commit(&self, prepared: PreparedMitm, tasks: Tasks) -> CommitOutcome {
        let mut state = lock(&self.state);
        let PreparedMitm { kind, trusted } = prepared;
        match kind {
            PreparedKind::Disable => {
                self.disable_locked(&mut state, trusted);
                CommitOutcome {
                    errors: Vec::new(),
                    all_errors: Vec::new(),
                }
            }
            PreparedKind::KeepUnchanged { applied } => {
                if let Some(trusted) = trusted {
                    self.shared.authority.set_host(trusted);
                }
                self.shared.authority.forget_sessions();
                if let Some(previous) = self.current.load_full()
                    && state.running
                {
                    previous.notify(EVENT_PROFILE_RELOADED);
                }
                CommitOutcome {
                    errors: applied.errors(false),
                    all_errors: applied.errors(true),
                }
            }
            PreparedKind::Enable {
                compiled,
                trust,
                prepared_ca,
            } => {
                let previous = self.current.load_full();
                let CompiledSection {
                    config,
                    applied,
                    newly_compiled,
                } = *compiled;
                self.shared.trust.store(trust.clone());
                self.shared
                    .scripts
                    .commit_programs(newly_compiled, &config.rules.scripts);
                let errors = applied.errors(false);
                let all_errors = applied.errors(true);
                let applied = Arc::new(applied);
                let section = Section::of(config.decrypt_tls, &config.ca_fingerprint);
                self.shared
                    .authority
                    .commit_section(prepared_ca.map(|ca| *ca), section, trusted);
                if let Some(previous) = previous.as_ref().filter(|previous| previous.trusts(&trust))
                    && previous.config().same(&config)
                {
                    state.applied = Some(applied);
                    if state.running {
                        previous.notify(EVENT_PROFILE_RELOADED);
                    }
                    return CommitOutcome { errors, all_errors };
                }
                state.applied = Some(applied);
                let engine = Arc::new(MitmEngine::new(config, self.shared.clone(), trust, tasks));
                self.current.store(Some(engine.clone()));
                if let Some(previous) = &previous {
                    previous.stop();
                    previous.wind_down();
                }
                if state.running {
                    engine.start();
                    engine.notify(if previous.is_some() {
                        EVENT_PROFILE_RELOADED
                    } else {
                        EVENT_ENGINE_STARTED
                    });
                }
                CommitOutcome { errors, all_errors }
            }
        }
    }

    pub fn close(&self) {
        self.disable_locked(&mut lock(&self.state), None);
    }

    fn disable_locked(&self, state: &mut State, trusted: Option<HostPin>) {
        self.shared
            .authority
            .commit_section(None, Section::Off, trusted);
        state.applied = None;
        let previous = self.current.swap(None);
        self.shared.captures.clear();
        if let Some(previous) = previous.as_deref() {
            previous.stop();
            previous.wind_down();
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_script_count(&self) -> usize {
        self.shared.scripts.cached_count()
    }

    pub fn set_running(&self, running: bool) {
        let mut state = lock(&self.state);
        if state.running == running {
            return;
        }
        state.running = running;
        if !running {
            self.shared.captures.clear();
        }
        let Some(engine) = self.current.load_full() else {
            return;
        };
        if running {
            engine.start();
            engine.notify(EVENT_ENGINE_STARTED);
        } else {
            engine.stop();
        }
    }

    pub fn notify(&self, event: &str) {
        if let Some(engine) = self.current.load_full() {
            engine.notify(event);
        }
    }

    pub async fn run_script(&self, name: &str) -> Result<ScriptOutput, ScriptRunError> {
        let Some(engine) = self.current.load_full() else {
            return Err(ScriptRunError::Off);
        };
        engine.run_script(name).await
    }

    pub fn set_capture(&self, on: bool) {
        self.shared.captures.set_capture(on);
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn capture_enabled(&self) -> bool {
        self.shared.captures.is_on()
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn is_running(&self) -> bool {
        lock(&self.state).running
    }

    /// What the `mitmTrustedCa` option of the API describes; `None` leaves the config's pin alone.
    pub fn set_trusted_ca(&self, fingerprint: Option<String>) {
        self.shared.authority.set_host(HostPin::new(fingerprint));
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn trusted_ca_fingerprint(&self) -> Option<String> {
        self.shared.authority.host_pin().map(|pin| pin.to_string())
    }

    pub fn exchanges(&self, connection: &str) -> ExchangeList {
        self.shared.captures.exchanges(connection)
    }

    /// Exchanges the capture may hold, none while MITM is off.
    pub fn capture_entries(&self) -> usize {
        if self.current.load().is_some() {
            self.shared.captures.max_entries()
        } else {
            0
        }
    }

    pub fn query(&self, query: &ExchangeQuery) -> QueryAnswer {
        self.shared.captures.query(query)
    }

    pub fn exchange(&self, id: i64) -> Option<Exchange> {
        self.shared.captures.find(id)
    }

    pub fn body(&self, id: i64, response: bool) -> Option<Body> {
        self.shared.captures.find_body(id, response)
    }

    pub fn set_pressure(&self, level: u8) {
        if self.shared.pressure.set(level) {
            self.shared.captures.shed();
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn pressure_level(&self) -> u8 {
        self.shared.pressure.level()
    }

    pub fn flush_scripts(&self) {
        #[cfg(feature = "script")]
        if let Some(quickjs) = &self.quickjs {
            quickjs.flush();
        }
    }

    #[cfg(test)]
    pub(crate) fn engine(&self) -> Option<Arc<MitmEngine>> {
        self.current.load_full()
    }
}
