use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_tunnel::{ConnTable, Tunnel};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::arbiter::PressureArbiter;
use super::host::EngineWatchdogHost;
use super::sampler::{RunArgs, run_loop};
use super::{ActivePolicy, MemorySource, PlatformMemory, PolicyResolution, WatchdogConfig};

struct Running {
    config: WatchdogConfig,
    stop: CancellationToken,
    wake: Arc<Notify>,
}

/// What a configuration asks of the watchdog, decided before the commit that installs it.
pub(crate) enum WatchdogPlan {
    Keep,
    Stop,
    Start(WatchdogConfig, ActivePolicy),
}

/// Changed only under the engine's config lock, and as the engine drops.
pub(crate) struct MemoryWatchdog {
    host: Arc<EngineWatchdogHost>,
    source: Arc<dyn MemorySource>,
    slot: Mutex<Option<Running>>,
}

impl MemoryWatchdog {
    pub(crate) fn for_engine(
        table: Arc<ConnTable>,
        tunnel: Tunnel,
        pressure: Arc<PressureArbiter>,
        tasks: Tasks,
    ) -> Self {
        Self::new(
            EngineWatchdogHost {
                table,
                tunnel,
                pressure,
                tasks,
            },
            Arc::new(PlatformMemory),
        )
    }

    pub(super) fn new(host: EngineWatchdogHost, source: Arc<dyn MemorySource>) -> Self {
        Self {
            host: Arc::new(host),
            source,
            slot: Mutex::new(None),
        }
    }

    pub(crate) fn active_config(&self) -> Option<WatchdogConfig> {
        lock(&self.slot).as_ref().map(|live| live.config)
    }

    /// `None` is a state in which no watchdog runs. One already running the same configuration
    /// is kept without probing again.
    pub(crate) fn prepare(&self, config: Option<WatchdogConfig>) -> WatchdogPlan {
        let Some(config) = config else {
            return WatchdogPlan::Stop;
        };
        if self.active_config() == Some(config) {
            return WatchdogPlan::Keep;
        }
        match ActivePolicy::select(config, || self.source.available_supported()) {
            PolicyResolution::Run(policy) => WatchdogPlan::Start(config, policy),
            PolicyResolution::Disable => WatchdogPlan::Stop,
            PolicyResolution::Unavailable => {
                tracing::warn!(
                    "[OOM] the candidate configuration cannot start the watchdog: available memory \
                     is unreadable or unsupported here (set memory-limit)"
                );
                WatchdogPlan::Stop
            }
        }
    }

    /// Stops what `plan` does not keep and withdraws its pressure.
    pub(crate) fn retire(&self, plan: &WatchdogPlan) {
        if !matches!(plan, WatchdogPlan::Keep) {
            self.stop();
        }
    }

    pub(crate) fn start(&self, plan: WatchdogPlan) {
        if let WatchdogPlan::Start(config, policy) = plan {
            let running = self.spawn(config, policy);
            *lock(&self.slot) = Some(running);
        }
    }

    pub(crate) fn apply(&self, config: Option<WatchdogConfig>) {
        let plan = self.prepare(config);
        self.retire(&plan);
        self.start(plan);
    }

    pub(crate) fn stop(&self) {
        if let Some(live) = lock(&self.slot).take() {
            self.host.pressure.retire_watchdog(&live.stop);
        }
    }

    fn spawn(&self, config: WatchdogConfig, policy: ActivePolicy) -> Running {
        let stop = CancellationToken::new();
        let wake = Arc::new(Notify::new());
        self.host.tasks.spawn_to_end(run_loop(RunArgs {
            host: Arc::clone(&self.host),
            source: Arc::clone(&self.source),
            config,
            policy,
            stop: stop.clone(),
            wake: Arc::clone(&wake),
        }));
        Running { config, stop, wake }
    }

    pub(crate) fn notify_external_pressure(&self) {
        if let Some(live) = lock(&self.slot).as_ref() {
            live.wake.notify_one();
        }
    }
}
