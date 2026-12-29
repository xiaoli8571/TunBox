//! Process-level memory watchdog aligned with `sing-box v1.15.0-alpha.13`
//! `service/oomkiller/{policy,timer,timer_darwin}.go`.
//!
//! Disabled by default (matching `sing-box` CLI requiring explicit `services: oom-killer`).
//! Enabled when configured via `memory-watchdog`, `memory-limit`, `memory-safety-margin`, or
//! `memory-report-only`, and active only while the engine is running.
//!
//! Deliberate Rust runtime difference: `sing-box` `timer.go:269-307` checks Go GC cycles
//! (`runtime/metrics` `/gc/cycles/total:gc-cycles`), goroutine count shrinkage, and connection
//! count shrinkage before idle memory release; Rust has neither Go GC cycles nor goroutines, so
//! idle release triggers on connection-count shrinkage within the `resume` zone.

use std::time::Duration;

use concord_common::pressure::MemoryPressure;
use tokio::time::Instant;

mod arbiter;
mod host;
mod sampler;
mod watchdog;
pub(crate) use arbiter::PressureArbiter;
pub(crate) use watchdog::MemoryWatchdog;

// Adaptive timer and threshold constants from `sing-box v1.15.0-alpha.13`
// `service/oomkiller/timer.go:22-30` (each registered in `.agents/reference-choices.md`).
pub(crate) const MIN_INTERVAL: Duration = Duration::from_millis(100);
pub(crate) const MAX_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const RELEASE_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const RELEASE_SHRINK_FLOOR: usize = 16;
pub(crate) const RELEASE_SHRINK_DIVISOR: usize = 10;
pub(crate) const MAX_RATE_LOOKAHEAD: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_SAFETY_MARGIN: u64 = 5 * 1024 * 1024;
pub(crate) const AVAILABLE_TRIGGER_MARGIN_MIN: u64 = 32 * 1024 * 1024;
pub(crate) const AVAILABLE_TRIGGER_MARGIN_MAX: u64 = 128 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WatchdogConfig {
    pub enabled: bool,
    pub memory_limit: u64,
    pub safety_margin: u64,
    pub report_only: bool,
}

impl WatchdogConfig {
    /// Precedence: host explicit patch > startup CLI or the host profile's budget > profile YAML.
    pub fn from_sources(
        host: &concord_common::CoreOptions,
        cli: &concord_common::CoreOptions,
        general: &concord_config::general::General,
    ) -> Self {
        fn pick<T: Copy>(h: Option<T>, c: Option<T>, y: T, ok: fn(T) -> bool) -> T {
            [h, c].into_iter().flatten().find(|&v| ok(v)).unwrap_or(y)
        }
        let pos = |h, c, y| pick(h, c, y, |v: u64| v > 0);
        let on = |h, c, y| pick(h, c, y, |v: bool| v);
        let memory_limit = pos(host.memory_limit, cli.memory_limit, general.memory_limit);
        let safety_margin = pos(
            host.memory_safety_margin,
            cli.memory_safety_margin,
            general.memory_safety_margin,
        );
        let report_only = on(
            host.memory_report_only,
            cli.memory_report_only,
            general.memory_report_only,
        );
        let explicit = on(
            host.memory_watchdog,
            cli.memory_watchdog,
            general.memory_watchdog,
        );
        Self {
            enabled: explicit || memory_limit > 0 || safety_margin > 0 || report_only,
            memory_limit,
            safety_margin,
            report_only,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyResolution {
    Disable,
    Run(ActivePolicy),
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivePolicy {
    MemoryLimit(u64),
    Available,
}

impl ActivePolicy {
    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/policy.go:44-62`. Its iOS NetworkExtension
    /// mode needs no branch here: that host's profile carries the limit.
    pub(crate) fn select(
        config: WatchdogConfig,
        available_supported: impl FnOnce() -> bool,
    ) -> PolicyResolution {
        if !config.enabled {
            return PolicyResolution::Disable;
        }
        if config.memory_limit > 0 {
            return PolicyResolution::Run(ActivePolicy::MemoryLimit(config.memory_limit));
        }
        if available_supported() {
            PolicyResolution::Run(ActivePolicy::Available)
        } else {
            PolicyResolution::Unavailable
        }
    }

    pub(crate) fn limit(self) -> Option<u64> {
        match self {
            ActivePolicy::MemoryLimit(limit) => Some(limit),
            ActivePolicy::Available => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WatchdogState {
    Normal,
    Armed,
    Triggered,
}

impl WatchdogState {
    fn pressure(self) -> MemoryPressure {
        match self {
            WatchdogState::Normal => MemoryPressure::None,
            WatchdogState::Armed => MemoryPressure::Warning,
            WatchdogState::Triggered => MemoryPressure::Critical,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriggerReason {
    Threshold,
    Rate,
}

impl TriggerReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            TriggerReason::Threshold => "threshold",
            TriggerReason::Rate => "rate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MemorySample {
    pub usage: Option<u64>,
    pub available: Option<u64>,
}

pub(crate) trait MemorySource: Send + Sync {
    fn available_supported(&self) -> bool;
    fn sample(&self) -> MemorySample;
}

struct PlatformMemory;

impl MemorySource for PlatformMemory {
    fn available_supported(&self) -> bool {
        concord_platform::available_memory().is_some()
    }

    fn sample(&self) -> MemorySample {
        MemorySample {
            usage: concord_platform::process_memory_footprint(),
            available: concord_platform::available_memory(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriggerAction {
    Report(TriggerReason),
    Enforce(TriggerReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TickOutcome {
    pub prev_pressure: MemoryPressure,
    pub pressure: MemoryPressure,
    pub trigger: Option<TriggerAction>,
    pub idle_release: bool,
    pub next_interval: Duration,
}

/// Pure, clock-injected watchdog state machine (`sing-box` `service/oomkiller/timer.go`).
pub(crate) struct WatchdogCore {
    config: WatchdogConfig,
    policy: ActivePolicy,
    state: WatchdogState,
    interval: Duration,
    baseline: Option<(Instant, u64)>,
    force_min_interval: bool,
    pending_pressure_baseline: bool,
    last_release: Option<Instant>,
    prev_connections: usize,
}

impl WatchdogCore {
    pub(crate) fn with_policy(config: WatchdogConfig, policy: ActivePolicy) -> Self {
        Self {
            config,
            policy,
            state: WatchdogState::Normal,
            interval: Duration::ZERO,
            baseline: None,
            force_min_interval: false,
            pending_pressure_baseline: false,
            last_release: None,
            prev_connections: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn new(config: WatchdogConfig, available_supported: bool) -> Self {
        let PolicyResolution::Run(policy) = ActivePolicy::select(config, || available_supported)
        else {
            panic!("test WatchdogCore::new requires a runnable policy");
        };
        Self::with_policy(config, policy)
    }

    pub(crate) fn policy(&self) -> ActivePolicy {
        self.policy
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> WatchdogState {
        self.state
    }

    /// External pressure signal (`core.setPressure(>= 2)`), matching `sing-box`
    /// `service/oomkiller/timer_darwin.go:5-16`.
    pub(crate) fn notify_external_pressure(&mut self) {
        self.force_min_interval = true;
        self.pending_pressure_baseline = true;
    }

    pub(crate) fn tick(
        &mut self,
        now: Instant,
        sample: MemorySample,
        connections: usize,
    ) -> TickOutcome {
        if self.pending_pressure_baseline {
            self.baseline = sample.usage.map(|usage| (now, usage));
            self.pending_pressure_baseline = false;
        }
        let prev_state = self.state;
        self.state = self.next_state(sample);
        if self.state == WatchdogState::Normal {
            self.force_min_interval = false;
            if let Some((base_at, _)) = self.baseline
                && now.saturating_duration_since(base_at) > MAX_INTERVAL
            {
                self.baseline = None;
            }
        }
        let next_interval = self.interval_for_state();
        let mut triggered =
            prev_state != WatchdogState::Triggered && self.state == WatchdogState::Triggered;
        let mut rate_triggered = false;
        if !triggered
            && let (Some(limit), Some(usage)) = (self.policy.limit(), sample.usage)
            && self.rate_exceeds(now, usage, limit, next_interval)
        {
            triggered = true;
            rate_triggered = true;
            self.state = WatchdogState::Triggered;
        }
        let pressure = self.state.pressure();
        let trigger = triggered.then(|| {
            let reason = if rate_triggered {
                TriggerReason::Rate
            } else {
                TriggerReason::Threshold
            };
            if self.config.report_only {
                TriggerAction::Report(reason)
            } else {
                TriggerAction::Enforce(reason)
            }
        });
        let idle_release = trigger.is_none() && self.check_idle_release(now, sample, connections);
        TickOutcome {
            prev_pressure: prev_state.pressure(),
            pressure,
            trigger,
            idle_release,
            next_interval,
        }
    }

    fn next_state(&self, sample: MemorySample) -> WatchdogState {
        let (should_trigger, should_arm) = match self.policy {
            ActivePolicy::MemoryLimit(limit) => {
                let Some(usage) = sample.usage else {
                    return self.state;
                };
                let (trigger, armed, _) = self.limit_thresholds(limit);
                (usage >= trigger, usage >= armed)
            }
            ActivePolicy::Available => {
                let Some(available) = sample.available else {
                    return self.state;
                };
                let (trigger, armed, _) = self.available_thresholds(sample.usage.unwrap_or(0));
                (available <= trigger, available <= armed)
            }
        };
        if self.state == WatchdogState::Triggered {
            if should_arm {
                WatchdogState::Triggered
            } else {
                WatchdogState::Normal
            }
        } else if should_trigger {
            WatchdogState::Triggered
        } else if should_arm {
            WatchdogState::Armed
        } else {
            WatchdogState::Normal
        }
    }

    fn below_resume(&self, sample: MemorySample) -> bool {
        match self.policy {
            ActivePolicy::MemoryLimit(limit) => {
                let Some(usage) = sample.usage else {
                    return true;
                };
                let (_, _, resume) = self.limit_thresholds(limit);
                usage < resume
            }
            ActivePolicy::Available => match sample.available {
                Some(available) => {
                    let (_, _, resume) = self.available_thresholds(sample.usage.unwrap_or(0));
                    available > resume
                }
                None => true,
            },
        }
    }

    fn limit_thresholds(&self, limit: u64) -> (u64, u64, u64) {
        let raw_margin = if self.config.safety_margin > 0 {
            self.config.safety_margin
        } else {
            DEFAULT_SAFETY_MARGIN
        };
        let margin = raw_margin.min(limit);
        let trigger = limit.saturating_sub(margin);
        let armed = limit.saturating_sub(margin.saturating_mul(2));
        let resume = limit.saturating_sub(margin.saturating_mul(4));
        (trigger, armed, resume)
    }

    fn available_thresholds(&self, usage: u64) -> (u64, u64, u64) {
        let margin = if self.config.safety_margin > 0 {
            self.config.safety_margin
        } else if usage == 0 {
            AVAILABLE_TRIGGER_MARGIN_MIN
        } else {
            (usage / 4).clamp(AVAILABLE_TRIGGER_MARGIN_MIN, AVAILABLE_TRIGGER_MARGIN_MAX)
        };
        (margin, margin.saturating_mul(2), margin.saturating_mul(4))
    }

    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/timer.go:210-225`:
    /// `(limit - usage) / ((usage - baseline) / elapsed) < min(2 * interval, 1 s)`.
    fn rate_exceeds(&self, now: Instant, usage: u64, limit: u64, interval: Duration) -> bool {
        let Some((base_at, base_usage)) = self.baseline else {
            return false;
        };
        let elapsed = now.saturating_duration_since(base_at);
        if elapsed < MIN_INTERVAL / 2 {
            return false;
        }
        if usage <= base_usage || usage >= limit {
            return false;
        }
        let delta = u128::from(usage - base_usage);
        let remaining = u128::from(limit - usage);
        let lookahead = interval.saturating_mul(2).min(MAX_RATE_LOOKAHEAD);
        remaining.saturating_mul(elapsed.as_nanos()) < delta.saturating_mul(lookahead.as_nanos())
    }

    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/timer.go:269-298` (connection-shrink path;
    /// Rust has neither Go GC cycles nor goroutines).
    fn check_idle_release(
        &mut self,
        now: Instant,
        sample: MemorySample,
        connections: usize,
    ) -> bool {
        let previous = self.prev_connections;
        self.prev_connections = connections;
        let shrank = previous.checked_sub(connections).is_some_and(|dropped| {
            dropped >= RELEASE_SHRINK_FLOOR.max(previous / RELEASE_SHRINK_DIVISOR)
        });
        if self.below_resume(sample)
            || self
                .last_release
                .is_some_and(|last| now.saturating_duration_since(last) < RELEASE_INTERVAL)
            || !shrank
        {
            return false;
        }
        self.last_release = Some(now);
        true
    }

    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/timer.go:406-418`.
    fn interval_for_state(&mut self) -> Duration {
        if self.force_min_interval || self.state != WatchdogState::Normal || self.baseline.is_some()
        {
            self.interval = MIN_INTERVAL;
        } else if self.interval.is_zero() {
            self.interval = MAX_INTERVAL;
        } else {
            self.interval = self.interval.saturating_mul(2).min(MAX_INTERVAL);
        }
        self.interval
    }
}

#[cfg(test)]
mod tests;
