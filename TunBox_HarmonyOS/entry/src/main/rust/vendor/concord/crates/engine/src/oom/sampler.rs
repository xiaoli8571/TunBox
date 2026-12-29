use std::sync::Arc;

use concord_common::pressure::MemoryPressure;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::host::EngineWatchdogHost;
use super::{
    ActivePolicy, MIN_INTERVAL, MemorySample, MemorySource, TickOutcome, TriggerAction,
    WatchdogConfig, WatchdogCore,
};

pub(super) struct RunArgs {
    pub(super) host: Arc<EngineWatchdogHost>,
    pub(super) source: Arc<dyn MemorySource>,
    pub(super) config: WatchdogConfig,
    pub(super) policy: ActivePolicy,
    pub(super) stop: CancellationToken,
    pub(super) wake: Arc<Notify>,
}

pub(super) async fn run_loop(args: RunArgs) {
    let mut core = WatchdogCore::with_policy(args.config, args.policy);
    tracing::info!(
        policy = ?core.policy(),
        report_only = args.config.report_only,
        "[OOM] memory watchdog started"
    );
    let mut wait = MIN_INTERVAL;
    loop {
        tokio::select! {
            biased;
            () = args.stop.cancelled() => break,
            () = args.wake.notified() => core.notify_external_pressure(),
            () = tokio::time::sleep(wait) => {}
        }
        let sample = args.source.sample();
        let pressure = &args.host.pressure;
        let Some((connections, outcome)) = pressure.with_watchdog_action(&args.stop, |levels| {
            let connections = args.host.table.len();
            let outcome = core.tick(Instant::now(), sample, connections);
            pressure.write_watchdog_locked(levels, outcome.pressure);
            args.host.apply_outcome(outcome);
            (connections, outcome)
        }) else {
            wait = MIN_INTERVAL;
            continue;
        };
        log_tick(core.policy(), sample, connections, outcome);
        wait = outcome.next_interval;
    }
}

fn log_tick(policy: ActivePolicy, sample: MemorySample, connections: usize, outcome: TickOutcome) {
    let limit = policy.limit();
    match outcome.trigger {
        Some(TriggerAction::Report(reason)) => tracing::warn!(
            reason = reason.as_str(),
            usage = ?sample.usage,
            available = ?sample.available,
            ?limit,
            connections,
            "[OOM] memory limit triggered (report-only); keeping active connections"
        ),
        Some(TriggerAction::Enforce(reason)) => tracing::error!(
            reason = reason.as_str(),
            usage = ?sample.usage,
            available = ?sample.available,
            ?limit,
            closed_connections = connections,
            "[OOM] memory watchdog triggered; closed connections and released caches"
        ),
        None if outcome.prev_pressure != outcome.pressure => match outcome.pressure {
            MemoryPressure::Warning => tracing::warn!(
                usage = ?sample.usage,
                available = ?sample.available,
                ?limit,
                connections,
                "[OOM] memory pressure armed; shedding shared pools and MITM bodies"
            ),
            MemoryPressure::None => tracing::info!(
                usage = ?sample.usage,
                available = ?sample.available,
                "[OOM] memory pressure eased"
            ),
            MemoryPressure::Critical => {}
        },
        None => {}
    }
}
