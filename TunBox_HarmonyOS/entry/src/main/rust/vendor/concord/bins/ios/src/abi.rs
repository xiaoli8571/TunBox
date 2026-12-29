use std::num::{NonZeroU64, NonZeroUsize};
use std::panic::{AssertUnwindSafe, catch_unwind};

use concord_embed::{Log, Process};
use concord_engine::HostProfile;

use crate::core::{Core, DEFAULT_WORKERS};
use crate::log;

/// What the extension may choose for its core. A zero field keeps the core's own value.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConcordIosOptions {
    /// Runtime worker threads.
    pub worker_threads: u32,
    /// Bytes of memory the watchdog works to.
    pub memory_limit: u64,
    /// Bytes below `memory_limit` at which the watchdog triggers.
    pub memory_safety_margin: u64,
}

impl ConcordIosOptions {
    fn resolve(self) -> (HostProfile, NonZeroUsize) {
        let mut host = HostProfile::ios();
        if let Some(memory) = &mut host.resources.memory {
            if let Some(limit) = NonZeroU64::new(self.memory_limit) {
                memory.limit = limit;
            }
            if let Some(margin) = NonZeroU64::new(self.memory_safety_margin) {
                memory.safety_margin = margin;
            }
        }
        let workers = usize::try_from(self.worker_threads)
            .ok()
            .and_then(NonZeroUsize::new)
            .unwrap_or(DEFAULT_WORKERS);
        (host, workers)
    }
}

static CORE: Process<Core> = Process::new();

/// Starts the core, once per process; later calls only report whether it runs, whatever their
/// options. Null `options` is all zero. Returns 0 when the core runs, -1 when it could not start.
///
/// # Safety
/// `options` is null or points to a valid `ConcordIosOptions`; it is read before the call returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn concord_start(options: *const ConcordIosOptions) -> i32 {
    // SAFETY: forwarded from this function's contract.
    let options = unsafe { options.as_ref() }.copied().unwrap_or_default();
    let log = Log {
        info: log::info,
        error: log::error,
    };
    let build = move || {
        let (host, workers) = options.resolve();
        Core::new(host, workers)
    };
    if CORE.start(log, build) { 0 } else { -1 }
}

/// The system's memory pressure as `core.setPressure` takes it: 0 none, 2 warning, 3 critical.
/// Does nothing before the core runs.
#[unsafe(no_mangle)]
pub extern "C" fn concord_memory_pressure(level: i32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(core) = CORE.get() {
            core.set_pressure(level);
        }
    }));
}

#[cfg(test)]
mod tests {
    use concord_engine::MemoryBudget;

    use super::*;

    fn budget(limit: u64, safety_margin: u64) -> Option<MemoryBudget> {
        Some(MemoryBudget {
            limit: NonZeroU64::new(limit)?,
            safety_margin: NonZeroU64::new(safety_margin)?,
        })
    }

    #[test]
    fn zero_options_are_the_ios_profile_on_the_default_workers() {
        assert_eq!(
            ConcordIosOptions::default().resolve(),
            (HostProfile::ios(), DEFAULT_WORKERS)
        );
    }

    #[test]
    fn each_option_replaces_its_own_value() {
        let own = HostProfile::ios().resources.memory.unwrap();
        let (host, workers) = ConcordIosOptions {
            worker_threads: 3,
            memory_limit: 30 << 20,
            memory_safety_margin: 0,
        }
        .resolve();
        assert_eq!(workers.get(), 3);
        assert_eq!(
            host.resources.memory,
            budget(30 << 20, own.safety_margin.get())
        );

        let (host, workers) = ConcordIosOptions {
            memory_safety_margin: 4 << 20,
            ..Default::default()
        }
        .resolve();
        assert_eq!(workers, DEFAULT_WORKERS);
        assert_eq!(host.resources.memory, budget(own.limit.get(), 4 << 20));
    }
}
