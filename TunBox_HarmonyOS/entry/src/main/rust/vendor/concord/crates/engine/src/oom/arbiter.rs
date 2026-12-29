//! The process's memory pressure: the host's signals and the watchdog's reading, published as
//! one value while the engine's lifetime is open.

use std::num::NonZeroU8;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::pressure::{MemoryPressure, PressurePublisher};
use concord_common::sync::lock;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::engine::{Claim, Lifetime, MitmService};

const PRESSURE_HOLD: Duration = Duration::from_secs(60);

fn host_to_pool_pressure(level: u8) -> MemoryPressure {
    match level {
        0 | 1 => MemoryPressure::None,
        2 => MemoryPressure::Warning,
        3..=u8::MAX => MemoryPressure::Critical,
    }
}

fn watchdog_to_mitm_level(level: MemoryPressure) -> u8 {
    match level {
        MemoryPressure::None => 0,
        MemoryPressure::Warning => 2,
        MemoryPressure::Critical => 3,
    }
}

struct HostHold {
    level: NonZeroU8,
    timer: CancellationToken,
}

impl Drop for HostHold {
    fn drop(&mut self) {
        self.timer.cancel();
    }
}

#[derive(Default)]
pub(super) struct Levels {
    host: Option<HostHold>,
    watchdog: MemoryPressure,
}

impl Levels {
    fn host_level(&self) -> u8 {
        self.host.as_ref().map_or(0, |hold| hold.level.get())
    }

    /// Holds `level` until its timer, which the returned token stops, lets it go; a signal below
    /// the level held changes nothing.
    fn hold_host(&mut self, level: u8) -> Option<CancellationToken> {
        let level = NonZeroU8::new(level).filter(|level| level.get() >= self.host_level())?;
        let timer = CancellationToken::new();
        self.host = Some(HostHold {
            level,
            timer: timer.clone(),
        });
        Some(timer)
    }

    fn effective_pool(&self) -> MemoryPressure {
        host_to_pool_pressure(self.host_level()).max(self.watchdog)
    }

    fn effective_mitm(&self) -> u8 {
        self.host_level().max(watchdog_to_mitm_level(self.watchdog))
    }
}

/// Every host or watchdog write checks the lifetime and lands in one hold of `levels`, which a
/// shutdown claims the lifetime in too: nothing admitted by that check happens after the claim.
pub(crate) struct PressureArbiter {
    lifetime: Arc<Lifetime>,
    levels: Mutex<Levels>,
    publisher: PressurePublisher,
    mitm: Arc<MitmService>,
    tasks: Tasks,
}

impl PressureArbiter {
    pub(crate) fn new(mitm: Arc<MitmService>, tasks: Tasks, lifetime: Arc<Lifetime>) -> Self {
        Self {
            lifetime,
            levels: Mutex::default(),
            publisher: PressurePublisher::new(),
            mitm,
            tasks,
        }
    }

    fn publish_locked(&self, levels: &Levels) {
        self.publisher.set(levels.effective_pool());
        self.mitm.apply_effective_pressure(levels.effective_mitm());
    }

    /// Claims the lifetime and clears in one hold of `levels`, after any action under way.
    pub(crate) fn seal(&self) -> Option<Claim> {
        let mut levels = lock(&self.levels);
        let claim = self.lifetime.claim()?;
        *levels = Levels::default();
        self.publish_locked(&levels);
        Some(claim)
    }

    pub(crate) fn clear(&self) {
        let mut levels = lock(&self.levels);
        *levels = Levels::default();
        self.publish_locked(&levels);
    }

    pub(crate) fn install_mitm<T>(&self, swap: impl FnOnce(u8) -> T) -> T {
        let levels = lock(&self.levels);
        self.publisher.set(levels.effective_pool());
        swap(levels.effective_mitm())
    }

    /// The token check and synchronous effects share the lock used by revocation and `clear`.
    pub(super) fn with_watchdog_action<T>(
        &self,
        stop: &CancellationToken,
        action: impl FnOnce(&mut Levels) -> T,
    ) -> Option<T> {
        let mut levels = lock(&self.levels);
        if stop.is_cancelled() || !self.lifetime.is_open() {
            return None;
        }
        Some(action(&mut levels))
    }

    pub(super) fn write_watchdog_locked(&self, levels: &mut Levels, level: MemoryPressure) {
        levels.watchdog = level;
        self.publish_locked(levels);
    }

    pub(super) fn retire_watchdog(&self, stop: &CancellationToken) {
        let mut levels = lock(&self.levels);
        stop.cancel();
        self.write_watchdog_locked(&mut levels, MemoryPressure::None);
    }

    pub(crate) fn set_host_with_actions(
        self: &Arc<Self>,
        level: i32,
        on_high_pressure: impl FnOnce(),
    ) {
        let level = u8::try_from(level.clamp(0, 3)).unwrap_or(0);
        let held = {
            let mut levels = lock(&self.levels);
            if !self.lifetime.is_open() {
                return;
            }
            let held = levels
                .hold_host(level)
                .map(|stop| (Instant::now() + PRESSURE_HOLD, stop));
            self.publish_locked(&levels);
            held
        };
        if let Some((deadline, stop)) = held {
            self.tasks
                .spawn_to_end(run_host_hold_timer(Arc::downgrade(self), deadline, stop));
        }
        if level >= 2 {
            on_high_pressure();
        }
    }
}

async fn run_host_hold_timer(
    weak: Weak<PressureArbiter>,
    deadline: Instant,
    stop: CancellationToken,
) {
    if stop
        .run_until_cancelled(tokio::time::sleep_until(deadline))
        .await
        .is_none()
    {
        return;
    }
    let Some(arbiter) = weak.upgrade() else {
        return;
    };
    let mut levels = lock(&arbiter.levels);
    if !stop.is_cancelled() {
        levels.host = None;
        arbiter.publish_locked(&levels);
    }
}
