use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::sync::lock;

/// Process-wide memory pressure level observed by buffer pools, aligned with
/// `sing-tun/stack.go` (`MemoryPressureNone / Warning / Critical`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryPressure {
    #[default]
    None = 0,
    Warning = 1,
    Critical = 2,
}

#[cfg(any(test, feature = "testing"))]
impl MemoryPressure {
    fn from_u8(raw: u8) -> Self {
        match raw {
            0 => MemoryPressure::None,
            1 => MemoryPressure::Warning,
            _ => MemoryPressure::Critical,
        }
    }
}

static PRESSURE: AtomicU8 = AtomicU8::new(0);
static NEXT_PUBLISHER: AtomicU64 = AtomicU64::new(1);
static PUBLISHERS: Mutex<BTreeMap<u64, MemoryPressure>> = Mutex::new(BTreeMap::new());

fn update_slot(id: u64, pressure: MemoryPressure) {
    let mut table = lock(&PUBLISHERS);
    if pressure == MemoryPressure::None {
        table.remove(&id);
    } else {
        table.insert(id, pressure);
    }
    let effective = table
        .values()
        .copied()
        .max()
        .unwrap_or(MemoryPressure::None);
    PRESSURE.store(effective as u8, Ordering::Relaxed);
}

/// Owned slot in the process-wide memory pressure arbiter. Each `Engine` owns one so concurrent
/// engines cannot overwrite or clear each other's active pressure, while the hot path
/// [`under_memory_pressure`] remains a single atomic load.
pub struct PressurePublisher {
    id: u64,
}

impl Default for PressurePublisher {
    fn default() -> Self {
        Self::new()
    }
}

impl PressurePublisher {
    pub fn new() -> Self {
        let id = NEXT_PUBLISHER.fetch_add(1, Ordering::Relaxed);
        Self { id }
    }

    pub fn set(&self, pressure: MemoryPressure) {
        update_slot(self.id, pressure);
    }
}

impl Drop for PressurePublisher {
    fn drop(&mut self) {
        update_slot(self.id, MemoryPressure::None);
    }
}

#[cfg(any(test, feature = "testing"))]
#[inline]
pub fn memory_pressure() -> MemoryPressure {
    MemoryPressure::from_u8(PRESSURE.load(Ordering::Relaxed))
}

#[inline]
pub fn under_memory_pressure() -> bool {
    PRESSURE.load(Ordering::Relaxed) != 0
}

#[cfg(test)]
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressure_round_trips() {
        let _guard = crate::sync::lock(&TEST_LOCK);
        let publisher = PressurePublisher::new();
        publisher.set(MemoryPressure::Warning);
        assert_eq!(memory_pressure(), MemoryPressure::Warning);
        assert!(under_memory_pressure());
        publisher.set(MemoryPressure::Critical);
        assert_eq!(memory_pressure(), MemoryPressure::Critical);
        assert!(under_memory_pressure());
        publisher.set(MemoryPressure::None);
        assert_eq!(memory_pressure(), MemoryPressure::None);
        assert!(!under_memory_pressure());
    }

    #[test]
    fn publishers_combine_maximum_and_do_not_clear_each_other() {
        let _guard = crate::sync::lock(&TEST_LOCK);
        let a = PressurePublisher::new();
        let b = PressurePublisher::new();
        a.set(MemoryPressure::Warning);
        assert_eq!(memory_pressure(), MemoryPressure::Warning);
        // Clearing an inactive publisher must leave `a`'s pressure intact.
        b.set(MemoryPressure::None);
        assert_eq!(memory_pressure(), MemoryPressure::Warning);
        // Dropping `b` must not clear `a`.
        drop(b);
        assert_eq!(memory_pressure(), MemoryPressure::Warning);
        let c = PressurePublisher::new();
        c.set(MemoryPressure::Critical);
        assert_eq!(memory_pressure(), MemoryPressure::Critical);
        // Dropping `c` falls back to `a`'s active Warning rather than None.
        drop(c);
        assert_eq!(memory_pressure(), MemoryPressure::Warning);
        drop(a);
        assert_eq!(memory_pressure(), MemoryPressure::None);
    }
}
