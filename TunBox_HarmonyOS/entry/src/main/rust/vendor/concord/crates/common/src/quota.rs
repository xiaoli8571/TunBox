//! Lock-free `u64` counting and byte admission quota with RAII release.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic capacity limit shared by count or byte admissions; guards release on drop.
#[derive(Debug)]
pub struct Quota {
    limit: u64,
    used: AtomicU64,
}

impl Quota {
    pub const fn new(limit: u64) -> Self {
        Quota {
            limit,
            used: AtomicU64::new(0),
        }
    }

    pub const fn limit(&self) -> u64 {
        self.limit
    }

    #[cfg(test)]
    fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    pub fn try_acquire_owned(self: &Arc<Self>, amount: u64) -> Option<OwnedQuotaGuard> {
        self.try_reserve(amount).then(|| OwnedQuotaGuard {
            quota: Arc::clone(self),
            amount,
        })
    }

    fn try_reserve(&self, amount: u64) -> bool {
        if amount == 0 {
            return true;
        }
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(amount).filter(|&next| next <= self.limit)
            })
            .is_ok()
    }

    fn release(&self, amount: u64) {
        if amount > 0 {
            let prev = self.used.fetch_sub(amount, Ordering::AcqRel);
            debug_assert!(
                prev >= amount,
                "quota underflow: prev={prev} release={amount}"
            );
        }
    }
}

/// Owned admission guard that returns its reservation to [`Quota`] on drop.
#[must_use = "dropping an OwnedQuotaGuard immediately releases the reserved quota"]
#[derive(Debug)]
pub struct OwnedQuotaGuard {
    quota: Arc<Quota>,
    amount: u64,
}

impl OwnedQuotaGuard {
    /// Atomically adds `extra` units to this guard; leaves quota unchanged on failure.
    pub fn try_grow(&mut self, extra: u64) -> bool {
        if !self.quota.try_reserve(extra) {
            return false;
        }
        self.amount += extra;
        true
    }
}

impl Drop for OwnedQuotaGuard {
    fn drop(&mut self) {
        self.quota.release(self.amount);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    #[test]
    fn quota_boundaries_and_overflow() {
        let zero = Arc::new(Quota::new(0));
        assert_eq!(zero.limit(), 0);
        assert_eq!(zero.used(), 0);
        let g0 = zero
            .try_acquire_owned(0)
            .expect("zero amount always admitted");
        assert!(zero.try_acquire_owned(1).is_none());
        drop(g0);
        assert_eq!(zero.used(), 0);

        let max = Arc::new(Quota::new(u64::MAX));
        let g1 = max.try_acquire_owned(u64::MAX - 1).unwrap();
        assert_eq!(max.used(), u64::MAX - 1);
        assert!(
            max.try_acquire_owned(2).is_none(),
            "must reject u64 overflow"
        );
        let g2 = max.try_acquire_owned(1).unwrap();
        assert_eq!(max.used(), u64::MAX);
        assert!(max.try_acquire_owned(1).is_none());
        drop(g1);
        drop(g2);
        assert_eq!(max.used(), 0);

        let q = Arc::new(Quota::new(10));
        let mut owned = q.try_acquire_owned(4).unwrap();
        assert_eq!(q.used(), 4);
        assert!(owned.try_grow(0));
        assert!(owned.try_grow(6));
        assert_eq!(q.used(), 10);
        assert!(!owned.try_grow(1));
        assert!(!owned.try_grow(u64::MAX));
        assert_eq!(q.used(), 10);
        drop(owned);
        assert_eq!(q.used(), 0);
    }

    #[test]
    fn quota_concurrent_barrier_never_exceeds_limit() {
        const THREADS: usize = 8;
        const ROUNDS: usize = 2_000;
        const LIMIT: u64 = 12;

        let quota = Arc::new(Quota::new(LIMIT));
        let barrier = Arc::new(Barrier::new(THREADS));
        let held = Arc::new(AtomicU64::new(0));
        let peak = Arc::new(AtomicU64::new(0));

        std::thread::scope(|scope| {
            for tid in 0..THREADS {
                let quota = Arc::clone(&quota);
                let barrier = Arc::clone(&barrier);
                let held = Arc::clone(&held);
                let peak = Arc::clone(&peak);
                scope.spawn(move || {
                    barrier.wait();
                    for step in 0..ROUNDS {
                        let base = ((tid + step) % 5 + 1) as u64;
                        if let Some(mut guard) = quota.try_acquire_owned(base) {
                            let mut cur_held = base;
                            let cur = held.fetch_add(base, Ordering::AcqRel) + base;
                            peak.fetch_max(cur, Ordering::AcqRel);
                            if step % 2 == 1 {
                                let extra = ((step % 4) + 1) as u64;
                                if guard.try_grow(extra) {
                                    cur_held += extra;
                                    let cur = held.fetch_add(extra, Ordering::AcqRel) + extra;
                                    peak.fetch_max(cur, Ordering::AcqRel);
                                }
                            }
                            assert!(quota.used() <= LIMIT);
                            held.fetch_sub(cur_held, Ordering::AcqRel);
                            drop(guard);
                        }
                    }
                });
            }
        });

        assert!(peak.load(Ordering::Acquire) <= LIMIT);
        assert!(peak.load(Ordering::Acquire) > 0);
        assert_eq!(held.load(Ordering::Acquire), 0);
        assert_eq!(quota.used(), 0);
    }
}
