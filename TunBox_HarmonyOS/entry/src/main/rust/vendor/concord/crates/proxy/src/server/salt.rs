use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use crate::util::lock;

const MAX_SALTS: usize = 16_384;

#[derive(Default)]
struct Seen {
    set: HashSet<Arc<[u8]>>,
    order: VecDeque<Arc<[u8]>>,
}

/// Bounded FIFO filter of authenticated AEAD salts, held across reloads so a captured
/// connection cannot be replayed against a listener.
#[derive(Default)]
pub(super) struct SaltFilter(Mutex<Seen>);

impl SaltFilter {
    /// Records an authenticated salt. Returns `false` if the salt was already seen.
    pub(super) fn record(&self, salt: &[u8]) -> bool {
        let mut guard = lock(&self.0);
        if guard.set.contains(salt) {
            return false;
        }
        while guard.order.len() >= MAX_SALTS {
            if let Some(oldest) = guard.order.pop_front() {
                guard.set.remove(&oldest);
            }
        }
        let salt: Arc<[u8]> = salt.into();
        guard.set.insert(salt.clone());
        guard.order.push_back(salt);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salt_filter_rejects_duplicates_and_evicts_oldest_at_cap() {
        let salt = |n: usize| {
            let mut salt = [0u8; 16];
            salt[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
            salt
        };
        let filter = SaltFilter::default();
        assert!(filter.record(&salt(0)));
        assert!(!filter.record(&salt(0)));

        for n in 1..=MAX_SALTS {
            assert!(filter.record(&salt(n)));
        }
        assert!(!filter.record(&salt(1)));
        assert!(!filter.record(&salt(MAX_SALTS)));
        assert!(filter.record(&salt(0)));
    }
}
