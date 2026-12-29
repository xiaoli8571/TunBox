use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use concord_common::sync::lock;

/// Maximum authenticated ClientHello randoms kept per JLS listener.
const REPLAY_CAPACITY: usize = 16_384;

/// Bounded capacity-only FIFO replay filter for authenticated JLS ClientHello randoms.
/// Outlives the server a reload replaces (reference-choices `JLS replay filter`).
#[derive(Default)]
pub struct JlsReplays(Mutex<Seen>);

impl JlsReplays {
    /// Records an authenticated ClientHello `random`. Returns `true` if fresh, or `false` if
    /// already present (caller falls back with zero server bytes).
    pub(super) fn record_authenticated(&self, random: [u8; 32]) -> bool {
        lock(&self.0).first(random)
    }

    #[cfg(test)]
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self(Mutex::new(Seen::new(capacity)))
    }
}

struct Seen {
    capacity: usize,
    order: VecDeque<[u8; 32]>,
    present: HashSet<[u8; 32]>,
}

impl Default for Seen {
    fn default() -> Self {
        Seen::new(REPLAY_CAPACITY)
    }
}

impl Seen {
    fn new(capacity: usize) -> Self {
        Seen {
            capacity,
            order: VecDeque::new(),
            present: HashSet::new(),
        }
    }

    fn first(&mut self, random: [u8; 32]) -> bool {
        if self.present.contains(&random) {
            return false;
        }
        if self.order.len() >= self.capacity
            && let Some(old) = self.order.pop_front()
        {
            self.present.remove(&old);
        }
        self.present.insert(random);
        self.order.push_back(random);
        true
    }
}
