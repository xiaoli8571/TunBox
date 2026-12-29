//! Counted from connection counters, never on the data path. One lock serializes every
//! sample with start and stop, and only the ledger decides which slot a sample lands in.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::ConnRecord;
use concord_common::sync::lock;
use dashmap::DashMap;

/// Every time zone offset is a multiple of it.
pub const SLOT_SECONDS: u64 = 15 * 60;

/// Past it new combinations are added up by direction alone.
const MAX_ENTRIES: usize = 32 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UsageKey {
    pub slot: u64,
    pub app: String,
    pub host: String,
    pub node: String,
    pub direct: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsageBytes {
    pub up: u64,
    pub down: u64,
}

impl UsageBytes {
    fn add(&mut self, other: UsageBytes) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }
}

#[derive(Default)]
pub(crate) struct UsageLedger {
    /// Every connection from `prepare` until its owner ends, listed or not.
    metered: DashMap<u64, Arc<ConnRecord>>,
    recording: Mutex<Option<Recording>>,
}

impl UsageLedger {
    pub(crate) fn enter(&self, record: &Arc<ConnRecord>) {
        self.metered.insert(record.seq, record.clone());
    }

    pub(crate) fn leave(&self, record: &ConnRecord) {
        let mut recording = lock(&self.recording);
        if let Some(recording) = recording.as_mut() {
            recording.advance(&self.metered);
            recording.count(record);
        }
        self.metered.remove(&record.seq);
    }

    pub(crate) fn start(&self, clock: fn() -> SystemTime) {
        let mut recording = lock(&self.recording);
        if recording.is_some() {
            return;
        }
        for entry in &self.metered {
            uncounted(entry.value());
        }
        *recording = Some(Recording {
            slot: slot_of(clock()),
            clock,
            tallies: Tallies::default(),
        });
    }

    pub(crate) fn stop(&self) {
        *lock(&self.recording) = None;
    }

    pub(crate) fn advance(&self) {
        if let Some(recording) = lock(&self.recording).as_mut() {
            recording.advance(&self.metered);
        }
    }

    pub(crate) fn take(&self, accept: impl FnMut(&UsageKey, UsageBytes) -> bool) {
        let mut recording = lock(&self.recording);
        let Some(recording) = recording.as_mut() else {
            return;
        };
        recording.advance(&self.metered);
        recording.sweep(&self.metered);
        recording.tallies.take(accept);
    }
}

struct Recording {
    clock: fn() -> SystemTime,
    /// Uncounted bytes go here, also when the first sample comes after the slot ended.
    slot: u64,
    tallies: Tallies,
}

impl Recording {
    fn advance(&mut self, metered: &DashMap<u64, Arc<ConnRecord>>) {
        let now = slot_of((self.clock)());
        if now != self.slot {
            self.sweep(metered);
            self.slot = now;
        }
    }

    fn sweep(&mut self, metered: &DashMap<u64, Arc<ConnRecord>>) {
        for entry in metered {
            self.count(entry.value());
        }
    }

    fn count(&mut self, record: &ConnRecord) {
        let bytes = uncounted(record);
        if bytes != UsageBytes::default() {
            self.tallies.add(key(record, self.slot), bytes);
        }
    }
}

#[derive(Default)]
struct Tallies {
    entries: HashMap<UsageKey, UsageBytes>,
    rest: [Option<(u64, UsageBytes)>; 2],
}

impl Tallies {
    fn add(&mut self, key: UsageKey, bytes: UsageBytes) {
        let full = self.entries.len() >= MAX_ENTRIES - self.rest.len();
        if full && !self.entries.contains_key(&key) {
            let rest = &mut self.rest[usize::from(key.direct)];
            let (_, sum) = rest.get_or_insert((key.slot, UsageBytes::default()));
            sum.add(bytes);
        } else {
            self.entries.entry(key).or_default().add(bytes);
        }
    }

    fn take(&mut self, mut accept: impl FnMut(&UsageKey, UsageBytes) -> bool) {
        self.entries.retain(|key, bytes| !accept(key, *bytes));
        for (direct, rest) in [false, true].into_iter().zip(&mut self.rest) {
            let Some((slot, bytes)) = *rest else {
                continue;
            };
            let key = UsageKey {
                slot,
                app: String::new(),
                host: String::new(),
                node: String::new(),
                direct,
            };
            if accept(&key, bytes) {
                *rest = None;
            }
        }
    }
}

fn uncounted(record: &ConnRecord) -> UsageBytes {
    let since = |total: &AtomicU64, counted: &AtomicU64| {
        let total = total.load(Ordering::Relaxed);
        total.saturating_sub(counted.swap(total, Ordering::Relaxed))
    };
    UsageBytes {
        up: since(&record.upload, &record.counted_upload),
        down: since(&record.download, &record.counted_download),
    }
}

fn slot_of(now: SystemTime) -> u64 {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    seconds - seconds % SLOT_SECONDS
}

fn key(record: &ConnRecord, slot: u64) -> UsageKey {
    let meta = &record.meta;
    let host = if !meta.host.is_empty() {
        meta.host.to_string()
    } else if !meta.sniff_host.is_empty() {
        meta.sniff_host.to_string()
    } else {
        meta.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
    };
    UsageKey {
        slot,
        app: meta.process.clone(),
        host,
        node: record
            .chains
            .first()
            .map(|node| node.to_string())
            .unwrap_or_default(),
        direct: record.direct,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_of(slot: u64, host: usize, direct: bool) -> UsageKey {
        UsageKey {
            slot,
            app: "app".into(),
            host: format!("{host}.example.com"),
            node: "HK".into(),
            direct,
        }
    }

    #[test]
    fn a_full_ledger_stays_at_its_cap_and_keeps_the_totals() {
        let one = UsageBytes { up: 1, down: 0 };
        let mut tallies = Tallies::default();
        for host in 0..MAX_ENTRIES {
            tallies.add(key_of(0, host, false), one);
        }
        for slot in 1..4 {
            for direct in [false, true] {
                tallies.add(key_of(slot * SLOT_SECONDS, 0, direct), one);
            }
        }

        let mut taken = Vec::new();
        tallies.take(|key, bytes| {
            taken.push((key.clone(), bytes));
            true
        });

        assert_eq!(taken.len(), MAX_ENTRIES);
        let up: u64 = taken.iter().map(|(_, bytes)| bytes.up).sum();
        assert_eq!(up, MAX_ENTRIES as u64 + 6);
        let mut rest: Vec<_> = taken
            .iter()
            .filter(|(key, _)| key.host.is_empty())
            .map(|(key, bytes)| (key.direct, key.slot, key.node.as_str(), bytes.up))
            .collect();
        rest.sort_unstable();
        assert_eq!(rest, [(false, 0, "", 5), (true, SLOT_SECONDS, "", 3)]);
    }
}
