use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::SystemTime;

use concord_common::{TestUrl, sync::lock};

const HISTORY: usize = 10;
pub const NOT_ALIVE: u16 = 0xffff;

/// An empty list accepts every status, which is what `*` and the empty string mean.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusRanges(Vec<(u16, u16)>);

impl StatusRanges {
    pub fn parse(text: &str) -> Option<Self> {
        concord_config::net::parse_unsigned_ranges(text)
            .ok()
            .map(StatusRanges)
    }

    pub fn accepts(&self, status: u16) -> bool {
        self.0.is_empty() || self.0.iter().any(|(lo, hi)| (*lo..=*hi).contains(&status))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelayRecord {
    pub time: SystemTime,
    pub delay: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlHealth {
    pub url: String,
    pub alive: bool,
    pub history: Vec<DelayRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthSnapshot {
    pub alive: bool,
    pub history: Vec<DelayRecord>,
    pub extra: Vec<UrlHealth>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Delays {
    pub median: u16,
    /// The middle result, or the lower of the two middle ones: slow results stay out of it until they
    /// are more than half.
    pub low_median: u16,
    /// Slow in a full history only when at least three results are.
    pub third_slowest: u16,
}

#[derive(Debug)]
struct State {
    alive: bool,
    history: VecDeque<DelayRecord>,
}

impl State {
    fn new() -> Self {
        State {
            alive: true,
            history: VecDeque::new(),
        }
    }

    /// Room is taken on the first result: most of a very large profile is never tested.
    fn put(&mut self, record: DelayRecord) {
        if self.history.len() >= HISTORY {
            self.history.pop_front();
        }
        self.history.reserve_exact(HISTORY - self.history.len());
        self.history.push_back(record);
    }
}

/// URLs one node keeps a history for beyond those its config checks.
const MAX_ASKED_URLS: usize = 16;

/// Whose URL a result is for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum History {
    /// One the config tests this node at.
    Configured,
    /// One only a caller chose: the one tested longest ago makes room.
    Manual,
}

pub(crate) enum ProbeResult {
    Failed,
    Completed { delay: u16, matched: bool },
}

#[derive(Debug)]
struct Inner {
    global: State,
    /// The `Manual` URLs in `extra`, least recently tested first.
    asked: VecDeque<TestUrl>,
    extra: HashMap<TestUrl, State>,
}

/// Per-group health generation and background-refresh dirty flag updated synchronously when any
/// watched member records a test result (`epoch` invalidates url-test/Smart caches; `dirty` marks
/// the group for `Outbounds::refresh_dirty_picks` and is consumed via `take_dirty`).
#[derive(Debug, Default)]
pub(crate) struct HealthWatch {
    epoch: AtomicU64,
    dirty: AtomicBool,
}

impl HealthWatch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn notify(&self) {
        self.epoch.fetch_add(1, Ordering::Release);
        self.dirty.store(true, Ordering::Release);
    }

    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }
}

/// Results hang on the node that was tested, so a provider replacing the node
/// behind a name leaves the old result with the old node.
#[derive(Debug)]
pub struct NodeHealth {
    inner: Mutex<Inner>,
    watchers: Mutex<Vec<(Weak<HealthWatch>, usize)>>,
}

impl Default for NodeHealth {
    fn default() -> Self {
        NodeHealth {
            inner: Mutex::new(Inner {
                global: State::new(),
                asked: VecDeque::new(),
                extra: HashMap::new(),
            }),
            watchers: Mutex::new(Vec::new()),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static LOCK_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_lock_calls() -> usize {
    LOCK_CALLS.with(|calls| calls.replace(0))
}

impl Inner {
    /// A URL the config has tested stays; `Manual` ones share `MAX_ASKED_URLS` places.
    fn admit(&mut self, history: History, url: &TestUrl) {
        let place = self.asked.iter().position(|asked| asked == url);
        match (history, place) {
            (History::Configured, Some(place)) => {
                self.asked.remove(place);
            }
            (History::Configured, None) => {}
            (History::Manual, Some(place)) => {
                self.asked.remove(place);
                self.asked.push_back(url.clone());
            }
            (History::Manual, None) if !self.extra.contains_key(url) => {
                if self.asked.len() >= MAX_ASKED_URLS
                    && let Some(oldest) = self.asked.pop_front()
                {
                    self.extra.remove(&oldest);
                }
                self.asked.push_back(url.clone());
            }
            (History::Manual, None) => {}
        }
    }
}

impl NodeHealth {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        #[cfg(test)]
        LOCK_CALLS.with(|calls| calls.set(calls.get() + 1));
        lock(&self.inner)
    }

    pub fn alive_for(&self, url: &TestUrl) -> bool {
        let inner = self.lock();
        match inner.extra.get(url) {
            Some(state) => state.alive,
            None => inner.global.alive,
        }
    }

    /// `NOT_ALIVE` when the node is dead or has no result at that URL, so the
    /// fastest node is the smallest value.
    pub fn last_delay_for(&self, url: &TestUrl) -> u16 {
        let inner = self.lock();
        let Some(state) = inner.extra.get(url) else {
            return NOT_ALIVE;
        };
        match state.history.back() {
            Some(record) if state.alive && record.delay != 0 => record.delay,
            _ => NOT_ALIVE,
        }
    }

    pub(crate) fn delays_for(&self, url: &TestUrl) -> Option<Delays> {
        let inner = self.lock();
        let state = inner.extra.get(url)?;
        let mut buffer = [0u16; HISTORY];
        let mut count = 0;
        for record in state.history.iter().filter(|record| record.delay != 0) {
            if let Some(slot) = buffer.get_mut(count) {
                *slot = record.delay;
                count += 1;
            }
        }
        let delays = buffer.get_mut(..count)?;
        delays.sort_unstable();
        let high = *delays.get(count / 2)?;
        let low_median = *delays.get(count.checked_sub(1)? / 2)?;
        Some(Delays {
            median: u16::try_from((u32::from(low_median) + u32::from(high)) / 2).ok()?,
            low_median,
            third_slowest: delays.get(count.saturating_sub(3)).copied().unwrap_or(high),
        })
    }

    /// The global state and each tested URL's, URLs in sorted order.
    pub fn snapshot(&self) -> HealthSnapshot {
        let inner = self.lock();
        let mut extra: Vec<UrlHealth> = inner
            .extra
            .iter()
            .map(|(url, state)| UrlHealth {
                url: url.to_string(),
                alive: state.alive,
                history: state.history.iter().copied().collect(),
            })
            .collect();
        extra.sort_by(|a, b| a.url.cmp(&b.url));
        HealthSnapshot {
            alive: inner.global.alive,
            history: inner.global.history.iter().copied().collect(),
            extra,
        }
    }

    pub(crate) fn watch(&self, watcher: &Arc<HealthWatch>) {
        let weak = Arc::downgrade(watcher);
        let mut watchers = lock(&self.watchers);
        for (existing, count) in watchers.iter_mut() {
            if existing.ptr_eq(&weak) {
                *count += 1;
                return;
            }
        }
        watchers.push((weak, 1));
    }

    pub(crate) fn unwatch(&self, watcher: &Arc<HealthWatch>) {
        let weak = Arc::downgrade(watcher);
        let mut watchers = lock(&self.watchers);
        let mut index = 0;
        while index < watchers.len() {
            let remove = match watchers.get_mut(index) {
                Some((existing, count)) if existing.ptr_eq(&weak) => {
                    *count = count.saturating_sub(1);
                    *count == 0
                }
                Some((existing, _)) => existing.strong_count() == 0,
                None => break,
            };
            if remove {
                watchers.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    pub(crate) fn record(&self, history: History, url: &TestUrl, result: ProbeResult) {
        let (delay, alive, matched) = match result {
            ProbeResult::Failed => (0, false, false),
            ProbeResult::Completed { delay, matched } => (delay, true, matched),
        };
        let record = DelayRecord {
            time: SystemTime::now(),
            delay,
        };
        {
            let mut inner = self.lock();
            inner.global.alive = alive;
            inner.global.put(record);
            inner.admit(history, url);
            let state = inner.extra.entry(url.clone()).or_insert_with(State::new);
            state.alive = matched;
            state.put(DelayRecord {
                delay: if matched { delay } else { 0 },
                ..record
            });
        }
        let mut watchers = lock(&self.watchers);
        let mut index = 0;
        while index < watchers.len() {
            let live = watchers.get(index).and_then(|(weak, _)| weak.upgrade());
            match live {
                Some(watcher) => {
                    watcher.notify();
                    index += 1;
                }
                None => {
                    watchers.swap_remove(index);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Millis(u16),
    TimedOut,
    Failed,
}

impl Outcome {
    /// `-1` for a timeout and `-2` for a failure, which the host tells apart.
    pub fn value(self) -> i32 {
        match self {
            Outcome::Millis(ms) => i32::from(ms),
            Outcome::TimedOut => -1,
            Outcome::Failed => -2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::tests::{completed, key};

    #[test]
    fn ranges_follow_the_expected_status_grammar() {
        let cases = [
            ("", 500, true),
            ("*", 500, true),
            ("200", 200, true),
            ("200", 204, false),
            ("200/302", 302, true),
            ("200,204,401-429", 404, true),
            ("200,204,401-429", 430, false),
            (" 200 / 301-302 ", 301, true),
            ("300-200", 250, true),
            ("300-200", 301, false),
            ("[200]", 200, true),
            ("[200]", 204, false),
        ];
        for (text, status, want) in cases {
            let ranges = StatusRanges::parse(text).unwrap();
            assert_eq!(ranges.accepts(status), want, "{text:?} accepts {status}");
        }
        assert!(StatusRanges::parse("20x").is_none());
        assert!(StatusRanges::parse("+200").is_none());
        assert!(StatusRanges::parse("70000").is_none());
    }

    #[test]
    fn a_node_is_alive_until_a_test_says_otherwise() {
        let watch = HealthWatch::new();
        let health = NodeHealth::default();
        health.watch(&watch);
        assert!(health.alive_for(&key("u")));
        assert_eq!(health.last_delay_for(&key("u")), NOT_ALIVE);

        health.record(History::Configured, &key("u"), completed(120));
        assert!(health.alive_for(&key("u")));
        assert_eq!(health.last_delay_for(&key("u")), 120);
        assert!(
            health.alive_for(&key("other")),
            "an untested URL follows the global state"
        );

        health.record(History::Configured, &key("u"), ProbeResult::Failed);
        assert!(!health.alive_for(&key("u")));
        assert!(!health.alive_for(&key("other")));
        assert_eq!(health.last_delay_for(&key("u")), NOT_ALIVE);
        assert_eq!(watch.epoch(), 2);
    }

    #[test]
    fn an_unexpected_status_kills_only_that_url() {
        let health = NodeHealth::default();
        let url = key("u");
        health.record(
            History::Configured,
            &url,
            ProbeResult::Completed {
                delay: 80,
                matched: false,
            },
        );
        assert!(!health.alive_for(&url));
        assert!(
            health.alive_for(&key("v")),
            "the global state saw a completed test"
        );
        let snapshot = health.snapshot();
        assert_eq!(snapshot.history.last().map(|r| r.delay), Some(80));
        assert_eq!(snapshot.extra[0].history.last().map(|r| r.delay), Some(0));
    }

    #[test]
    fn asked_urls_are_bounded_and_checked_ones_stay() {
        let health = NodeHealth::default();
        health.record(History::Configured, &key("checked"), completed(1));
        health.record(History::Manual, &key("checked"), completed(2));
        for i in (0..MAX_ASKED_URLS).chain([0, MAX_ASKED_URLS]) {
            health.record(History::Manual, &key(&format!("asked{i}")), completed(1));
        }
        let snapshot = health.snapshot();
        let has = |url| {
            snapshot
                .extra
                .iter()
                .any(|entry| entry.url == url && !entry.history.is_empty())
        };
        assert_eq!(snapshot.extra.len(), MAX_ASKED_URLS + 1);
        assert!(has("asked0"));
        assert!(!has("asked1"));
        assert!(has("checked"));
    }

    #[test]
    fn history_keeps_the_last_ten() {
        let health = NodeHealth::default();
        for i in 1..=15 {
            health.record(History::Configured, &key("u"), completed(i));
        }
        let history = health.snapshot().history;
        assert_eq!(history.len(), 10);
        assert_eq!(history.first().map(|r| r.delay), Some(6));
    }
}
