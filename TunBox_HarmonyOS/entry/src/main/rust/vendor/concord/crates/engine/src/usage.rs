//! Hands the usage ledger to the host in batches. Nothing is written to disk: what the host
//! has not collected ends with the process.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_tunnel::{ConnTable, SLOT_SECONDS, UsageBytes, UsageKey};
use tokio_util::sync::{CancellationToken, DropGuard};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageEntry {
    pub slot: u64,
    pub app: String,
    pub domain: String,
    pub host: String,
    pub node: String,
    pub direct: bool,
    pub up: u64,
    pub down: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageBatch {
    pub id: u64,
    pub entries: Vec<UsageEntry>,
}

/// The lengths the host's wire format gives a batch, its entries joined by one separator.
pub trait UsageMeasure {
    fn empty_batch(&self, id: u64) -> usize;
    fn entry(&self, entry: &UsageEntry) -> usize;
}

struct Open {
    taken: Option<Arc<UsageBatch>>,
    _slots: DropGuard,
}

#[derive(Default)]
struct State {
    /// Outlives a stop, so no id comes back within the process.
    last_id: u64,
    open: Option<Open>,
}

pub(crate) struct UsageStore {
    clock: fn() -> SystemTime,
    state: Mutex<State>,
}

impl Default for UsageStore {
    fn default() -> Self {
        Self::new(SystemTime::now)
    }
}

impl UsageStore {
    fn new(clock: fn() -> SystemTime) -> Self {
        UsageStore {
            clock,
            state: Mutex::default(),
        }
    }

    pub(crate) fn take(
        &self,
        table: &Arc<ConnTable>,
        tasks: &Tasks,
        room: usize,
        wire: &dyn UsageMeasure,
    ) -> Option<Arc<UsageBatch>> {
        let mut state = lock(&self.state);
        let State { last_id, open } = &mut *state;
        let open = open.get_or_insert_with(|| self.start(table, tasks));
        if let Some(taken) = &open.taken {
            return Some(taken.clone());
        }
        let id = millis((self.clock)()).max(*last_id + 1);
        let entries = entries(table, room.saturating_sub(wire.empty_batch(id)), wire)?;
        if entries.is_empty() {
            return Some(Arc::default());
        }
        *last_id = id;
        let batch = Arc::new(UsageBatch { id, entries });
        open.taken = Some(batch.clone());
        Some(batch)
    }

    pub(crate) fn ack(&self, id: u64) {
        if let Some(open) = lock(&self.state).open.as_mut()
            && open.taken.as_ref().is_some_and(|taken| taken.id == id)
        {
            open.taken = None;
        }
    }

    pub(crate) fn stop(&self, table: &ConnTable) {
        let mut state = lock(&self.state);
        state.open = None;
        table.stop_usage();
    }

    fn start(&self, table: &Arc<ConnTable>, tasks: &Tasks) -> Open {
        table.start_usage(self.clock);
        let stop = CancellationToken::new();
        // Not tracked: it lives as long as the recording, which outlasts the engine's runs.
        drop(tasks.spawn_independent(close_each_slot(table.clone(), self.clock, stop.clone())));
        Open {
            taken: None,
            _slots: stop.drop_guard(),
        }
    }
}

/// Closes each slot as it ends, however rarely the host asks.
async fn close_each_slot(
    table: Arc<ConnTable>,
    clock: fn() -> SystemTime,
    stop: CancellationToken,
) {
    loop {
        let now = since_epoch(clock());
        let next = Duration::from_secs((now.as_secs() / SLOT_SECONDS + 1) * SLOT_SECONDS);
        let wait = next.saturating_sub(now);
        if stop
            .run_until_cancelled(tokio::time::sleep(wait))
            .await
            .is_none()
        {
            return;
        }
        table.advance_usage();
    }
}

/// Entries that add up to `room` bytes or less, the rest staying in the ledger. An entry
/// that alone is over it keeps its bytes and loses its names. `None`, with the ledger left
/// whole, when not even that fits.
fn entries(table: &ConnTable, room: usize, wire: &dyn UsageMeasure) -> Option<Vec<UsageEntry>> {
    let mut entries = Vec::new();
    let mut used = 0;
    let mut full = false;
    table.take_usage(|key, bytes| {
        if full {
            return false;
        }
        let mut entry = entry_of(key, bytes);
        let separator = usize::from(!entries.is_empty());
        let mut added = separator + wire.entry(&entry);
        if entries.is_empty() && added > room {
            entry.app.clear();
            entry.domain.clear();
            entry.host.clear();
            entry.node.clear();
            added = wire.entry(&entry);
        }
        full = used + added > room;
        if !full {
            used += added;
            entries.push(entry);
        }
        !full
    });
    (!full || !entries.is_empty()).then_some(entries)
}

fn entry_of(key: &UsageKey, bytes: UsageBytes) -> UsageEntry {
    UsageEntry {
        slot: key.slot,
        app: key.app.clone(),
        domain: domain_of(&key.host),
        host: key.host.clone(),
        node: key.node.clone(),
        direct: key.direct,
        up: bytes.up,
        down: bytes.down,
    }
}

fn domain_of(host: &str) -> String {
    if host.parse::<IpAddr>().is_ok() {
        return host.to_string();
    }
    concord_group::registrable_domain(host).unwrap_or_else(|| host.to_string())
}

fn since_epoch(now: SystemTime) -> Duration {
    now.duration_since(UNIX_EPOCH).unwrap_or_default()
}

fn millis(now: SystemTime) -> u64 {
    u64::try_from(since_epoch(now).as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    use concord_common::{ConnMeta, ConnRecord, Host, InboundInfo, InboundKind, Network, NullSink};
    use tokio::time::Instant;

    use super::*;

    const ROOM: usize = 1 << 20;

    struct Names;

    impl UsageMeasure for Names {
        fn empty_batch(&self, _id: u64) -> usize {
            0
        }

        fn entry(&self, entry: &UsageEntry) -> usize {
            1 + entry.host.len() + entry.node.len()
        }
    }

    fn take(store: &UsageStore, table: &Arc<ConnTable>, tasks: &Tasks) -> Arc<UsageBatch> {
        store.take(table, tasks, ROOM, &Names).unwrap()
    }

    fn record(host: &str, node: &str) -> Arc<ConnRecord> {
        let meta = ConnMeta {
            network: Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Socks5),
            src: "10.0.0.1:1000".parse().unwrap(),
            dst_ip: None,
            dst_port: 443,
            host: Host::from(host),
            sniff_host: Host::default(),
            dns_mode: None,
            uid: None,
            process: "app".into(),
            process_path: String::new(),
            remote_destination: String::new(),
            src_geoip: None,
            dst_geoip: None,
            src_asn: String::new(),
            dst_asn: String::new(),
            rematch_name: String::new(),
            special_rules: String::new(),
            special_proxy: String::new(),
        };
        Arc::new(ConnRecord::new(
            meta,
            Box::new([Arc::from(node)]),
            Box::new([Arc::from("")]),
            Arc::from("Match"),
            Arc::from(""),
            false,
            0,
        ))
    }

    fn setup() -> (Arc<ConnTable>, Tasks) {
        let tasks = Tasks::current(Default::default(), CancellationToken::new());
        let table = ConnTable::new(Arc::new(NullSink), tasks.clone());
        (table, tasks)
    }

    fn sizes(batch: &UsageBatch) -> Vec<(&str, u64, u64, u64)> {
        let mut sizes: Vec<_> = batch
            .entries
            .iter()
            .map(|entry| (entry.domain.as_str(), entry.slot, entry.up, entry.down))
            .collect();
        sizes.sort_unstable();
        sizes
    }

    fn bytes(batch: &UsageBatch) -> Vec<(&str, u64, u64)> {
        sizes(batch)
            .into_iter()
            .map(|(domain, _, up, down)| (domain, up, down))
            .collect()
    }

    #[tokio::test]
    async fn a_batch_repeats_until_acked_and_open_connections_are_counted_once() {
        let (table, tasks) = setup();
        let store = UsageStore::default();
        assert_eq!(take(&store, &table, &tasks).id, 0);

        let registration = table.register(record("a.example.com", "HK"), 0);
        registration.tracked().uploaded(3);
        registration.tracked().downloaded(5);
        let first = take(&store, &table, &tasks);
        assert_eq!(bytes(&first), [("example.com", 3, 5)]);

        registration.tracked().downloaded(7);
        drop(registration);
        assert_eq!(take(&store, &table, &tasks), first);

        store.ack(first.id);
        let second = take(&store, &table, &tasks);
        assert!(second.id > first.id);
        assert_eq!(bytes(&second), [("example.com", 0, 7)]);
        store.ack(second.id);
        assert_eq!(take(&store, &table, &tasks).id, 0);
    }

    #[tokio::test]
    async fn only_what_moves_while_recording_is_counted() {
        let (table, tasks) = setup();
        let store = UsageStore::default();
        let held = table.prepare(record("a.example.com", "HK"), 0);
        held.tracked().uploaded(100);
        assert_eq!(take(&store, &table, &tasks).id, 0);
        table.list(held.tracked());
        held.tracked().uploaded(3);
        let first = take(&store, &table, &tasks);
        assert_eq!(bytes(&first), [("example.com", 3, 0)]);

        let closed = table.register(record("b.example.org", "HK"), 0);
        closed.tracked().uploaded(9);
        drop(closed);
        store.stop(&table);
        store.stop(&table);
        held.tracked().uploaded(100);
        assert_eq!(take(&store, &table, &tasks).id, 0);
        held.tracked().uploaded(2);
        let second = take(&store, &table, &tasks);
        assert!(second.id > first.id);
        assert_eq!(bytes(&second), [("example.com", 2, 0)]);
    }

    #[tokio::test]
    async fn a_connection_never_listed_is_counted_when_it_ends() {
        let (table, tasks) = setup();
        let store = UsageStore::default();
        take(&store, &table, &tasks);

        let held = table.prepare(record("a.example.com", "HK"), 0);
        held.tracked().uploaded(4);
        drop(held);

        let batch = take(&store, &table, &tasks);
        assert_eq!(bytes(&batch), [("example.com", 4, 0)]);
    }

    static BEGAN: OnceLock<Instant> = OnceLock::new();
    static JUMPED: AtomicU64 = AtomicU64::new(0);

    fn wall_clock() -> SystemTime {
        let seconds = 1000 * SLOT_SECONDS + 60 + JUMPED.load(Ordering::Relaxed);
        let ran = BEGAN.get_or_init(Instant::now).elapsed();
        UNIX_EPOCH + Duration::from_secs(seconds) + ran
    }

    #[tokio::test(start_paused = true)]
    async fn the_slot_that_ends_gets_what_was_not_yet_counted() {
        let (table, tasks) = setup();
        let store = UsageStore::new(wall_clock);
        let registration = table.register(record("a.example.com", "HK"), 0);
        take(&store, &table, &tasks);
        let slot = |index: u64| (1000 + index) * SLOT_SECONDS;
        let one_slot = Duration::from_secs(SLOT_SECONDS);

        registration.tracked().uploaded(3);
        tokio::time::sleep(one_slot).await;
        registration.tracked().uploaded(4);
        tokio::time::sleep(one_slot).await;
        registration.tracked().uploaded(5);
        // The wall clock passes the next boundary before the slot task wakes.
        JUMPED.store(SLOT_SECONDS, Ordering::Relaxed);
        let batch = take(&store, &table, &tasks);

        assert_eq!(
            sizes(&batch),
            [
                ("example.com", slot(0), 3, 0),
                ("example.com", slot(1), 4, 0),
                ("example.com", slot(2), 5, 0),
            ]
        );
        store.ack(batch.id);
        registration.tracked().uploaded(6);
        let next = take(&store, &table, &tasks);
        assert_eq!(sizes(&next), [("example.com", slot(3), 6, 0)]);
    }

    #[tokio::test]
    async fn a_batch_stops_at_its_budget_and_the_rest_follows() {
        let (table, tasks) = setup();
        let store = UsageStore::default();
        take(&store, &table, &tasks);
        for host in ["a.example.com", "b.example.org", "c.example.net"] {
            table.register(record(host, "HK"), 0).tracked().uploaded(1);
        }
        let one = Names.entry(&entry_of(
            &UsageKey {
                slot: 0,
                app: String::new(),
                host: "a.example.com".into(),
                node: "HK".into(),
                direct: false,
            },
            UsageBytes::default(),
        ));

        assert!(store.take(&table, &tasks, 0, &Names).is_none());
        let mut domains = Vec::new();
        loop {
            let batch = store.take(&table, &tasks, one, &Names).unwrap();
            if batch.id == 0 {
                break;
            }
            assert_eq!(batch.entries.len(), 1);
            domains.push(batch.entries[0].domain.clone());
            store.ack(batch.id);
        }
        domains.sort_unstable();
        assert_eq!(domains, ["example.com", "example.net", "example.org"]);

        let long = "n".repeat(4 * one);
        table
            .register(record("a.example.com", &long), 0)
            .tracked()
            .uploaded(6);
        let batch = store.take(&table, &tasks, one, &Names).unwrap();
        assert_eq!(bytes(&batch), [("", 6, 0)]);
        assert_eq!(batch.entries[0].node, "");
    }
}
