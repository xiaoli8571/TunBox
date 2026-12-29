//! The DNS suffixes a tailnet held when it was last up, kept beside its login state. Until the
//! node reports again after a start, a name under one of them waits for it and does not go to
//! the profile's resolvers in the meantime.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use tokio::sync::watch;

pub const SUFFIXES_FILE: &str = "concord-suffixes.json";

/// The longest name the DNS has, as text without the root's dot (RFC 1035 §2.3.4: 255 octets
/// on the wire). What the file lists beyond it was not written by this core.
const NAME_LIMIT: usize = 253;

pub use concord_common::mesh::StateFile;

/// Suffix persistence mode fixed once at `Mesh::stage` entry (`§13.7 ③.5`, Lead #4473).
pub(crate) enum SuffixBacking {
    Ephemeral,
    Persistent(Arc<dyn StateFile>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CommittedDisk {
    seq: u64,
    suffixes: Vec<String>,
}

/// Off-lock disk read result consumed under `Mesh.current` when directory `ver` still matches.
pub(crate) struct LoadedSuffixes {
    committed: Option<CommittedDisk>,
    initial_view: Vec<String>,
}

struct StoreState {
    next_seq: u64,
    committed: Option<CommittedDisk>,
    in_flight: usize,
    writes_idle: watch::Sender<bool>,
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) type WriteResultHook = Arc<dyn Fn(bool) + Send + Sync>;

#[cfg(any(test, feature = "test-support"))]
pub(crate) type SharedWriteResultHook = Arc<Mutex<Option<WriteResultHook>>>;

#[cfg(test)]
pub(crate) type IoLockHook = Box<dyn FnOnce() + Send>;

/// Single write owner for one physical suffix state file (shared across generations and slots for
/// the same `canonical_dir` while referenced by a live slot or an in-flight write), or an unshared
/// in-memory owner for ephemeral nodes.
pub(crate) struct SuffixStore {
    file: Option<Arc<dyn StateFile>>,
    latest_view: ArcSwap<Vec<String>>,
    state: Mutex<StoreState>,
    io_lock: Mutex<()>,
    #[cfg(any(test, feature = "test-support"))]
    on_write_result: Option<SharedWriteResultHook>,
    #[cfg(test)]
    on_before_io_lock: Mutex<Option<IoLockHook>>,
}

/// Deferred off-lock suffix persistence task ordered by its owning `SuffixStore`'s monotonic
/// `seq` so an older blocking write can never overwrite a newer snapshot across generations/slots.
pub struct SuffixWrite {
    store: Arc<SuffixStore>,
    file: Arc<dyn StateFile>,
    suffixes: Vec<String>,
    seq: u64,
}

impl SuffixWrite {
    pub fn commit(mut self) -> bool {
        #[cfg(test)]
        {
            let hook = lock(&self.store.on_before_io_lock).take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let _io = lock(&self.store.io_lock);
        if self.seq < lock(&self.store.state).next_seq {
            return false;
        }
        let written = if self.suffixes.is_empty() {
            self.file.remove()
        } else {
            serde_json::to_vec(&self.suffixes)
                .map_err(io::Error::other)
                .and_then(|content| self.file.replace(&content))
        };
        let ok = match written {
            Ok(()) => {
                let mut state = lock(&self.store.state);
                state.committed = Some(CommittedDisk {
                    seq: self.seq,
                    suffixes: std::mem::take(&mut self.suffixes),
                });
                true
            }
            Err(err) => {
                tracing::warn!("[Tailscale] remembering the tailnet's DNS suffixes failed: {err}");
                false
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(slot) = self.store.on_write_result.as_ref()
            && let Some(hook) = lock(slot).clone()
        {
            hook(ok);
        }
        ok
    }
}

impl Drop for SuffixWrite {
    fn drop(&mut self) {
        let mut state = lock(&self.store.state);
        state.in_flight = state.in_flight.saturating_sub(1);
        if state.in_flight == 0 {
            let _ = state.writes_idle.send_replace(true);
        }
    }
}

fn decode(content: &[u8]) -> io::Result<Vec<String>> {
    let suffixes: Vec<String> = serde_json::from_slice(content)?;
    match suffixes.iter().find(|name| name.len() > NAME_LIMIT) {
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a suffix is longer than a DNS name",
        )),
        None => Ok(suffixes),
    }
}

/// Reads a persistent suffix file off-lock (`§13.7 ③.5` step 2).
pub(crate) fn read_state_file(file: &dyn StateFile) -> LoadedSuffixes {
    let (initial_view, committed) = match file.read() {
        Ok(Some(content)) => match decode(&content) {
            Ok(suffixes) => (suffixes.clone(), Some(CommittedDisk { seq: 0, suffixes })),
            Err(err) => {
                tracing::warn!(
                    "[Tailscale] the tailnet's remembered DNS suffixes cannot be read: {err}"
                );
                (Vec::new(), None)
            }
        },
        Ok(None) => (
            Vec::new(),
            Some(CommittedDisk {
                seq: 0,
                suffixes: Vec::new(),
            }),
        ),
        Err(err) => {
            tracing::warn!(
                "[Tailscale] the tailnet's remembered DNS suffixes cannot be read: {err}"
            );
            (Vec::new(), None)
        }
    };
    LoadedSuffixes {
        committed,
        initial_view,
    }
}

impl SuffixStore {
    pub(crate) fn ephemeral() -> Arc<Self> {
        let (writes_idle, _) = watch::channel(true);
        Arc::new(Self {
            file: None,
            latest_view: ArcSwap::from_pointee(Vec::new()),
            state: Mutex::new(StoreState {
                next_seq: 0,
                committed: None,
                in_flight: 0,
                writes_idle,
            }),
            io_lock: Mutex::new(()),
            #[cfg(any(test, feature = "test-support"))]
            on_write_result: None,
            #[cfg(test)]
            on_before_io_lock: Mutex::new(None),
        })
    }

    pub(crate) fn from_loaded(
        file: Arc<dyn StateFile>,
        loaded: LoadedSuffixes,
        #[cfg(any(test, feature = "test-support"))] on_write_result: Option<SharedWriteResultHook>,
    ) -> Arc<Self> {
        let (writes_idle, _) = watch::channel(true);
        Arc::new(Self {
            file: Some(file),
            latest_view: ArcSwap::from_pointee(loaded.initial_view),
            state: Mutex::new(StoreState {
                next_seq: 0,
                committed: loaded.committed,
                in_flight: 0,
                writes_idle,
            }),
            io_lock: Mutex::new(()),
            #[cfg(any(test, feature = "test-support"))]
            on_write_result,
            #[cfg(test)]
            on_before_io_lock: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn open_for_test(file: Arc<dyn StateFile>) -> Arc<Self> {
        let loaded = read_state_file(&*file);
        Self::from_loaded(file, loaded, None)
    }

    pub(crate) fn is_persistent(&self) -> bool {
        self.file.is_some()
    }

    #[cfg(test)]
    pub(crate) fn set_before_io_lock(&self, hook: Option<IoLockHook>) {
        *lock(&self.on_before_io_lock) = hook;
    }

    /// Lock-free read of the authoritative in-memory suffix snapshot for `PublishedView`.
    pub(crate) fn snapshot_arc(&self) -> Arc<Vec<String>> {
        self.latest_view.load_full()
    }

    /// Returns the latest authoritative in-memory snapshot (pending or committed).
    pub(crate) fn snapshot(&self) -> Vec<String> {
        (*self.latest_view.load_full()).clone()
    }

    #[cfg(test)]
    pub(crate) fn committed_snapshot(&self) -> Option<(u64, Vec<String>)> {
        lock(&self.state)
            .committed
            .as_ref()
            .map(|c| (c.seq, c.suffixes.clone()))
    }

    /// Records `suffixes` as the latest authoritative snapshot and plans an off-lock disk write
    /// when backed by a file and disk is not already confirmed to hold this exact latest snapshot
    /// with no in-flight writes.
    pub(crate) fn plan_write(self: &Arc<Self>, suffixes: &[String]) -> Option<SuffixWrite> {
        let mut state = lock(&self.state);
        self.latest_view.store(Arc::new(suffixes.to_vec()));
        let file = self.file.as_ref()?.clone();
        if state.in_flight == 0
            && state
                .committed
                .as_ref()
                .is_some_and(|committed| committed.suffixes == suffixes)
        {
            return None;
        }
        state.next_seq = state.next_seq.wrapping_add(1);
        if state.in_flight == 0 {
            let _ = state.writes_idle.send_replace(false);
        }
        state.in_flight += 1;
        Some(SuffixWrite {
            store: self.clone(),
            file,
            suffixes: suffixes.to_vec(),
            seq: state.next_seq,
        })
    }

    pub(crate) fn idle_receiver(&self) -> Option<watch::Receiver<bool>> {
        let state = lock(&self.state);
        (state.in_flight > 0).then(|| state.writes_idle.subscribe())
    }
}

pub(crate) enum PendingDirStage {
    WaitDraining { ver: u64, rx: watch::Receiver<bool> },
    LoadDisk { ver: u64 },
}

enum DirStore {
    Vacant,
    Live(Weak<SuffixStore>),
    Draining(watch::Receiver<bool>),
}

struct DirEntry {
    ver: u64,
    store: DirStore,
}

/// Versioned per-`canonical_dir` suffix-store table embedded directly inside `Mesh`'s
/// `CurrentState` (no mutex of its own; `§13.7 ③.5`). `next_ver` is globally monotonic and
/// never resets, so lazy pruning + re-insertion always invalidates older read tickets.
#[derive(Default)]
pub(crate) struct DirTable {
    next_ver: u64,
    entries: HashMap<PathBuf, DirEntry>,
}

impl DirTable {
    fn alloc_ver(&mut self) -> u64 {
        self.next_ver = self.next_ver.wrapping_add(1);
        self.next_ver
    }

    pub(crate) fn prune_except(&mut self, keep: Option<&Path>) {
        self.entries.retain(|path, entry| {
            if keep.is_some_and(|target| path.as_path() == target) {
                return true;
            }
            match &entry.store {
                DirStore::Vacant => false,
                DirStore::Live(weak) => weak.strong_count() > 0,
                DirStore::Draining(rx) => !*rx.borrow() && rx.has_changed().is_ok(),
            }
        });
    }

    pub(crate) fn begin_stage(&mut self, dir: &Path) -> Result<Arc<SuffixStore>, PendingDirStage> {
        self.prune_except(Some(dir));
        if let Some(entry) = self.entries.get(dir) {
            match &entry.store {
                DirStore::Live(weak) => {
                    if let Some(store) = weak.upgrade() {
                        return Ok(store);
                    }
                }
                DirStore::Draining(rx) => {
                    return Err(PendingDirStage::WaitDraining {
                        ver: entry.ver,
                        rx: rx.clone(),
                    });
                }
                DirStore::Vacant => return Err(PendingDirStage::LoadDisk { ver: entry.ver }),
            }
        }
        let ver = self.alloc_ver();
        self.entries.insert(
            dir.to_path_buf(),
            DirEntry {
                ver,
                store: DirStore::Vacant,
            },
        );
        Err(PendingDirStage::LoadDisk { ver })
    }

    /// Settles `Draining` -> `Vacant` ONLY when the entry still carries `ver`.
    pub(crate) fn settle_draining(&mut self, dir: &Path, ver: u64) {
        let same = matches!(
            self.entries.get(dir),
            Some(DirEntry {
                ver: cur_ver,
                store: DirStore::Draining(_),
            }) if *cur_ver == ver
        );
        if same {
            let next_ver = self.alloc_ver();
            self.entries.insert(
                dir.to_path_buf(),
                DirEntry {
                    ver: next_ver,
                    store: DirStore::Vacant,
                },
            );
        }
    }

    /// Publishes an off-lock disk load as `Live(Weak)` ONLY if `dir` is still `Vacant(ver)`.
    pub(crate) fn publish_loaded(
        &mut self,
        dir: &Path,
        ver: u64,
        file: Arc<dyn StateFile>,
        loaded: LoadedSuffixes,
        #[cfg(any(test, feature = "test-support"))] on_write_result: Option<SharedWriteResultHook>,
    ) -> Option<Arc<SuffixStore>> {
        let unchanged = matches!(
            self.entries.get(dir),
            Some(DirEntry {
                ver: cur_ver,
                store: DirStore::Vacant,
            }) if *cur_ver == ver
        );
        if !unchanged {
            return None;
        }
        let store = SuffixStore::from_loaded(
            file,
            loaded,
            #[cfg(any(test, feature = "test-support"))]
            on_write_result,
        );
        let next_ver = self.alloc_ver();
        self.entries.insert(
            dir.to_path_buf(),
            DirEntry {
                ver: next_ver,
                store: DirStore::Live(Arc::downgrade(&store)),
            },
        );
        Some(store)
    }

    /// Called by `Clear` AFTER retiring a persistent slot so it can plan no new writes.
    pub(crate) fn clear_persistent(&mut self, dir: &Path, store: &SuffixStore) {
        if !store.is_persistent() {
            return;
        }
        let next_ver = self.alloc_ver();
        let next_store = match store.idle_receiver() {
            Some(rx) => DirStore::Draining(rx),
            None => DirStore::Vacant,
        };
        self.entries.insert(
            dir.to_path_buf(),
            DirEntry {
                ver: next_ver,
                store: next_store,
            },
        );
        self.prune_except(Some(dir));
    }

    #[cfg(test)]
    pub(crate) fn live_count(&mut self) -> usize {
        self.prune_except(None);
        self.entries
            .values()
            .filter(|entry| matches!(&entry.store, DirStore::Live(w) if w.strong_count() > 0))
            .count()
    }

    #[cfg(test)]
    pub(crate) fn live_store(&self, dir: &Path) -> Option<Arc<SuffixStore>> {
        match self.entries.get(dir) {
            Some(DirEntry {
                store: DirStore::Live(weak),
                ..
            }) => weak.upgrade(),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn has_entry(&self, dir: &Path) -> bool {
        self.entries.contains_key(dir)
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use concord_common::sync::lock;

    use super::*;

    #[derive(Default)]
    pub(crate) struct MemoryFile {
        pub(crate) content: Mutex<Option<Vec<u8>>>,
        pub(crate) broken: AtomicBool,
    }

    impl MemoryFile {
        fn working(&self) -> io::Result<()> {
            match self.broken.load(Ordering::Relaxed) {
                true => Err(io::Error::other("the disk is full")),
                false => Ok(()),
            }
        }
    }

    impl StateFile for MemoryFile {
        fn read(&self) -> io::Result<Option<Vec<u8>>> {
            self.working()?;
            Ok(lock(&self.content).clone())
        }

        fn replace(&self, content: &[u8]) -> io::Result<()> {
            self.working()?;
            *lock(&self.content) = Some(content.to_vec());
            Ok(())
        }

        fn remove(&self) -> io::Result<()> {
            self.working()?;
            *lock(&self.content) = None;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use concord_common::sync::lock;

    use super::testing::MemoryFile;
    use super::*;

    fn open_test(file: Arc<dyn StateFile>) -> Arc<SuffixStore> {
        SuffixStore::open_for_test(file)
    }

    fn commit(store: &Arc<SuffixStore>, suffixes: &[String]) {
        if let Some(write) = store.plan_write(suffixes) {
            let _ = write.commit();
        }
    }

    #[test]
    fn suffixes_survive_a_restart_and_go_when_the_tailnet_has_none() {
        let file = Arc::new(MemoryFile::default());
        let first = open_test(file.clone());
        assert!(first.snapshot().is_empty());
        commit(&first, &["corp.example".into(), "tail.example".into()]);
        let second = open_test(file.clone());
        assert_eq!(second.snapshot(), ["corp.example", "tail.example"]);
        commit(&second, &[]);
        assert!(lock(&file.content).is_none());
        assert!(open_test(file).snapshot().is_empty());
    }

    #[test]
    fn a_node_with_its_state_in_memory_remembers_only_while_it_runs() {
        let memory = SuffixStore::ephemeral();
        assert!(memory.plan_write(&["tail.example".into()]).is_none());
        assert_eq!(memory.snapshot(), ["tail.example"]);
        assert!(SuffixStore::ephemeral().snapshot().is_empty());
    }

    #[test]
    fn a_write_that_fails_preserves_last_committed_version_and_retries_same_value() {
        let file = Arc::new(MemoryFile::default());
        let store = open_test(file.clone());
        commit(&store, &["tail.example".into()]);
        assert_eq!(
            store.committed_snapshot(),
            Some((1, vec!["tail.example".to_string()]))
        );
        file.broken.store(true, Ordering::Relaxed);
        let failed = store.plan_write(&["corp.example".into()]).unwrap();
        assert!(!failed.commit());
        // Desired snapshot holds the new value, while actual committed version remains A!
        assert_eq!(store.snapshot(), ["corp.example"]);
        assert_eq!(
            store.committed_snapshot(),
            Some((1, vec!["tail.example".to_string()]))
        );
        file.broken.store(false, Ordering::Relaxed);
        assert_eq!(open_test(file.clone()).snapshot(), ["tail.example"]);
        // Retrying with the EXACT same value still plans a write because committed != desired.
        let retry = store
            .plan_write(&["corp.example".into()])
            .expect("failed write must retry even when next value matches desired");
        assert!(retry.commit());
        assert_eq!(
            store.committed_snapshot(),
            Some((3, vec!["corp.example".to_string()]))
        );
        assert_eq!(open_test(file).snapshot(), ["corp.example"]);
    }

    #[test]
    fn committed_version_is_recorded_when_in_flight_write_succeeds_after_newer_planned() {
        use std::collections::VecDeque;

        type Gate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
        struct PausedReplaceFile {
            inner: MemoryFile,
            gates: Mutex<VecDeque<Gate>>,
        }
        impl StateFile for PausedReplaceFile {
            fn read(&self) -> io::Result<Option<Vec<u8>>> {
                self.inner.read()
            }
            fn replace(&self, content: &[u8]) -> io::Result<()> {
                let gate = lock(&self.gates).pop_front();
                if let Some((entered, release)) = gate {
                    let _ = entered.send(());
                    release
                        .recv_timeout(std::time::Duration::from_secs(2))
                        .expect("PausedReplaceFile release channel timed out");
                }
                self.inner.replace(content)
            }
            fn remove(&self) -> io::Result<()> {
                self.inner.remove()
            }
        }

        let (a_in_io_tx, a_in_io_rx) = std::sync::mpsc::channel();
        let (a_release_tx, a_release_rx) = std::sync::mpsc::channel();
        let (b_in_io_tx, b_in_io_rx) = std::sync::mpsc::channel();
        let (b_release_tx, b_release_rx) = std::sync::mpsc::channel();

        let file = Arc::new(PausedReplaceFile {
            inner: MemoryFile::default(),
            gates: Mutex::new(VecDeque::from([
                (a_in_io_tx, a_release_rx),
                (b_in_io_tx, b_release_rx),
            ])),
        });
        let store = open_test(file.clone());
        let w1 = store.plan_write(&["a.example".into()]).unwrap();
        let t1 = std::thread::spawn(move || w1.commit());
        a_in_io_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("write A did not enter StateFile::replace");

        assert!(
            store.io_lock.try_lock().is_err(),
            "replace must run under io_lock"
        );
        let w2 = store.plan_write(&["b.example".into()]).unwrap();
        let t2 = std::thread::spawn(move || w2.commit());

        a_release_tx.send(()).unwrap();
        assert!(t1.join().unwrap(), "in-flight write A must succeed");
        b_in_io_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("write B did not enter replace after A released io_lock");
        // Before B finishes, committed snapshot must already be A!
        assert_eq!(
            store.committed_snapshot(),
            Some((1, vec!["a.example".to_string()]))
        );
        // If B then fails, committed snapshot remains A.
        file.inner.broken.store(true, Ordering::Relaxed);
        b_release_tx.send(()).unwrap();
        assert!(!t2.join().unwrap());
        assert_eq!(
            store.committed_snapshot(),
            Some((1, vec!["a.example".to_string()]))
        );
    }

    #[test]
    fn in_flight_write_keeps_store_alive_and_signals_idle_on_drop() {
        let file = Arc::new(MemoryFile::default());
        let store = open_test(file);
        let weak = Arc::downgrade(&store);
        let write = store.plan_write(&["pending.example".into()]).unwrap();
        let idle = store
            .idle_receiver()
            .expect("in-flight write must be active");
        assert!(!*idle.borrow());
        drop(store);
        assert!(
            weak.upgrade().is_some(),
            "in-flight SuffixWrite must keep SuffixStore alive"
        );
        assert!(write.commit());
        assert!(*idle.borrow());
        assert!(
            weak.upgrade().is_none(),
            "SuffixStore must drop once last in-flight write completes"
        );
    }

    #[test]
    fn older_planned_suffix_write_cannot_overwrite_newer_generation() {
        let file = Arc::new(MemoryFile::default());
        let shared = open_test(file.clone());
        let stale = shared.plan_write(&["old.example".into()]).unwrap();
        assert_eq!(shared.snapshot(), ["old.example"]);
        let newer = shared.plan_write(&["new.example".into()]).unwrap();
        assert!(newer.commit());
        assert!(!stale.commit());
        assert_eq!(open_test(file).snapshot(), ["new.example"]);
    }

    #[test]
    fn explicit_empty_snapshot_is_distinct_from_unset_and_never_reverts() {
        let file = Arc::new(MemoryFile::default());
        let store = open_test(file.clone());
        commit(&store, &["old.example".into()]);
        let clear_write = store.plan_write(&[]).unwrap();
        assert!(store.snapshot().is_empty());
        assert!(clear_write.commit());
        assert!(lock(&file.content).is_none());
    }

    #[test]
    fn a_file_this_core_did_not_write_reads_as_nothing_remembered() {
        let file = Arc::new(MemoryFile::default());
        for damaged in [
            b"{not json".to_vec(),
            format!("[\"{}\"]", "a".repeat(254)).into_bytes(),
        ] {
            *lock(&file.content) = Some(damaged);
            assert!(open_test(file.clone()).snapshot().is_empty());
        }
    }
}
