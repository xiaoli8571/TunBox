use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_config::mesh::TailscaleMesh;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Upper bound for a replaced or halted tsnet node to finish `cts_stop` and drain its per-attempt
/// task scope (matches sing-box `FatalStopTimeout = 10 s`, `824dbcf` `constant/timeout.go:18`).
pub(crate) const STOP_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(any(test, feature = "test-support"))]
pub type WaitDrainingHook = Arc<dyn Fn(&TaskTracker) + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmitResult {
    Ready,
    StopTimedOut,
    Cancelled,
}

#[derive(Clone, Debug)]
struct ReceiptEntry {
    receipt: LifecycleReceipt,
    deadline: Instant,
}

/// An attempt's closed task scope. It empties once Go has stopped (the `CloseTicket` holds a
/// token until `cts_stop` returns) and `supervise`, `tunnel::send`, `stack::driver`/`DirectRx`
/// have exited.
pub(crate) type LifecycleReceipt = TaskTracker;

#[cfg(test)]
pub(crate) async fn wait_stopped(draining: Vec<LifecycleReceipt>) {
    for receipt in draining {
        receipt.wait().await;
    }
}

/// Shared per-`state-dir` shutdown receipt ledger keyed by canonical directory identity.
///
/// Global lock order (never reversed): `Mesh::Inner.current` -> `SlotInner.state` -> `DirReceipts.map`.
/// Writes occur exclusively inside `SlotState` teardown/publish (Step 3), fixing each entry's
/// `now + STOP_TIMEOUT` deadline at recording time.
#[derive(Clone, Default)]
pub(crate) struct DirReceipts {
    map: Arc<Mutex<HashMap<PathBuf, Vec<ReceiptEntry>>>>,
    #[cfg(any(test, feature = "test-support"))]
    on_wait_draining: Arc<Mutex<Option<WaitDrainingHook>>>,
}

impl DirReceipts {
    pub(crate) fn record(&self, canonical_dir: &Path, receipt: LifecycleReceipt) {
        if !receipt.is_empty() {
            let deadline = Instant::now() + STOP_TIMEOUT;
            let mut map = lock(&self.map);
            map.entry(canonical_dir.to_path_buf())
                .or_default()
                .push(ReceiptEntry { receipt, deadline });
        }
    }

    /// Waits for `entry` until its recorded deadline; false if it passed it.
    async fn settle(&self, entry: &ReceiptEntry) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if !entry.receipt.is_empty() {
            let hook = lock(&self.on_wait_draining).clone();
            if let Some(hook) = hook {
                hook(&entry.receipt);
            }
        }
        tokio::time::timeout_at(entry.deadline, entry.receipt.wait())
            .await
            .is_ok()
    }

    /// The entries still pending, for one directory or all of them, dropping finished ones.
    fn pending(&self, only: Option<&Path>) -> Vec<(PathBuf, ReceiptEntry)> {
        let mut map = lock(&self.map);
        let mut out = Vec::new();
        map.retain(|dir, list| {
            list.retain(|entry| !entry.receipt.is_empty());
            if only.is_none_or(|only| only == dir) {
                out.extend(list.iter().map(|entry| (dir.clone(), entry.clone())));
            }
            !list.is_empty()
        });
        out
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self, canonical_dir: &Path) -> Vec<LifecycleReceipt> {
        self.pending(Some(canonical_dir))
            .into_iter()
            .map(|(_, entry)| entry.receipt)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn all_pending(&self) -> Vec<LifecycleReceipt> {
        self.pending(None)
            .into_iter()
            .map(|(_, entry)| entry.receipt)
            .collect()
    }

    /// Sole directory admission gate for starting a new Go node on `canonical_dir`: `Ready` once
    /// every recorded predecessor (including ones recorded while waiting) has stopped,
    /// `StopTimedOut` as soon as one is past its recorded deadline.
    pub(crate) async fn admit(
        &self,
        canonical_dir: &Path,
        cancel: &CancellationToken,
    ) -> AdmitResult {
        let settled = async {
            loop {
                let Some((_, entry)) = earliest(self.pending(Some(canonical_dir))) else {
                    return AdmitResult::Ready;
                };
                if !self.settle(&entry).await {
                    return AdmitResult::StopTimedOut;
                }
            }
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => AdmitResult::Cancelled,
            res = settled => res,
        }
    }

    /// Bounded drain across all directories used by `Mesh::drained()`: every recorded entry,
    /// including ones recorded meanwhile, either finishes or passes its recorded deadline, which
    /// is logged instead of waited out.
    pub(crate) async fn wait_all_bounded(&self) {
        loop {
            let now = Instant::now();
            let (late, live): (Vec<_>, Vec<_>) = self
                .pending(None)
                .into_iter()
                .partition(|(_, entry)| entry.deadline <= now);
            for (dir, _) in late {
                tracing::error!(
                    "[Tailscale] stop timed out after {STOP_TIMEOUT:?} for state dir {}",
                    dir.display()
                );
            }
            let Some((_, entry)) = earliest(live) else {
                return;
            };
            self.settle(&entry).await;
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn set_on_wait_draining(&self, hook: Option<WaitDrainingHook>) {
        *lock(&self.on_wait_draining) = hook;
    }
}

fn earliest(entries: Vec<(PathBuf, ReceiptEntry)>) -> Option<(PathBuf, ReceiptEntry)> {
    entries.into_iter().min_by_key(|(_, entry)| entry.deadline)
}

/// Resolves a `state-dir` path to a canonical physical directory key so relative, symlinked,
/// and canonical spellings of the same directory share one `DirReceipts` queue even before the
/// leaf directory exists on disk.
pub(crate) fn canonical_dir_key(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut norm = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            other => norm.push(other.as_os_str()),
        }
    }
    if let Ok(canon) = std::fs::canonicalize(&norm) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = norm.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
        if let Ok(mut canon) = std::fs::canonicalize(cur) {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            return canon;
        }
    }
    norm
}

/// What makes two configurations the same node: every key, with the state directory as resolved
/// rather than as written, and the extra root certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeIdentity {
    pub(crate) config: TailscaleMesh,
    pub(crate) dir: PathBuf,
    pub(crate) root_cas: Vec<Vec<u8>>,
}

impl NodeIdentity {
    pub(crate) fn new(config: &TailscaleMesh, canonical_dir: &Path, root_cas: &[Vec<u8>]) -> Self {
        Self {
            config: TailscaleMesh {
                state_dir: String::new(),
                ..config.clone()
            },
            dir: canonical_dir.to_path_buf(),
            root_cas: root_cas.to_vec(),
        }
    }
}
