use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_dns::{FakeIpPool, Resolver};
use concord_platform::HomeDir;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const FLUSH_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// The `store-fake-ip` files of the engine, written by one config's saver at a time: a config
/// that replaces another cancels its saver and `retire`s it before it starts its own. A write
/// holds the store from its snapshot to the rename, so the snapshot that lands last is the
/// newest. A change counts as saved only once its write succeeds; a failed one is written
/// again with the next change or the stop. A config reads the files back only after the saver
/// in force has committed what it holds, into its own home.
#[derive(Default)]
pub(crate) struct FakeIpStore {
    files: Mutex<Files>,
    /// Held by a test to stop a saver before its write.
    #[cfg(test)]
    pub(crate) held: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Files {
    saver: Option<(Arc<HomeDir>, Weak<Resolver>)>,
    last_task: Option<JoinHandle<()>>,
}

fn commit<'a>(
    pools: impl IntoIterator<Item = (&'static str, &'a FakeIpPool)>,
    mut write: impl FnMut(&str, &[u8]) -> io::Result<()>,
) {
    for (name, pool) in pools {
        let Some((version, bytes)) = pool.pending() else {
            continue;
        };
        match write(name, &bytes) {
            Ok(()) => pool.mark_saved(version),
            Err(err) => tracing::warn!("[FakeIP] save {name} failed: {err}"),
        }
    }
}

impl FakeIpStore {
    fn commit<'a>(
        &self,
        pools: impl IntoIterator<Item = (&'static str, &'a FakeIpPool)>,
        write: impl FnMut(&str, &[u8]) -> io::Result<()>,
    ) {
        let _files = lock(&self.files);
        commit(pools, write);
    }

    fn restore_after_saving(&self, save: impl FnOnce(&Files), read_back: impl FnOnce()) {
        let files = lock(&self.files);
        save(&files);
        read_back();
    }

    /// Returns once the saver in force, which the caller has cancelled, has made its last write.
    pub(crate) async fn retire(&self) {
        let last = lock(&self.files).last_task.take();
        if let Some(last) = last {
            let _ = last.await;
        }
    }

    /// Reads back `cold`, the pools nothing was handed to.
    pub(crate) fn restore(&self, home: &HomeDir, cold: Vec<(&'static str, &FakeIpPool)>) {
        if cold.is_empty() {
            return;
        }
        self.restore_after_saving(
            |files| {
                if let Some((from, saver)) = &files.saver
                    && let Some(saver) = saver.upgrade()
                {
                    commit(saver.fake_ip_pools(), |name, bytes| {
                        from.write_atomic(from.join(name), bytes)
                    });
                }
            },
            || {
                for (name, pool) in cold {
                    if let Ok(bytes) = home.read(home.join(name))
                        && !pool.restore(&bytes)
                    {
                        tracing::warn!(
                            "[FakeIP] {name} belongs to another range or is damaged, starting empty"
                        );
                    }
                }
            },
        );
    }

    fn save(&self, home: &HomeDir, dns: &Resolver) {
        #[cfg(test)]
        let _held = self.held.blocking_lock();
        self.commit(dns.fake_ip_pools(), |name, bytes| {
            home.write_atomic(home.join(name), bytes)
        });
    }
}

/// Saves `FLUSH_INTERVAL` after a change, taking in what changed meanwhile, and once more as
/// soon as `stop` is cancelled.
async fn save_coalesced<C: Future<Output = ()>, S: Future<Output = ()>>(
    stop: CancellationToken,
    mut changed: impl FnMut() -> C,
    mut save: impl FnMut() -> S,
) {
    loop {
        let window = async {
            changed().await;
            tokio::time::sleep(FLUSH_INTERVAL).await;
        };
        let stopped = tokio::select! {
            () = stop.cancelled() => true,
            () = window => false,
        };
        save().await;
        if stopped {
            return;
        }
    }
}

pub(crate) fn start(
    store: Arc<FakeIpStore>,
    tasks: &Tasks,
    home: Arc<HomeDir>,
    dns: Arc<Resolver>,
    stop: CancellationToken,
) {
    let changed = {
        let dns = dns.clone();
        move || {
            let dns = dns.clone();
            async move { dns.fake_ip_changed().await }
        }
    };
    let saver = (home.clone(), Arc::downgrade(&dns));
    let save = {
        let store = store.clone();
        move || {
            let (store, home, dns) = (store.clone(), home.clone(), dns.clone());
            async move {
                let _ = tokio::task::spawn_blocking(move || store.save(&home, &dns)).await;
            }
        }
    };
    let mut files = lock(&store.files);
    files.saver = Some(saver);
    files.last_task = Some(tasks.spawn_to_end_join(save_coalesced(stop, changed, save)));
}

#[cfg(test)]
mod tests;
