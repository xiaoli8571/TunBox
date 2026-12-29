use std::io;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_group::Outbounds;
use concord_platform::{HomeDir, StringMapFile};

struct CachedFile {
    file: Arc<StringMapFile>,
    active: bool,
}

/// The selection file of the current home, closed by the switch to another.
#[derive(Default)]
pub(super) struct SelectedFile(Mutex<Option<CachedFile>>);

impl SelectedFile {
    pub(super) async fn open(&self, home: &Arc<HomeDir>) -> Option<Arc<StringMapFile>> {
        if let Some(cached) = &*lock(&self.0) {
            return Some(cached.file.clone());
        }
        let home = home.clone();
        let opened = tokio::task::spawn_blocking(move || {
            StringMapFile::open(home, "selected.bin", usize::MAX)
        })
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);
        match opened {
            Ok(file) => Some(Arc::new(file)),
            Err(err) => {
                tracing::warn!("opening the selection store: {err}");
                None
            }
        }
    }

    pub(super) fn install(&self, file: Option<Arc<StringMapFile>>, outbounds: &Outbounds) {
        if let Some(file) = file {
            outbounds.restore_selections(file.entries());
            *lock(&self.0) = Some(CachedFile { file, active: true });
        } else if let Some(cached) = &mut *lock(&self.0) {
            cached.active = false;
        }
    }

    pub(super) async fn close(&self) {
        let cached = lock(&self.0).take();
        flush(cached.map(|cached| cached.file)).await;
    }

    /// Updates under the slot's lock, so a `close` flushes every pick its file was given.
    pub(super) fn record(&self, group: &str, proxy: &str) -> Option<Arc<StringMapFile>> {
        let slot = lock(&self.0);
        let cached = slot.as_ref().filter(|cached| cached.active)?;
        cached
            .file
            .update(group, (!proxy.is_empty()).then_some(proxy));
        Some(cached.file.clone())
    }
}

pub(super) async fn flush(file: Option<Arc<StringMapFile>>) {
    let Some(file) = file else { return };
    let result = tokio::task::spawn_blocking(move || file.flush())
        .await
        .map_err(io::Error::other)
        .and_then(|result| result);
    if let Err(err) = result {
        tracing::warn!("saving group selections: {err}");
    }
}
