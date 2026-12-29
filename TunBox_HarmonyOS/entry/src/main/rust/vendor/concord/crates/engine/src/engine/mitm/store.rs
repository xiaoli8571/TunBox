//! The module resources of one home: `managed/` files named by their content, and the index
//! of them, which is a cache rewritten whole.
//!
//! `gate` serializes a setup's apply, a refresh's publish and the close of a store, so `managed/`
//! and the index are written only under it, or while the store opens.
//! Async lock order: `Engine.state -> gate -> Engine.intent`.
//! Sync lock order (never held across `.await`): `ResourceStore.state -> Mitm.state`.
//! Resource events are enqueued only under `state`, so none of a profile's events follows the
//! change that replaced or closed it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_config::MitmDef;
use concord_config::mitm::modules::{AppliedModule, compose};
use concord_download::Fetcher;
use concord_mitm::{Limits, Mitm, PrepareError, PrepareTarget, PreparedMitm};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::ConnTable;
use tokio_util::sync::DropGuard;

#[path = "fetch.rs"]
mod fetch;
#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;

use super::disk;
pub use super::index::{FailureReason, FetchFailure, ResourceState};
use super::index::{Index, collect_index_urls, managed_rel};
use crate::engine::events::OrderedEvents;
use crate::error::Failure;

/// How many module refreshes download at once, whatever the number of modules.
const DOWNLOAD_CONCURRENCY: usize = 4;

pub(super) type Gate = tokio::sync::OwnedMutexGuard<()>;

pub(crate) struct Applied {
    pub(super) section: MitmDef,
    pub(super) modules: Vec<AppliedModule>,
    pub(super) limits: Limits,
    pub(super) trust: Arc<TrustStore>,
    /// The local resource files as the apply first read them; every compile of it reads these.
    pub(super) pins: Arc<concord_mitm::Pins>,
    pub(super) tasks: Tasks,
}

/// The files the modules in force carry in their own text, by name.
pub(super) fn inline_files(modules: &[AppliedModule]) -> HashMap<String, Vec<u8>> {
    modules
        .iter()
        .filter(|module| module.in_force())
        .flat_map(|module| &module.def.inline_files)
        .map(|item| (item.file.clone(), item.content.as_bytes().to_vec()))
        .collect()
}

pub(super) enum Refetch {
    Missing,
    All,
    Module(String),
}

/// The refresh a module is on. Dropping it, as a newer refresh, profile or close does, stops
/// that refresh unless it has already been admitted to publish.
struct ModuleRefresh {
    id: u64,
    fetching: HashSet<String>,
    _cancel: DropGuard,
}

struct Profile {
    applied: Arc<Applied>,
    refreshes: HashMap<String, ModuleRefresh>,
}

struct StoreState {
    index: Index,
    /// `None` before the first apply and once the store is closed.
    profile: Option<Profile>,
    next_refresh_id: u64,
    next_request: u64,
    /// By URL, the newest request whose answer the index holds.
    published: HashMap<String, u64>,
}

pub(crate) struct ResourceStore {
    home: Arc<HomeDir>,
    fetcher: Arc<dyn Fetcher>,
    events: OrderedEvents,
    table: Arc<ConnTable>,
    io_tasks: Tasks,
    gate: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<StoreState>,
    /// One permit per module refresh while it downloads.
    downloads: tokio::sync::Semaphore,
}

pub(crate) struct StoreHandles {
    pub(crate) home: Arc<HomeDir>,
    pub(crate) fetcher: Arc<dyn Fetcher>,
    pub(crate) events: OrderedEvents,
    pub(crate) table: Arc<ConnTable>,
    pub(crate) io_tasks: Tasks,
    pub(crate) gate: Arc<tokio::sync::Mutex<()>>,
}

/// A profile's MITM candidate, compiled, holding `gate`; dropping it publishes nothing.
pub(crate) struct PreparedApply {
    store: Arc<ResourceStore>,
    mitm: Arc<Mitm>,
    applied: Arc<Applied>,
    prepared: PreparedMitm,
    /// The index the profile changes.
    index: Option<Index>,
    gate: Gate,
}

/// An installed profile's index still to write, under the `gate` of its apply.
pub(crate) struct PostCommitWork {
    store: Arc<ResourceStore>,
    mitm: Arc<Mitm>,
    index: Option<Index>,
    gate: Gate,
}

impl ResourceStore {
    pub(crate) fn open(handles: StoreHandles) -> Arc<ResourceStore> {
        let index = disk::open(&handles.home);
        Arc::new(ResourceStore {
            home: handles.home,
            fetcher: handles.fetcher,
            events: handles.events,
            table: handles.table,
            io_tasks: handles.io_tasks,
            gate: handles.gate,
            state: Mutex::new(StoreState {
                index,
                profile: None,
                next_refresh_id: 0,
                next_request: 0,
                published: HashMap::new(),
            }),
            downloads: tokio::sync::Semaphore::new(DOWNLOAD_CONCURRENCY),
        })
    }

    pub(super) fn home(&self) -> &Arc<HomeDir> {
        &self.home
    }

    pub(crate) fn stored(&self, url: &str) -> Option<String> {
        lock(&self.state)
            .index
            .urls
            .get(url)
            .and_then(|entry| entry.file.as_deref().map(managed_rel))
    }

    pub(super) fn state_of_for_module(
        &self,
        module_name: &str,
        url: &str,
    ) -> (Option<String>, ResourceState, Option<FetchFailure>) {
        let state = lock(&self.state);
        let entry = state.index.urls.get(url).cloned().unwrap_or_default();
        let fetching = state
            .profile
            .as_ref()
            .and_then(|profile| profile.refreshes.get(module_name))
            .is_some_and(|refresh| refresh.fetching.contains(url));
        let status = if fetching {
            ResourceState::Fetching
        } else if entry.error.is_some() {
            ResourceState::Failed
        } else if entry.file.is_some() {
            ResourceState::Ok
        } else {
            ResourceState::Missing
        };
        (entry.file.as_deref().map(managed_rel), status, entry.error)
    }

    pub(crate) fn applied(&self) -> Option<Arc<Applied>> {
        let state = lock(&self.state);
        state
            .profile
            .as_ref()
            .map(|profile| profile.applied.clone())
    }

    fn target(index: &Index, applied: &Applied) -> PrepareTarget {
        let composed = compose(&applied.section, &applied.modules, |url| {
            index.urls.get(url)?.file.as_deref().map(managed_rel)
        });
        PrepareTarget::from_def(
            composed,
            applied.limits,
            applied.trust.clone(),
            inline_files(&applied.modules),
            applied.pins.clone(),
        )
    }

    /// The index less the URLs the profile's modules no longer list; `None` when that changes
    /// nothing.
    fn next_index(&self, applied: &Applied) -> Option<Index> {
        if !(applied.section.enable && applied.section.modules_listed) {
            return None;
        }
        let current = lock(&self.state).index.clone();
        let mut next = current.clone();
        collect_index_urls(&mut next, &applied.modules);
        (next != current).then_some(next)
    }

    /// Waits for `gate` and compiles the profile. Publishes nothing.
    pub(super) async fn prepare_apply(
        self: &Arc<Self>,
        mitm: Arc<Mitm>,
        applied: Arc<Applied>,
    ) -> Result<PreparedApply, Failure> {
        let gate = self.gate.clone().lock_owned().await;
        let index = self.next_index(&applied);
        let target = match &index {
            Some(index) => Self::target(index, &applied),
            None => Self::target(&lock(&self.state).index, &applied),
        };
        let prepared = mitm
            .prepare(target, &applied.tasks)
            .await
            .map_err(|PrepareError::Aborted(detail)| Failure::core(detail))?;
        Ok(PreparedApply {
            store: Arc::clone(self),
            mitm,
            applied,
            prepared,
            index,
            gate,
        })
    }

    /// Puts a compiled engine in force. Caller holds `gate` and `state`.
    fn install(mitm: &Mitm, prepared: PreparedMitm, tasks: &Tasks) {
        for error in &mitm.commit(prepared, tasks.clone()).errors {
            tracing::warn!("[MITM] {error}");
        }
    }

    pub(crate) async fn close_async(&self, mitm: &Mitm) {
        if let Some(profile) = &mut lock(&self.state).profile {
            profile.refreshes.clear();
        }
        let _gate = self.gate.lock().await;
        let mut state = lock(&self.state);
        state.profile = None;
        mitm.close();
    }
}

impl PreparedApply {
    /// Installs the profile, with the host's word on the CA it trusts.
    pub(super) fn commit(self, trusted_ca: Option<String>) -> PostCommitWork {
        let PreparedApply {
            store,
            mitm,
            applied,
            prepared,
            index,
            gate,
        } = self;
        {
            let mut state = lock(&store.state);
            if let Some(index) = &index {
                state.index = index.clone();
            }
            ResourceStore::install(&mitm, prepared.trusting(trusted_ca), &applied.tasks);
            state.profile = Some(Profile {
                applied,
                refreshes: HashMap::new(),
            });
        }
        store.table.set_closed_capacity(mitm.capture_entries());
        PostCommitWork {
            store,
            mitm,
            index,
            gate,
        }
    }
}

impl PostCommitWork {
    /// Writes the index, then fetches the files still missing. The profile is already in force
    /// and the index only caches what was fetched, so a failed write only warns.
    pub(super) async fn finish(self) {
        let PostCommitWork {
            store,
            mitm,
            index,
            gate,
        } = self;
        if let Some(index) = index {
            let home = Arc::clone(&store.home);
            let _ = store
                .io_tasks
                .spawn_blocking(move || {
                    let _gate = gate;
                    if let Err(err) = disk::write_index(&home, &index) {
                        tracing::warn!(error = %err, "[MITM] the profile is applied, but its resource index was not written");
                    }
                })
                .await;
        }
        let _ = store.fill(mitm, Refetch::Missing);
    }
}
