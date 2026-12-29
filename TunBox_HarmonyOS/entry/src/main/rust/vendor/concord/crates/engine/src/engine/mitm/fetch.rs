//! A module's refresh: downloads without any lock, then under `gate` places the new files,
//! compiles from them and only when that passes writes the index and installs that engine.

use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_common::sync::lock;
use concord_common::{ResourceKind, ResourcePhase, ResourceUpdate};
use concord_config::mitm::modules::stored_name_of;
use concord_download::Spilled;
use concord_mitm::{Mitm, SectionError};
use tokio_util::sync::CancellationToken;

use super::super::disk;
use super::super::index::{FetchFailure, Index, managed_path, staging_dir};
use super::{Applied, ModuleRefresh, Profile, Refetch, ResourceStore, StoreState};
use crate::error::Failure;
use crate::resources::{digest_open_stream, download_spilled_ok, rule_set_request};

type Fetched = Result<Spilled, FetchFailure>;

/// One URL's answer, numbered as its request was sent.
struct Download {
    url: String,
    request: u64,
    fetched: Fetched,
}

#[derive(Clone)]
struct RefreshJob {
    mitm: Arc<Mitm>,
    applied: Arc<Applied>,
    module_name: String,
    id: u64,
    cancel: CancellationToken,
}

struct Candidate {
    index: Index,
    /// The downloads whose content `managed/` does not hold, by stored name.
    staged: Vec<(String, Spilled)>,
    /// Whether the engine in force reads other content than the candidate's.
    content: bool,
    failure: Option<String>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Puts back each file this refresh changed that a line with a new error reads, recording the
/// error on its URL. `false` when an error is on no such file: the whole refresh is refused then.
fn hold_back(index: &mut Index, held: &Index, applied: &Applied, errors: &[SectionError]) -> bool {
    let mut blamed = Vec::new();
    for error in errors {
        let line = u32::try_from(error.line).unwrap_or(u32::MAX);
        let urls: Vec<&String> = applied
            .modules
            .iter()
            .filter(|module| module.in_force() && Some(&module.origin()) == error.module.as_ref())
            .flat_map(|module| &module.def.resources)
            .filter(|resource| resource.lines.contains(&line))
            .map(|resource| &resource.url)
            .filter(|url| {
                index.urls.get(*url).and_then(|entry| entry.file.as_ref())
                    != held.urls.get(*url).and_then(|entry| entry.file.as_ref())
            })
            .collect();
        if urls.is_empty() {
            return false;
        }
        blamed.extend(
            urls.into_iter()
                .map(|url| (url.clone(), error.message.clone())),
        );
    }
    for (url, message) in blamed {
        let mut entry = held.urls.get(&url).cloned().unwrap_or_default();
        entry.error = Some(FetchFailure::other(message));
        index.urls.insert(url, entry);
    }
    true
}

impl ResourceStore {
    /// Downloads the remote files `which` names for the profile in force; refuses a module name
    /// that profile does not have.
    pub(in super::super) fn fill(
        self: &Arc<Self>,
        mitm: Arc<Mitm>,
        which: Refetch,
    ) -> Result<(), Failure> {
        let mut state = lock(&self.state);
        let StoreState {
            index,
            profile,
            next_refresh_id,
            ..
        } = &mut *state;
        let Some(Profile { applied, refreshes }) = profile else {
            return Ok(());
        };
        let named: Vec<_> = applied
            .modules
            .iter()
            .filter(|module| match &which {
                Refetch::Module(name) => module.spec.name == *name,
                Refetch::Missing | Refetch::All => true,
            })
            .collect();
        if let Refetch::Module(name) = &which
            && named.is_empty()
        {
            return Err(Failure::InvalidArguments(format!("no module named {name}")));
        }
        // With MITM off nothing compiles a fetched file, so a refresh could not refuse one.
        if !applied.section.enable {
            return Ok(());
        }
        for module in named.into_iter().filter(|module| module.in_force()) {
            let mut seen = HashSet::new();
            let urls: Vec<String> = module
                .def
                .resources
                .iter()
                .map(|resource| &resource.url)
                .filter(|url| seen.insert(url.as_str()))
                .filter(|url| match which {
                    Refetch::Missing => !index
                        .urls
                        .get(*url)
                        .is_some_and(|entry| entry.file.is_some()),
                    Refetch::All | Refetch::Module(_) => true,
                })
                .cloned()
                .collect();
            if urls.is_empty() {
                continue;
            }
            *next_refresh_id += 1;
            let job = RefreshJob {
                mitm: Arc::clone(&mitm),
                applied: Arc::clone(applied),
                module_name: module.spec.name.clone(),
                id: *next_refresh_id,
                cancel: CancellationToken::new(),
            };
            refreshes.insert(
                job.module_name.clone(),
                ModuleRefresh {
                    id: job.id,
                    fetching: urls.iter().cloned().collect(),
                    _cancel: job.cancel.clone().drop_guard(),
                },
            );
            self.enqueue_event(&job.module_name, ResourcePhase::Updating);
            let store = Arc::clone(self);
            applied
                .tasks
                .spawn_to_end(async move { store.run_module_refresh(job, urls).await });
        }
        Ok(())
    }

    async fn run_module_refresh(self: Arc<Self>, job: RefreshJob, urls: Vec<String>) {
        let downloads = tokio::select! {
            biased;
            () = job.cancel.cancelled() => return,
            downloads = self.download_all(urls) => downloads,
        };
        let _gate = tokio::select! {
            biased;
            () = job.cancel.cancelled() => return,
            gate = self.gate.clone().lock_owned() => gate,
        };
        // A profile is replaced only under `gate`, so the publish installs into the one checked.
        if !Self::is_current(&lock(&self.state), &job) {
            return;
        }
        let phase = match self.publish(&job, downloads).await {
            Ok(phase) => phase,
            Err(err) => {
                tracing::warn!(module = %job.module_name, "[MITM] refresh failed: {err}");
                ResourcePhase::Failed(err.detail)
            }
        };
        let mut state = lock(&self.state);
        if Self::is_current(&state, &job)
            && let Some(profile) = &mut state.profile
        {
            profile.refreshes.remove(&job.module_name);
            self.enqueue_event(&job.module_name, phase);
        }
    }

    fn is_current(state: &StoreState, job: &RefreshJob) -> bool {
        state
            .profile
            .as_ref()
            .and_then(|profile| profile.refreshes.get(&job.module_name))
            .is_some_and(|refresh| refresh.id == job.id)
    }

    /// Downloads `urls` under one permit. A URL that cannot be fetched or spilled records why,
    /// and the others still install.
    async fn download_all(&self, urls: Vec<String>) -> Vec<Download> {
        let _permit = self.downloads.acquire().await;
        let staging = self.home.join(staging_dir());
        let mut downloads = Vec::with_capacity(urls.len());
        for url in urls {
            let request = {
                let mut state = lock(&self.state);
                state.next_request += 1;
                state.next_request
            };
            let fetched =
                download_spilled_ok(&*self.fetcher, rule_set_request(&url), &self.home, &staging)
                    .await
                    .map_err(FetchFailure::of);
            downloads.push(Download {
                url,
                request,
                fetched,
            });
        }
        downloads
    }

    /// Records the requests among `answered` whose answer the index now holds.
    fn record_published(state: &mut StoreState, answered: Vec<(String, u64)>) {
        let StoreState {
            index, published, ..
        } = state;
        for (url, request) in answered {
            if index
                .urls
                .get(&url)
                .is_some_and(|entry| entry.error.is_none())
            {
                published.insert(url, request);
            }
        }
        published.retain(|url, _| index.urls.contains_key(url));
    }

    /// Caller holds `gate`. An answer to a request older than the one already published for its
    /// URL is dropped. Content that brings an error the profile in force lacks changes
    /// neither the index nor the engine; its files keep their content names, no index entry
    /// naming them, until the next open.
    async fn publish(
        self: &Arc<Self>,
        job: &RefreshJob,
        downloads: Vec<Download>,
    ) -> Result<ResourcePhase, FetchFailure> {
        let mut answered = Vec::new();
        let downloads: Vec<(String, Fetched)> = {
            let state = lock(&self.state);
            let newest = |download: &Download| {
                let published = state.published.get(&download.url);
                published.is_none_or(|published| *published < download.request)
            };
            downloads
                .into_iter()
                .filter(newest)
                .inspect(|download| answered.push((download.url.clone(), download.request)))
                .map(|download| (download.url, download.fetched))
                .collect()
        };
        let store = Arc::clone(self);
        let candidate = self
            .io_tasks
            .spawn_blocking(move || store.candidate(downloads))
            .await
            .map_err(FetchFailure::other)?;
        let Candidate {
            mut index,
            staged,
            content,
            mut failure,
        } = candidate;
        if !content && index == lock(&self.state).index {
            Self::record_published(&mut lock(&self.state), answered);
            return Ok(match failure {
                Some(detail) => ResourcePhase::Failed(detail),
                None => ResourcePhase::Unchanged,
            });
        }
        let mut engine = None;
        if content {
            let home = Arc::clone(&self.home);
            self.io_tasks
                .spawn_blocking(move || {
                    staged.iter().try_for_each(|(name, spilled)| {
                        let mut source = spilled.reader()?;
                        home.write_private_with(home.join(managed_path(name)), |out| {
                            io::copy(&mut source, out).map(drop)
                        })
                    })
                })
                .await
                .map_err(FetchFailure::other)?
                .map_err(FetchFailure::local)?;
            let mut checked = job
                .mitm
                .prepare(Self::target(&index, &job.applied), &job.applied.tasks)
                .await
                .map_err(FetchFailure::other)?;
            let refused = job.mitm.new_errors(&checked);
            if let Some(first) = refused.first() {
                let held = lock(&self.state).index.clone();
                if !hold_back(&mut index, &held, &job.applied, &refused) {
                    return Err(FetchFailure::other(&first.text));
                }
                failure.get_or_insert_with(|| first.text.clone());
                checked = job
                    .mitm
                    .prepare(Self::target(&index, &job.applied), &job.applied.tasks)
                    .await
                    .map_err(FetchFailure::other)?;
                if let Some(error) = job.mitm.new_errors(&checked).first() {
                    return Err(FetchFailure::other(&error.text));
                }
            }
            engine = Some(checked);
        }
        let phase = match failure {
            Some(detail) => ResourcePhase::Failed(detail),
            None if content => ResourcePhase::Updated,
            None => ResourcePhase::Unchanged,
        };
        let home = Arc::clone(&self.home);
        let index = self
            .io_tasks
            .spawn_blocking(move || disk::write_index(&home, &index).map(|()| index))
            .await
            .map_err(FetchFailure::other)?
            .map_err(FetchFailure::local)?;
        let installed = engine.is_some();
        {
            let mut state = lock(&self.state);
            state.index = index;
            Self::record_published(&mut state, answered);
            if let Some(engine) = engine {
                Self::install(&job.mitm, engine, &job.applied.tasks);
            }
        }
        if installed {
            self.table.set_closed_capacity(job.mitm.capture_entries());
        }
        Ok(phase)
    }

    fn candidate(&self, downloads: Vec<(String, Fetched)>) -> Candidate {
        let mut out = Candidate {
            index: lock(&self.state).index.clone(),
            staged: Vec::new(),
            content: false,
            failure: None,
        };
        let now = unix_now();
        for (url, fetched) in downloads {
            let entry = out.index.urls.entry(url.clone()).or_default();
            let spilled = match fetched {
                Ok(spilled) => spilled,
                Err(error) => {
                    out.failure.get_or_insert_with(|| error.detail.clone());
                    entry.error = Some(error);
                    continue;
                }
            };
            let name = stored_name_of(&url, &spilled.sha256());
            // A file damaged on disk keeps its name, and is written again here.
            let stale = match self.home.open_read(self.home.join(managed_path(&name))) {
                Ok(held) => digest_open_stream(held, DEFAULT_RESOURCE_LIMIT)
                    .map_or(true, |held| held != spilled.sha256()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => true,
                Err(err) => {
                    let error = FetchFailure::local(err);
                    out.failure.get_or_insert_with(|| error.detail.clone());
                    entry.error = Some(error);
                    continue;
                }
            };
            let renamed = entry.file.as_ref() != Some(&name);
            if renamed || entry.error.is_some() || entry.fetched_at.is_none() {
                entry.file = Some(name.clone());
                entry.size = Some(spilled.len());
                entry.error = None;
                entry.fetched_at = Some(now);
            }
            out.content |= renamed || stale;
            if stale {
                out.staged.push((name, spilled));
            }
        }
        out
    }

    fn enqueue_event(&self, module_name: &str, phase: ResourcePhase) {
        self.events.enqueue_mitm_resource(ResourceUpdate {
            kind: ResourceKind::MitmModule,
            name: Arc::from(module_name),
            phase,
        });
    }
}
