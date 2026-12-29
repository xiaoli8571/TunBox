use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use concord_common::backoff::{Attempt, keep_fresh, retry_until_loaded};
use concord_common::budget::{ByteBudget, DEFAULT_MRS_INFLATE_LIMIT, DEFAULT_RESOURCE_LIMIT};
use concord_common::sync::lock;
use concord_common::{
    CoreEvent, EventSink, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate,
};
use concord_config::provider::{HttpSource, RuleBehavior, RuleFormat, RuleProviderDef, RuleSource};
use concord_download::{FetchRequest, Fetcher, download_spilled};
use concord_group::{
    CacheGate, CacheGuard, Claim, Payload, Response, Revalidation, commit_cache, confine_source,
    is_stale, warn_unusable_cache,
};
use concord_platform::HomeDir;
use concord_rules::{
    Behavior, CompileEnv, Format, GeoFault, ParsedRuleSet, RuleSet, RuleSetHandle, RuleSetStore,
};
use md5::{Digest, Md5};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::geo::{GEO_REPARSES, GeoUpdater};
use super::rule_cache;
use crate::error::{ResourceError, RuleLoadError};
use crate::route::RouteCounters;

const PROVIDER_TIMEOUT: Duration = Duration::from_secs(20);

type Hash = [u8; 16];

pub(crate) fn rule_set_request(url: &str) -> FetchRequest {
    FetchRequest {
        url: url.to_string(),
        headers: Vec::new(),
        via_proxy: None,
        limit: DEFAULT_RESOURCE_LIMIT,
        timeout: PROVIDER_TIMEOUT,
    }
}

fn md5_of(bytes: &[u8]) -> Hash {
    Md5::digest(bytes).into()
}

fn hex(hash: &Hash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn default_cache_path(url: &str) -> String {
    format!("rules/{}", hex(&md5_of(url.as_bytes())))
}

pub(crate) struct RuleProvider {
    pub def: RuleProviderDef,
    pub handle: Arc<RuleSetHandle>,
    path: Option<PathBuf>,
    updated_at: Mutex<Option<SystemTime>>,
    updating: Arc<AtomicBool>,
    /// How many updates in a row have failed.
    failures: AtomicU32,
    gate: Arc<CacheGate>,
    /// The compiled file of the source in force.
    compiled: Mutex<Option<String>>,
}

pub(crate) fn behavior_of(behavior: RuleBehavior) -> Behavior {
    match behavior {
        RuleBehavior::Domain => Behavior::Domain,
        RuleBehavior::IpCidr => Behavior::IpCidr,
        RuleBehavior::Classical => Behavior::Classical,
    }
}

impl RuleProvider {
    pub fn vehicle(&self) -> &'static str {
        match self.def.source {
            RuleSource::File { .. } => "File",
            RuleSource::Http(_) => "HTTP",
            RuleSource::Inline { .. } => "Inline",
        }
    }

    pub fn path_text(&self) -> String {
        self.path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub fn updated_at(&self) -> Option<SystemTime> {
        *lock(&self.updated_at)
    }

    /// An inline provider is reachable by name but not listed, as in `toExternalProvider`.
    pub fn is_listed(&self) -> bool {
        !matches!(self.def.source, RuleSource::Inline { .. })
    }

    fn set_updated_at(&self, at: SystemTime) {
        *lock(&self.updated_at) = Some(at);
    }

    fn publish(&self, parsed: ParsedRuleSet) {
        for warning in &parsed.warnings {
            tracing::warn!("[Provider] {}: {warning}", self.def.name);
        }
        if self.handle.used_for_ip() && parsed.set.behavior() == Behavior::Domain {
            tracing::warn!(
                "[Provider] {} holds domains, so it matches no IP where it is used as an IP list",
                self.def.name
            );
        }
        self.handle.store(parsed.set);
    }

    fn size_limit(&self) -> Option<u64> {
        match &self.def.source {
            RuleSource::Http(http) => http.limit(),
            RuleSource::File { .. } | RuleSource::Inline { .. } => None,
        }
    }

    fn limit(&self) -> u64 {
        self.size_limit().unwrap_or(DEFAULT_RESOURCE_LIMIT)
    }

    fn mrs_inflate_limit(&self) -> u64 {
        self.size_limit().unwrap_or(DEFAULT_MRS_INFLATE_LIMIT)
    }
}

/// The rule providers of one config. Their sets live in `RuleSetHandle`s the
/// route program already holds, so an update needs no recompile.
pub(crate) struct RuleProviders {
    pub list: Vec<Arc<RuleProvider>>,
    keep: HashSet<String>,
    env: Arc<CompileEnv>,
    geo: Arc<GeoUpdater>,
    home: Arc<HomeDir>,
    fetcher: Arc<dyn Fetcher>,
    events: Arc<dyn EventSink>,
    route: Arc<RouteCounters>,
    etag_support: bool,
}

impl RuleProviders {
    pub fn home(&self) -> &HomeDir {
        &self.home
    }

    pub fn new(
        defs: Vec<RuleProviderDef>,
        store: &Arc<RuleSetStore>,
        geo: &Arc<GeoUpdater>,
        home: Arc<HomeDir>,
        fetcher: Arc<dyn Fetcher>,
        events: Arc<dyn EventSink>,
        route: Arc<RouteCounters>,
    ) -> Result<Self, RuleLoadError> {
        let mut list = Vec::with_capacity(defs.len());
        let mut keep = HashSet::new();
        let dir = home.join(rule_cache::DIR);
        for def in defs {
            let handle = store.declare(&def.name, def.behavior.map(behavior_of));
            let confine =
                |path: &str| confine_source(&home, path).map_err(RuleLoadError::path(&def, path));
            let path = match &def.source {
                RuleSource::File { path } => Some(confine(path)?),
                RuleSource::Http(http) => {
                    let relative = if http.path.is_empty() {
                        default_cache_path(&http.url)
                    } else {
                        http.path.clone()
                    };
                    Some(confine(&relative)?)
                }
                RuleSource::Inline { .. } => None,
            };
            if let Some(source) = &path
                && let Some(parent) = source.parent()
                && parent.as_os_str().eq_ignore_ascii_case(dir.as_os_str())
                && let Some(name) = source.file_name().and_then(|n| n.to_str())
            {
                keep.insert(name.to_ascii_lowercase());
            }
            list.push(Arc::new(RuleProvider {
                def,
                handle,
                path,
                updated_at: Mutex::new(None),
                updating: Arc::default(),
                failures: AtomicU32::new(0),
                gate: Arc::default(),
                compiled: Mutex::new(None),
            }));
        }
        Ok(RuleProviders {
            list,
            keep,
            env: Arc::new(CompileEnv::new(geo.store.clone(), store.clone())),
            geo: geo.clone(),
            home,
            fetcher,
            events,
            route,
            etag_support: true,
        })
    }

    /// mihomo's `etag-support`, on unless the profile turns it off.
    pub fn with_etag_support(mut self, etag_support: bool) -> Self {
        self.etag_support = etag_support;
        self
    }

    pub fn get(&self, name: &str) -> Option<&Arc<RuleProvider>> {
        self.list.iter().find(|provider| provider.def.name == name)
    }

    /// Keep matching until the first load, but only for the same source and interpretation.
    pub fn carry_from(&self, previous: &Self) {
        let mut by_name = HashMap::with_capacity(previous.list.len());
        for old in &previous.list {
            by_name.entry(old.def.name.as_str()).or_insert(old);
        }
        for provider in &self.list {
            let def = &provider.def;
            if let Some(old) = by_name.get(def.name.as_str())
                && (&old.def.source, old.def.behavior, old.def.format)
                    == (&def.source, def.behavior, def.format)
            {
                provider.handle.take_from(&old.handle);
            }
        }
    }

    fn publish(&self, provider: &RuleProvider, parsed: ParsedRuleSet) {
        provider.publish(parsed);
        self.route.rule_sets_changed();
    }

    async fn fetch_geo_faults(&self, faults: &[GeoFault]) {
        let urls = self.geo.urls.load_full();
        for fault in faults {
            let fetched = match *fault {
                GeoFault::Missing(file) => {
                    self.geo.fetch_missing(file, &urls, &*self.fetcher).await
                }
                GeoFault::Invalid(file) => {
                    self.geo.replace_invalid(file, &urls, &*self.fetcher).await
                }
            };
            if let Err(err) = fetched {
                tracing::warn!("[Provider] {err}");
            }
        }
    }

    /// Downloads the geo files that classical entries needed and did not find, as mihomo does while
    /// parsing them, and parses again. Entries still unmatched after that are left out.
    async fn parse_repairing<E, F>(&self, parse: impl Fn() -> F) -> Result<ParsedRuleSet, E>
    where
        F: Future<Output = Result<ParsedRuleSet, E>>,
    {
        let mut parsed = parse().await?;
        for _ in 0..GEO_REPARSES {
            if parsed.geo_faults.is_empty() {
                break;
            }
            self.fetch_geo_faults(&parsed.geo_faults).await;
            // Even after failed downloads: the store is shared, so another one may have installed
            // the file, and the entry may then name a file not asked for yet.
            parsed = parse().await?;
        }
        Ok(parsed)
    }

    async fn parse_entries(&self, provider: &RuleProvider, entries: &[String]) -> ParsedRuleSet {
        let behavior = provider.def.behavior.map(behavior_of);
        let Ok(parsed) = self
            .parse_repairing(|| {
                std::future::ready(Ok::<_, Infallible>(RuleSet::from_provider_entries(
                    behavior, entries, &self.env,
                )))
            })
            .await;
        parsed
    }

    /// Parses a rule payload without publishing it; the caller commits to disk first and
    /// publishes only after commit succeeds.
    async fn parse(
        &self,
        provider: &RuleProvider,
        source: Arc<Payload>,
        compiled: Option<String>,
    ) -> Result<ParsedRuleSet, RuleLoadError> {
        let behavior = provider.def.behavior.map(behavior_of);
        let format: Option<RuleFormat> = provider.def.format;
        let read_limit = provider.limit();
        let mrs_limit = provider.mrs_inflate_limit();
        let (env, home) = (self.env.clone(), self.home.clone());
        tokio::task::spawn_blocking(move || {
            source
                .with_bytes(read_limit, |bytes| {
                    let cached = compiled
                        .as_deref()
                        .and_then(|name| rule_cache::load(&home, name, format, bytes, mrs_limit));
                    match cached {
                        Some(parsed) => Ok(parsed),
                        None => RuleSet::parse_provider(
                            behavior,
                            format.map(Format::from),
                            bytes,
                            &env,
                            mrs_limit,
                        ),
                    }
                })
                .map_err(RuleLoadError::from_io)?
                .map_err(RuleLoadError::from)
        })
        .await?
    }

    /// Writes the compiled form of what was just published and removes the one it replaces,
    /// without holding up the load.
    fn keep_compiled(&self, provider: &RuleProvider, name: Option<String>) {
        let replaced = std::mem::replace(&mut *lock(&provider.compiled), name.clone());
        let unused = replaced.filter(|old| !self.kept_files().any(|name| &name == old));
        let (home, set) = (self.home.clone(), provider.handle.load().clone());
        let limit = provider.mrs_inflate_limit();
        tokio::task::spawn_blocking(move || {
            if let Some(name) = name {
                rule_cache::store(&home, &name, &set, limit);
            }
            if let Some(unused) = unused {
                rule_cache::remove(&home, &unused);
            }
        });
    }

    fn kept_files(&self) -> impl Iterator<Item = String> {
        self.list
            .iter()
            .filter_map(|p| lock(&p.compiled).clone())
            .chain(self.keep.iter().cloned())
    }

    pub(super) fn prune_compiled(&self) -> tokio::task::JoinHandle<()> {
        let keep = self.kept_files().collect();
        let home = self.home.clone();
        tokio::task::spawn_blocking(move || rule_cache::prune(&home, &keep))
    }

    /// mihomo's `Fetcher.loadBuf`: one body is parsed, written and published under the gate.
    async fn load(
        &self,
        provider: &RuleProvider,
        gate: CacheGuard,
        body: Payload,
        updated_at: Option<SystemTime>,
    ) -> Result<Refresh, RuleLoadError> {
        let body = Arc::new(body);
        let digest = body.sha256();
        let compiled =
            rule_cache::file_name(&provider.def, &digest).filter(|name| !self.keep.contains(name));
        let parsed = if *gate == Some(digest) {
            None
        } else {
            let parsed = self
                .parse_repairing(|| self.parse(provider, body.clone(), compiled.clone()))
                .await?;
            Some(parsed)
        };
        let mut gate = commit_cache(&provider.def.name, gate, &self.home, body)
            .await
            .map_err(RuleLoadError::from_io)?;
        let refresh = match parsed {
            None => {
                provider.set_updated_at(SystemTime::now());
                Refresh::Unchanged
            }
            Some(parsed) => {
                self.publish(provider, parsed);
                self.keep_compiled(provider, compiled);
                provider.set_updated_at(updated_at.unwrap_or_else(SystemTime::now));
                self.route.moved();
                Refresh::Updated
            }
        };
        *gate = Some(digest);
        Ok(refresh)
    }

    async fn read_local(
        &self,
        provider: &RuleProvider,
        path: &Path,
    ) -> Result<(Payload, Option<SystemTime>), RuleLoadError> {
        let (home, limit, path) = (self.home.clone(), provider.limit(), path.to_path_buf());
        let (bytes, modified) =
            tokio::task::spawn_blocking(move || home.read_bounded_with_mtime(path, limit))
                .await?
                .map_err(RuleLoadError::from_io)?;
        Ok((Payload::Read(bytes), modified))
    }

    /// True means the cache was published and is due for an update.
    async fn load_cache(
        &self,
        provider: &RuleProvider,
        path: &Path,
        fallback: Option<ParsedRuleSet>,
    ) -> Result<bool, RuleLoadError> {
        let gate = provider.gate.clone().lock_owned().await;
        if provider.updated_at().is_some() {
            return Ok(false);
        }
        if let Some(parsed) = fallback {
            self.publish(provider, parsed);
        }
        let (body, modified) = self.read_local(provider, path).await?;
        let refresh = self.load(provider, gate, body, modified).await?;
        let interval = Duration::from_secs(u64::from(provider.def.interval));
        Ok(matches!(refresh, Refresh::Updated) && is_stale(provider.updated_at(), interval))
    }

    /// True means what is on disk is older than the update interval.
    pub(crate) async fn initial(&self, provider: &RuleProvider) -> Result<bool, RuleLoadError> {
        if let RuleSource::Inline { payload } = &provider.def.source {
            let parsed = self.parse_entries(provider, payload).await;
            self.publish(provider, parsed);
            provider.set_updated_at(SystemTime::now());
            return Ok(false);
        }
        // Parse fallback outside `gate` so its geo downloads do not block concurrent commits.
        let fallback = if !provider.def.fallback.is_empty() && provider.updated_at().is_none() {
            Some(self.parse_entries(provider, &provider.def.fallback).await)
        } else {
            None
        };
        if let Some(path) = provider.path.as_deref() {
            match self.load_cache(provider, path, fallback).await {
                Ok(stale) => return Ok(stale),
                Err(err) => {
                    warn_unusable_cache(&provider.def.name, path, &err);
                    if matches!(provider.def.source, RuleSource::File { .. }) {
                        return Err(err);
                    }
                }
            }
        }
        let (RuleSource::Http(http), Some(path)) = (&provider.def.source, &provider.path) else {
            return Err(ResourceError::Other("no path".to_string()).into());
        };
        let condition = Revalidation::new(path, &http.url, provider.limit(), self.etag_support);
        let Response::Body { body, etag } = self.download(http, &condition, provider).await? else {
            return Err(ResourceError::Status(304).into());
        };
        let digest = body.sha256();
        let payload = Payload::Downloaded(body, path.clone(), None);
        let gate = provider.gate.clone().lock_owned().await;
        if provider.updated_at().is_none() {
            self.load(provider, gate, payload, None).await?;
            condition.remember(&self.home, digest, etag).await;
        }
        Ok(false)
    }

    /// mihomo's `Fetcher.Update`.
    pub async fn pull(&self, provider: &RuleProvider) -> Result<Refresh, ResourceError> {
        if let RuleSource::Inline { .. } = provider.def.source {
            provider.set_updated_at(SystemTime::now());
            return Ok(Refresh::Unchanged);
        }
        let load_error = |err| ResourceError::Load(Box::new(err));
        let path = provider
            .path
            .as_deref()
            .ok_or_else(|| ResourceError::Other("no path".to_string()))?;
        if let RuleSource::Http(http) = &provider.def.source {
            return self.revalidate(provider, http, path).await;
        }
        let gate = provider.gate.clone().lock_owned().await;
        async {
            let (body, _) = self.read_local(provider, path).await?;
            self.load(provider, gate, body, None).await
        }
        .await
        .map_err(load_error)
    }

    async fn revalidate(
        &self,
        provider: &RuleProvider,
        http: &HttpSource,
        path: &Path,
    ) -> Result<Refresh, ResourceError> {
        let load_error = |err| ResourceError::Load(Box::new(err));
        Revalidation::read(
            &self.home,
            path,
            &http.url,
            provider.limit(),
            self.etag_support,
        )
        .await
        .run(
            &provider.gate,
            &self.home,
            |condition| async move { self.download(http, &condition, provider).await },
            |gate, payload| async move {
                self.load(provider, gate, payload, None)
                    .await
                    .map_err(load_error)
            },
            || provider.set_updated_at(SystemTime::now()),
            |err| load_error(RuleLoadError::from_io(err)),
        )
        .await
    }

    async fn download(
        &self,
        http: &HttpSource,
        condition: &Revalidation,
        provider: &RuleProvider,
    ) -> Result<Response, ResourceError> {
        let mut headers = http
            .header
            .iter()
            .flat_map(|(name, values)| {
                values
                    .iter()
                    .map(move |value| (name.clone(), value.clone()))
            })
            .collect();
        condition.condition(&mut headers);
        let request = FetchRequest {
            url: http.url.clone(),
            headers,
            via_proxy: Some(http.proxy.clone()).filter(|proxy| !proxy.is_empty()),
            limit: provider.limit(),
            timeout: PROVIDER_TIMEOUT,
        };
        let (head, spilled) =
            download_spilled(&*self.fetcher, request, &self.home, self.home.root())
                .await
                .map_err(ResourceError::Fetch)?;
        condition
            .answer(&head, spilled)
            .map_err(ResourceError::Status)
    }

    pub async fn side_load(
        &self,
        provider: &RuleProvider,
        bytes: Vec<u8>,
    ) -> Result<(), RuleLoadError> {
        let Some(dest) = provider.path.clone() else {
            return Err(RuleLoadError::Write(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not external provider",
            )));
        };
        let limit = provider.limit();
        self.reported(provider, async {
            ByteBudget::ensure_len(bytes.len(), limit)?;
            let gate = provider.gate.clone().lock_owned().await;
            self.load(provider, gate, Payload::SideLoad(bytes, dest), None)
                .await
        })
        .await
        .map(|_| ())
    }

    fn report(&self, provider: &RuleProvider, phase: ResourcePhase) {
        if self.events.enabled() {
            self.events.publish(CoreEvent::Resource(ResourceUpdate {
                kind: ResourceKind::RuleProvider,
                name: Arc::from(provider.def.name.as_str()),
                phase,
            }));
        }
    }

    pub async fn reported<E: std::fmt::Display>(
        &self,
        provider: &RuleProvider,
        work: impl Future<Output = Result<Refresh, E>>,
    ) -> Result<Refresh, E> {
        let fetch = Fetch::start(|phase| self.report(provider, phase));
        let outcome = work.await;
        match &outcome {
            Ok(_) => provider.failures.store(0, Ordering::Relaxed),
            Err(_) => _ = provider.failures.fetch_add(1, Ordering::Relaxed),
        }
        fetch.finish(ResourcePhase::of(&outcome));
        outcome
    }

    pub fn claim(&self, provider: &RuleProvider) -> Option<Claim> {
        Claim::take(&provider.updating)
    }

    /// `answered` holds back every step of each first load, as
    /// `Outbounds::start_background` does for proxy providers.
    pub fn start(
        self: &Arc<Self>,
        stop: CancellationToken,
        answered: CancellationToken,
        tasks: &TaskTracker,
    ) {
        let loading = Arc::new(AtomicUsize::new(self.list.len()));
        if self.list.is_empty() {
            self.prune_compiled();
        }
        for provider in self.list.clone() {
            let providers = self.clone();
            let stop = stop.clone();
            let answered = answered.clone();
            let loading = loading.clone();
            tasks.spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = providers.run(&provider, &answered, &loading, &stop) => {}
                }
            });
        }
    }

    async fn run(
        &self,
        provider: &RuleProvider,
        answered: &CancellationToken,
        loading: &AtomicUsize,
        stop: &CancellationToken,
    ) {
        let watch = match (&provider.def.source, &provider.path) {
            (RuleSource::File { .. }, Some(path)) => {
                Some(concord_platform::FileWatch::new(path.clone()))
            }
            _ => None,
        };
        let report = |phase| self.report(provider, phase);
        let (fetch, initial) = {
            let load = self.initial(provider);
            tokio::pin!(load);
            tokio::select! {
                initial = &mut load => (None, initial),
                () = answered.cancelled() => (Some(Fetch::start(report)), load.await),
            }
        };
        let fetch = match fetch {
            Some(fetch) => fetch,
            None => {
                answered.cancelled().await;
                Fetch::start(report)
            }
        };
        let (stale, retry) = match initial {
            Ok(stale) => {
                fetch.finish(ResourcePhase::Updated);
                (stale, false)
            }
            Err(err) => {
                tracing::error!("initial rule provider {} error: {err}", provider.def.name);
                fetch.finish(ResourcePhase::Failed(err.to_string()));
                let remote = matches!(provider.def.source, RuleSource::Http(_));
                (false, remote && provider.def.interval > 0)
            }
        };
        // mihomo collects garbage once every provider it waits for has tried to load.
        if loading.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.prune_compiled();
            tokio::task::spawn_blocking(concord_platform::release_free_memory);
        }
        if retry {
            let interval = Duration::from_secs(u64::from(provider.def.interval));
            retry_until_loaded(interval, stop, || async {
                if self.pull_with_log(provider).await {
                    Attempt::Loaded
                } else {
                    Attempt::Retry
                }
            })
            .await;
        }
        if let Some(mut watch) = watch {
            loop {
                watch.changed().await;
                // Not claimed: the watcher never reports a change a second time.
                self.refresh_with_log(provider).await;
            }
        }
        if provider.def.interval == 0 || !matches!(provider.def.source, RuleSource::Http(_)) {
            return;
        }
        let interval = Duration::from_secs(u64::from(provider.def.interval));
        if stale {
            tracing::warn!(
                "[Provider] {} not updated for a long time, force refresh",
                provider.def.name
            );
        }
        keep_fresh(interval, provider.updated_at(), stale, stop, || async {
            self.pull_with_log(provider).await;
            Some(provider.failures.load(Ordering::Relaxed))
        })
        .await;
    }

    async fn pull_with_log(&self, provider: &RuleProvider) -> bool {
        let Some(_claim) = self.claim(provider) else {
            return false;
        };
        self.refresh_with_log(provider).await
    }

    async fn refresh_with_log(&self, provider: &RuleProvider) -> bool {
        let pulled = self.reported(provider, self.pull(provider)).await;
        if let Err(err) = &pulled {
            tracing::warn!("[Provider] {} pull error: {err}", provider.def.name);
        }
        pulled.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::sync::lock;
    use concord_common::{CoreEvent, EventSink, ResourceKind, ResourcePhase};
    use concord_config::provider::{RuleBehavior, RuleFormat, RuleProviderDef, RuleSource};
    use concord_download::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
    use concord_platform::HomeDir;
    use concord_rules::RuleSetStore;
    use concord_rules::geo::GeoStore;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::{GEO_REPARSES, RuleProvider, RuleProviders, default_cache_path};
    use crate::engine::tests::minimal_mmdb_bytes;
    use crate::resources::geo::{GeoUpdater, GeoUrls};
    use crate::route::RouteCounters;

    fn sha256_of(bytes: &[u8]) -> [u8; 32] {
        <sha2::Sha256 as sha2::Digest>::digest(bytes).into()
    }

    fn committed(provider: &RuleProvider) -> Option<[u8; 32]> {
        *provider.gate.try_lock().expect("idle gate")
    }

    struct NoFetch;

    #[async_trait]
    impl Fetcher for NoFetch {
        async fn get_into(
            &self,
            _: FetchRequest,
            _: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            Err(FetchError::new(FetchErrorKind::Connection, "unused"))
        }
    }

    struct WriteOnFailure {
        path: PathBuf,
        body: &'static str,
        phases: Mutex<Vec<ResourcePhase>>,
    }

    impl EventSink for WriteOnFailure {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::Resource(update) = event {
                if matches!(update.phase, ResourcePhase::Failed(_)) {
                    let _ = std::fs::write(&self.path, self.body);
                }
                lock(&self.phases).push(update.phase);
            }
        }
    }

    #[test]
    fn default_cache_path_uses_lowercase_md5_hex() {
        assert_eq!(
            default_cache_path(""),
            "rules/d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            default_cache_path("abc"),
            "rules/900150983cd24fb0d6963f7d28e17f72"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_written_as_initial_load_reports_failure_is_still_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let events = Arc::new(WriteOnFailure {
            path: dir.path().join("r.txt"),
            body: "10.0.0.0/8\n",
            phases: Mutex::new(Vec::new()),
        });
        let route = Arc::new(RouteCounters::new(events.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            geo_store.clone(),
            events.clone(),
            route.clone(),
            tokio_util::task::TaskTracker::new(),
        );
        let store = Arc::new(RuleSetStore::default());
        let defs = vec![RuleProviderDef {
            name: "local".to_string(),
            behavior: Some(RuleBehavior::IpCidr),
            format: Some(RuleFormat::Text),
            interval: 0,
            source: RuleSource::File {
                path: "r.txt".to_string(),
            },
            fallback: vec!["127.0.0.1/32".to_string()],
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers = Arc::new(
            RuleProviders::new(
                defs,
                &store,
                &geo,
                home,
                Arc::new(NoFetch),
                events.clone(),
                route,
            )
            .unwrap(),
        );
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        providers.start(stop.clone(), answered, &tasks);

        tokio::time::sleep(Duration::from_secs(5)).await;
        let seen = lock(&events.phases).clone();
        assert!(
            seen.contains(&ResourcePhase::Updated),
            "file written during initial failure report was missed: {seen:?}"
        );
        let set = providers.get("local").unwrap().handle.load();
        assert!(set.match_ip(std::net::Ipv4Addr::new(10, 0, 0, 1).into(), &geo_store));
        assert!(!set.match_ip(std::net::Ipv4Addr::LOCALHOST.into(), &geo_store));
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    #[tokio::test]
    async fn a_body_that_does_not_parse_leaves_the_cache_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("rules/p.mrs");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"kept").unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(concord_common::NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            geo_store,
            sink.clone(),
            route.clone(),
            tokio_util::task::TaskTracker::new(),
        );
        let defs = vec![RuleProviderDef {
            name: "p".into(),
            behavior: Some(RuleBehavior::Domain),
            format: Some(RuleFormat::Mrs),
            interval: 0,
            source: RuleSource::File {
                path: "rules/p.mrs".into(),
            },
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers = RuleProviders::new(
            defs,
            &Arc::new(RuleSetStore::default()),
            &geo,
            Arc::new(HomeDir::new(dir.path())),
            Arc::new(NoFetch),
            sink,
            route,
        )
        .unwrap();

        let provider = providers.get("p").unwrap();
        providers
            .side_load(provider, b"not an mrs body".to_vec())
            .await
            .unwrap_err();
        assert_eq!(std::fs::read(&target).unwrap(), b"kept");
    }

    #[tokio::test]
    async fn write_failure_keeps_live_rules_hash_and_disk_untouched() {
        use concord_common::NullSink;
        use concord_config::provider::HttpSource;
        use tokio::io::AsyncWriteExt as _;

        struct SwitchFetch(Mutex<&'static [u8]>);
        #[async_trait]
        impl Fetcher for SwitchFetch {
            async fn get_into(
                &self,
                _: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                let body = *lock(&self.0);
                sink.write_all(body).await.map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            geo_store.clone(),
            sink.clone(),
            route.clone(),
            tokio_util::task::TaskTracker::new(),
        );
        let store = Arc::new(RuleSetStore::default());
        let fetcher = Arc::new(SwitchFetch(Mutex::new(b"kept.example\n")));
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: Some(RuleBehavior::Domain),
            format: Some(RuleFormat::Text),
            interval: 0,
            source: RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers =
            RuleProviders::new(defs, &store, &geo, home, fetcher.clone(), sink, route).unwrap();
        let rp = providers.get("rp").unwrap();
        providers.pull(rp).await.unwrap();
        let target = dir.path().join("rules/rp.txt");
        assert_eq!(std::fs::read(&target).unwrap(), b"kept.example\n");
        assert!(rp.handle.match_domain("kept.example", &geo_store));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            use tracing::instrument::WithSubscriber as _;

            #[derive(Clone, Default)]
            struct WarnCapture(Arc<Mutex<Vec<String>>>);

            impl WarnCapture {
                fn messages(&self) -> Vec<String> {
                    lock(&self.0).clone()
                }
            }

            impl tracing::Subscriber for WarnCapture {
                fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
                    meta.level() <= &tracing::Level::WARN
                }
                fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                    tracing::span::Id::from_u64(1)
                }
                fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
                fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
                fn event(&self, event: &tracing::Event<'_>) {
                    struct Msg(String);
                    impl tracing::field::Visit for Msg {
                        fn record_debug(
                            &mut self,
                            field: &tracing::field::Field,
                            value: &dyn std::fmt::Debug,
                        ) {
                            if field.name() == "message" {
                                self.0 = format!("{value:?}");
                            }
                        }
                    }
                    let mut msg = Msg(String::new());
                    event.record(&mut msg);
                    if !msg.0.is_empty() {
                        lock(&self.0).push(msg.0);
                    }
                }
                fn enter(&self, _: &tracing::span::Id) {}
                fn exit(&self, _: &tracing::span::Id) {}
            }

            let initial_hash = committed(rp);
            let parent = target.parent().unwrap();
            // 1. Pre-rename failure while the old file stays at the target path: make parent
            //    read-only (0o555) so temp file creation fails with ReplaceError::Kept.
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o555)).unwrap();
            let probe = std::fs::File::create(parent.join(".perm-probe"));
            if probe.is_err() {
                *lock(&fetcher.0) = b"new.example\n";
                let err = providers.pull(rp).await.unwrap_err();
                assert!(
                    matches!(
                        &err,
                        super::ResourceError::Load(inner)
                            if matches!(inner.as_ref(), super::RuleLoadError::Write(_))
                    ),
                    "Kept failure must happen during commit, not download: {err:?}"
                );

                // Live rule matcher, cached hash, and original target file must stay untouched.
                assert!(rp.handle.match_domain("kept.example", &geo_store));
                assert!(!rp.handle.match_domain("new.example", &geo_store));
                assert_eq!(committed(rp), initial_hash);
                assert_eq!(std::fs::read(&target).unwrap(), b"kept.example\n");

                // 2. Post-rename parent-dir sync failure: mode 0o300 allows temp create + rename
                //    over target while File::open(parent) in sync_parent_dir fails (Unsynced).
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o300)).unwrap();
                let warns = WarnCapture::default();
                let outcome = providers
                    .pull(rp)
                    .with_subscriber(warns.clone())
                    .await
                    .unwrap();
                assert_eq!(outcome, concord_common::Refresh::Updated);
                assert!(!rp.handle.match_domain("kept.example", &geo_store));
                assert!(rp.handle.match_domain("new.example", &geo_store));
                assert_eq!(committed(rp), Some(sha256_of(b"new.example\n")));
                assert_eq!(std::fs::read(&target).unwrap(), b"new.example\n");
                let persist_warns: Vec<_> = warns
                    .messages()
                    .into_iter()
                    .filter(|m| m.contains("[Provider] rp ") && m.contains("directory sync failed"))
                    .collect();
                assert_eq!(
                    persist_warns.len(),
                    1,
                    "expected exactly 1 directory sync persistence warning, got {:?}",
                    warns.messages()
                );

                // Retrying the identical body sees the recorded digest and does not republish.
                let retry = providers.pull(rp).await.unwrap();
                assert_eq!(retry, concord_common::Refresh::Unchanged);
            } else {
                let _ = std::fs::remove_file(parent.join(".perm-probe"));
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    const SITE_BYTES: &[u8] = b"\x0a\x16\x0a\x02CN\x12\x10\x08\x03\x12\x0csite.example";
    const SITE_URL: &str = "http://geo.test/site.dat";
    const MMDB_URL: &str = "http://geo.test/country.mmdb";
    const TEST_WAIT: Duration = Duration::from_secs(5);

    async fn send_geo_fixture(
        sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        bytes: Option<Vec<u8>>,
    ) -> Result<FetchHead, FetchError> {
        use tokio::io::AsyncWriteExt as _;

        let bytes = bytes
            .ok_or_else(|| FetchError::new(FetchErrorKind::Connection, "fixture unavailable"))?;
        sink.write_all(&bytes).await.unwrap();
        Ok(FetchHead {
            status: 200,
            headers: Vec::new(),
        })
    }

    type GeoReply = tokio::sync::oneshot::Sender<Option<Vec<u8>>>;

    struct GeoFetch(tokio::sync::mpsc::UnboundedSender<(String, GeoReply)>);

    #[async_trait]
    impl Fetcher for GeoFetch {
        async fn get_into(
            &self,
            req: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            let (reply, body) = tokio::sync::oneshot::channel();
            self.0.send((req.url, reply)).unwrap();
            send_geo_fixture(sink, body.await.unwrap()).await
        }
    }

    #[derive(Default)]
    struct RemoveSiteOnUpdate(Mutex<Option<PathBuf>>);

    impl EventSink for RemoveSiteOnUpdate {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::Resource(update) = event
                && matches!(update.kind, ResourceKind::Geo)
                && update.name.as_ref() == "GEOSITE"
                && matches!(update.phase, ResourcePhase::Updated)
                && let Some(path) = lock(&self.0).take()
            {
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    struct GeoProviderTest {
        dir: tempfile::TempDir,
        events: Arc<RemoveSiteOnUpdate>,
        providers: Arc<RuleProviders>,
        geo: Arc<GeoStore>,
        target: PathBuf,
        requests: tokio::sync::mpsc::UnboundedReceiver<(String, GeoReply)>,
    }

    impl GeoProviderTest {
        fn new(cached: &[u8]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("rules/p.txt");
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, cached).unwrap();
            let home = Arc::new(HomeDir::new(dir.path()));
            let events = Arc::new(RemoveSiteOnUpdate::default());
            let sink: Arc<dyn EventSink> = events.clone();
            let route = Arc::new(RouteCounters::new(sink.clone()));
            let geo = Arc::new(GeoStore::new(dir.path()));
            let updater = GeoUpdater::new(
                geo.clone(),
                sink.clone(),
                route.clone(),
                tokio_util::task::TaskTracker::new(),
            );
            updater.set_home(home.clone());
            updater.urls.store(Arc::new(GeoUrls {
                geosite: SITE_URL.into(),
                mmdb: MMDB_URL.into(),
                ..Default::default()
            }));
            let (sender, requests) = tokio::sync::mpsc::unbounded_channel();
            let defs = vec![RuleProviderDef {
                name: "p".into(),
                behavior: Some(RuleBehavior::Classical),
                format: Some(RuleFormat::Text),
                interval: 0,
                source: RuleSource::File {
                    path: "rules/p.txt".into(),
                },
                fallback: Vec::new(),
                path_in_bundle: String::new(),
                raw: Default::default(),
            }];
            let providers = Arc::new(
                RuleProviders::new(
                    defs,
                    &Arc::new(RuleSetStore::default()),
                    &updater,
                    home,
                    Arc::new(GeoFetch(sender)),
                    sink,
                    route,
                )
                .unwrap(),
            );
            Self {
                dir,
                events,
                providers,
                geo,
                target,
                requests,
            }
        }

        async fn request(&mut self, expected_url: &str) -> GeoReply {
            let (url, reply) = tokio::time::timeout(TEST_WAIT, self.requests.recv())
                .await
                .unwrap_or_else(|_| panic!("expected a Geo repair request for {expected_url}"))
                .unwrap();
            assert_eq!(url, expected_url);
            reply
        }

        fn assert_published(&self, expected: &[u8], domain: &str, count: usize) {
            let provider = self.providers.get("p").unwrap();
            assert_eq!(committed(provider), Some(sha256_of(expected)));
            assert!(provider.handle.match_domain(domain, &self.geo));
            assert_eq!(provider.handle.count(), count);
        }

        fn assert_no_more_requests(&mut self) {
            assert!(matches!(
                self.requests.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    async fn finished<T>(task: tokio::task::JoinHandle<T>) -> T {
        tokio::time::timeout(TEST_WAIT, task)
            .await
            .expect("provider did not finish")
            .unwrap()
    }

    #[tokio::test]
    async fn rule_provider_publishes_the_other_entries_when_a_geo_download_fails() {
        let body = b"GEOSITE,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(b"DOMAIN,a.example\n");
        let providers = fixture.providers.clone();
        providers
            .initial(providers.get("p").unwrap())
            .await
            .unwrap();
        let side_load = tokio::spawn(async move {
            providers
                .side_load(providers.get("p").unwrap(), body.to_vec())
                .await
        });
        for _ in 0..GEO_REPARSES {
            fixture.request(SITE_URL).await.send(None).unwrap();
        }
        finished(side_load).await.unwrap();

        assert_eq!(std::fs::read(&fixture.target).unwrap(), body);
        fixture.assert_published(body, "b.example", 1);
        fixture
            .providers
            .side_load(fixture.providers.get("p").unwrap(), body.to_vec())
            .await
            .unwrap();
        fixture.assert_no_more_requests();
    }

    #[tokio::test]
    async fn a_geo_file_that_fails_keeps_none_of_the_others_from_being_used() {
        let body = b"GEOIP,US\nGEOSITE,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(body);
        let providers = fixture.providers.clone();
        let initial =
            tokio::spawn(async move { providers.initial(providers.get("p").unwrap()).await });
        fixture.request(MMDB_URL).await.send(None).unwrap();
        let site = fixture.request(SITE_URL).await;
        site.send(Some(SITE_BYTES.to_vec())).unwrap();
        fixture.request(MMDB_URL).await.send(None).unwrap();
        finished(initial).await.unwrap();

        fixture.assert_published(body, "site.example", 2);
        fixture.assert_no_more_requests();
    }

    #[tokio::test]
    async fn a_geo_file_installed_by_another_download_is_used_after_a_failed_one() {
        let body = b"GEOSITE,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(body);
        let providers = fixture.providers.clone();
        let initial =
            tokio::spawn(async move { providers.initial(providers.get("p").unwrap()).await });
        let reply = fixture.request(SITE_URL).await;
        std::fs::write(fixture.dir.path().join("GeoSite.dat"), SITE_BYTES).unwrap();
        reply.send(None).unwrap();
        finished(initial).await.unwrap();

        fixture.assert_published(body, "site.example", 2);
        fixture.assert_no_more_requests();
    }

    #[tokio::test]
    async fn an_entry_that_names_a_second_geo_file_after_a_failed_download_asks_for_it() {
        let body = b"AND,((GEOSITE,CN),(GEOIP,US))\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(body);
        let providers = fixture.providers.clone();
        let initial =
            tokio::spawn(async move { providers.initial(providers.get("p").unwrap()).await });
        let reply = fixture.request(SITE_URL).await;
        std::fs::write(fixture.dir.path().join("GeoSite.dat"), SITE_BYTES).unwrap();
        reply.send(None).unwrap();
        let reply = fixture.request(MMDB_URL).await;
        reply.send(Some(minimal_mmdb_bytes())).unwrap();
        finished(initial).await.unwrap();

        fixture.assert_published(body, "b.example", 2);
        fixture.assert_no_more_requests();
    }

    #[tokio::test(start_paused = true)]
    async fn a_rule_file_changed_during_a_manual_update_is_still_loaded() {
        let fixture = GeoProviderTest::new(b"DOMAIN,a.example\n");
        let provider = fixture.providers.get("p").unwrap();
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        fixture.providers.start(stop.clone(), answered, &tasks);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(provider.handle.match_domain("a.example", &fixture.geo));

        let _manual = fixture.providers.claim(provider).unwrap();
        std::fs::write(&fixture.target, b"DOMAIN,changed.example\n").unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(
            provider
                .handle
                .match_domain("changed.example", &fixture.geo)
        );
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    /// Serves one rule and notes when each download came, failing those whose turn `fails` names.
    struct Flaky {
        fails: &'static [usize],
        start: tokio::time::Instant,
        at: Mutex<Vec<Duration>>,
    }

    #[async_trait]
    impl Fetcher for Flaky {
        async fn get_into(
            &self,
            _: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            use tokio::io::AsyncWriteExt as _;

            let turn = {
                let mut at = lock(&self.at);
                at.push(self.start.elapsed());
                at.len() - 1
            };
            if self.fails.contains(&turn) {
                return Err(FetchError::new(FetchErrorKind::Connection, "down"));
            }
            let body = b"DOMAIN,a.example\n";
            sink.write_all(body).await.map_err(FetchError::from_io)?;
            Ok(FetchHead {
                status: 200,
                headers: Vec::new(),
            })
        }
    }

    /// Runs an hourly HTTP provider cached at `rules/rp.txt` under `home` for `run`.
    async fn downloads_of_an_hourly_provider(
        home: &std::path::Path,
        fails: &'static [usize],
        run: Duration,
    ) -> Vec<Duration> {
        use concord_common::NullSink;
        use concord_config::provider::HttpSource;

        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(home)),
            sink.clone(),
            route.clone(),
            TaskTracker::new(),
        );
        let fetcher = Arc::new(Flaky {
            fails,
            start: tokio::time::Instant::now(),
            at: Mutex::new(Vec::new()),
        });
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: Some(RuleBehavior::Classical),
            format: Some(RuleFormat::Text),
            interval: 3600,
            source: RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let store = Arc::new(RuleSetStore::default());
        let home = Arc::new(HomeDir::new(home));
        let providers = Arc::new(
            RuleProviders::new(defs, &store, &geo, home, fetcher.clone(), sink, route).unwrap(),
        );
        let (stop, answered, tasks) = (
            CancellationToken::new(),
            CancellationToken::new(),
            TaskTracker::new(),
        );
        answered.cancel();
        providers.start(stop.clone(), answered, &tasks);
        tokio::time::sleep(run).await;
        stop.cancel();
        tasks.close();
        tasks.wait().await;
        lock(&fetcher.at).clone()
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_scheduled_pull_is_retried_after_the_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let run = Duration::from_secs(3 * 3600);
        let at = downloads_of_an_hourly_provider(dir.path(), &[1, 2], run).await;
        let waits: Vec<u64> = at.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect();
        // The first wait is the interval less the load's age on the system clock.
        assert_eq!(waits[1..], [20, 40, 3600], "{at:?}");
        assert!((3590..=3600).contains(&waits[0]), "{at:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_cache_dated_ahead_of_the_clock_is_refreshed_an_interval_later() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("rules/rp.txt");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, b"DOMAIN,a.example\n").unwrap();
        let ahead = std::time::SystemTime::now() + Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(ahead)
            .unwrap();
        let run = Duration::from_secs(3601);
        let at = downloads_of_an_hourly_provider(dir.path(), &[], run).await;
        assert_eq!(at, [Duration::from_secs(3600)]);
    }

    #[tokio::test]
    async fn rule_provider_gives_up_on_a_geo_file_that_stays_missing() {
        let body = b"GEOSITE,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(body);
        let providers = fixture.providers.clone();
        let initial =
            tokio::spawn(async move { providers.initial(providers.get("p").unwrap()).await });
        for _ in 0..GEO_REPARSES {
            let reply = fixture.request(SITE_URL).await;
            *lock(&fixture.events.0) = Some(fixture.dir.path().join("GeoSite.dat"));
            reply.send(Some(SITE_BYTES.to_vec())).unwrap();
        }
        finished(initial).await.unwrap();

        fixture.assert_published(body, "b.example", 1);
        fixture.assert_no_more_requests();
    }

    struct BarrierFetcher {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        body: Option<&'static [u8]>,
    }

    #[async_trait]
    impl Fetcher for BarrierFetcher {
        async fn get_into(
            &self,
            _: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            self.entered.notify_one();
            self.release.notified().await;
            send_geo_fixture(sink, self.body.map(<[u8]>::to_vec)).await
        }
    }

    #[test]
    fn cancelled_rule_replace_repairs_the_cache_when_the_live_body_is_retried() {
        use concord_common::NullSink;

        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let dir = tempfile::tempdir().unwrap();
                let rel = "rules/p.txt";
                let path = dir.path().join(rel);
                let home = Arc::new(HomeDir::new(dir.path()));
                let sink: Arc<dyn EventSink> = Arc::new(NullSink);
                let route = Arc::new(RouteCounters::new(sink.clone()));
                let geo_store = Arc::new(GeoStore::new(dir.path()));
                let geo = GeoUpdater::new(
                    geo_store.clone(),
                    sink.clone(),
                    route.clone(),
                    tokio_util::task::TaskTracker::new(),
                );
                let defs = vec![RuleProviderDef {
                    name: "p".into(),
                    behavior: Some(RuleBehavior::Domain),
                    format: Some(RuleFormat::Text),
                    interval: 0,
                    source: RuleSource::File { path: rel.into() },
                    fallback: Vec::new(),
                    path_in_bundle: String::new(),
                    raw: Default::default(),
                }];
                let make = || {
                    RuleProviders::new(
                        defs.clone(),
                        &Arc::new(RuleSetStore::default()),
                        &geo,
                        home.clone(),
                        Arc::new(NoFetch),
                        sink.clone(),
                        route.clone(),
                    )
                    .unwrap()
                };
                let providers = make();
                let provider = providers.get("p").unwrap();
                let a = b"live.example\n";
                let b = b"cancelled.example\n";
                providers.side_load(provider, a.to_vec()).await.unwrap();
                let mut replace = Box::pin(providers.side_load(provider, b.to_vec()));
                concord_test_support::finish_blocking_steps(replace.as_mut(), 2).await;
                assert_eq!(std::fs::read(&path).unwrap(), b);
                assert!(provider.handle.match_domain("live.example", &geo_store));
                drop(replace);

                // A late initial load must not publish what the cancelled write left behind.
                providers.initial(provider).await.unwrap();
                assert!(provider.handle.match_domain("live.example", &geo_store));
                providers.side_load(provider, a.to_vec()).await.unwrap();
                assert_eq!(committed(provider), Some(sha256_of(a)));
                assert!(provider.handle.match_domain("live.example", &geo_store));
                assert_eq!(std::fs::read(&path).unwrap(), a);
                let fresh = make();
                let reloaded = fresh.get("p").unwrap();
                fresh.initial(reloaded).await.unwrap();
                assert!(reloaded.handle.match_domain("live.example", &geo_store));
            });
    }

    #[tokio::test]
    async fn rule_provider_initial_fallback_does_not_overwrite_concurrent_side_load() {
        use concord_common::NullSink;
        use concord_config::provider::HttpSource;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("rules/rp.txt");
        let real_body = b"DOMAIN,real.example\n";
        let home = Arc::new(HomeDir::new(dir.path()));
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            geo_store.clone(),
            sink.clone(),
            route.clone(),
            tokio_util::task::TaskTracker::new(),
        );
        geo.set_home(home.clone());
        let store = Arc::new(RuleSetStore::default());
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let fetcher = Arc::new(BarrierFetcher {
            entered: entered.clone(),
            release: release.clone(),
            body: None,
        });
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: Some(RuleBehavior::Classical),
            format: Some(RuleFormat::Text),
            interval: 3600,
            source: RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            fallback: vec!["GEOIP,CN".into(), "DOMAIN,fallback.example".into()],
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers =
            Arc::new(RuleProviders::new(defs, &store, &geo, home, fetcher, sink, route).unwrap());
        let rp = providers.get("rp").unwrap().clone();

        let loading = providers.clone();
        let loading_rp = rp.clone();
        let pending = tokio::spawn(async move { loading.initial(&loading_rp).await });
        tokio::time::timeout(TEST_WAIT, entered.notified())
            .await
            .expect("provider did not enter the Geo fetch");
        tokio::time::timeout(TEST_WAIT, providers.side_load(&rp, real_body.to_vec()))
            .await
            .expect("the fallback's Geo fetch must not hold the commit gate")
            .unwrap();
        release.notify_one();
        tokio::time::timeout(TEST_WAIT, entered.notified())
            .await
            .expect("the fallback did not try the Geo fetch again");
        release.notify_one();
        finished(pending).await.unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), real_body);
        assert_eq!(committed(&rp), Some(sha256_of(real_body)));
        assert!(rp.handle.match_domain("real.example", &geo_store));
        assert!(!rp.handle.match_domain("fallback.example", &geo_store));
    }

    struct NotifyWaker(Arc<tokio::sync::Notify>);

    impl std::task::Wake for NotifyWaker {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.notify_one();
        }
    }

    #[test]
    fn rule_provider_file_pull_and_initial_do_not_regress_concurrent_side_load() {
        use std::future::Future as _;
        use std::sync::Condvar;
        use std::sync::atomic::Ordering;

        use concord_common::NullSink;

        // Park every already-spawned blocking thread in a holder so `num_idle_threads == 0`.
        // Polling `file_fut` once then synchronously spawns a fresh blocking thread iff a pre-gate
        // file read ran (independent of locked vs sharded blocking queue); if so, wait via waker
        // handshake for the read of A to finish and advance `file_fut` onto `gate` before releasing
        // `side_load(B)`.
        for is_initial in [true, false] {
            let spawned = Arc::new(AtomicUsize::new(0));
            let spawned_cb = spawned.clone();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .thread_name_fn(move || {
                    let n = spawned_cb.fetch_add(1, Ordering::SeqCst) + 1;
                    format!("prov-rule-test-{n}")
                })
                .build()
                .unwrap();

            rt.block_on(async move {
                let dir = tempfile::tempdir().unwrap();
                let target = dir.path().join("rules/rp.txt");
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                let body_a = b"DOMAIN,old-a.example\n";
                let body_b = b"DOMAIN,new-b.example\n";
                std::fs::write(&target, body_a).unwrap();

                let home = Arc::new(HomeDir::new(dir.path()));
                let sink: Arc<dyn EventSink> = Arc::new(NullSink);
                let route = Arc::new(RouteCounters::new(sink.clone()));
                let geo_store = Arc::new(GeoStore::new(dir.path()));
                let geo = GeoUpdater::new(
                    geo_store.clone(),
                    sink.clone(),
                    route.clone(),
                    tokio_util::task::TaskTracker::new(),
                );
                geo.set_home(home.clone());
                let store = Arc::new(RuleSetStore::default());
                let fetcher = Arc::new(NoFetch);
                let defs = vec![RuleProviderDef {
                    name: "rp".to_string(),
                    behavior: Some(RuleBehavior::Classical),
                    format: Some(RuleFormat::Text),
                    interval: 0,
                    source: RuleSource::File {
                        path: "rules/rp.txt".to_string(),
                    },
                    fallback: Vec::new(),
                    path_in_bundle: String::new(),
                    raw: Default::default(),
                }];
                let providers = Arc::new(
                    RuleProviders::new(defs, &store, &geo, home, fetcher, sink, route).unwrap(),
                );
                let rp = providers.get("rp").unwrap().clone();

                let held = rp.gate.clone().lock_owned().await;
                let side_load = providers.side_load(&rp, body_b.to_vec());
                tokio::pin!(side_load);
                let mut queue = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(side_load.as_mut().poll(&mut queue).is_pending());

                let hold_release = Arc::new((Mutex::new(false), Condvar::new()));
                let mut holders = Vec::new();
                while holders.len() < spawned.load(Ordering::SeqCst) {
                    let hold_entered = Arc::new(tokio::sync::Notify::new());
                    let ent = hold_entered.clone();
                    let rel = hold_release.clone();
                    holders.push(tokio::task::spawn_blocking(move || {
                        ent.notify_one();
                        let mut open = lock(&rel.0);
                        while !*open {
                            open = rel.1.wait(open).unwrap_or_else(|e| e.into_inner());
                        }
                    }));
                    hold_entered.notified().await;
                }

                let p_file = providers.clone();
                let rp_file = rp.clone();
                let file_fut = async move {
                    if is_initial {
                        p_file.initial(&rp_file).await.unwrap();
                    } else {
                        p_file.pull(&rp_file).await.unwrap();
                    }
                };
                tokio::pin!(file_fut);

                let woken = Arc::new(tokio::sync::Notify::new());
                let waker = std::task::Waker::from(Arc::new(NotifyWaker(woken.clone())));
                let mut cx = std::task::Context::from_waker(&waker);
                let before_poll = spawned.load(Ordering::SeqCst);
                assert!(file_fut.as_mut().poll(&mut cx).is_pending());
                if spawned.load(Ordering::SeqCst) > before_poll {
                    woken.notified().await;
                    assert!(file_fut.as_mut().poll(&mut cx).is_pending());
                }

                *lock(&hold_release.0) = true;
                hold_release.1.notify_all();
                for h in holders {
                    h.await.unwrap();
                }

                drop(held);
                side_load.await.unwrap();
                file_fut.await;

                assert_eq!(
                    std::fs::read(&target).unwrap(),
                    body_b,
                    "is_initial={is_initial}: disk must hold B"
                );
                assert_eq!(
                    committed(&rp),
                    Some(sha256_of(body_b)),
                    "is_initial={is_initial}: digest must remain B's"
                );
                assert!(
                    rp.handle.match_domain("new-b.example", &geo_store),
                    "is_initial={is_initial}: matcher must stay B"
                );
                assert!(
                    !rp.handle.match_domain("old-a.example", &geo_store),
                    "is_initial={is_initial}: matcher must not regress to A"
                );
            });
        }
    }

    #[tokio::test]
    async fn rule_provider_initial_skips_cache_and_network_when_already_published() {
        use concord_common::NullSink;
        use concord_config::provider::HttpSource;
        use tokio::io::AsyncWriteExt as _;

        struct CountingFetch(AtomicUsize);
        #[async_trait]
        impl Fetcher for CountingFetch {
            async fn get_into(
                &self,
                _: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                sink.write_all(b"DOMAIN,stale-a.example\n")
                    .await
                    .map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        let sources = [
            RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            RuleSource::File {
                path: "rules/rp.txt".to_string(),
            },
        ];
        for source in sources {
            let dir = tempfile::tempdir().unwrap();
            let home = Arc::new(HomeDir::new(dir.path()));
            let sink: Arc<dyn EventSink> = Arc::new(NullSink);
            let route = Arc::new(RouteCounters::new(sink.clone()));
            let geo_store = Arc::new(GeoStore::new(dir.path()));
            let geo = GeoUpdater::new(
                geo_store.clone(),
                sink.clone(),
                route.clone(),
                tokio_util::task::TaskTracker::new(),
            );
            let store = Arc::new(RuleSetStore::default());
            let fetcher = Arc::new(CountingFetch(AtomicUsize::new(0)));
            let defs = vec![RuleProviderDef {
                name: "rp".to_string(),
                behavior: Some(RuleBehavior::Classical),
                format: Some(RuleFormat::Text),
                interval: 3600,
                source,
                fallback: vec!["DOMAIN,fallback.example".to_string()],
                path_in_bundle: String::new(),
                raw: Default::default(),
            }];
            let providers =
                RuleProviders::new(defs, &store, &geo, home, fetcher.clone(), sink, route).unwrap();
            let rp = providers.get("rp").unwrap();

            let body_b = b"DOMAIN,real.example\n";
            providers.side_load(rp, body_b.to_vec()).await.unwrap();
            let hash_b = committed(rp);
            let updated_at_b = rp.updated_at();

            std::fs::remove_file(dir.path().join("rules/rp.txt")).unwrap();
            let stale = providers.initial(rp).await.unwrap();
            assert!(!stale, "already-published initial must return Ok(false)");
            assert_eq!(
                fetcher.0.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "already-published initial must not issue HTTP requests"
            );
            assert_eq!(committed(rp), hash_b);
            assert_eq!(rp.updated_at(), updated_at_b);
            assert!(rp.handle.match_domain("real.example", &geo_store));
            assert!(!rp.handle.match_domain("fallback.example", &geo_store));
            assert!(!rp.handle.match_domain("stale-a.example", &geo_store));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rule_provider_fifo_read_fails_fast_and_releases_gate() {
        use concord_common::NullSink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("rules/rp.txt");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");

        let home = Arc::new(HomeDir::new(dir.path()));
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            geo_store.clone(),
            sink.clone(),
            route.clone(),
            tokio_util::task::TaskTracker::new(),
        );
        let store = Arc::new(RuleSetStore::default());
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: Some(RuleBehavior::Domain),
            format: Some(RuleFormat::Text),
            interval: 0,
            source: RuleSource::File {
                path: "rules/rp.txt".to_string(),
            },
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers =
            RuleProviders::new(defs, &store, &geo, home, Arc::new(NoFetch), sink, route).unwrap();
        let rp = providers.get("rp").unwrap();

        let err = tokio::time::timeout(Duration::from_secs(2), providers.initial(rp))
            .await
            .expect("FIFO initial read must fail fast without hanging")
            .unwrap_err();
        assert!(
            matches!(&err, super::RuleLoadError::Write(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );

        let body_b = b"after-fifo.example\n";
        tokio::time::timeout(
            Duration::from_secs(2),
            providers.side_load(rp, body_b.to_vec()),
        )
        .await
        .expect("gate must remain available after FIFO rejection")
        .unwrap();
        assert!(rp.handle.match_domain("after-fifo.example", &geo_store));
        assert_eq!(std::fs::read(&target).unwrap(), body_b);
    }
}
