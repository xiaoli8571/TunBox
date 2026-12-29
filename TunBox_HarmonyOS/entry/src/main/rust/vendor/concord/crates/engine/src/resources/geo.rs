use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use concord_common::backoff::{GEO_RETRY_CAP, provider_backoff};
use concord_common::budget::DEFAULT_GEO_LIMIT;
use concord_common::sync::lock;
use concord_common::{
    CoreEvent, EventSink, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate,
};
use concord_config::geox::GeoConfig;
use concord_download::{FetchRequest, Fetcher, Spilled};
use concord_platform::HomeDir;
use concord_rules::geo::{GeoFile, GeoOpener, GeoStore};
use tokio::sync::watch;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::fetch::{download_spilled_ok, file_digest};
use crate::error::{Failure, GeoUpdateError, WriteError};
use crate::route::RouteCounters;

const GEO_TIMEOUT: Duration = Duration::from_secs(90);
/// Rounds of fetching geo files and parsing again; each round can only add the files a rule-set needs.
pub(super) const GEO_REPARSES: usize = 2;

#[derive(Clone, Debug, Default)]
pub(crate) struct GeoUrls {
    pub mmdb: String,
    pub asn: String,
    pub geosite: String,
}

impl GeoUrls {
    pub fn from_config(config: &GeoConfig) -> Self {
        GeoUrls {
            mmdb: config.mmdb_url.clone(),
            asn: config.asn_url.clone(),
            geosite: config.geosite_url.clone(),
        }
    }

    /// Each URL under its `geox-url` key.
    pub fn entries(&self) -> [(&'static str, &str); 3] {
        [
            ("mmdb", &self.mmdb),
            ("asn", &self.asn),
            ("geosite", &self.geosite),
        ]
    }

    pub fn url(&self, file: GeoFile) -> &str {
        match file {
            GeoFile::Mmdb => &self.mmdb,
            GeoFile::Asn => &self.asn,
            GeoFile::GeoSite => &self.geosite,
        }
    }

    pub fn set(&mut self, kind: &str, link: String) -> bool {
        let Some(file) = GeoFile::from_kind(&kind.to_ascii_uppercase()) else {
            return false;
        };
        if !link.is_empty() {
            *match file {
                GeoFile::Mmdb => &mut self.mmdb,
                GeoFile::Asn => &mut self.asn,
                GeoFile::GeoSite => &mut self.geosite,
            } = link;
        }
        true
    }

    /// What `links` changes, each file once under its own `geox-url` key: a link left empty
    /// changes nothing, and an unknown key is left out.
    pub fn changes(links: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut changes = BTreeMap::new();
        for (kind, link) in links {
            match GeoFile::from_kind(&kind.to_ascii_uppercase()) {
                None => tracing::warn!("geox-url: unknown geo resource {kind:?}"),
                Some(_) if link.is_empty() => {}
                Some(file) => {
                    changes.insert(file.kind().to_ascii_lowercase(), link.clone());
                }
            }
        }
        changes
    }

    /// These URLs with `changes`, as [`GeoUrls::changes`] makes them, set over them.
    pub fn with(mut self, changes: &BTreeMap<String, String>) -> Self {
        for (kind, link) in changes {
            self.set(kind, link.clone());
        }
        self
    }

    /// Sets `changes` over the URLs `config` names, so a build fetches from them.
    pub fn set_over(config: &mut GeoConfig, changes: &BTreeMap<String, String>) {
        let urls = GeoUrls::from_config(config).with(changes);
        *config = GeoConfig {
            mmdb_url: urls.mmdb,
            asn_url: urls.asn,
            geosite_url: urls.geosite,
        };
    }
}

fn geo_request(url: &str) -> FetchRequest {
    FetchRequest {
        url: url.to_string(),
        headers: Vec::new(),
        via_proxy: None,
        limit: DEFAULT_GEO_LIMIT,
        timeout: GEO_TIMEOUT,
    }
}

/// Geo data outlives configs, and one resource updates at a time.
pub(crate) struct GeoUpdater {
    pub store: Arc<GeoStore>,
    pub urls: ArcSwap<GeoUrls>,
    /// The newest update of each file. It holds the file while its channel is open and empty.
    outcomes: Mutex<[Option<watch::Receiver<Outcome>>; GeoFile::ALL.len()]>,
    home: Mutex<Option<Arc<HomeDir>>>,
    events: Arc<dyn EventSink>,
    route: Arc<RouteCounters>,
    auto: Mutex<Option<(CancellationToken, u32)>>,
    /// Ends the schedule and every update still downloading; shutdown cancels it and init
    /// renews it.
    stop: Mutex<CancellationToken>,
    /// The engine's. Installs run on it, so shutdown's grace period covers one whose caller was
    /// dropped.
    tasks: TaskTracker,
}

type Outcome = Option<ResourcePhase>;

/// One resource held for one update. Sending how the update ended, or dropping this, gives the
/// resource back.
pub(crate) struct Claim {
    file: GeoFile,
    outcome: watch::Sender<Outcome>,
}

/// Opens Geo database files with a uniform read/mmap byte cap, optionally confined to `HomeDir`.
pub(crate) struct BoundedGeoOpener {
    home: Option<Arc<HomeDir>>,
}

impl BoundedGeoOpener {
    pub(crate) const fn direct() -> Self {
        BoundedGeoOpener { home: None }
    }

    fn in_home(home: Arc<HomeDir>) -> Self {
        BoundedGeoOpener { home: Some(home) }
    }
}

impl GeoOpener for BoundedGeoOpener {
    fn open_file(&self, path: &std::path::Path) -> std::io::Result<std::fs::File> {
        match &self.home {
            Some(home) => home.open_caller(path),
            None => std::fs::File::open(path),
        }
    }

    fn open_bytes(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Box<dyn AsRef<[u8]> + Send + Sync>> {
        let file = self.open_file(path)?;
        Ok(Box::new(
            concord_platform::mmap::MappedFile::from_file_bounded(&file, DEFAULT_GEO_LIMIT)?,
        ))
    }
}

impl GeoUpdater {
    pub fn new(
        store: Arc<GeoStore>,
        events: Arc<dyn EventSink>,
        route: Arc<RouteCounters>,
        tasks: TaskTracker,
    ) -> Arc<Self> {
        Arc::new(GeoUpdater {
            store,
            urls: ArcSwap::from_pointee(GeoUrls::default()),
            outcomes: Mutex::default(),
            home: Mutex::new(None),
            events,
            route,
            auto: Mutex::new(None),
            stop: Mutex::new(CancellationToken::new()),
            tasks,
        })
    }

    pub fn set_home(&self, home: Arc<HomeDir>) {
        self.store
            .set_opener(BoundedGeoOpener::in_home(home.clone()));
        *lock(&self.home) = Some(home);
    }

    pub fn claim(&self, file: GeoFile) -> Option<Claim> {
        self.claim_in(lock(&self.outcomes).as_mut_slice(), file)
    }

    fn claim_in(
        &self,
        outcomes: &mut [Option<watch::Receiver<Outcome>>],
        file: GeoFile,
    ) -> Option<Claim> {
        let slot = &mut outcomes[file as usize];
        let running = |ended: &watch::Receiver<Outcome>| {
            ended.borrow().is_none() && ended.has_changed().is_ok()
        };
        if slot.as_ref().is_some_and(running) {
            return None;
        }
        let (outcome, ended) = watch::channel(None);
        *slot = Some(ended);
        Some(Claim { file, outcome })
    }

    /// Starts an update of `file`, or joins the one that holds it, and resolves with how that
    /// update ended.
    pub fn update_or_join(
        self: &Arc<Self>,
        file: GeoFile,
        fetcher: Arc<dyn Fetcher>,
    ) -> impl Future<Output = Result<(), Failure>> + Send + 'static {
        let (claim, ended) = {
            let mut outcomes = lock(&self.outcomes);
            let claim = self.claim_in(outcomes.as_mut_slice(), file);
            (claim, outcomes[file as usize].clone())
        };
        if let Some(claim) = claim {
            self.spawn_update(claim, fetcher);
        }
        async move {
            let lost = || {
                Failure::core(format!(
                    "{}: the update ended without an outcome",
                    file.kind()
                ))
            };
            let mut ended = ended.ok_or_else(lost)?;
            let outcome = ended.wait_for(Option::is_some).await.map_err(|_| lost())?;
            match &*outcome {
                Some(ResourcePhase::Failed(message)) => Err(Failure::core(message.clone())),
                _ => Ok(()),
            }
        }
    }

    /// A `Claim` given as `of` is held until the report is over.
    fn fetch(
        &self,
        file: GeoFile,
        claim: Option<Claim>,
    ) -> Fetch<impl Fn(ResourcePhase) + Send + 'static> {
        let events = self.events.clone();
        Fetch::start(move |phase| {
            if events.enabled() {
                events.publish(CoreEvent::Resource(ResourceUpdate {
                    kind: ResourceKind::Geo,
                    name: Arc::from(file.kind()),
                    phase: phase.clone(),
                }));
            }
            if let Some(claim) = &claim
                && phase != ResourcePhase::Updating
            {
                claim.outcome.send_replace(Some(phase));
            }
        })
    }

    pub async fn fetch_missing(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        tracing::info!("Can't find {file}, start download");
        self.download_and_install(file, urls, fetcher).await
    }

    async fn download_geo(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        what: String,
        fetcher: &dyn Fetcher,
    ) -> Result<(Arc<HomeDir>, Spilled), GeoUpdateError> {
        let home = self.home()?;
        let request = geo_request(urls.url(file));
        let spilled = download_spilled_ok(fetcher, request, &home, home.root())
            .await
            .map_err(|source| GeoUpdateError::Download { what, source })?;
        Ok((home, spilled))
    }

    /// The file's modified time and length; `None` when it is absent.
    fn stamp(&self, file: GeoFile) -> Option<(SystemTime, u64)> {
        let meta = std::fs::metadata(self.store.path(file)).ok()?;
        Some((meta.modified().ok()?, meta.len()))
    }

    /// A download a config needs: it is not compared with what is on disk, except that a file
    /// another update replaced while this one downloaded is kept. The report goes with the
    /// install, which a caller dropped does not end.
    async fn download_and_install(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        let fetch = self.fetch(file, None);
        let before = self.stamp(file);
        match self
            .download_geo(file, urls, file.to_string(), fetcher)
            .await
        {
            Ok(_) if self.stamp(file) != before => finished(fetch, Ok(())),
            Ok((home, spilled)) => {
                let install = self.installation(file, home, spilled);
                self.tasks
                    .spawn_blocking(move || finished(fetch, install()))
                    .await?
            }
            Err(err) => finished(fetch, Err(err)),
        }
    }

    /// The one way a download reaches the disk and the store: one that cannot serve what is in
    /// use replaces nothing.
    fn installation(
        &self,
        file: GeoFile,
        home: Arc<HomeDir>,
        spilled: Spilled,
    ) -> impl FnOnce() -> Result<(), GeoUpdateError> + Send + 'static {
        let label = file.label();
        let store = self.store.clone();
        move || {
            if spilled.is_empty() {
                return Err(GeoUpdateError::NoData { label });
            }
            let invalid = |source| GeoUpdateError::Invalid { label, source };
            let replace = || {
                spilled
                    .store(&home, store.path(file))
                    .map_err(|err| GeoUpdateError::Save {
                        label,
                        source: err.into(),
                    })
            };
            match file {
                GeoFile::GeoSite => {
                    let candidate = spilled.reader().map_err(|err| invalid(err.into()))?;
                    store
                        .replace_sites(candidate, replace)
                        .map_err(|err| invalid(err.into()))?
                }
                GeoFile::Mmdb | GeoFile::Asn => {
                    let bytes = spilled
                        .bytes_bounded(DEFAULT_GEO_LIMIT)
                        .map_err(|err| invalid(err.into()))?;
                    GeoStore::validate_mmdb(file, bytes.as_ref())
                        .map_err(|err| invalid(err.into()))?;
                    drop(bytes);
                    replace()?;
                    Ok(store.reload(file)?)
                }
            }
        }
    }

    /// Files the rules wait for instead of holding the apply, fetched once it has answered.
    pub fn fetch_deferred(
        self: &Arc<Self>,
        files: &[GeoFile],
        fetcher: Arc<dyn Fetcher>,
        stop: &CancellationToken,
        answered: &CancellationToken,
    ) {
        for &file in files {
            let updater = self.clone();
            let fetcher = fetcher.clone();
            let stop = stop.clone();
            let answered = answered.clone();
            self.tasks.spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = updater.fetch_until_loaded(file, &*fetcher, &answered) => {}
                }
            });
        }
    }

    async fn fetch_until_loaded(
        &self,
        file: GeoFile,
        fetcher: &dyn Fetcher,
        answered: &CancellationToken,
    ) {
        answered.cancelled().await;
        let mut failures = 0;
        while self.store.ensure(file).is_err() {
            let urls = self.urls.load_full();
            if let Err(err) = self.fetch_missing(file, &urls, fetcher).await {
                tracing::warn!("[GEO] {err}");
                sleep(provider_backoff(failures, GEO_RETRY_CAP)).await;
                failures = failures.saturating_add(1);
            }
        }
    }

    /// A file on disk that does not parse is replaced, as `geodata.InitGeoSite` does.
    pub async fn replace_invalid(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        tracing::warn!("{file} invalid, download a replacement");
        self.download_and_install(file, urls, fetcher).await
    }

    fn home(&self) -> Result<Arc<HomeDir>, WriteError> {
        lock(&self.home).clone().ok_or(WriteError::NotInitialized)
    }

    pub fn spawn_update(self: &Arc<Self>, claim: Claim, fetcher: Arc<dyn Fetcher>) {
        let stop = lock(&self.stop).clone();
        let updater = self.clone();
        self.tasks
            .spawn(async move { updater.update(claim, &*fetcher, &stop).await });
    }

    /// Only the download can be cancelled or dropped. What follows it takes the report, and the
    /// claim with it, so neither ends while the file may still change.
    async fn update(
        self: &Arc<Self>,
        claim: Claim,
        fetcher: &dyn Fetcher,
        stop: &CancellationToken,
    ) {
        let file = claim.file;
        let kind = file.kind();
        let fetch = self.fetch(file, Some(claim));
        let urls = self.urls.load_full();
        let what = format!("{} database file", file.label());
        let downloaded = stop
            .run_until_cancelled(self.download_geo(file, &urls, what, fetcher))
            .await
            .unwrap_or(Err(GeoUpdateError::Superseded));
        match downloaded {
            Ok((home, spilled)) => {
                let updater = self.clone();
                let rest = move || {
                    let outcome = updater.refresh(file, home, spilled);
                    let updated = matches!(outcome, Ok(Refresh::Updated));
                    settle(kind, outcome, &updater.route, fetch);
                    if updated {
                        concord_platform::release_free_memory();
                    }
                };
                if let Err(err) = self.tasks.spawn_blocking(rest).await {
                    tracing::error!("updateGeoData({kind}) error: {err}");
                }
            }
            Err(err) => settle(kind, Err(err), &self.route, fetch),
        }
    }

    /// Installs a download that differs from what is on disk.
    fn refresh(
        &self,
        file: GeoFile,
        home: Arc<HomeDir>,
        spilled: Spilled,
    ) -> Result<Refresh, GeoUpdateError> {
        let label = file.label();
        let path = self.store.path(file);
        match file_digest(&home, &path, DEFAULT_GEO_LIMIT) {
            Ok(existing) if existing == Some(spilled.sha256()) => {
                let _ = home.touch(&path);
                return Ok(Refresh::Unchanged);
            }
            Ok(_) => {}
            Err(err) => tracing::warn!("[GEO] existing {label} unreadable or over limit: {err}"),
        }
        self.installation(file, home, spilled)()?;
        Ok(Refresh::Updated)
    }

    pub fn sync_auto(self: &Arc<Self>, enabled: bool, hours: u32, fetcher: Arc<dyn Fetcher>) {
        let mut auto = lock(&self.auto);
        if enabled && auto.as_ref().is_some_and(|(_, current)| *current == hours) {
            return;
        }
        if let Some((stop, _)) = auto.take() {
            stop.cancel();
        }
        if !enabled {
            return;
        }
        if hours == 0 {
            tracing::info!("[GEO] Invalid update interval: {hours}");
            return;
        }
        let stop = lock(&self.stop).child_token();
        *auto = Some((stop.clone(), hours));
        let updater = self.clone();
        self.tasks
            .spawn(async move { updater.auto_loop(hours, fetcher, stop).await });
    }

    fn last_update(&self) -> Option<SystemTime> {
        GeoFile::ALL.into_iter().find_map(|file| {
            std::fs::metadata(self.store.path(file))
                .and_then(|meta| meta.modified())
                .ok()
        })
    }

    async fn update_all(self: &Arc<Self>, fetcher: &dyn Fetcher, stop: &CancellationToken) {
        tracing::info!("[GEO] Updating GEO database");
        for file in GeoFile::ALL {
            if !stop.is_cancelled()
                && self.store.in_use(file)
                && let Some(claim) = self.claim(file)
            {
                self.update(claim, fetcher, stop).await;
            }
        }
    }

    /// mihomo gives up for good when no database is on disk yet or the first update fails; this keeps
    /// its schedule.
    async fn auto_loop(
        self: &Arc<Self>,
        hours: u32,
        fetcher: Arc<dyn Fetcher>,
        stop: CancellationToken,
    ) {
        let interval = Duration::from_secs(u64::from(hours) * 3600);
        let age = self.last_update().and_then(|last| last.elapsed().ok());
        if age.is_some_and(|age| age > interval) {
            tracing::info!("[GEO] Database has not been updated for {hours}h, update now");
            self.update_all(&*fetcher, &stop).await;
        }
        while stop.run_until_cancelled(sleep(interval)).await.is_some() {
            self.update_all(&*fetcher, &stop).await;
        }
    }

    /// Ends the schedule and every update still downloading; each gives its claim back.
    pub fn close(&self) {
        lock(&self.stop).cancel();
        lock(&self.auto).take();
    }

    pub fn reopen(&self) {
        let mut stop = lock(&self.stop);
        if stop.is_cancelled() {
            *stop = CancellationToken::new();
        }
    }
}

fn finished<R: Fn(ResourcePhase)>(
    fetch: Fetch<R>,
    outcome: Result<(), GeoUpdateError>,
) -> Result<(), GeoUpdateError> {
    fetch.finish(match &outcome {
        Ok(()) => ResourcePhase::Updated,
        Err(err) => ResourcePhase::Failed(err.to_string()),
    });
    outcome
}

fn settle<R: Fn(ResourcePhase)>(
    kind: &str,
    outcome: Result<Refresh, GeoUpdateError>,
    route: &RouteCounters,
    fetch: Fetch<R>,
) {
    match &outcome {
        Ok(Refresh::Updated) => route.moved(),
        Ok(Refresh::Unchanged) | Err(GeoUpdateError::Superseded) => {}
        Err(err) => tracing::error!("updateGeoData({kind}) error: {err}"),
    }
    fetch.finish(ResourcePhase::of(&outcome));
}

#[cfg(test)]
mod tests {
    use concord_common::NullSink;
    use concord_download::{FetchError, FetchHead};

    use super::*;

    struct Unanswered;

    #[async_trait::async_trait]
    impl Fetcher for Unanswered {
        async fn get_into(
            &self,
            _request: FetchRequest,
            _sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn close_ends_the_schedule_and_an_update_in_flight_and_gives_the_claim_back() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let tasks = TaskTracker::new();
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            tasks.clone(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        std::fs::write(geo.store.path(GeoFile::Mmdb), b"fresh").unwrap();
        let fetcher: Arc<dyn Fetcher> = Arc::new(Unanswered);
        geo.sync_auto(true, 1, fetcher.clone());
        let claim = geo.claim(GeoFile::Asn).unwrap();
        geo.spawn_update(claim, fetcher.clone());
        tokio::task::yield_now().await;
        assert_eq!(tasks.len(), 2);

        geo.close();
        tasks.close();
        tokio::time::timeout(Duration::from_secs(5), tasks.wait())
            .await
            .expect("the schedule or the update outlived close");
        assert!(geo.claim(GeoFile::Asn).is_some());

        tasks.reopen();
        geo.reopen();
        geo.sync_auto(true, 1, fetcher);
        tokio::task::yield_now().await;
        assert_eq!(tasks.len(), 1, "the schedule runs again after reopen");
        geo.close();
    }

    #[tokio::test]
    async fn a_joined_update_that_is_cancelled_answers_every_caller_and_frees_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            TaskTracker::new(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        let fetcher: Arc<dyn Fetcher> = Arc::new(Unanswered);
        let started = geo.update_or_join(GeoFile::Asn, fetcher.clone());
        let joined = geo.update_or_join(GeoFile::Asn, fetcher);
        assert!(geo.claim(GeoFile::Asn).is_none());
        tokio::task::yield_now().await;
        geo.close();
        let both = async { [started.await, joined.await] };
        let ended = tokio::time::timeout(Duration::from_secs(5), both)
            .await
            .expect("a caller was left waiting");
        for outcome in ended {
            let message = outcome.unwrap_err().to_string();
            assert!(message.contains(concord_common::SUPERSEDED), "{message}");
        }
        assert!(geo.claim(GeoFile::Asn).is_some());
    }

    #[tokio::test]
    async fn the_schedule_starts_before_any_database_is_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let tasks = TaskTracker::new();
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            tasks.clone(),
        );
        geo.sync_auto(true, 1, Arc::new(Unanswered));
        tokio::task::yield_now().await;
        assert_eq!(tasks.len(), 1);
        geo.close();
    }

    struct Body(Vec<u8>);

    #[async_trait::async_trait]
    impl Fetcher for Body {
        async fn get_into(
            &self,
            _request: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            tokio::io::AsyncWriteExt::write_all(sink, &self.0)
                .await
                .map_err(FetchError::from_io)?;
            Ok(FetchHead {
                status: 200,
                headers: Vec::new(),
            })
        }
    }

    /// One `GeoSiteList` entry holding one full domain.
    fn site(code: &str, domain: &str) -> Vec<u8> {
        let field =
            |tag: u8, body: &[u8]| [&[tag, u8::try_from(body.len()).unwrap()][..], body].concat();
        let rule = [&[0x08, 3][..], &field(0x12, domain.as_bytes())].concat();
        let entry = [field(0x0a, code.as_bytes()), field(0x12, &rule)].concat();
        field(0x0a, &entry)
    }

    /// An update's download and what follows it, with the typed outcome.
    async fn update_once(
        geo: &Arc<GeoUpdater>,
        file: GeoFile,
        fetcher: &dyn Fetcher,
    ) -> Result<Refresh, GeoUpdateError> {
        let urls = geo.urls.load_full();
        let what = format!("{} database file", file.label());
        let (home, spilled) = geo.download_geo(file, &urls, what, fetcher).await?;
        let geo = geo.clone();
        tokio::task::spawn_blocking(move || geo.refresh(file, home, spilled)).await?
    }

    #[derive(Default)]
    struct Phases {
        seen: Mutex<Vec<ResourcePhase>>,
        watched: std::sync::OnceLock<std::sync::Weak<GeoUpdater>>,
        /// Whether `GeoSite` could be claimed as each phase was published.
        claimable: Mutex<Vec<bool>>,
        rejects_routes: bool,
    }

    impl Phases {
        fn take(&self) -> Vec<ResourcePhase> {
            std::mem::take(&mut *lock(&self.seen))
        }
    }

    impl EventSink for Phases {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: CoreEvent) {
            assert!(!(self.rejects_routes && matches!(event, CoreEvent::RouteChanged(_))));
            if let CoreEvent::Resource(update) = event {
                lock(&self.seen).push(update.phase);
                if let Some(geo) = self.watched.get().and_then(std::sync::Weak::upgrade) {
                    lock(&self.claimable).push(geo.claim(GeoFile::GeoSite).is_some());
                }
            }
        }
    }

    struct Held {
        release: std::sync::mpsc::Sender<()>,
        holder: std::thread::JoinHandle<()>,
    }

    impl Held {
        fn release(self) {
            self.release.send(()).unwrap();
            self.holder.join().unwrap();
        }
    }

    /// Keeps the category registry locked, as another install does while it replaces the file,
    /// so that an install begun now cannot end.
    fn hold_registry(store: &Arc<GeoStore>, scratch: std::path::PathBuf) -> Held {
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let store = store.clone();
        let holder = std::thread::spawn(move || {
            std::fs::write(&scratch, site("CN", "held.cn")).unwrap();
            store
                .replace_sites(std::fs::File::open(&scratch).unwrap(), || {
                    entered_tx.send(()).unwrap();
                    released.recv().unwrap();
                    Err(())
                })
                .unwrap()
                .unwrap_err();
        });
        entered.recv().unwrap();
        Held { release, holder }
    }

    async fn running(tasks: &TaskTracker, count: usize) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while tasks.len() < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn an_install_begun_keeps_its_claim_and_reports_what_it_did() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Phases::default());
        let tasks = TaskTracker::new();
        let store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            store.clone(),
            events.clone(),
            Arc::new(RouteCounters::new(events.clone())),
            tasks.clone(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        std::fs::write(store.path(GeoFile::GeoSite), site("CN", "a.cn")).unwrap();
        let cn = store.site_slot("cn").unwrap();
        events.watched.set(Arc::downgrade(&geo)).unwrap();

        let held = hold_registry(&store, dir.path().join("held"));
        let claim = geo.claim(GeoFile::GeoSite).unwrap();
        geo.spawn_update(claim, Arc::new(Body(site("CN", "b.cn"))));
        running(&tasks, 2).await;
        geo.close();
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(geo.claim(GeoFile::GeoSite).is_none());
        assert_eq!(events.take(), [ResourcePhase::Updating]);

        held.release();
        tasks.close();
        tasks.wait().await;
        assert!(cn.matches("b.cn"));
        assert_eq!(events.take(), [ResourcePhase::Updated]);
        assert_eq!(*lock(&events.claimable), [false, false]);
        assert!(geo.claim(GeoFile::GeoSite).is_some());
    }

    #[test]
    fn an_update_installing_as_the_runtime_ends_keeps_its_claim_and_reports_what_it_did() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Phases::default());
        let tasks = TaskTracker::new();
        let store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            store.clone(),
            events.clone(),
            Arc::new(RouteCounters::new(events.clone())),
            tasks.clone(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        std::fs::write(store.path(GeoFile::GeoSite), site("CN", "a.cn")).unwrap();
        let cn = store.site_slot("cn").unwrap();
        events.watched.set(Arc::downgrade(&geo)).unwrap();
        // Declared first, so that a failing test drops `held` before this waits for the install.
        let host = tokio::runtime::Runtime::new().unwrap();
        let held = hold_registry(&store, dir.path().join("held"));
        let holders = Arc::strong_count(&store);
        host.block_on(async {
            let claim = geo.claim(GeoFile::GeoSite).unwrap();
            geo.spawn_update(claim, Arc::new(Body(site("CN", "b.cn"))));
            // The install takes its own handle on the store on the blocking thread it runs on and
            // keeps it while the held registry stops it, so a new holder means it has begun.
            tokio::time::timeout(Duration::from_secs(10), async {
                while Arc::strong_count(&store) == holders {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the install did not begin");
        });
        host.shutdown_timeout(Duration::from_millis(100));
        assert_eq!(events.take(), [ResourcePhase::Updating]);

        held.release();
        tasks.close();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            tokio::time::timeout(Duration::from_secs(10), tasks.wait())
                .await
                .unwrap();
        });
        assert!(cn.matches("b.cn"));
        assert_eq!(events.take(), [ResourcePhase::Updated]);
        assert_eq!(*lock(&events.claimable), [false, false]);
        assert!(geo.claim(GeoFile::GeoSite).is_some());
    }

    #[tokio::test]
    async fn an_update_that_panics_keeps_its_claim_until_its_report_is_over() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Phases {
            rejects_routes: true,
            ..Phases::default()
        });
        let tasks = TaskTracker::new();
        let store = Arc::new(GeoStore::new(dir.path()));
        let route = Arc::new(RouteCounters::new(events.clone()));
        route.watch(true);
        let geo = GeoUpdater::new(store, events.clone(), route, tasks.clone());
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        events.watched.set(Arc::downgrade(&geo)).unwrap();

        let claim = geo.claim(GeoFile::GeoSite).unwrap();
        geo.spawn_update(claim, Arc::new(Body(site("CN", "b.cn"))));
        tasks.close();
        tokio::time::timeout(Duration::from_secs(10), tasks.wait())
            .await
            .unwrap();
        assert_eq!(
            events.take(),
            [
                ResourcePhase::Updating,
                ResourcePhase::Failed(concord_common::SUPERSEDED.to_string()),
            ]
        );
        assert_eq!(*lock(&events.claimable), [false, false]);
        assert!(geo.claim(GeoFile::GeoSite).is_some());
    }

    #[tokio::test]
    async fn a_failed_install_reports_the_record_and_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Phases::default());
        let store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            store.clone(),
            events.clone(),
            Arc::new(RouteCounters::new(events.clone())),
            TaskTracker::new(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        std::fs::write(store.path(GeoFile::GeoSite), site("CN", "a.cn")).unwrap();
        let _cn = store.site_slot("cn").unwrap();

        let bad = Body(site("CN", "b.cn."));
        geo.replace_invalid(GeoFile::GeoSite, &GeoUrls::default(), &bad)
            .await
            .unwrap_err();
        let phases = events.take();
        let Some(ResourcePhase::Failed(why)) = phases.last() else {
            panic!("{phases:?}");
        };
        assert!(why.contains("cn record 1: invalid Full: "), "{why}");
        assert!(why.contains("trailing dot is not allowed"), "{why}");
    }

    /// Installs `newer` as its own download starts, then answers with `older`.
    struct Overtaken {
        geo: Arc<GeoUpdater>,
        newer: Vec<u8>,
        older: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl Fetcher for Overtaken {
        async fn get_into(
            &self,
            request: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            update_once(&self.geo, GeoFile::GeoSite, &Body(self.newer.clone()))
                .await
                .unwrap();
            Body(self.older.clone()).get_into(request, sink).await
        }
    }

    #[tokio::test]
    async fn a_refetch_of_a_missing_file_keeps_what_an_update_installed_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            store.clone(),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            tokio_util::task::TaskTracker::new(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        let (newer, older) = (site("CN", "new.cn"), site("CN", "old.cn"));
        let fetcher = Overtaken {
            geo: geo.clone(),
            newer: newer.clone(),
            older,
        };

        geo.fetch_missing(GeoFile::GeoSite, &GeoUrls::default(), &fetcher)
            .await
            .unwrap();
        assert_eq!(std::fs::read(store.path(GeoFile::GeoSite)).unwrap(), newer);
    }

    #[tokio::test]
    async fn a_refetch_replaces_a_file_on_disk_that_cannot_be_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            store.clone(),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            tokio_util::task::TaskTracker::new(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        std::fs::write(store.path(GeoFile::GeoSite), b"not-geosite").unwrap();
        let good = site("CN", "a.cn");

        geo.fetch_missing(GeoFile::GeoSite, &GeoUrls::default(), &Body(good.clone()))
            .await
            .unwrap();
        assert_eq!(std::fs::read(store.path(GeoFile::GeoSite)).unwrap(), good);
    }

    #[tokio::test]
    async fn the_install_of_a_dropped_caller_is_waited_for_and_reports_what_it_did() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Phases::default());
        let tasks = TaskTracker::new();
        let store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            store.clone(),
            events.clone(),
            Arc::new(RouteCounters::new(events.clone())),
            tasks.clone(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        let path = store.path(GeoFile::GeoSite);

        let held = hold_registry(&store, dir.path().join("held"));
        let caller = tokio::spawn({
            let geo = geo.clone();
            async move {
                let urls = GeoUrls::default();
                geo.fetch_missing(GeoFile::GeoSite, &urls, &Body(site("CN", "a.cn")))
                    .await
                    .unwrap();
            }
        });
        running(&tasks, 1).await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(tasks.len(), 1);
        assert_eq!(events.take(), [ResourcePhase::Updating]);

        held.release();
        tasks.close();
        tasks.wait().await;
        assert!(path.exists());
        assert_eq!(events.take(), [ResourcePhase::Updated]);
    }

    #[tokio::test]
    async fn a_download_that_cannot_serve_what_is_in_use_replaces_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(
            store.clone(),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            tokio_util::task::TaskTracker::new(),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        let urls = GeoUrls::default();
        let path = store.path(GeoFile::GeoSite);

        let unreadable = Body(b"not-geosite".to_vec());
        geo.fetch_missing(GeoFile::GeoSite, &urls, &unreadable)
            .await
            .unwrap_err();
        assert!(!path.exists());

        let installed = [site("CN", "a.cn"), site("ADS", "ads.test")].concat();
        geo.fetch_missing(GeoFile::GeoSite, &urls, &Body(installed.clone()))
            .await
            .unwrap();
        let cn = store.site_slot("cn").unwrap();
        let ads = store.site_slot("ads").unwrap();

        let without_ads = Body(site("CN", "b.cn"));
        geo.replace_invalid(GeoFile::GeoSite, &urls, &without_ads)
            .await
            .unwrap_err();
        update_once(&geo, GeoFile::GeoSite, &without_ads)
            .await
            .unwrap_err();
        assert_eq!(std::fs::read(&path).unwrap(), installed);
        assert!(cn.matches("a.cn") && !cn.matches("b.cn"));
        assert!(ads.matches("ads.test"));

        let both = [site("CN", "b.cn"), site("ADS", "other.test")].concat();
        update_once(&geo, GeoFile::GeoSite, &Body(both))
            .await
            .unwrap();
        assert!(cn.matches("b.cn") && ads.matches("other.test"));
    }

    #[test]
    fn a_panicked_holder_leaves_the_home_usable() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            tokio_util::task::TaskTracker::new(),
        );
        concord_test_support::poison(&geo.home);
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        geo.home()
            .unwrap()
            .write_atomic(geo.store.path(GeoFile::Mmdb), b"written")
            .unwrap();
        assert_eq!(
            std::fs::read(geo.store.path(GeoFile::Mmdb)).unwrap(),
            b"written"
        );
    }

    #[tokio::test]
    async fn unconfigured_geo_update_over_128_mib_preserves_old_file_emits_failed_and_cleans_temps()
    {
        use concord_common::budget::BudgetExceeded;
        use tokio::io::AsyncWriteExt as _;

        struct StreamRepeat(u64);

        #[async_trait::async_trait]
        impl Fetcher for StreamRepeat {
            async fn get_into(
                &self,
                _request: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                let chunk = vec![b'g'; 64 * 1024];
                let mut left = self.0;
                while left > 0 {
                    let take = usize::try_from(left.min(chunk.len() as u64)).unwrap();
                    sink.write_all(&chunk[..take])
                        .await
                        .map_err(FetchError::from_io)?;
                    left -= take as u64;
                }
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        struct RecordingEvents(Mutex<Vec<ResourcePhase>>);
        impl EventSink for RecordingEvents {
            fn enabled(&self) -> bool {
                true
            }
            fn publish(&self, event: CoreEvent) {
                if let CoreEvent::Resource(update) = event {
                    lock(&self.0).push(update.phase);
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(RecordingEvents(Mutex::new(Vec::new())));
        let sink: Arc<dyn EventSink> = events.clone();
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
            tokio_util::task::TaskTracker::new(),
        );
        let home = Arc::new(HomeDir::new(dir.path()));
        geo.set_home(home.clone());
        let existing_path = geo.store.path(GeoFile::GeoSite);
        std::fs::write(&existing_path, b"kept-geosite").unwrap();

        let claim = geo.claim(GeoFile::GeoSite).unwrap();
        let fetcher = StreamRepeat(DEFAULT_GEO_LIMIT + 1);
        geo.update(claim, &fetcher, &CancellationToken::new()).await;

        assert_eq!(std::fs::read(&existing_path).unwrap(), b"kept-geosite");
        let seen = lock(&events.0).clone();
        assert!(
            seen.iter().any(|p| matches!(p, ResourcePhase::Failed(msg) if msg.contains(&DEFAULT_GEO_LIMIT.to_string()))),
            "expected Failed event with 128 MiB limit, got {seen:?}"
        );
        let temps: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(temps.is_empty(), "leftover temps: {temps:?}");

        // file_digest also enforces DEFAULT_GEO_LIMIT on existing files.
        let huge = dir.path().join("huge.dat");
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(DEFAULT_GEO_LIMIT + 1).unwrap();
        drop(f);
        let digest_err = file_digest(&home, &huge, DEFAULT_GEO_LIMIT).unwrap_err();
        assert_eq!(
            BudgetExceeded::from_io(&digest_err).unwrap().limit,
            DEFAULT_GEO_LIMIT
        );

        // Descriptor-level digest enforcement bypassing metadata pre-check.
        let grown = dir.path().join("grown.dat");
        std::fs::write(&grown, vec![b'g'; 4096]).unwrap();
        let fd_err =
            crate::resources::fetch::digest_open_stream(std::fs::File::open(&grown).unwrap(), 1024)
                .unwrap_err();
        assert_eq!(BudgetExceeded::from_io(&fd_err).unwrap().limit, 1024);

        // Error::source() preserves BudgetExceeded on download and DatError on GeoSite validation.
        let dl_err = update_once(&geo, GeoFile::GeoSite, &fetcher)
            .await
            .unwrap_err();
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&dl_err);
        let mut found_budget = None;
        while let Some(e) = cur {
            if let Some(b) = e.downcast_ref::<BudgetExceeded>() {
                found_budget = Some(*b);
                break;
            }
            cur = e.source();
        }
        assert_eq!(found_budget.map(|b| b.limit), Some(DEFAULT_GEO_LIMIT));

        struct BadSite;
        #[async_trait::async_trait]
        impl Fetcher for BadSite {
            async fn get_into(
                &self,
                _request: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                sink.write_all(b"not-geosite")
                    .await
                    .map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }
        let inv_err = update_once(&geo, GeoFile::GeoSite, &BadSite)
            .await
            .unwrap_err();
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&inv_err);
        let mut saw_dat = false;
        while let Some(e) = cur {
            if e.downcast_ref::<concord_rules::geo::DatError>().is_some() {
                saw_dat = true;
                break;
            }
            cur = e.source();
        }
        assert!(
            saw_dat,
            "GeoUpdateError::Invalid lost DatError source: {inv_err}"
        );
    }
}
