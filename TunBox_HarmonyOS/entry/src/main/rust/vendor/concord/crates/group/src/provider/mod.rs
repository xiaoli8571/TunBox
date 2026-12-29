mod info;
mod nodes;
mod schedule;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use concord_common::budget::{ByteBudget, DEFAULT_RESOURCE_LIMIT};
use concord_common::sync::lock;
use concord_common::{CoreEvent, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate};
use concord_config::LoadReport;
use concord_config::provider::{ProxyProviderDef, ProxySource, parse_provider_content_bounded};
use concord_download::{FetchRequest, download_spilled};
use md5::{Digest, Md5};
use serde_json::{Map, Value};

pub use info::SubscriptionInfo;
use nodes::Content;
pub use nodes::ProviderNodes;
pub(crate) use schedule::run;

use crate::cache::{
    CacheGate, CacheGuard, Payload, Response, Revalidation, commit_cache, confine_source, is_stale,
    warn_unusable_cache, with_cache_gate,
};
use crate::check::{Check, CheckParams, Source};
use crate::deps::{Built, NodeFactory};
use crate::error::{GroupError, ProviderError};
use crate::health::StatusRanges;
use crate::node::{Ghost, Item, Leaf, Node};
use crate::outbounds::Outbounds;
use crate::shared::Shared;
use concord_platform::HomeDir;

use crate::state_dirs::StateDirs;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const INFO_SUFFIX: &str = ".subscription-info";
const SUBSCRIPTION_INFO_LIMIT: u64 = 4096;

type Hash = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehicleType {
    File,
    Http,
    Inline,
}

impl VehicleType {
    pub fn as_str(self) -> &'static str {
        match self {
            VehicleType::File => "File",
            VehicleType::Http => "HTTP",
            VehicleType::Inline => "Inline",
        }
    }
}

enum Vehicle {
    File {
        path: PathBuf,
    },
    Http {
        url: String,
        path: PathBuf,
        proxy: String,
        headers: Vec<(String, String)>,
        limit: u64,
    },
    Inline,
}

#[derive(Default)]
struct State {
    updated_at: Option<SystemTime>,
    info: Option<SubscriptionInfo>,
    failures: u32,
}

pub struct ProviderView {
    pub name: Arc<str>,
    pub vehicle: VehicleType,
    pub count: usize,
    pub updated_at: Option<SystemTime>,
    pub path: String,
    pub subscription: Option<SubscriptionInfo>,
}

pub struct ProxyProvider {
    name: Arc<str>,
    def: Arc<ProxyProviderDef>,
    vehicle: Vehicle,
    nodes: ArcSwap<ProviderNodes>,
    state: Mutex<State>,
    gate: Arc<CacheGate>,
    updating: Arc<AtomicBool>,
    check: Arc<Check>,
    shared: Arc<Shared>,
}

fn md5(bytes: &[u8]) -> Hash {
    Md5::digest(bytes).into()
}

fn hex(hash: &Hash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ProviderError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ProviderError::Io(err.to_string()))
}

pub(crate) fn items_from_maps(
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    home: &HomeDir,
    provider: &Arc<str>,
    maps: Vec<Map<String, Value>>,
) -> Result<Content, String> {
    let mut state_dirs = StateDirs::default();
    let selected = def.select_proxies(maps).map_err(|err| err.to_string())?;
    let mut items = Vec::with_capacity(selected.len());
    let mut report = LoadReport::default();
    for (index, map) in selected.iter().enumerate() {
        let mut claimed = Ok(());
        let built = factory
            .build_map(map, &mut |def| {
                report.provider_node_options(provider, index, def);
                claimed = state_dirs.claim(home, def);
            })
            .map_err(|err| format!("proxy {index} error: {err}"))?;
        claimed.map_err(|err| format!("proxy {index} error: {err}"))?;
        match built {
            Built::Node(outbound) => items.push(Item::Live(Node::Leaf(Leaf::new(
                outbound,
                Some(provider.clone()),
            )))),
            Built::Quarantined { name, kind, reason } => {
                report.quarantined_node(Some((provider, index)), &name, &reason);
                items.push(Item::Ghost(Arc::new(Ghost {
                    name: Arc::from(name),
                    kind: Arc::from(kind),
                    reason: Arc::from(reason),
                    provider: Some(provider.clone()),
                })));
            }
        }
    }
    Ok(Content { items, report })
}

fn items_from_bytes(
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    home: &HomeDir,
    provider: &Arc<str>,
    bytes: &[u8],
    decrypt_limit: u64,
) -> Result<Content, ProviderError> {
    let key = Some(def.age_secret_key.as_str()).filter(|key| !key.is_empty());
    let maps =
        parse_provider_content_bounded(bytes, key, decrypt_limit).map_err(ProviderError::Config)?;
    items_from_maps(def, factory, home, provider, maps).map_err(ProviderError::Content)
}

fn parse_provider_source(
    source: &Payload,
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    home: &HomeDir,
    name: &Arc<str>,
    limit: u64,
) -> Result<Content, ProviderError> {
    source
        .with_bytes(limit, |bytes| {
            items_from_bytes(def, factory, home, name, bytes, limit)
        })
        .map_err(ProviderError::from_io)?
}

fn initial_payload(def: &ProxyProviderDef) -> &[Map<String, Value>] {
    match &def.source {
        ProxySource::Inline { payload } => payload,
        _ => &def.fallback,
    }
}

impl ProxyProvider {
    pub(crate) fn new(
        def: &ProxyProviderDef,
        shared: Arc<Shared>,
    ) -> Result<Arc<ProxyProvider>, GroupError> {
        let name: Arc<str> = Arc::from(def.name.as_str());
        let fail = |message: String| GroupError::Provider {
            provider: def.name.clone(),
            message,
        };
        let confine = |path: &str| {
            confine_source(&shared.home, path).map_err(|err| fail(format!("{err}: {path}")))
        };
        let vehicle = match &def.source {
            ProxySource::File { path } => Vehicle::File {
                path: confine(path)?,
            },
            ProxySource::Http(http) => {
                let path = if http.path.is_empty() {
                    confine(&format!("proxies/{}", hex(&md5(http.url.as_bytes()))))?
                } else {
                    confine(&http.path)?
                };
                Vehicle::Http {
                    url: http.url.clone(),
                    path,
                    proxy: http.proxy.clone(),
                    headers: http
                        .header
                        .iter()
                        .flat_map(|(key, values)| {
                            values.iter().map(move |value| (key.clone(), value.clone()))
                        })
                        .collect(),
                    limit: http.limit().unwrap_or(DEFAULT_RESOURCE_LIMIT),
                }
            }
            ProxySource::Inline { .. } => Vehicle::Inline,
        };
        let payload = initial_payload(def);
        let initial = if def.override_.expr || payload.is_empty() {
            // Loading emptied an inline one with a warning: its nodes must not run without the expressions.
            Content::default()
        } else {
            items_from_maps(
                def,
                shared.factory.as_ref(),
                &shared.home,
                &name,
                payload.to_vec(),
            )
            .map_err(fail)?
        };
        let health = &def.health_check;
        let params = CheckParams {
            url: health.url.clone(),
            timeout_ms: health.timeout,
            interval_secs: if health.enable { health.interval } else { 0 },
            lazy: health.lazy,
            expected: StatusRanges::parse(&health.expected_status).unwrap_or_default(),
        };
        Ok(Arc::new_cyclic(|weak: &Weak<ProxyProvider>| {
            ProxyProvider {
                name,
                def: Arc::new(def.clone()),
                vehicle,
                nodes: ArcSwap::from_pointee(ProviderNodes::new(0, initial)),
                state: Mutex::new(State {
                    updated_at: matches!(def.source, ProxySource::Inline { .. })
                        .then(SystemTime::now),
                    ..State::default()
                }),
                gate: Arc::default(),
                updating: Arc::default(),
                check: Check::new(params, Source::Provider(weak.clone())),
                shared,
            }
        }))
    }

    pub fn name(&self) -> &Arc<str> {
        &self.name
    }

    pub fn vehicle_type(&self) -> VehicleType {
        match self.vehicle {
            Vehicle::File { .. } => VehicleType::File,
            Vehicle::Http { .. } => VehicleType::Http,
            Vehicle::Inline => VehicleType::Inline,
        }
    }

    /// Inline providers are not offered to the host for updating.
    pub fn is_external(&self) -> bool {
        self.vehicle_type() != VehicleType::Inline
    }

    pub fn version(&self) -> u32 {
        self.nodes.load().version()
    }

    pub fn nodes(&self) -> Arc<ProviderNodes> {
        self.nodes.load_full()
    }

    pub(crate) fn current_nodes(&self) -> arc_swap::Guard<Arc<ProviderNodes>> {
        self.nodes.load()
    }

    pub fn count(&self) -> usize {
        self.nodes.load().len()
    }

    pub(crate) fn check(&self) -> &Arc<Check> {
        &self.check
    }

    pub fn health_check_url(&self) -> Option<&crate::TestUrl> {
        self.check.url()
    }

    pub fn expected_text(&self) -> &str {
        &self.def.health_check.expected_status
    }

    pub async fn health_check(&self, owner: &Outbounds) {
        self.check.check(owner).await;
    }

    pub fn path(&self) -> String {
        match &self.vehicle {
            Vehicle::File { path } | Vehicle::Http { path, .. } => {
                path.to_string_lossy().into_owned()
            }
            Vehicle::Inline => String::new(),
        }
    }

    pub fn updated_at(&self) -> Option<SystemTime> {
        self.state().updated_at
    }

    pub fn subscription_info(&self) -> Option<SubscriptionInfo> {
        self.state().info
    }

    pub fn view(&self) -> ProviderView {
        ProviderView {
            name: self.name.clone(),
            vehicle: self.vehicle_type(),
            count: self.count(),
            updated_at: self.updated_at(),
            path: self.path(),
            subscription: self.subscription_info(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn file_path(&self) -> Option<&PathBuf> {
        match &self.vehicle {
            Vehicle::File { path } | Vehicle::Http { path, .. } => Some(path),
            Vehicle::Inline => None,
        }
    }

    fn limit(&self) -> u64 {
        match &self.vehicle {
            Vehicle::Http { limit, .. } => *limit,
            Vehicle::File { .. } | Vehicle::Inline => DEFAULT_RESOURCE_LIMIT,
        }
    }

    fn save_info(&self, userinfo: &str) {
        if let Err(err) = ByteBudget::ensure_len(userinfo.len(), SUBSCRIPTION_INFO_LIMIT) {
            tracing::warn!(
                "[Provider] {} ignore oversized subscription-userinfo: {err}",
                self.name
            );
            return;
        }
        self.state().info = Some(SubscriptionInfo::parse(userinfo));
        if let Some(path) = self.file_path() {
            let mut name = path.clone().into_os_string();
            name.push(INFO_SUFFIX);
            if let Err(err) = self
                .shared
                .home
                .write_atomic(PathBuf::from(name), userinfo.as_bytes())
            {
                tracing::debug!("[Provider] {} keep subscription info: {err}", self.name);
            }
        }
    }

    fn restore_info(&self) {
        let Some(path) = self.file_path() else {
            return;
        };
        let mut name = path.clone().into_os_string();
        name.push(INFO_SUFFIX);
        let bytes = match self
            .shared
            .home
            .read_bounded(PathBuf::from(name), SUBSCRIPTION_INFO_LIMIT)
        {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                tracing::warn!(
                    "[Provider] {} ignore unreadable subscription info: {err}",
                    self.name
                );
                return;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut state = self.state();
        if state.info.is_none() && !text.is_empty() {
            state.info = Some(SubscriptionInfo::parse(&text));
        }
    }

    async fn parse_source(&self, source: Arc<Payload>) -> Result<Content, ProviderError> {
        let (def, factory, home, name, limit) = (
            self.def.clone(),
            self.shared.factory.clone(),
            self.shared.home.clone(),
            self.name.clone(),
            self.limit(),
        );
        blocking(move || {
            parse_provider_source(&source, &def, factory.as_ref(), &home, &name, limit)
        })
        .await?
    }

    fn apply(&self, content: Content) {
        let version = self.nodes.load().version().wrapping_add(1);
        self.nodes
            .store(Arc::new(ProviderNodes::new(version, content)));
        if let Some(owner) = self.shared.outbounds() {
            for group in owner.groups() {
                group.refresh_provider(self);
            }
        }
        if self.check.period().is_some() {
            self.check.kick();
        }
        self.shared.route.moved();
        self.shared.request_refresh();
    }

    async fn load_source(&self, source: Payload) -> Result<Refresh, ProviderError> {
        let gate = self.gate.clone().lock_owned().await;
        self.load_source_locked(gate, source, None).await
    }

    async fn load_source_locked(
        &self,
        gate: CacheGuard,
        source: Payload,
        updated_at: Option<SystemTime>,
    ) -> Result<Refresh, ProviderError> {
        let source = Arc::new(source);
        let digest = source.sha256();
        let content = if *gate == Some(digest) {
            None
        } else {
            Some(self.parse_source(source.clone()).await?)
        };
        let mut gate = commit_cache(&self.name, gate, &self.shared.home, source)
            .await
            .map_err(ProviderError::from_io)?;
        let refresh = match content {
            None => {
                self.state().updated_at = Some(SystemTime::now());
                Refresh::Unchanged
            }
            Some(content) => {
                self.apply(content);
                self.state().updated_at = Some(updated_at.unwrap_or_else(SystemTime::now));
                Refresh::Updated
            }
        };
        *gate = Some(digest);
        Ok(refresh)
    }

    async fn pull(&self) -> Result<Refresh, ProviderError> {
        let Vehicle::File { path } = &self.vehicle else {
            return self.revalidate().await;
        };
        let gate = self.gate.clone().lock_owned().await;
        let (home, path, limit) = (self.shared.home.clone(), path.clone(), self.limit());
        let (gate, res) = with_cache_gate(gate, move || home.read_bounded(&path, limit))
            .await
            .map_err(|err| ProviderError::Io(err.to_string()))?;
        let bytes = res.map_err(ProviderError::from_io)?;
        self.load_source_locked(gate, Payload::Read(bytes), None)
            .await
    }

    async fn revalidate(&self) -> Result<Refresh, ProviderError> {
        let Vehicle::Http {
            url, path, limit, ..
        } = &self.vehicle
        else {
            return Err(ProviderError::Io(
                "only a remote provider is fetched".into(),
            ));
        };
        let home = &self.shared.home;
        Revalidation::read(home, path, url, *limit, self.shared.etag_support)
            .await
            .run(
                &self.gate,
                home,
                |condition| async move { self.download(&condition).await },
                |gate, payload| self.load_source_locked(gate, payload, None),
                || self.state().updated_at = Some(SystemTime::now()),
                ProviderError::from_io,
            )
            .await
    }

    async fn download(&self, condition: &Revalidation) -> Result<Response, ProviderError> {
        let Vehicle::Http {
            url,
            proxy,
            headers,
            limit,
            ..
        } = &self.vehicle
        else {
            return Err(ProviderError::Io(
                "an inline provider has no content to read".into(),
            ));
        };
        let mut headers = headers.clone();
        condition.condition(&mut headers);
        let request = FetchRequest {
            url: url.clone(),
            headers,
            via_proxy: Some(proxy.clone()).filter(|proxy| !proxy.is_empty()),
            limit: *limit,
            timeout: HTTP_TIMEOUT,
        };
        let (head, spilled) = download_spilled(
            &*self.shared.fetcher,
            request,
            &self.shared.home,
            self.shared.home.root(),
        )
        .await
        .map_err(ProviderError::Fetch)?;
        if let Some(userinfo) = head
            .header("subscription-userinfo")
            .filter(|text| !text.is_empty())
        {
            self.save_info(userinfo);
        }
        condition
            .answer(&head, spilled)
            .map_err(ProviderError::status)
    }

    /// Reads and publishes the local cache under `gate`. True means it is due for an update.
    async fn load_local_initial(
        &self,
        gate: CacheGuard,
        path: PathBuf,
    ) -> Result<bool, ProviderError> {
        let (home, limit) = (self.shared.home.clone(), self.limit());
        let (gate, local) =
            with_cache_gate(gate, move || home.read_bounded_with_mtime(&path, limit))
                .await
                .map_err(|err| ProviderError::Io(err.to_string()))?;
        let (bytes, modified) = local.map_err(ProviderError::from_io)?;
        let refresh = self
            .load_source_locked(gate, Payload::Read(bytes), modified)
            .await?;
        Ok(matches!(refresh, Refresh::Updated) && is_stale(modified, self.interval()))
    }

    async fn initial_once(&self) -> Result<bool, ProviderError> {
        if let Some(path) = self.file_path().cloned() {
            let gate = self.gate.clone().lock_owned().await;
            if self.updated_at().is_some() {
                return Ok(false);
            }
            self.restore_info();
            match self.load_local_initial(gate, path.clone()).await {
                Ok(stale) => return Ok(stale),
                Err(err) => {
                    warn_unusable_cache(&self.name, &path, &err);
                    if matches!(self.vehicle, Vehicle::File { .. }) {
                        return Err(err);
                    }
                }
            }
        }
        let Vehicle::Http { url, path, .. } = &self.vehicle else {
            return Err(ProviderError::Io("no remote to load from".into()));
        };
        let condition = Revalidation::new(path, url, self.limit(), self.shared.etag_support);
        let Response::Body { body, etag } = self.download(&condition).await? else {
            return Err(ProviderError::status(304));
        };
        let digest = body.sha256();
        let payload = Payload::Downloaded(body, path.clone(), None);
        let gate = self.gate.clone().lock_owned().await;
        if self.updated_at().is_none() {
            self.load_source_locked(gate, payload, None).await?;
            condition.remember(&self.shared.home, digest, etag).await;
        }
        Ok(false)
    }

    /// Loads what is on disk, then the network if there is nothing usable.
    /// True means the file is older than the update interval.
    pub async fn initial(&self) -> Result<bool, ProviderError> {
        if matches!(self.vehicle, Vehicle::Inline) {
            return Ok(false);
        }
        let outcome = self.initial_once().await;
        self.record_outcome(&outcome);
        outcome
    }

    pub fn interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.def.interval))
    }

    /// The manual update the host asks for. Two at once are refused.
    pub async fn update(&self) -> Result<(), ProviderError> {
        let _claim = self.claim()?;
        self.reported(async {
            if let Vehicle::Inline = self.vehicle {
                self.state().updated_at = Some(SystemTime::now());
                return Ok(Refresh::Unchanged);
            }
            self.pull().await
        })
        .await
        .map(|_| ())
    }

    pub async fn side_load(
        &self,
        data: impl AsRef<[u8]> + Into<Vec<u8>>,
    ) -> Result<(), ProviderError> {
        let _claim = self.claim()?;
        let Some(dest) = self.file_path().cloned() else {
            return Err(ProviderError::Io(
                "an inline provider takes no side load".into(),
            ));
        };
        let limit = self.limit();
        self.reported(async {
            ByteBudget::ensure_len(data.as_ref().len(), limit)?;
            self.load_source(Payload::SideLoad(data.into(), dest)).await
        })
        .await
        .map(|_| ())
    }

    fn report(&self, phase: ResourcePhase) {
        self.shared.emit(|| {
            CoreEvent::Resource(ResourceUpdate {
                kind: ResourceKind::ProxyProvider,
                name: self.name.clone(),
                phase,
            })
        });
    }

    fn record_outcome<T>(&self, outcome: &Result<T, ProviderError>) {
        let mut state = self.state();
        match outcome {
            Ok(_) => state.failures = 0,
            Err(_) => state.failures = state.failures.saturating_add(1),
        }
    }

    async fn reported(
        &self,
        work: impl Future<Output = Result<Refresh, ProviderError>>,
    ) -> Result<Refresh, ProviderError> {
        let fetch = Fetch::start(|phase| self.report(phase));
        let outcome = work.await;
        self.record_outcome(&outcome);
        fetch.finish(ResourcePhase::of(&outcome));
        outcome
    }

    fn claim(&self) -> Result<Claim, ProviderError> {
        Claim::take(&self.updating).ok_or(ProviderError::Updating)
    }

    pub async fn definition(
        &self,
        name: &str,
    ) -> Result<Option<Map<String, Value>>, ProviderError> {
        let snapshot = self.nodes();
        let Some(index) = snapshot.winner(name) else {
            return Ok(None);
        };
        self.definition_at(snapshot, index).await.map(Some)
    }

    pub(crate) async fn definition_at(
        &self,
        snapshot: Arc<ProviderNodes>,
        index: usize,
    ) -> Result<Map<String, Value>, ProviderError> {
        let digest = {
            let gate = self.gate.lock().await;
            if !Arc::ptr_eq(&snapshot, &self.current_nodes()) {
                return Err(ProviderError::Updating);
            }
            *gate
        };
        let item = snapshot.items().get(index).ok_or(ProviderError::NotFound)?;
        let wanted = item.name().clone();
        let def = self.def.clone();
        let limit = self.limit();
        let home = self.shared.home.clone();
        let path = self.file_path().cloned();
        blocking(move || {
            let maps = if let Some(digest) = digest {
                let path = path.ok_or(ProviderError::NotFound)?;
                let source = Payload::Read(
                    home.read_bounded(&path, limit)
                        .map_err(ProviderError::from_io)?,
                );
                if source.sha256() != digest {
                    return Err(ProviderError::Updating);
                }
                let key = Some(def.age_secret_key.as_str()).filter(|key| !key.is_empty());
                source
                    .with_bytes(limit, |bytes| {
                        parse_provider_content_bounded(bytes, key, limit)
                    })
                    .map_err(ProviderError::from_io)??
            } else {
                initial_payload(&def).to_vec()
            };
            def.select_proxies(maps)?
                .into_iter()
                .nth(index)
                .filter(|map| map.get("name").and_then(Value::as_str) == Some(&wanted))
                .ok_or(ProviderError::NotFound)
        })
        .await?
    }

    /// A pull on the schedule, left out while another update holds the claim.
    pub(crate) async fn scheduled_pull(&self) -> bool {
        let Ok(_claim) = self.claim() else {
            return false;
        };
        self.update_with_log().await
    }

    /// True when the content was loaded.
    pub(crate) async fn update_with_log(&self) -> bool {
        match self.reported(self.pull()).await {
            Ok(Refresh::Unchanged) => {
                tracing::debug!("[Provider] {}'s content doesn't change", self.name);
                true
            }
            Ok(Refresh::Updated) => {
                tracing::info!("[Provider] {}'s content update", self.name);
                true
            }
            Err(err) => {
                tracing::warn!("[Provider] {} pull error: {err}", self.name);
                false
            }
        }
    }

    /// How many updates in a row have failed.
    pub(crate) fn failure_count(&self) -> u32 {
        self.state().failures
    }
}

/// Holds a source's update flag, so that a second update is refused while this one runs.
pub struct Claim(Arc<AtomicBool>);

impl Claim {
    pub fn take(updating: &Arc<AtomicBool>) -> Option<Self> {
        (!updating.swap(true, Ordering::AcqRel)).then(|| Claim(updating.clone()))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
