use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use concord_config::mitm::modules::{
    AppliedModule, MANAGED_DIR, MANAGED_SUBDIR, MITM_DIR, RESOURCES_DIR,
};
use concord_download::FetchErrorKind;
use serde::{Deserialize, Serialize};

use crate::error::ResourceError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FailureReason {
    Http,
    Dns,
    Tls,
    Timeout,
    Connection,
    Other,
}

/// Why a remote file could not be fetched. Preserves the underlying typed error as `source`
/// while keeping the serialized JSON representation (`reason`, `status`, `detail`) unchanged.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchFailure {
    pub reason: FailureReason,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub detail: String,
    #[serde(skip)]
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl PartialEq for FetchFailure {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.status == other.status && self.detail == other.detail
    }
}

impl Eq for FetchFailure {}

impl FetchFailure {
    pub fn new(reason: FailureReason, status: Option<u16>, detail: impl Into<String>) -> Self {
        FetchFailure {
            reason,
            status,
            detail: detail.into(),
            source: None,
        }
    }

    pub(super) fn of(err: ResourceError) -> FetchFailure {
        let (reason, status) = match &err {
            ResourceError::Status(code) => (FailureReason::Http, Some(*code)),
            ResourceError::Fetch(fetch) => (
                match fetch.kind {
                    FetchErrorKind::Dns => FailureReason::Dns,
                    FetchErrorKind::Tls => FailureReason::Tls,
                    FetchErrorKind::Timeout => FailureReason::Timeout,
                    FetchErrorKind::Connection => FailureReason::Connection,
                    FetchErrorKind::Other => FailureReason::Other,
                },
                None,
            ),
            ResourceError::Load(_) | ResourceError::Other(_) => (FailureReason::Other, None),
        };
        let detail = err.to_string();
        FetchFailure {
            reason,
            status,
            detail,
            source: Some(Arc::new(err)),
        }
    }

    pub(super) fn local(err: std::io::Error) -> FetchFailure {
        let detail = err.to_string();
        FetchFailure {
            reason: FailureReason::Other,
            status: None,
            detail,
            source: Some(Arc::new(err)),
        }
    }

    pub(super) fn other(detail: impl std::fmt::Display) -> FetchFailure {
        FetchFailure::new(FailureReason::Other, None, detail.to_string())
    }
}

impl std::fmt::Display for FetchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for FetchFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<FetchFailure>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fetched_at: Option<u64>,
    /// Bytes of `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) size: Option<u64>,
}

/// On-disk v2 index of content-addressed managed module resources (inline scripts live only in
/// candidate memory and are never written to disk).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Index {
    pub(super) version: u32,
    #[serde(default)]
    pub(super) urls: BTreeMap<String, Entry>,
}

impl Default for Index {
    fn default() -> Self {
        Index {
            version: INDEX_VERSION,
            urls: BTreeMap::new(),
        }
    }
}

pub(super) const INDEX_VERSION: u32 = 2;

impl Index {
    pub(super) fn decode(bytes: &[u8]) -> Option<Index> {
        serde_json::from_slice::<Index>(bytes)
            .ok()
            .filter(|index| index.version == INDEX_VERSION)
    }
}

/// Where one remote file stands for `mitm.moduleStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceState {
    Ok,
    Fetching,
    Missing,
    Failed,
}

pub(super) const INDEX_FILE: &str = "module-resources.json";

pub(super) fn index_path() -> String {
    format!("{MITM_DIR}/{INDEX_FILE}")
}

pub(super) fn managed_path(file: &str) -> String {
    format!("{MANAGED_DIR}/{file}")
}

pub(super) fn managed_rel(file: &str) -> String {
    format!("{MANAGED_SUBDIR}/{file}")
}

/// Where downloads spill; emptied when a store opens.
pub(super) fn staging_dir() -> String {
    format!("{RESOURCES_DIR}/.staging")
}

/// Retains only URLs owned by the active profile's modules (in-flight downloads from a previous
/// generation never keep a removed module's index entry alive).
pub(super) fn collect_index_urls(index: &mut Index, modules: &[AppliedModule]) {
    if modules.iter().any(|module| module.problem.is_some()) {
        return;
    }
    let urls: HashSet<&str> = modules
        .iter()
        .flat_map(|module| &module.def.resources)
        .map(|resource| resource.url.as_str())
        .collect();
    index.urls.retain(|url, _| urls.contains(url.as_str()));
}
