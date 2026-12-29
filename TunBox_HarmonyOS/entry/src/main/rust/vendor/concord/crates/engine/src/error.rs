use std::io;
use std::sync::Arc;

use concord_common::budget::BudgetExceeded;
use concord_config::ConfigError;
use concord_config::provider::RuleProviderDef;
use concord_dns::QueryError;
use concord_download::FetchError;
use concord_rules::geo::GeoError;
use concord_rules::{CompileSetError, RuleSetError};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rejection {
    pub stage: Option<crate::compose::Stage>,
    pub path: Option<String>,
    pub line: Option<u32>,
}

/// Why an engine call failed. A caller branches on the variant; the text is for people.
#[derive(Debug)]
pub enum Failure {
    /// The profile did not apply; when `fell_back`, the built-in default, which refuses every
    /// connection, runs in its place, otherwise the config in force stays.
    ConfigRejected {
        message: String,
        source: Option<Arc<dyn std::error::Error + Send + Sync>>,
        fell_back: bool,
        at: Rejection,
    },
    InvalidArguments(String),
    InvalidQuery(QueryError),
    ProviderNotFound {
        provider: String,
    },
    ProviderUpdating {
        provider: String,
    },
    ProviderUpdate {
        provider: String,
        source: BoxError,
    },
    RuleSet(CompileSetError),
    /// A download got no answer, or one that was not a success. `provider` is the provider it
    /// was for, if any.
    Request {
        provider: Option<String>,
        timed_out: bool,
        source: BoxError,
    },
    Open {
        path: String,
        source: io::Error,
    },
    UnknownGeo(String),
    GeoUpdating(String),
    EngineBusy(&'static str),
    TeardownOwed,
    /// A replay found no saved apply in the home, or, with `damaged`, one it cannot read.
    NoSavedApply {
        damaged: Option<String>,
    },
    Config(ConfigError),
    Compose(crate::compose::ComposeError),
    HostEffectsOff,
    NoRecipe,
    Io(io::Error),
    Core(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::ConfigRejected { message, .. }
            | Failure::InvalidArguments(message)
            | Failure::Core(message) => f.write_str(message),
            Failure::InvalidQuery(err) => write!(f, "{err}"),
            Failure::ProviderNotFound { .. } => f.write_str("external provider does not exist"),
            Failure::ProviderUpdating { .. } => f.write_str("external provider is updating"),
            Failure::ProviderUpdate { source, .. } | Failure::Request { source, .. } => {
                write!(f, "{source}")
            }
            Failure::RuleSet(err) => write!(f, "{err}"),
            Failure::Open { path, source } => write!(f, "open {path}: {}", io_message(source)),
            Failure::UnknownGeo(name) => write!(f, "unknown geo resource: {name}"),
            Failure::GeoUpdating(name) => write!(f, "geo update already in progress: {name}"),
            Failure::EngineBusy(reason) => write!(f, "engine is busy: {reason}"),
            Failure::TeardownOwed => {
                f.write_str("previous engine shutdown was cancelled; call shutdown before init")
            }
            Failure::NoSavedApply { damaged: None } => {
                f.write_str("the home holds no saved apply; the host has to apply a profile")
            }
            Failure::NoSavedApply {
                damaged: Some(reason),
            } => write!(f, "the saved apply cannot be read: {reason}"),
            Failure::Config(err) => write!(f, "{err}"),
            Failure::Compose(err) => write!(f, "{err}"),
            Failure::HostEffectsOff => {
                f.write_str("the recipe in force has host-effects off, which a patch does not undo")
            }
            Failure::NoRecipe => f.write_str("the config in force was not made from a recipe"),
            Failure::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Failure::ConfigRejected { source, .. } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
            Failure::InvalidQuery(err) => err.source(),
            Failure::ProviderUpdate { source, .. } | Failure::Request { source, .. } => {
                Some(source.as_ref())
            }
            Failure::RuleSet(err) => Some(err),
            Failure::Open { source, .. } => Some(source),
            Failure::Config(err) => err.source(),
            Failure::Compose(err) => Some(&err.error),
            Failure::Io(err) => err.source(),
            Failure::InvalidArguments(_)
            | Failure::ProviderNotFound { .. }
            | Failure::ProviderUpdating { .. }
            | Failure::UnknownGeo(_)
            | Failure::GeoUpdating(_)
            | Failure::EngineBusy(_)
            | Failure::TeardownOwed
            | Failure::NoSavedApply { .. }
            | Failure::HostEffectsOff
            | Failure::NoRecipe
            | Failure::Core(_) => None,
        }
    }
}

impl From<CompileSetError> for Failure {
    fn from(err: CompileSetError) -> Self {
        Failure::RuleSet(err)
    }
}

impl From<ConfigError> for Failure {
    fn from(err: ConfigError) -> Self {
        Failure::Config(err)
    }
}

impl From<io::Error> for Failure {
    fn from(err: io::Error) -> Self {
        Failure::Io(err)
    }
}

impl Failure {
    pub fn core(message: impl Into<String>) -> Self {
        Failure::Core(message.into())
    }

    pub fn config_rejected(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        let message = source.to_string();
        Failure::ConfigRejected {
            message,
            source: Some(Arc::new(source)),
            fell_back: true,
            at: Rejection::default(),
        }
    }

    pub fn config_kept(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        let message = source.to_string();
        Failure::ConfigRejected {
            message,
            source: Some(Arc::new(source)),
            fell_back: false,
            at: Rejection::default(),
        }
    }

    pub(crate) fn rejected_at(mut self, rejection: Rejection) -> Self {
        if let Failure::ConfigRejected { at, .. } = &mut self {
            *at = rejection;
        }
        self
    }
}

fn io_message(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::NotFound => "no such file or directory".to_string(),
        io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        io::ErrorKind::IsADirectory => "is a directory".to_string(),
        _ => err.to_string(),
    }
}

#[derive(Debug)]
pub(crate) enum ResourceError {
    Fetch(FetchError),
    Status(u16),
    Load(Box<RuleLoadError>),
    Other(String),
}

impl std::fmt::Display for ResourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResourceError::Fetch(err) => write!(f, "{err}"),
            ResourceError::Status(code) => {
                let reason = http::StatusCode::from_u16(*code)
                    .ok()
                    .and_then(|status| status.canonical_reason())
                    .unwrap_or("");
                write!(f, "{}", format!("{code} {reason}").trim_end())
            }
            ResourceError::Load(err) => write!(f, "{err}"),
            ResourceError::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ResourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ResourceError::Fetch(err) => Some(err),
            ResourceError::Load(err) => Some(err.as_ref()),
            ResourceError::Status(_) | ResourceError::Other(_) => None,
        }
    }
}

/// Why a rule provider could not be set up or loaded.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RuleLoadError {
    #[error("rule provider {provider}: {source}: {path}")]
    Path {
        provider: String,
        path: String,
        source: std::io::Error,
    },
    #[error("{0}")]
    Parse(
        #[source]
        #[from]
        RuleSetError,
    ),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
    #[error("{0}")]
    Write(#[source] std::io::Error),
    #[error("{0}")]
    Pull(
        #[source]
        #[from]
        ResourceError,
    ),
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
}

impl RuleLoadError {
    pub(crate) fn from_io(err: std::io::Error) -> Self {
        match BudgetExceeded::from_io(&err) {
            Some(exceeded) => RuleLoadError::Budget(exceeded),
            None => RuleLoadError::Write(err),
        }
    }

    pub(crate) fn path(def: &RuleProviderDef, path: &str) -> impl FnOnce(std::io::Error) -> Self {
        let (provider, path) = (def.name.clone(), path.to_string());
        move |source| RuleLoadError::Path {
            provider,
            path,
            source,
        }
    }
}

/// Why a geo file could not be fetched or refreshed. The text is what the resource event and
/// the apply failure report.
#[derive(Debug, thiserror::Error)]
pub(crate) enum GeoUpdateError {
    #[error("{}", concord_common::SUPERSEDED)]
    Superseded,
    #[error("can't download {what}: {source}")]
    Download { what: String, source: ResourceError },
    #[error("can't download {label} database file: no data")]
    NoData { label: &'static str },
    #[error("invalid {label} database file: {source}")]
    Invalid {
        label: &'static str,
        #[source]
        source: BoxError,
    },
    #[error("can't save {label} database file: {source}")]
    Save {
        label: &'static str,
        source: WriteError,
    },
    #[error(transparent)]
    Write(#[from] WriteError),
    #[error(transparent)]
    Store(#[from] GeoError),
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum WriteError {
    #[error("not initialized")]
    NotInitialized,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
