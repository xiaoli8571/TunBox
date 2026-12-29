use std::io;

use concord_common::budget::BudgetExceeded;
use concord_download::FetchError;

#[derive(Debug, thiserror::Error)]
pub enum GroupError {
    #[error("{0}")]
    Config(#[from] concord_config::ConfigError),
    #[error("loop is detected in ProxyGroup, please check following ProxyGroups: {0:?}")]
    Cycle(Vec<String>),
    #[error("{group}: `use` or `proxies` missing")]
    MissingMembers { group: String },
    #[error("{group}: '{name}' not found")]
    NotFound { group: String, name: String },
    #[error("{0} cannot be dialed")]
    CannotDial(String),
    #[error("{group}: empty fallback proxy '{name}' not found")]
    EmptyFallback { group: String, name: String },
    #[error("proxy group {0}: the duplicate name")]
    Duplicate(String),
    #[error("parse proxy provider {provider} error: {message}")]
    Provider { provider: String, message: String },
}

/// `Status` carries the text mihomo builds with `errors.New(resp.Status)`,
/// whose leading three digits the host parses.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("{0}")]
    Status(String),
    #[error("{0}")]
    Fetch(#[source] FetchError),
    #[error("{0}")]
    Content(String),
    #[error("{0}")]
    Config(
        #[source]
        #[from]
        concord_config::ConfigError,
    ),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
    #[error("{0}")]
    Read(#[source] io::Error),
    #[error("{0}")]
    Io(String),
    #[error("external provider does not exist")]
    NotFound,
    #[error("external provider is updating")]
    Updating,
}

impl ProviderError {
    pub fn from_io(err: io::Error) -> Self {
        match BudgetExceeded::from_io(&err) {
            Some(exceeded) => ProviderError::Budget(exceeded),
            None => ProviderError::Read(err),
        }
    }
    pub fn status(code: u16) -> Self {
        let reason = http::StatusCode::from_u16(code)
            .ok()
            .and_then(|status| status.canonical_reason())
            .unwrap_or("");
        ProviderError::Status(format!("{code} {reason}").trim_end().to_string())
    }
}
