use std::fmt;
use std::io;
use std::sync::Arc;

use concord_common::budget::BudgetExceeded;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchErrorKind {
    Tls,
    Dns,
    Timeout,
    Connection,
    Other,
}

#[derive(Clone, Debug)]
enum FetchErrorBody {
    Message(String),
    Source(Arc<dyn std::error::Error + Send + Sync>),
}

#[derive(Clone, Debug)]
pub struct FetchError {
    pub kind: FetchErrorKind,
    body: FetchErrorBody,
}

impl FetchError {
    pub fn new(kind: FetchErrorKind, message: impl Into<String>) -> Self {
        FetchError {
            kind,
            body: FetchErrorBody::Message(message.into()),
        }
    }

    pub fn with_source(
        kind: FetchErrorKind,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        FetchError {
            kind,
            body: FetchErrorBody::Source(Arc::new(source)),
        }
    }

    /// Converts an I/O failure into a `FetchError`, unwrapping a nested [`BudgetExceeded`] so
    /// callers inspecting `Error::source()` receive it directly.
    pub fn from_io(err: io::Error) -> Self {
        match BudgetExceeded::from_io(&err) {
            Some(exceeded) => FetchError::with_source(FetchErrorKind::Other, exceeded),
            None => FetchError::with_source(FetchErrorKind::Other, err),
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.body {
            FetchErrorBody::Message(message) => f.write_str(message),
            FetchErrorBody::Source(source) => fmt::Display::fmt(source, f),
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.body {
            FetchErrorBody::Message(_) => None,
            FetchErrorBody::Source(source) => Some(source.as_ref()),
        }
    }
}
