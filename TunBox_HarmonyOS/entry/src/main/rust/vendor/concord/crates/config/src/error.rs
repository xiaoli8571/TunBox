use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

#[derive(Clone, Debug)]
enum ErrorDetail {
    Message(String),
    Source {
        prefix: String,
        source: Arc<dyn std::error::Error + Send + Sync>,
    },
}

#[derive(Clone, Debug)]
pub struct ConfigError {
    detail: ErrorDetail,
    pub line: Option<u32>,
    /// The JSON Pointer of the value at fault, where the document it names has no lines.
    pub path: Option<String>,
}

impl PartialEq for ConfigError {
    fn eq(&self, other: &Self) -> bool {
        self.message() == other.message() && self.line == other.line
    }
}

impl Eq for ConfigError {}

impl ConfigError {
    pub fn new(message: impl Into<String>) -> Self {
        ConfigError {
            detail: ErrorDetail::Message(message.into()),
            line: None,
            path: None,
        }
    }

    pub fn from_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        ConfigError {
            detail: ErrorDetail::Source {
                prefix: String::new(),
                source: Arc::new(source),
            },
            line: None,
            path: None,
        }
    }

    pub fn at(message: impl Into<String>, line: u32) -> Self {
        ConfigError {
            detail: ErrorDetail::Message(message.into()),
            line: Some(line),
            path: None,
        }
    }

    pub fn message(&self) -> Cow<'_, str> {
        match &self.detail {
            ErrorDetail::Message(message) => Cow::Borrowed(message),
            ErrorDetail::Source { prefix, source } => Cow::Owned(format!("{prefix}{source}")),
        }
    }

    pub fn with_line(mut self, line: Option<u32>) -> Self {
        if self.line.is_none() {
            self.line = line;
        }
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path.get_or_insert_with(|| path.into());
        self
    }

    pub fn prefixed(mut self, prefix: &str) -> Self {
        match &mut self.detail {
            ErrorDetail::Message(message) => message.insert_str(0, prefix),
            ErrorDetail::Source {
                prefix: existing, ..
            } => existing.insert_str(0, prefix),
        }
        self
    }

    /// Names the section unless the message already names one of its keys.
    pub fn within(self, section: &str) -> Self {
        let already_named = {
            let text = self.message();
            let named = text.trim_start_matches('\'');
            named.starts_with(&format!("{section}.")) || named.starts_with(&format!("{section}["))
        };
        if already_named {
            self
        } else {
            self.prefixed(&format!("{section}: "))
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            ErrorDetail::Message(message) => f.write_str(message),
            ErrorDetail::Source { prefix, source } => write!(f, "{prefix}{source}"),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.detail {
            ErrorDetail::Message(_) => None,
            ErrorDetail::Source { source, .. } => {
                Some(source.as_ref() as &(dyn std::error::Error + 'static))
            }
        }
    }
}

impl From<serde_json::Error> for ConfigError {
    fn from(err: serde_json::Error) -> Self {
        ConfigError::new(err.to_string())
    }
}

pub type Result<T, E = ConfigError> = std::result::Result<T, E>;
