use std::{ops::Deref, sync::Arc};

pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// A delay test's URL as a node's history is keyed by it: trimmed and never blank.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TestUrl(Arc<str>);

impl TestUrl {
    pub fn new(text: &str) -> Option<TestUrl> {
        let text = text.trim();
        (!text.is_empty()).then(|| TestUrl(text.into()))
    }
}

impl Default for TestUrl {
    fn default() -> Self {
        Self(DEFAULT_TEST_URL.into())
    }
}

impl Deref for TestUrl {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoreOptions {
    /// An empty one keeps the URL in force.
    pub test_url: Option<TestUrl>,
    pub skip_cert_verify: bool,
    /// Milliseconds; zero keeps the timeout in force.
    pub delay_test_timeout: i64,
    pub mitm_capture: bool,
    pub mitm_trusted_ca: Option<String>,
    pub memory_watchdog: Option<bool>,
    pub memory_limit: Option<u64>,
    pub memory_safety_margin: Option<u64>,
    pub memory_report_only: Option<bool>,
}

impl CoreOptions {
    pub fn default_test_url(&self) -> TestUrl {
        self.test_url.clone().unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TunnelMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl TunnelMode {
    pub const ALL: [Self; 3] = [TunnelMode::Rule, TunnelMode::Global, TunnelMode::Direct];

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|mode| mode.as_str().eq_ignore_ascii_case(text))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TunnelMode::Rule => "rule",
            TunnelMode::Global => "global",
            TunnelMode::Direct => "direct",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Debug,
    #[default]
    Info,
    Warning,
    Error,
    Silent,
}

impl LogLevel {
    pub const ALL: [Self; 5] = [
        LogLevel::Debug,
        LogLevel::Info,
        LogLevel::Warning,
        LogLevel::Error,
        LogLevel::Silent,
    ];

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|mode| mode.as_str().eq_ignore_ascii_case(text))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warning => "warning",
            LogLevel::Error => "error",
            LogLevel::Silent => "silent",
        }
    }
}

/// `strict` looks a process up only when a rule asks for it; `always` looks it up for every flow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FindProcessMode {
    Always,
    #[default]
    Strict,
    Off,
}

impl FindProcessMode {
    pub const ALL: [Self; 3] = [
        FindProcessMode::Always,
        FindProcessMode::Strict,
        FindProcessMode::Off,
    ];

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|mode| mode.as_str().eq_ignore_ascii_case(text))
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FindProcessMode::Always => "always",
            FindProcessMode::Strict => "strict",
            FindProcessMode::Off => "off",
        }
    }
}

pub const CONGESTION_CONTROLLERS: [&str; 3] = ["cubic", "reno", "bbr"];
