use std::sync::Arc;
use std::time::Duration;

use concord_common::{DialEnv, EventSink, NodeDialer, Outbound, Tasks};
use concord_config::proxy::ProxyDef;
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use serde_json::{Map, Value};

use crate::selection::SelectionStore;

pub const DEFAULT_TEST_TIMEOUT: Duration = Duration::from_secs(5);

pub trait RouteMoved: Send + Sync {
    fn moved(&self);
}

pub trait TestDefaults: Send + Sync {
    fn delay_timeout(&self) -> Option<Duration> {
        None
    }

    fn unified_delay(&self) -> bool {
        false
    }
}

pub struct NoDefaults;

impl TestDefaults for NoDefaults {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Builtin {
    Direct,
    Reject,
    /// One of [concord_config::builtin::REJECT_REPLIES], named so.
    RejectReply(&'static str),
    RejectDrop,
    Compatible,
    Pass,
    PassRule,
}

pub struct BuildFailure {
    pub message: String,
}

pub enum Built {
    Node(Arc<dyn Outbound>),
    Quarantined {
        name: String,
        kind: String,
        reason: String,
    },
}

/// The one place the group crate touches how a proxy mapping becomes an outbound.
pub trait NodeFactory: Send + Sync {
    fn builtin(&self, which: Builtin) -> Arc<dyn Outbound>;

    /// Called once with the environment the built nodes will be dialed in.
    fn attach(&self, _env: &concord_common::DialEnv) {}

    fn build_def(&self, def: &ProxyDef) -> Result<Arc<dyn Outbound>, BuildFailure>;

    /// A mapping out of a provider, which may be a type this core drops. `parsed` sees the
    /// definition when the config crate reads one.
    fn build_map(
        &self,
        map: &Map<String, Value>,
        parsed: &mut dyn FnMut(&mut ProxyDef),
    ) -> Result<Built, String>;
}

pub type EnvFactory = Arc<dyn Fn(Arc<dyn NodeDialer>) -> DialEnv + Send + Sync>;

#[derive(Clone)]
pub struct GroupDeps {
    pub selections: Arc<SelectionStore>,
    pub env: EnvFactory,
    pub fetcher: Arc<dyn concord_download::Fetcher>,
    pub events: Arc<dyn EventSink>,
    pub route: Arc<dyn RouteMoved>,
    pub options: Arc<dyn TestDefaults>,
    pub default_url: concord_common::TestUrl,
    pub home: Arc<HomeDir>,
    pub trust: Arc<TrustStore>,
    pub factory: Arc<dyn NodeFactory>,
    /// Extra built-in leaves owned outside `proxies` (such as `TAILSCALE`), excluded from `include-all`.
    pub extra_builtins: Vec<Arc<dyn Outbound>>,
    /// Where provider updates, health checks and their HTTP connections run.
    pub tasks: Tasks,
    pub etag_support: bool,
}
