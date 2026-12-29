//! Composition root: lifecycle, apply, and the state that outlives a config.

pub const VERSION: &str = env!("CONCORD_VERSION");

mod accepted;
mod apply;
pub mod compose;
mod dns_server;
mod engine;
mod error;
mod fake_ip_store;
mod faults;
mod host;
mod inbounds;
mod lan;
#[cfg_attr(
    not(test),
    allow(dead_code, reason = "the engine hands it to the network it starts")
)]
mod mesh_state;
pub mod mitm_types;
mod ntp;
mod oom;
pub mod ops;
pub mod probe;
mod probe_env;
mod proxy_tasks;
mod resources;
mod route;
mod trust;
mod tun;
mod usage;
mod views;

pub use concord_config::general::{ControllerCors, General};
pub use concord_config::mesh::inbound_table;
pub use concord_config::net::IpCidr;
pub use concord_dns::{QueryError, QueryView, QuestionView, RecordView};
pub use concord_group::{
    DelayRecord, DelayTarget, GroupView, HealthSnapshot, NodeStateView, NodeView, ProxyView,
    ProxyViews, SelectError, StatusRanges, UrlHealth,
};
pub use concord_platform::file_server::ServedDir;
pub use concord_platform::{CallerScope, HomeDir};
pub use engine::ListedProxyProvider;
pub use engine::is_geox_key;
pub use engine::{
    ControllerPatch, Engine, EngineConfig, GeneralPatch, Installed, Legacy, LifeTicket,
    MitmService, OnCommitted, Outcome, PeerAdmission, ProfileFile, ProfileSource, Providers,
    SavedController, SelectFailure, SetupRequest, StartedFrom, TunPatch, UpdateRequest,
};
pub use error::{Failure, Rejection};
pub use faults::{Service, ServiceFault};
pub use host::{
    EventCapacities, H2WindowLimit, HostProfile, MemoryBudget, Platform, QuicWindowLimit,
    ResourceProfile, TcpBufferCeilings, TunOwner,
};
pub use oom::WatchdogConfig;
pub use probe::{OutboundIpResult, ServiceItem};
pub use route::{RouteCounters, RouteWatch};
pub use tun::TunStartError;
#[cfg(unix)]
pub use tun::{InheritedTun, InheritedTunError};
pub use usage::{UsageBatch, UsageEntry, UsageMeasure};
pub use views::*;
