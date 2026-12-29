//! The typed control surface of the core: one async function per protocol method,
//! adapting to the engine. Nothing here knows frames, JSON-RPC or a transport.

mod bus;
mod control;
mod convert;
mod fds;
mod logging;
mod service;
mod stream;
mod watch;

pub use bus::EventBus;
pub use concord_common::Origin;
pub use concord_engine::{
    ControllerCors, DelayTarget, IpCidr, RuleView, StatusRanges, TunPatch as ConfigTunUpdate,
    UpdateRequest as ConfigUpdate,
};
pub use control::{Control, ControlOptions, ControllerSettings, ListedProxyProvider, Reload};
pub use convert::connection_info;
#[cfg(unix)]
pub use fds::AdoptedFds;
pub use logging::{LogBridge, LogGate};
pub use service::{ControlService, ServiceInfo};
pub use stream::{Delivery, EventStream, PolicyQueue, QueueStream, Subscription};
