#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod device;
mod dns;
mod options;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod reactor;
mod redirect;
pub mod route;
mod runner;
mod stack;
#[cfg(linux_host)]
mod vnet;
#[cfg(windows)]
mod wintun;

#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing;

pub use device::{Device, TunDevice};
pub use dns::{DnsHijack, DnsMatcher, DnsRuleError};
pub use options::{IdRange, Prefix, StackLimits, TcpBufferCeilings, TunOptions};
pub use redirect::{
    AUTO_REDIRECT, AddressSets, Backend, Marks, REDIRECT_OFF, Redirect, RedirectOptions, Refusal,
    redirect_backend, remove_stale_redirect, settle,
};
pub use runner::{
    DeviceSource, Finished, SelfExclusion, StackExit, StartError, StartStep, Starting, TunDeps,
    TunRunner,
};
pub use stack::{
    Congestion, DnsConfig, FlowSink, HandlerSink, IpStack, NetStack, StackOptions, StackStats,
    StatsSnapshot, Verdict,
};

/// Releases cached TCP chunk buffers held by all live TUN stacks back to the allocator.
pub fn trim_pools() {
    concord_netstack::ChunkPool::trim_all();
}
