//! The data path from an inbound flow to its outbound: pre-handle, sniff, route,
//! dial, track, relay.

mod dns_upstream;
mod fixed;
mod flow;
mod route;
mod runtime;
mod smart;
pub mod sniff;
pub mod table;
mod target;
mod tcp;
mod udp;
mod upstream;
mod usage;

use concord_common::intercept;

pub use dns_upstream::DnsUpstreams;
pub use runtime::Parts as RuntimeParts;
pub use runtime::{LiveOptions, Runtime, Tunnel, TunnelStatus};
pub use table::{ConnTable, Registration, Tracked};
pub use udp::ConnectionMemory;
pub use usage::{SLOT_SECONDS, UsageBytes, UsageKey};

#[cfg(test)]
pub(crate) fn test_tasks() -> concord_common::Tasks {
    let handle = tokio::runtime::Handle::try_current().unwrap_or_else(|_| {
        static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RT.get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        })
        .handle()
        .clone()
    });
    concord_common::Tasks::new(Default::default(), Default::default(), handle)
}
