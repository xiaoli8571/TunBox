#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod bitmap;
mod dispatcher;
mod error;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
mod hpack;
mod hpack_tables;
mod http;
mod quic;
mod quic_crypto;
mod skip_list;
mod tls;

#[cfg(test)]
pub(crate) mod testdata;
#[cfg(test)]
pub(crate) mod testkit;

pub use concord_dns::{DomainMatch, IpMatch};
pub(crate) use dispatcher::QuicPlan;
pub use dispatcher::{Dispatcher, DispatcherConfig, SniffTarget, SnifferEntry, SnifferKind};
pub(crate) use quic::{QUIC_WAIT, QuicSniffer, SniffOutcome};
