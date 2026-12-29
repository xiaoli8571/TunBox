//! A REALITY server's handshake steps, after metacubex/utls `v1.9.0-alpha.1` `reality.go`.

mod answer;
mod auth;
mod cert;
mod dest;
mod fallback;
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) mod fuzzing;
mod hello;
mod limit;
mod listen;
mod mirror;
mod serve;
mod server_hello;
#[cfg(test)]
pub(crate) mod testing;

pub use auth::RealityReplays;
pub use limit::FallbackLimit;
pub use listen::RealityServerOptions;
pub use serve::RealityServer;

#[cfg(test)]
pub(crate) use testing::{
    ClientHello, DestRead, DestReader, RealityAuth, RealityCert, answer, client_finished,
    mirror_client_hello,
};
