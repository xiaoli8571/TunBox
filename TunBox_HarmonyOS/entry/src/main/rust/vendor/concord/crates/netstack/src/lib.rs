#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod attach;
mod bbr;
mod buffer;
mod cc;
mod engine;
pub mod frag;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod icmp;
mod readiness;
mod seq;
mod stream;
mod tcp;
pub mod wire;

pub use attach::{Gather, INLINE_WRITE_SUPPORTED as INLINE_RX_SUPPORTED};
pub use buffer::{ChunkPool, POOL_LIMIT, POOL_LIMIT_MIN};
pub use cc::Congestion;
pub use engine::{
    Accepted, Admit, FlowOwner, MIN_FLOW_CAPACITY, StackConfig, TcpArrival, TcpInput, TcpStack,
};
pub use readiness::{SocketOwner, SocketReady};
pub use stream::{NetReadHalf, NetStream, NetWriteHalf};
pub use tcp::{Egress, PAYLOAD_SLICES, TcpBufferCeilings, TcpConfig};

#[cfg(test)]
mod tests;
