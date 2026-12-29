//! What the libFuzzer targets `sniff_stream`, `sniff_quic` and `hpack_decode` drive: the
//! sniffers fed the fuzzer's bytes in pieces it chooses, each keeping the verdict it gives the
//! bytes whole.

mod hpack;
mod quic;
#[cfg(test)]
mod seeds;
mod stream;

pub use hpack::hpack_decode;
pub use quic::sniff_quic;
#[cfg(test)]
pub(super) use quic::{crypto_frame, protected_initial};
pub use stream::sniff_stream;
