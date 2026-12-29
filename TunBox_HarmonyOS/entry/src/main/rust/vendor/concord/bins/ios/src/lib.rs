//! `libconcord_ios.a`: the Rust core for an iOS Packet Tunnel extension. Its C ABI is
//! `concord_start`, which builds the core, `concord_memory_pressure` for the extension's dispatch
//! source, and the session and listener functions of `concord-ffi`. The Swift glue is the host's. Everything
//! here is tested on a macOS host.

#![allow(unsafe_code, reason = "the exported C functions and syslog")]

mod abi;
mod core;
mod log;
mod platform;

pub use abi::{ConcordIosOptions, concord_memory_pressure, concord_start};
