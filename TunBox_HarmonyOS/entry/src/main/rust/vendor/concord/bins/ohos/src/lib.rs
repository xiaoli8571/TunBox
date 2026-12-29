//! `libconcord.so` for HarmonyOS: the Rust core inside a VPN extension's process. Its C ABI is
//! `concord_start`, which builds the core, `concord_set_platform_host` for the host's `protect`,
//! and the session functions of `concord-ffi`. The NAPI glue is the host's. Everything here but
//! the hilog call is tested on the host.

#![allow(
    unsafe_code,
    reason = "the exported C functions, the host's callbacks and hilog"
)]

mod abi;
mod hilog;
mod platform;

pub use abi::{concord_set_platform_host, concord_start};
pub use platform::ConcordOhosHost;
