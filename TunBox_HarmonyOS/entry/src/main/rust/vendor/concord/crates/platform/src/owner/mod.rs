#[cfg(target_os = "macos")]
mod darwin;
#[cfg(linux_host)]
mod linux;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod mib;
pub mod procnet;
#[cfg(windows)]
mod windows;

use std::net::SocketAddr;

use concord_common::{Network, ProcessInfo};

/// Whether an owner comes with the uid of its socket; mihomo refuses UID rules elsewhere
/// (`rules/common/uid.go::NewUid`).
pub const READS_UID: bool = cfg!(any(linux_host, target_os = "android"));

#[derive(Clone, Copy)]
enum Bound {
    Exactly,
    Wildcard,
}

/// A socket bound to the source address owns the flow over a wildcard one on the same port,
/// wherever either sits in the system's table.
fn closest_bind<T>(sockets: impl IntoIterator<Item = (Bound, T)>) -> Option<T> {
    let mut wildcard = None;
    for (bound, socket) in sockets {
        match bound {
            Bound::Exactly => return Some(socket),
            Bound::Wildcard => wildcard = wildcard.or(Some(socket)),
        }
    }
    wildcard
}

/// Next buffer capacity for a kernel-sized table read: starts at `needed`, then at least
/// doubles on retry, returning `None` once the capacity cannot strictly grow within `max`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn next_capacity(prev: usize, needed: usize, max: usize) -> Option<usize> {
    let next = needed.max(prev.saturating_mul(2)).min(max);
    (next > prev).then_some(next)
}

/// Next byte size for a Windows IP Helper table read: requires strict growth over the
/// previous allocation so a non-advancing `ERROR_INSUFFICIENT_BUFFER` terminates immediately.
#[cfg(any(windows, test))]
pub(super) fn next_table_size(prev: u32, needed: u32) -> Option<u32> {
    (needed > prev).then_some(needed)
}

/// Blocking table scan, and `None` on Android where only the embedding app can answer.
pub fn find_owner_blocking(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
    #[cfg(target_os = "macos")]
    return darwin::find(network, src);
    #[cfg(linux_host)]
    return linux::find(network, src);
    #[cfg(windows)]
    return windows::find(network, src);
    #[cfg(not(any(target_os = "macos", linux_host, windows)))]
    {
        let _ = (network, src);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_capacity_grows_monotonically_and_stops_at_max() {
        assert_eq!(next_capacity(0, 10, 100), Some(10));
        assert_eq!(next_capacity(10, 12, 100), Some(20));
        assert_eq!(next_capacity(20, 60, 100), Some(60));
        assert_eq!(next_capacity(60, 70, 100), Some(100));
        assert_eq!(next_capacity(100, 120, 100), None);
        assert_eq!(next_capacity(0, 0, 100), None);
    }

    #[test]
    fn next_table_size_requires_strict_growth() {
        assert_eq!(next_table_size(0, 0), None);
        assert_eq!(next_table_size(0, 64), Some(64));
        assert_eq!(next_table_size(64, 64), None);
        assert_eq!(next_table_size(64, 32), None);
        assert_eq!(next_table_size(64, 128), Some(128));
    }
}
