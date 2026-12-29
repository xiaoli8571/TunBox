//! The C ABI between Concord and `libconcord_easytier`. Both sides build against this crate.
//!
//! Nothing crosses with ownership: pointers are valid for the call they are passed in, results
//! are written into the caller's memory, and each side frees what it allocated. No call waits
//! for the other side except [`StopFn`]. A call that cannot go on yet returns [`AGAIN`], and the
//! side that owns the state notifies once it may be tried again; a notification says only
//! "look again".

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub const ABI_VERSION: i32 = 1;

pub const OK: i64 = 0;
pub const AGAIN: i64 = -1;
pub const CLOSED: i64 = -2;
pub const FAILED: i64 = -3;
pub const EOF: i64 = -4;

/// `open` kinds. The address is the destination of a connection and the local address otherwise.
pub const TCP_CONNECT: i32 = 1;
/// A listener peers connect to.
pub const TCP_LISTEN: i32 = 2;
/// A listener that only holds a local port for the instance's own use.
pub const TCP_RESERVE: i32 = 3;
pub const UDP: i32 = 4;
/// Set on a listener's kind when other sockets may share its port.
pub const REUSE: i32 = 1 << 8;

pub const READ: i32 = 1;
pub const WRITE: i32 = 2;
/// The handle that stands for an instance's packet queues in `ReadyFn`.
pub const PACKETS: i64 = 0;

pub const DNS_V4: i32 = 1;
pub const DNS_V6: i32 = 2;
pub const DNS_BOTH: i32 = 3;
/// Answered with the first record's text.
pub const DNS_TXT: i32 = 4;
/// Answered with one `priority weight port target` line per record.
pub const DNS_SRV: i32 = 5;

/// The payload is the 16 bytes of the instance id.
pub const EVENT_STARTED: i32 = 1;
/// The payload is why, as UTF-8.
pub const EVENT_FAILED: i32 = 2;
pub const EVENT_ENDED: i32 = 3;
/// The payload is the overlay IPv4 address's four bytes, or empty when there is none.
pub const EVENT_ADDR: i32 = 4;
/// The payload is one `address hostname` line per node of the network, this one included.
pub const EVENT_PEERS: i32 = 5;
/// `SendFn` returned [`AGAIN`] and may take packets now.
pub const EVENT_WRITABLE: i32 = 6;

pub const LOG_ERROR: i32 = 1;
pub const LOG_WARN: i32 = 2;
pub const LOG_INFO: i32 = 3;
pub const LOG_DEBUG: i32 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Addr {
    /// 0 for no address, else 4 or 6.
    pub family: u32,
    pub scope: u32,
    pub ip: [u8; 16],
    pub port: u16,
    pub reserved: u16,
}

impl Addr {
    #[must_use]
    pub fn new(addr: SocketAddr) -> Addr {
        match addr {
            SocketAddr::V4(v4) => {
                let mut ip = [0; 16];
                ip[..4].copy_from_slice(&v4.ip().octets());
                Addr {
                    family: 4,
                    scope: 0,
                    ip,
                    port: v4.port(),
                    reserved: 0,
                }
            }
            SocketAddr::V6(v6) => Addr {
                family: 6,
                scope: v6.scope_id(),
                ip: v6.ip().octets(),
                port: v6.port(),
                reserved: 0,
            },
        }
    }

    #[must_use]
    pub fn get(&self) -> Option<SocketAddr> {
        match self.family {
            4 => {
                let [a, b, c, d, ..] = self.ip;
                let ip = Ipv4Addr::new(a, b, c, d);
                Some(SocketAddrV4::new(ip, self.port).into())
            }
            6 => {
                let ip = Ipv6Addr::from(self.ip);
                Some(SocketAddrV6::new(ip, self.port, 0, self.scope).into())
            }
            _ => None,
        }
    }

    #[must_use]
    pub fn unspecified(v6: bool) -> Addr {
        let ip: IpAddr = if v6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        Addr::new(SocketAddr::new(ip, 0))
    }
}

/// What an instance calls on Concord. `user` is passed back as given and stays valid until
/// [`StopFn`] has returned [`OK`]. Every function may be called from any thread and returns
/// without waiting.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Callbacks {
    pub user: *const c_void,
    /// Returns a handle above zero. A listener or UDP socket is bound when this returns and
    /// `local` holds its address; a connection completes through `connected`.
    pub open: unsafe extern "C" fn(
        user: *const c_void,
        kind: i32,
        addr: *const Addr,
        local: *mut Addr,
    ) -> i64,
    /// [`OK`] with both addresses once the connection stands.
    pub connected: unsafe extern "C" fn(
        user: *const c_void,
        handle: i64,
        local: *mut Addr,
        peer: *mut Addr,
    ) -> i64,
    /// The handle of the next connection a listener accepted, the caller's from then on.
    pub accept: unsafe extern "C" fn(
        user: *const c_void,
        handle: i64,
        local: *mut Addr,
        peer: *mut Addr,
    ) -> i64,
    /// A connection returns bytes read or [`EOF`]. A UDP socket returns one datagram's length,
    /// which may be zero, and its source in `from`; what does not fit in `cap` is dropped.
    pub read: unsafe extern "C" fn(
        user: *const c_void,
        handle: i64,
        buf: *mut u8,
        cap: usize,
        from: *mut Addr,
    ) -> i64,
    /// Returns the bytes taken. `to` is read for a UDP socket alone.
    pub write: unsafe extern "C" fn(
        user: *const c_void,
        handle: i64,
        data: *const u8,
        len: usize,
        to: *const Addr,
    ) -> i64,
    /// [`OK`] once everything a connection took has left its buffers.
    pub flush: unsafe extern "C" fn(user: *const c_void, handle: i64) -> i64,
    /// [`OK`] once a connection's write side has closed, what it had taken having left first.
    pub shutdown: unsafe extern "C" fn(user: *const c_void, handle: i64) -> i64,
    /// The handle is no longer held.
    pub release: unsafe extern "C" fn(user: *const c_void, handle: i64),
    /// The local address a packet to `dest` would leave from.
    pub local_addr_for:
        unsafe extern "C" fn(user: *const c_void, dest: *const Addr, local: *mut Addr) -> i64,
    /// Starts lookup `request`; the answer comes through [`DnsAnswerFn`].
    pub dns: unsafe extern "C" fn(
        user: *const c_void,
        request: i64,
        kind: i32,
        name: *const u8,
        len: usize,
    ) -> i64,
    pub dns_cancel: unsafe extern "C" fn(user: *const c_void, request: i64),
    /// IP packets for this device. Returns how many were taken from the front.
    pub packets: unsafe extern "C" fn(
        user: *const c_void,
        packets: *const *const u8,
        lens: *const usize,
        count: usize,
    ) -> i64,
    pub event: unsafe extern "C" fn(user: *const c_void, kind: i32, data: *const u8, len: usize),
    /// Valid for the life of the process and called without `user`.
    pub log: unsafe extern "C" fn(level: i32, text: *const u8, len: usize),
}

/// `cet_abi_version`
pub type AbiVersionFn = unsafe extern "C" fn() -> i32;
/// `cet_start`: starts instance `id`, a number the caller never uses again. `instance_id` is null
/// or 16 bytes. [`OK`] means events follow; [`FAILED`] means no callback was or will be made, with
/// the reason in `error` as UTF-8 and its length in `error_len`.
pub type StartFn = unsafe extern "C" fn(
    id: i64,
    toml: *const u8,
    toml_len: usize,
    instance_id: *const u8,
    callbacks: *const Callbacks,
    error: *mut u8,
    error_cap: usize,
    error_len: *mut usize,
) -> i64;
/// `cet_stop`: blocks until the instance has stopped. [`OK`] means no callback of it is running
/// or will run. Anything else means that could not be established.
pub type StopFn = unsafe extern "C" fn(id: i64) -> i64;
/// `cet_send`: IP packets from the device. Returns how many were taken from the front, or
/// [`AGAIN`] when none were and [`EVENT_WRITABLE`] will follow.
pub type SendFn = unsafe extern "C" fn(
    id: i64,
    packets: *const *const u8,
    lens: *const usize,
    count: usize,
) -> i64;
/// `cet_ready`: a call on `handle` that returned [`AGAIN`] in `direction` may be tried again.
pub type ReadyFn = unsafe extern "C" fn(id: i64, handle: i64, direction: i32);
/// `cet_dns_answer`: the answer to lookup `request`, or with `failed` not zero why there is none.
pub type DnsAnswerFn =
    unsafe extern "C" fn(id: i64, request: i64, data: *const u8, len: usize, failed: i32);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_cross_unchanged() {
        for text in [
            "192.0.2.7:11010",
            "0.0.0.0:0",
            "[2001:db8::1]:53",
            "[fe80::1%3]:9",
        ] {
            let addr: SocketAddr = text.parse().unwrap();
            assert_eq!(Addr::new(addr).get(), Some(addr));
        }
        assert_eq!(Addr::default().get(), None);
    }
}
