//! HarmonyOS `Platform` for Concord: outbound sockets are bound to the verified
//! physical network via `OH_NetConn_BindSocket` (fail-closed, never looped back
//! into the VPN), and Wi-Fi/cellular handoffs update that netId in place.

#![allow(unsafe_code, reason = "HarmonyOS native ABI boundary")]
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, Ordering};

use concord_common::{FlowKey, ProcessInfo, RawSocket};
use concord_platform::{FdPressure, InterfaceInfo, Platform, Protection};
use parking_lot::RwLock;

#[repr(C)]
struct NetHandle {
    net_id: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NetAddr {
    family: u8,
    prefixlen: u8,
    port: u8,
    address: [i8; 256],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NetRoute {
    iface: [i8; 256],
    destination: NetAddr,
    gateway: NetAddr,
    has_gateway: i32,
    is_default_route: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HttpProxy {
    host: [i8; 256],
    exclusion_list: [[i8; 256]; 256],
    exclusion_list_size: i32,
    port: u16,
}

#[repr(C)]
struct ConnectionProperties {
    iface_name: [i8; 256],
    domain: [i8; 256],
    tcp_buffer_sizes: [i8; 256],
    mtu: u16,
    net_addr_list: [NetAddr; 32],
    net_addr_list_size: i32,
    dns_list: [NetAddr; 32],
    dns_list_size: i32,
    route_list: [NetRoute; 64],
    route_list_size: i32,
    http_proxy: HttpProxy,
}

const _: () = {
    assert!(std::mem::size_of::<NetAddr>() == 259);
    assert!(std::mem::size_of::<NetRoute>() == 784);
    assert!(std::mem::size_of::<HttpProxy>() == 65800);
    assert!(std::mem::size_of::<ConnectionProperties>() == 133336);
    assert!(std::mem::offset_of!(ConnectionProperties, mtu) == 768);
    assert!(std::mem::offset_of!(ConnectionProperties, net_addr_list) == 770);
    assert!(std::mem::offset_of!(ConnectionProperties, dns_list) == 9064);
    assert!(std::mem::offset_of!(ConnectionProperties, route_list) == 17356);
    assert!(std::mem::offset_of!(ConnectionProperties, http_proxy) == 67536);
};

#[link(name = "net_connection")]
unsafe extern "C" {
    fn OH_NetConn_GetDefaultNet(handle: *mut NetHandle) -> i32;
    fn OH_NetConn_BindSocket(fd: i32, handle: *mut NetHandle) -> i32;
    fn OH_NetConn_GetConnectionProperties(
        handle: *mut NetHandle,
        prop: *mut ConnectionProperties,
    ) -> i32;
}

pub struct OhosConcordPlatform {
    net_id: AtomicI32,
    dns_servers: RwLock<Vec<SocketAddr>>,
    pressure: FdPressure,
}

impl OhosConcordPlatform {
    pub fn new() -> Self {
        Self {
            net_id: AtomicI32::new(default_net_id()),
            dns_servers: RwLock::new(Vec::new()),
            pressure: FdPressure::new(),
        }
    }

    pub fn apply_pending(&self) {
        if let Some((net_id, dns)) = pending_network_lock().write().take() {
            self.set_network(net_id, dns);
        }
    }

    pub fn set_network(&self, net_id: i32, dns: Vec<String>) -> bool {
        if net_id <= 0 {
            self.net_id.store(0, Ordering::Release);
            self.dns_servers.write().clear();
            return true;
        }
        self.net_id.store(net_id, Ordering::Release);
        let mut addrs = Vec::new();
        for text in dns {
            let trimmed = text.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, 53);
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            } else if let Ok(sa) = trimmed.parse::<SocketAddr>() {
                if !addrs.contains(&sa) {
                    addrs.push(sa);
                }
            }
        }
        *self.dns_servers.write() = addrs;
        true
    }

    pub fn current_net_id(&self) -> i32 {
        self.net_id.load(Ordering::Acquire)
    }

    fn bind_fd(&self, fd: i32) -> bool {
        let net_id = self.net_id.load(Ordering::Acquire);
        if net_id <= 0 {
            return false;
        }
        let mut handle = NetHandle { net_id };
        // SAFETY: fd is an open socket owned by the caller; handle is a valid C struct.
        let rc = unsafe { OH_NetConn_BindSocket(fd, &mut handle) };
        if rc != 0 {
            tracing::warn!(fd, net_id, rc, "Concord outbound socket bind refused");
            return false;
        }
        self.net_id.load(Ordering::Acquire) == net_id
    }

    fn physical_dns(&self) -> Vec<SocketAddr> {
        let net_id = self.net_id.load(Ordering::Acquire);
        let provided = self.dns_servers.read().clone();
        if !provided.is_empty() || net_id <= 0 {
            return provided;
        }
        // SAFETY: zero-initialized POD buffer; OS fills bounded fixed arrays.
        let mut props: ConnectionProperties = unsafe { std::mem::zeroed() };
        let mut handle = NetHandle { net_id };
        // SAFETY: pointers valid for the duration of the call.
        if unsafe { OH_NetConn_GetConnectionProperties(&mut handle, &mut props) } != 0 {
            return Vec::new();
        }
        let count = props.dns_list_size.clamp(0, 32) as usize;
        let mut out = Vec::new();
        for item in props.dns_list.iter().take(count) {
            let bytes: Vec<u8> = item
                .address
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| *c as u8)
                .collect();
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if let Ok(ip) = text.parse::<IpAddr>() {
                    let sa = SocketAddr::new(ip, 53);
                    if !out.contains(&sa) {
                        out.push(sa);
                    }
                }
            }
        }
        out
    }
}

#[async_trait::async_trait]
impl Platform for OhosConcordPlatform {
    fn protect(&self, socket: RawSocket) -> Protection {
        if !(0..=i64::from(i32::MAX)).contains(&socket.0) {
            return Protection::Refused;
        }
        if self.bind_fd(socket.0 as i32) {
            Protection::Protected
        } else {
            // Never fall back to an unbound socket that could loop into the VPN.
            Protection::Refused
        }
    }

    async fn find_owner(&self, _flow: &FlowKey) -> Option<ProcessInfo> {
        None
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        // Interface-name binding (SO_BINDTODEVICE) is unsupported on OHOS;
        // binding happens by netId inside protect() above.
        None
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(self.physical_dns())
    }

    fn fd_pressure(&self) -> bool {
        self.pressure.should_block()
    }
}

static PENDING_NETWORK: OnceLock<RwLock<Option<(i32, Vec<String>)>>> = OnceLock::new();

pub fn pending_network_lock() -> &'static RwLock<Option<(i32, Vec<String>)>> {
    PENDING_NETWORK.get_or_init(|| RwLock::new(None))
}

pub fn set_pending_network(net_id: i32, dns: Vec<String>) {
    *pending_network_lock().write() = Some((net_id, dns));
}

pub fn default_net_id() -> i32 {
    let mut handle = NetHandle { net_id: 0 };
    // SAFETY: valid out-pointer; system call only writes net_id on success.
    let rc = unsafe { OH_NetConn_GetDefaultNet(&mut handle) };
    if rc == 0 && handle.net_id > 0 { handle.net_id } else { 0 }
}
