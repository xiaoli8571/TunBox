//! The network epoch: it moves on the link, address and route changes that can change the interface
//! tables.

use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};

static EPOCH: AtomicU64 = AtomicU64::new(0);
static START: Once = Once::new();

pub fn epoch() -> u64 {
    START.call_once(|| {
        if let Err(err) = start() {
            tracing::debug!("network changes are not watched: {err}");
        }
    });
    EPOCH.load(Ordering::Acquire)
}

#[cfg(any(linux_host, target_os = "android"))]
use netlink::start;
#[cfg(windows)]
use notify::start;
#[cfg(target_os = "macos")]
use route_socket::start;

#[cfg(not(any(linux_host, target_os = "android", target_os = "macos", windows)))]
fn start() -> std::io::Result<()> {
    Ok(())
}

#[cfg(any(linux_host, target_os = "android"))]
mod netlink {
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;

    use socket2::{Domain, Protocol, Socket, Type};

    use super::EPOCH;

    // rtnetlink.h's group bits; Android's libc leaves them out.
    const RTMGRP_LINK: u32 = 0x1;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    const RTMGRP_IPV6_ROUTE: u32 = 0x400;
    const GROUPS: u32 = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV6_ROUTE;

    /// Android refuses `bind` on a route socket to apps, so there the tables only age out or
    /// are dropped when the host reports a network change.
    pub(super) fn start() -> io::Result<()> {
        let socket = subscribe()?;
        std::thread::Builder::new()
            .name("concord-netwatch".into())
            .spawn(move || watch(&socket))?;
        Ok(())
    }

    fn subscribe() -> io::Result<Socket> {
        let socket = Socket::new(
            Domain::from(libc::AF_NETLINK),
            Type::RAW,
            Some(Protocol::from(libc::NETLINK_ROUTE)),
        )?;
        // SAFETY: all-zero bytes are a valid `sockaddr_nl`.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_groups = GROUPS;
        // SAFETY: `addr` is a `sockaddr_nl` passed with its own size, and the socket is open.
        let rc = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(socket)
    }

    fn watch(socket: &Socket) {
        let mut buf = [MaybeUninit::<u8>::uninit(); 16 * 1024];
        loop {
            match socket.recv(&mut buf) {
                Ok(_) => {
                    EPOCH.fetch_add(1, Ordering::Release);
                }
                // An overflowed queue dropped changes: the tables are stale all the same.
                Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                    EPOCH.fetch_add(1, Ordering::Release);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    tracing::debug!("network change watch ended: {err}");
                    return;
                }
            }
        }
    }
}

/// sing-tun `611d83b7` listens on the same socket (`monitor_darwin.go:66`).
#[cfg(target_os = "macos")]
mod route_socket {
    use std::io;
    use std::mem::{MaybeUninit, offset_of};
    use std::sync::atomic::Ordering;

    use socket2::{Domain, Socket, Type};

    use super::EPOCH;

    pub(super) fn start() -> io::Result<()> {
        let socket = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
        std::thread::Builder::new()
            .name("concord-netwatch".into())
            .spawn(move || watch(&socket))?;
        Ok(())
    }

    /// Link, address and route changes, as the netlink groups watched on Linux. ARP and NDP
    /// entries come and go as host routes, which the tables leave out.
    fn changes_tables(message: &[u8]) -> bool {
        // Route, interface and address messages share this header prefix.
        let Some(&kind) = message.get(offset_of!(libc::rt_msghdr, rtm_type)) else {
            return false;
        };
        match i32::from(kind) {
            libc::RTM_IFINFO | libc::RTM_NEWADDR | libc::RTM_DELADDR => true,
            libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE => {
                let at = offset_of!(libc::rt_msghdr, rtm_flags);
                message
                    .get(at..at + size_of::<i32>())
                    .and_then(|bytes| bytes.try_into().ok())
                    .map(i32::from_ne_bytes)
                    .is_some_and(|flags| flags & (libc::RTF_HOST | libc::RTF_LLINFO) == 0)
            }
            _ => false,
        }
    }

    fn watch(socket: &Socket) {
        let mut buf = [MaybeUninit::<u8>::uninit(); 16 * 1024];
        loop {
            match socket.recv(&mut buf) {
                Ok(len) => {
                    // SAFETY: `recv` initialized the first `len` bytes.
                    let message = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), len) };
                    if changes_tables(message) {
                        EPOCH.fetch_add(1, Ordering::Release);
                    }
                }
                // An overflowed queue dropped changes: the tables are stale all the same.
                Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => {
                    EPOCH.fetch_add(1, Ordering::Release);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(err) => {
                    tracing::debug!("network change watch ended: {err}");
                    return;
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn message(kind: i32, flags: i32) -> Vec<u8> {
            let mut bytes = vec![0u8; size_of::<libc::rt_msghdr>()];
            bytes[offset_of!(libc::rt_msghdr, rtm_type)] = kind as u8;
            let at = offset_of!(libc::rt_msghdr, rtm_flags);
            bytes[at..at + size_of::<i32>()].copy_from_slice(&flags.to_ne_bytes());
            bytes
        }

        #[test]
        fn link_address_and_network_route_changes_count_and_neighbour_entries_do_not() {
            let gateway = libc::RTF_UP | libc::RTF_GATEWAY;
            let counted = [
                (libc::RTM_ADD, gateway),
                (libc::RTM_DELETE, gateway | libc::RTF_IFSCOPE),
                (libc::RTM_CHANGE, libc::RTF_UP),
                (libc::RTM_NEWADDR, 0),
                (libc::RTM_DELADDR, 0),
                (libc::RTM_IFINFO, 0),
            ];
            for (kind, flags) in counted {
                assert!(changes_tables(&message(kind, flags)), "{kind} {flags:#x}");
            }
            let ignored = [
                (
                    libc::RTM_ADD,
                    libc::RTF_UP | libc::RTF_HOST | libc::RTF_LLINFO,
                ),
                (libc::RTM_DELETE, libc::RTF_UP | libc::RTF_LLINFO),
                (libc::RTM_GET, gateway),
                (libc::RTM_MISS, 0),
                (libc::RTM_NEWMADDR, 0),
            ];
            for (kind, flags) in ignored {
                assert!(!changes_tables(&message(kind, flags)), "{kind} {flags:#x}");
            }
            assert!(!changes_tables(&[0; 2]));
        }

        #[test]
        fn the_route_socket_opens_without_privileges() {
            Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None).unwrap();
        }
    }
}

/// sing-tun `611d83b7` registers the route and interface callbacks (`monitor_windows.go:40-46`).
/// The address callback is Concord's, as Linux watches the address groups: an address removed
/// before its routes are in place, a tentative one, is reported to no other callback, and the
/// tables hold it. All three stay registered for the life of the process, as the watching thread
/// does elsewhere.
#[cfg(windows)]
mod notify {
    use std::ffi::c_void;
    use std::io;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::Ordering;

    use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    use super::EPOCH;

    fn check(code: u32) -> io::Result<()> {
        if code == NO_ERROR {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }

    unsafe extern "system" fn interface_changed(
        _context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        EPOCH.fetch_add(1, Ordering::Release);
    }

    unsafe extern "system" fn route_changed(
        _context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        EPOCH.fetch_add(1, Ordering::Release);
    }

    unsafe extern "system" fn address_changed(
        _context: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        EPOCH.fetch_add(1, Ordering::Release);
    }

    fn register(handles: &mut Vec<HANDLE>) -> io::Result<()> {
        let mut handle: HANDLE = null_mut();
        // SAFETY: the callbacks read no context, and `handle` is a writable handle slot.
        check(unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                null(),
                false,
                &mut handle,
            )
        })?;
        handles.push(handle);
        // SAFETY: as above.
        check(unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(route_changed), null(), false, &mut handle)
        })?;
        handles.push(handle);
        // SAFETY: as above.
        check(unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(address_changed),
                null(),
                false,
                &mut handle,
            )
        })?;
        handles.push(handle);
        Ok(())
    }

    pub(super) fn start() -> io::Result<()> {
        let mut handles = Vec::with_capacity(3);
        let registered = register(&mut handles);
        if registered.is_err() {
            for handle in handles {
                // SAFETY: each handle came from a registration above and is cancelled once.
                unsafe { CancelMibChangeNotify2(handle) };
            }
        }
        registered
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn every_callback_moves_the_epoch() {
            let calls: [fn(); 3] = [
                // SAFETY: no callback reads its arguments.
                || unsafe { interface_changed(null(), null(), 0) },
                // SAFETY: as above.
                || unsafe { route_changed(null(), null(), 0) },
                // SAFETY: as above.
                || unsafe { address_changed(null(), null(), 0) },
            ];
            for call in calls {
                let before = EPOCH.load(Ordering::Acquire);
                call();
                assert!(EPOCH.load(Ordering::Acquire) > before);
            }
        }
    }
}
