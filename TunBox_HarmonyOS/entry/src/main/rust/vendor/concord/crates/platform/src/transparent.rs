use std::io;
use std::net::SocketAddr;

use socket2::Socket;
use tokio::net::TcpStream;

/// Windows keeps SO_REUSEADDR off because there it lets another process take the port.
pub fn prepare_listener(socket: &Socket, dual_stack: bool) -> io::Result<()> {
    if dual_stack {
        socket.set_only_v6(false)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    Ok(())
}

#[cfg(any(linux_host, target_os = "android"))]
pub fn make_transparent(socket: &Socket, is_v6: bool) -> io::Result<()> {
    if is_v6 {
        socket.set_ip_transparent_v6(true)
    } else {
        socket.set_ip_transparent_v4(true)
    }
}

#[cfg(not(any(linux_host, target_os = "android")))]
pub fn make_transparent(_socket: &Socket, _is_v6: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(any(linux_host, target_os = "android"))]
pub fn original_dst(conn: &TcpStream) -> io::Result<SocketAddr> {
    let local = conn.local_addr()?;
    let socket = socket2::SockRef::from(conn);
    let original = if concord_common::addr::unmap(local.ip()).is_ipv4() {
        socket.original_dst_v4()?
    } else {
        socket.original_dst_v6()?
    };
    original
        .as_socket()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// macOS answers through `DIOCNATLOOK` on `/dev/pf`, which takes root.
#[cfg(target_os = "macos")]
pub fn original_dst(conn: &TcpStream) -> io::Result<SocketAddr> {
    const DIOCNATLOOK: libc::c_ulong = 0xC054_4417;

    let mut lookup = pf::NatLook::new(conn.peer_addr()?, conn.local_addr()?)?;
    // SAFETY: the path is NUL-terminated and the returned descriptor is closed below.
    let fd = unsafe { libc::open(c"/dev/pf".as_ptr(), libc::O_RDONLY) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `lookup` is a live `repr(C)` value of the 84 bytes DIOCNATLOOK encodes.
    let rc = unsafe { libc::ioctl(fd, DIOCNATLOOK, &mut lookup as *mut pf::NatLook) };
    let error = io::Error::last_os_error();
    // SAFETY: `fd` was opened above and is not used after this.
    unsafe { libc::close(fd) };
    if rc != 0 {
        return Err(error);
    }
    Ok(lookup.redirected())
}

#[cfg(target_os = "macos")]
mod pf {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use concord_common::addr::unmap;

    const PF_OUT: u8 = 2;

    const _: () = assert!(size_of::<NatLook>() == 84);

    /// `struct pfioc_natlook`.
    #[repr(C)]
    pub(super) struct NatLook {
        saddr: [u8; 16],
        daddr: [u8; 16],
        rsaddr: [u8; 16],
        rdaddr: [u8; 16],
        sxport: [u8; 4],
        dxport: [u8; 4],
        rsxport: [u8; 4],
        rdxport: [u8; 4],
        af: u8,
        proto: u8,
        proto_variant: u8,
        direction: u8,
    }

    impl NatLook {
        pub(super) fn new(peer: SocketAddr, local: SocketAddr) -> io::Result<NatLook> {
            let mut lookup = NatLook {
                saddr: [0; 16],
                daddr: [0; 16],
                rsaddr: [0; 16],
                rdaddr: [0; 16],
                sxport: [0; 4],
                dxport: [0; 4],
                rsxport: [0; 4],
                rdxport: [0; 4],
                af: 0,
                proto: libc::IPPROTO_TCP as u8,
                proto_variant: 0,
                direction: PF_OUT,
            };
            match (unmap(peer.ip()), unmap(local.ip())) {
                (IpAddr::V4(peer_ip), IpAddr::V4(local_ip)) => {
                    lookup.saddr[..4].copy_from_slice(&peer_ip.octets());
                    lookup.daddr[..4].copy_from_slice(&local_ip.octets());
                    lookup.af = libc::AF_INET as u8;
                }
                (IpAddr::V6(peer_ip), IpAddr::V6(local_ip)) => {
                    lookup.saddr = peer_ip.octets();
                    lookup.daddr = local_ip.octets();
                    lookup.af = libc::AF_INET6 as u8;
                }
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            }
            lookup.sxport[..2].copy_from_slice(&peer.port().to_be_bytes());
            lookup.dxport[..2].copy_from_slice(&local.port().to_be_bytes());
            Ok(lookup)
        }

        pub(super) fn redirected(&self) -> SocketAddr {
            let [a, b, c, d, ..] = self.rdaddr;
            let ip: IpAddr = if self.af == libc::AF_INET as u8 {
                Ipv4Addr::new(a, b, c, d).into()
            } else {
                Ipv6Addr::from(self.rdaddr).into()
            };
            let port = u16::from_be_bytes([self.rdxport[0], self.rdxport[1]]);
            SocketAddr::new(ip, port)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn an_ipv6_connection_is_looked_up_and_answered_as_ipv6() {
            let peer: SocketAddr = "[2001:db8::1]:50000".parse().unwrap();
            let local: SocketAddr = "[2001:db8::2]:7892".parse().unwrap();
            let mut lookup = NatLook::new(peer, local).unwrap();
            assert_eq!(lookup.af, libc::AF_INET6 as u8);
            assert_eq!(
                lookup.saddr,
                "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets()
            );
            assert_eq!(
                lookup.daddr,
                "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets()
            );
            assert_eq!(lookup.sxport, [0xc3, 0x50, 0, 0]);
            assert_eq!(lookup.dxport, [0x1e, 0xd4, 0, 0]);

            lookup.rdaddr = "2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets();
            lookup.rdxport = [0x01, 0xbb, 0, 0];
            assert_eq!(
                lookup.redirected(),
                "[2606:4700::1111]:443".parse::<SocketAddr>().unwrap()
            );
        }

        #[test]
        fn an_ipv4_connection_is_looked_up_as_ipv4_mapped_or_not() {
            for (peer, local) in [
                ("192.0.2.1:50000", "192.0.2.2:7892"),
                ("[::ffff:192.0.2.1]:50000", "[::ffff:192.0.2.2]:7892"),
            ] {
                let mut lookup =
                    NatLook::new(peer.parse().unwrap(), local.parse().unwrap()).unwrap();
                assert_eq!(lookup.af, libc::AF_INET as u8);
                assert_eq!(lookup.saddr[..4], [192, 0, 2, 1]);
                assert_eq!(lookup.saddr[4..], [0; 12]);
                assert_eq!(lookup.daddr[..4], [192, 0, 2, 2]);

                lookup.rdaddr[..4].copy_from_slice(&[1, 1, 1, 1]);
                lookup.rdxport = [0x01, 0xbb, 0, 0];
                assert_eq!(
                    lookup.redirected(),
                    "1.1.1.1:443".parse::<SocketAddr>().unwrap()
                );
            }
        }

        #[test]
        fn mixed_families_are_not_looked_up() {
            let peer: SocketAddr = "192.0.2.1:50000".parse().unwrap();
            let local: SocketAddr = "[2001:db8::2]:7892".parse().unwrap();
            assert!(NatLook::new(peer, local).is_err());
        }
    }
}

#[cfg(not(any(linux_host, target_os = "android", target_os = "macos")))]
pub fn original_dst(_conn: &TcpStream) -> io::Result<SocketAddr> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_listener_prepared_for_reuse_binds_a_wildcard() {
        let socket = Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None).unwrap();
        prepare_listener(&socket, true).unwrap();
        socket
            .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        socket.listen(1).unwrap();
    }

    #[cfg(unix)]
    #[allow(
        clippy::disallowed_methods,
        reason = "the test dials its own loopback listener"
    )]
    #[tokio::test]
    async fn an_unredirected_connection_reports_no_other_destination() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(
            async { std::net::TcpStream::connect(addr).unwrap() },
            listener.accept()
        );
        let (stream, _) = accepted.unwrap();
        // With conntrack loaded, Linux answers with the address the connection reached.
        if let Ok(original) = original_dst(&stream) {
            assert_eq!(original, addr);
        }
        drop(client);
    }
}
