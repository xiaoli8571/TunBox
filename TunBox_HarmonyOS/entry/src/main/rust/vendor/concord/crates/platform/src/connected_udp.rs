use std::io;

use crate::is_lost_connection;

/// Whether `err`, on a connected UDP socket, is an ICMP message about an earlier datagram.
pub fn is_icmp_report(err: &io::Error) -> bool {
    is_lost_connection(err) || is_refused_by_the_path(err)
}

#[cfg(unix)]
fn is_refused_by_the_path(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMSGSIZE | libc::EACCES))
}

#[cfg(not(unix))]
fn is_refused_by_the_path(_: &io::Error) -> bool {
    false
}

/// Whether `err`, from a send on a connected UDP socket, says its source address is gone.
pub fn is_source_gone(err: &io::Error) -> bool {
    match err.kind() {
        io::ErrorKind::AddrNotAvailable => true,
        // What Linux reports over IPv4, and also when no route is left at all.
        io::ErrorKind::NetworkUnreachable => {
            cfg!(any(target_os = "linux", target_os = "android"))
        }
        // What Windows reports: `WSAEINVAL`.
        io::ErrorKind::InvalidInput => cfg!(windows),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn an_icmp_report_is_told_from_a_socket_that_is_broken() {
        for errno in [
            libc::ECONNREFUSED,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::EHOSTDOWN,
            libc::ENOPROTOOPT,
            libc::EMSGSIZE,
            libc::EACCES,
        ] {
            assert!(
                is_icmp_report(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
        for errno in [libc::EBADF, libc::ENOTCONN, libc::ENOBUFS, libc::EINVAL] {
            assert!(
                !is_icmp_report(&io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
    }

    #[test]
    fn a_gone_source_address_is_told_by_what_each_system_reports() {
        let gone = |kind: io::ErrorKind| is_source_gone(&kind.into());
        assert!(gone(io::ErrorKind::AddrNotAvailable));
        assert_eq!(
            gone(io::ErrorKind::NetworkUnreachable),
            cfg!(any(target_os = "linux", target_os = "android"))
        );
        assert_eq!(gone(io::ErrorKind::InvalidInput), cfg!(windows));
        assert!(!gone(io::ErrorKind::ConnectionRefused));
    }
}
