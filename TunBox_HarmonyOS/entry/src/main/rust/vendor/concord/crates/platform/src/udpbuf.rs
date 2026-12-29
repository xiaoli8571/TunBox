use std::ffi::c_int;

use socket2::Socket;

/// What [`grow_udp_buffers`] asks for unless its caller has less room.
pub const UDP_BUFFER: usize = 7 << 20;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn force(socket: &Socket, option: c_int, size: c_int) -> bool {
    use std::os::fd::AsRawFd;

    // SAFETY: the pointer and length describe `size`, and the descriptor belongs to `socket`.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            std::ptr::from_ref(&size).cast(),
            std::mem::size_of::<c_int>() as libc::socklen_t,
        )
    };
    rc == 0
}

/// `*FORCE` ignores `rmem_max` but needs CAP_NET_ADMIN; a plain request is clamped to it.
pub fn grow_udp_buffers(socket: &Socket, bytes: usize) {
    // The kernel reads the size as a `c_int`, and socket2 narrows a `usize` to one by truncation.
    let size = c_int::try_from(bytes).unwrap_or(c_int::MAX);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if force(socket, libc::SO_RCVBUFFORCE, size) && force(socket, libc::SO_SNDBUFFORCE, size) {
        return;
    }
    let _ = socket.set_recv_buffer_size(size.unsigned_abs() as usize);
    let _ = socket.set_send_buffer_size(size.unsigned_abs() as usize);
}

#[cfg(test)]
mod tests {
    use socket2::{Domain, Protocol, Type};

    use super::*;

    #[test]
    fn a_grown_socket_holds_at_least_what_it_did_before() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let before = socket.recv_buffer_size().unwrap();

        grow_udp_buffers(&socket, UDP_BUFFER);

        assert!(socket.recv_buffer_size().unwrap() >= before);
        assert!(socket.send_buffer_size().unwrap() > 0);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn a_request_beyond_a_c_int_is_not_cut_down_to_its_low_bits() {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        socket.set_recv_buffer_size(128 << 10).unwrap();
        socket.set_send_buffer_size(128 << 10).unwrap();
        let receive = socket.recv_buffer_size().unwrap();
        let send = socket.send_buffer_size().unwrap();

        grow_udp_buffers(&socket, (1 << 32) + (32 << 10));

        assert!(socket.recv_buffer_size().unwrap() >= receive);
        assert!(socket.send_buffer_size().unwrap() >= send);
    }
}
