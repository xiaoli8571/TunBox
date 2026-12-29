//! Concord: overlapped `ConnectEx` as a `mio` event source, dialling as Go 1.27.3
//! `net/fd_windows.go:122-185` does; see `vendor/PATCHES.md`.

use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::{AsRawHandle, AsRawSocket, OwnedSocket};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, OnceLock};

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, HANDLE, NTSTATUS, STATUS_SUCCESS};
use windows_sys::Win32::Networking::WinSock::{
    bind, setsockopt, WSAGetLastError, WSAGetOverlappedResult, WSAIoctl, LPFN_CONNECTEX,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_TCP_INITIAL_RTO, SOCKET, SOCKET_ERROR, SOL_SOCKET,
    SO_UPDATE_CONNECT_CONTEXT, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS, TCP_INITIAL_RTO_PARAMETERS,
    WSAEINVAL, WSAID_CONNECTEX, WSA_IO_PENDING,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, OVERLAPPED, OVERLAPPED_ENTRY,
};

use super::iocp::leave_port;
use super::net::socket_addr;
use super::{afd, Event, Overlapped};
use crate::{event, Interest, Registry, Token};

/// Concord: a `ConnectEx` on the registry's completion port, started by `register`, whose
/// interest must include `WRITABLE`; it reports nothing else.
///
/// `register` leaves the socket as it came (`is_fallback`), or starts the connect: if it is still
/// pending (`is_pending`) the token gets one writable event when the result is ready, and if not
/// it has succeeded already. Either way `finish` hands the socket back. Dropping the source
/// cancels a pending connect and closes the socket.
#[derive(Debug)]
pub struct ConnectEx {
    // `None` once `finish` has handed it out.
    socket: Option<OwnedSocket>,
    stage: Stage,
    op: Arc<Op>,
}

#[derive(Debug)]
enum Stage {
    New(SocketAddr),
    /// No extension function, or already on a completion port: untouched.
    Fallback,
    Pending,
    /// `ConnectEx` succeeded at once.
    Connected,
    /// A step after the socket may have joined our port failed.
    Failed,
}

/// What the kernel writes to, so it lives until the completion packet is dequeued.
#[derive(Debug)]
#[repr(C)]
struct Op {
    // First, so the packet's `lpOverlapped` is also the `Op`.
    overlapped: Overlapped,
    token: Mutex<Option<Token>>,
}

fn connect_done(entry: &OVERLAPPED_ENTRY, events: Option<&mut Vec<Event>>) {
    // SAFETY: the selector calls this for a packet keyed by the address of the `Op` it starts,
    // and `submit` gave that packet one reference.
    let op = unsafe { Arc::from_raw(entry.lpOverlapped as *const Op) };
    let token = *op.token.lock().unwrap();
    if let (Some(events), Some(token)) = (events, token) {
        let mut event = Event::new(token);
        event.flags = afd::POLL_SEND;
        events.push(event);
    }
}

fn require_writable(interests: Interest) -> io::Result<()> {
    if interests.is_writable() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a `ConnectEx` source needs `Interest::WRITABLE`",
        ))
    }
}

impl ConnectEx {
    /// A connect of `socket`, a TCP socket that is not yet connected, to `addr`.
    pub fn new(socket: OwnedSocket, addr: SocketAddr) -> ConnectEx {
        ConnectEx {
            socket: Some(socket),
            stage: Stage::New(addr),
            op: Arc::new(Op {
                overlapped: Overlapped::new(connect_done),
                token: Mutex::new(None),
            }),
        }
    }

    /// Whether `register` found that the socket cannot use `ConnectEx` and left it untouched for
    /// `connect()`: no extension function, already on a completion port, or not overlapped.
    pub fn is_fallback(&self) -> bool {
        matches!(self.stage, Stage::Fallback)
    }

    /// Whether `finish` has to wait for the writable event.
    pub fn is_pending(&self) -> bool {
        matches!(self.stage, Stage::Pending)
    }

    /// The socket: connected and off the completion port, or, after `is_fallback`, as it came.
    /// An error closes it; so does consuming or dropping a source whose `register` failed.
    pub fn finish(mut self) -> io::Result<OwnedSocket> {
        let socket = self.raw();
        match self.stage {
            Stage::Fallback => {
                return Ok(self.socket.take().expect("a fallback socket never joined"));
            }
            Stage::Pending => {
                let (mut transferred, mut flags) = (0, 0);
                // SAFETY: the source and its packet's reference keep the `OVERLAPPED` valid, and the
                // query does not wait: while the operation is incomplete it fails with
                // `WSA_IO_INCOMPLETE`.
                let ok = unsafe {
                    WSAGetOverlappedResult(
                        socket,
                        self.op.overlapped.as_ptr() as *mut OVERLAPPED,
                        &mut transferred,
                        0,
                        &mut flags,
                    )
                };
                if ok == 0 {
                    return Err(last_wsa_error());
                }
            }
            Stage::Connected => {}
            Stage::New(_) | Stage::Failed => return Err(io::ErrorKind::NotConnected.into()),
        }
        // SAFETY: the socket is open; this option takes no value.
        let rc = unsafe { setsockopt(socket, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, null(), 0) };
        if rc == SOCKET_ERROR {
            return Err(last_wsa_error());
        }
        leave_port(socket as HANDLE)?;
        Ok(self.socket.take().expect("`finish` takes the socket once"))
    }

    /// Only until `finish` hands the socket out.
    fn raw(&self) -> SOCKET {
        let socket = self.socket.as_ref().expect("the socket is still ours");
        socket.as_raw_socket() as SOCKET
    }

    fn submit(&mut self, registry: &Registry, addr: SocketAddr) -> io::Result<Stage> {
        let socket = self.raw();
        let Some(connect_ex) = load_connect_ex(socket) else {
            return Ok(Stage::Fallback);
        };
        let port = registry.selector().inner.cp.as_raw_handle();
        // The key is the `Op`'s address, which the selector checks against each packet's
        // `OVERLAPPED` before it reads that as ours. Associate before touching the socket, so
        // one that refuses falls back unchanged.
        let key = Arc::as_ptr(&self.op) as usize;
        // SAFETY: both handles are open.
        if unsafe { CreateIoCompletionPort(socket as HANDLE, port as HANDLE, key, 0) }.is_null() {
            let err = io::Error::last_os_error();
            // Already on a completion port, or opened without `WSA_FLAG_OVERLAPPED`.
            if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                return Ok(Stage::Fallback);
            }
            return Err(err);
        }
        ensure_bound(socket, addr)?;
        configure_loopback_rto(socket, addr);

        let (raw_addr, raw_len) = socket_addr(&addr);
        let mut sent = 0;
        // The completion packet owns this reference until `connect_done` takes it back.
        let packet = Arc::into_raw(Arc::clone(&self.op));
        // SAFETY: the socket and address are valid, and the reference above keeps the
        // `OVERLAPPED` alive for as long as the kernel may write it.
        let ok = unsafe {
            connect_ex(
                socket,
                raw_addr.as_ptr(),
                raw_len,
                null(),
                0,
                &mut sent,
                self.op.overlapped.as_ptr() as *mut OVERLAPPED,
            )
        };
        // SAFETY: reads the thread's Winsock error.
        let err = if ok != 0 {
            0
        } else {
            unsafe { WSAGetLastError() }
        };
        let stage = after_submit(ok != 0, err);
        if stage.is_err() {
            // SAFETY: a failed submission queues no packet, so the reference is still ours.
            drop(unsafe { Arc::from_raw(packet) });
        }
        stage
    }
}

/// A `ConnectEx` that returned true is done; its packet, unless the socket skips it on success,
/// still arrives and returns its reference.
fn after_submit(ok: bool, err: i32) -> io::Result<Stage> {
    match (ok, err) {
        (true, _) => Ok(Stage::Connected),
        (false, WSA_IO_PENDING) => Ok(Stage::Pending),
        (false, err) => Err(io::Error::from_raw_os_error(err)),
    }
}

impl Drop for ConnectEx {
    fn drop(&mut self) {
        if let (Some(socket), Stage::Pending) = (&self.socket, &self.stage) {
            // SAFETY: the socket is still ours, so open, and the `Op` is alive through `self`.
            unsafe {
                CancelIoEx(
                    socket.as_raw_socket() as HANDLE,
                    self.op.overlapped.as_ptr(),
                )
            };
        }
    }
}

impl event::Source for ConnectEx {
    fn register(
        &mut self,
        registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        let Stage::New(addr) = self.stage else {
            return Err(io::ErrorKind::AlreadyExists.into());
        };
        require_writable(interests)?;
        *self.op.token.lock().unwrap() = Some(token);
        self.stage = Stage::Failed;
        self.stage = self.submit(registry, addr)?;
        Ok(())
    }

    fn reregister(
        &mut self,
        _registry: &Registry,
        token: Token,
        interests: Interest,
    ) -> io::Result<()> {
        require_writable(interests)?;
        *self.op.token.lock().unwrap() = Some(token);
        Ok(())
    }

    fn deregister(&mut self, _registry: &Registry) -> io::Result<()> {
        *self.op.token.lock().unwrap() = None;
        Ok(())
    }
}

fn last_wsa_error() -> io::Error {
    // SAFETY: reads the thread's Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn load_connect_ex(socket: SOCKET) -> LPFN_CONNECTEX {
    let mut guid = WSAID_CONNECTEX;
    let mut connect_ex: LPFN_CONNECTEX = None;
    let mut returned = 0;
    // SAFETY: the socket is open, and each buffer is passed with its own size.
    let rc = unsafe {
        WSAIoctl(
            socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&mut guid as *mut windows_sys::core::GUID).cast(),
            mem::size_of_val(&guid) as u32,
            (&mut connect_ex as *mut LPFN_CONNECTEX).cast(),
            mem::size_of::<LPFN_CONNECTEX>() as u32,
            &mut returned,
            null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR {
        return None;
    }
    connect_ex
}

/// `ConnectEx` needs a bound socket. `WSAEINVAL` from `bind` means the caller already bound it.
fn ensure_bound(socket: SOCKET, addr: SocketAddr) -> io::Result<()> {
    let unspecified: SocketAddr = match addr {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let (raw_addr, raw_len) = socket_addr(&unspecified);
    // SAFETY: the socket is open and `raw_addr` is `raw_len` bytes long.
    if unsafe { bind(socket, raw_addr.as_ptr(), raw_len) } == SOCKET_ERROR {
        let err = last_wsa_error();
        if err.raw_os_error() != Some(WSAEINVAL) {
            return Err(err);
        }
    }
    Ok(())
}

#[repr(C)]
struct OsVersionInfoW {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform: u32,
    service_pack: [u16; 128],
}

windows_link::link!("ntdll.dll" "system" fn RtlGetVersion(info: *mut OsVersionInfoW) -> NTSTATUS);

/// Go 1.27.3 `internal/syscall/windows/version_windows.go:109-115`.
fn supports_no_syn_retransmissions_for_version(major: u32, build: u32) -> bool {
    major > 10 || (major == 10 && build >= 16299)
}

fn supports_no_syn_retransmissions() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        // SAFETY: `OsVersionInfoW` is plain data.
        let mut info: OsVersionInfoW = unsafe { mem::zeroed() };
        info.size = mem::size_of::<OsVersionInfoW>() as u32;
        // SAFETY: `info` is `RTL_OSVERSIONINFOW` with its size set.
        let status = unsafe { RtlGetVersion(&mut info) };
        status == STATUS_SUCCESS
            && supports_no_syn_retransmissions_for_version(info.major, info.build)
    })
}

/// A refused loopback connect otherwise takes about two seconds of SYN retries
/// (Go 1.27.3 `net/fd_windows.go:141-165`). Only an optimization, so a failure is ignored.
fn configure_loopback_rto(socket: SOCKET, addr: SocketAddr) {
    if !addr.ip().is_loopback() {
        return;
    }
    let mut params = TCP_INITIAL_RTO_PARAMETERS {
        // `TCP_INITIAL_RTO_UNSPECIFIED_RTT`.
        Rtt: u16::MAX,
        MaxSynRetransmissions: if supports_no_syn_retransmissions() {
            TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8
        } else {
            1
        },
    };
    let mut returned = 0;
    // SAFETY: the socket is open and `params` is passed with its own size.
    let _ = unsafe {
        WSAIoctl(
            socket,
            SIO_TCP_INITIAL_RTO,
            (&mut params as *mut TCP_INITIAL_RTO_PARAMETERS).cast(),
            mem::size_of_val(&params) as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
            None,
        )
    };
}

#[cfg(test)]
mod concord_tests {
    use super::super::iocp::CompletionStatus;
    use super::super::net::new_socket;
    use super::*;
    use crate::{Events, Poll};
    use std::net::{TcpListener, TcpStream};
    use std::os::windows::io::FromRawSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, SOCK_STREAM, WSAEADDRNOTAVAIL, WSAECONNREFUSED,
    };

    fn socket() -> OwnedSocket {
        let socket = new_socket(AF_INET.into(), SOCK_STREAM).unwrap();
        // SAFETY: `new_socket` returns a socket nothing else owns.
        unsafe { OwnedSocket::from_raw_socket(socket as _) }
    }

    fn registered(poll: &Poll, listener: &TcpListener, token: Token) -> ConnectEx {
        let mut connect = ConnectEx::new(socket(), listener.local_addr().unwrap());
        poll.registry()
            .register(&mut connect, token, Interest::WRITABLE)
            .unwrap();
        assert!(!connect.is_fallback());
        connect
    }

    fn wait_for(poll: &mut Poll, token: Token) {
        let mut events = Events::with_capacity(4);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !events.iter().any(|event| event.token() == token) {
            assert!(Instant::now() < deadline, "no completion event");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .unwrap();
        }
    }

    fn assert_free_of_ports(stream: &TcpStream) {
        let other = Poll::new().unwrap();
        let port = other.registry().selector().inner.cp.as_raw_handle();
        // SAFETY: both handles are open.
        let associated = unsafe {
            CreateIoCompletionPort(stream.as_raw_socket() as HANDLE, port as HANDLE, 2, 0)
        };
        assert!(!associated.is_null(), "{}", io::Error::last_os_error());
    }

    #[test]
    fn finish_succeeds_after_the_event_and_leaves_the_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut poll = Poll::new().unwrap();
        let connect = registered(&poll, &listener, Token(7));
        wait_for(&mut poll, Token(7));
        let stream = TcpStream::from(connect.finish().unwrap());
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
        assert_free_of_ports(&stream);
    }

    #[test]
    fn a_connect_that_succeeded_at_submission_is_taken_without_waiting() {
        assert!(matches!(after_submit(true, 0), Ok(Stage::Connected)));
        assert!(matches!(
            after_submit(false, WSA_IO_PENDING),
            Ok(Stage::Pending)
        ));
        assert_eq!(
            after_submit(false, WSAECONNREFUSED)
                .unwrap_err()
                .raw_os_error(),
            Some(WSAECONNREFUSED)
        );

        // Loopback never returns true here, so finish the one that did by hand: the event has
        // come, and the stage is the one `after_submit` names.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut poll = Poll::new().unwrap();
        let mut connect = registered(&poll, &listener, Token(7));
        wait_for(&mut poll, Token(7));
        connect.stage = Stage::Connected;
        let stream = TcpStream::from(connect.finish().unwrap());
        assert_eq!(stream.peer_addr().unwrap(), listener.local_addr().unwrap());
        assert_free_of_ports(&stream);
    }

    #[test]
    fn a_deregistered_token_gets_no_event_and_the_packet_returns_its_reference() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut poll = Poll::new().unwrap();
        let mut connect = registered(&poll, &listener, Token(7));
        let op = Arc::downgrade(&connect.op);
        // Nothing has polled, so the packet is still owed whether or not the connect has ended.
        poll.registry().deregister(&mut connect).unwrap();
        drop(connect);
        assert!(op.upgrade().is_some(), "the packet holds the operation");

        let mut events = Events::with_capacity(4);
        let deadline = Instant::now() + Duration::from_secs(5);
        while op.upgrade().is_some() {
            assert!(Instant::now() < deadline, "the operation leaked");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .unwrap();
            assert!(events.is_empty());
        }
    }

    #[test]
    fn a_queued_packet_returns_its_reference_when_the_selector_drops() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let poll = Poll::new().unwrap();
        let connect = registered(&poll, &listener, Token(7));
        let op = Arc::downgrade(&connect.op);
        drop(connect);
        // The drain takes only what is already queued; closing the socket queues it at once.
        std::thread::sleep(Duration::from_millis(100));
        drop(poll);
        assert!(op.upgrade().is_none());
    }

    #[test]
    fn a_connect_refused_at_submission_keeps_no_reference_and_hands_out_no_socket() {
        let poll = Poll::new().unwrap();
        // Nothing can be dialled at port 0, so `ConnectEx` itself fails and queues no packet.
        let mut connect = ConnectEx::new(socket(), (Ipv4Addr::LOCALHOST, 0).into());
        let op = Arc::downgrade(&connect.op);
        let err = poll
            .registry()
            .register(&mut connect, Token(7), Interest::WRITABLE)
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(WSAEADDRNOTAVAIL), "{err}");
        // The socket is on our port by now: asking again must not read that as "nothing was
        // touched", and it is never handed out.
        poll.registry()
            .register(&mut connect, Token(7), Interest::WRITABLE)
            .unwrap_err();
        assert!(connect.finish().is_err());
        assert!(op.upgrade().is_none());
    }

    #[test]
    fn a_dropped_connect_closes_its_socket_before_its_packet_is_taken() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut poll = Poll::new().unwrap();
        let connect = registered(&poll, &listener, Token(7));
        let (mut server, _) = listener.accept().unwrap();
        let op = Arc::downgrade(&connect.op);
        drop(connect);
        assert!(op.upgrade().is_some(), "the packet holds the operation");
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        match io::Read::read(&mut server, &mut [0u8; 1]) {
            Ok(0) => {}
            Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("the dropped connect left its socket open: {other:?}"),
        }

        let mut events = Events::with_capacity(4);
        let deadline = Instant::now() + Duration::from_secs(5);
        while op.upgrade().is_some() {
            assert!(Instant::now() < deadline, "the operation leaked");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .unwrap();
        }
    }

    #[cfg(feature = "os-ext")]
    #[test]
    fn a_connect_exs_key_is_not_taken_for_a_pipes() {
        static CALLED: AtomicBool = AtomicBool::new(false);
        fn called(_: &OVERLAPPED_ENTRY, _: Option<&mut Vec<Event>>) {
            CALLED.store(true, Ordering::SeqCst);
        }

        // Three slots, laid out as a pipe lays out its own; only the key says whose they are.
        let slots: Box<[Overlapped; 3]> =
            Box::new(std::array::from_fn(|_| Overlapped::new(called)));
        let key = slots.as_ptr() as usize;
        let status =
            CompletionStatus::new(0, key, &slots[2] as *const Overlapped as *mut Overlapped);
        let mut poll = Poll::new().unwrap();
        poll.registry().selector().inner.cp.post(status).unwrap();
        poll.poll(
            &mut Events::with_capacity(4),
            Some(Duration::from_millis(100)),
        )
        .unwrap();
        assert!(!CALLED.load(Ordering::SeqCst));
    }

    #[test]
    fn a_packet_that_is_not_this_operations_is_dropped_unread() {
        static CALLED: AtomicBool = AtomicBool::new(false);
        fn called(_: &OVERLAPPED_ENTRY, _: Option<&mut Vec<Event>>) {
            CALLED.store(true, Ordering::SeqCst);
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut poll = Poll::new().unwrap();
        let connect = registered(&poll, &listener, Token(7));
        // Other I/O on the socket completes under the same key, with another `OVERLAPPED`.
        let other = Box::new(Overlapped::new(called));
        let key = Arc::as_ptr(&connect.op) as usize;
        let status = CompletionStatus::new(0, key, &*other as *const Overlapped as *mut Overlapped);
        poll.registry().selector().inner.cp.post(status).unwrap();
        wait_for(&mut poll, Token(7));
        poll.poll(
            &mut Events::with_capacity(4),
            Some(Duration::from_millis(100)),
        )
        .unwrap();
        assert!(!CALLED.load(Ordering::SeqCst));
        connect.finish().unwrap();
    }

    #[test]
    fn a_source_that_is_not_writable_is_refused() {
        let poll = Poll::new().unwrap();
        let mut connect = ConnectEx::new(socket(), (Ipv4Addr::LOCALHOST, 9).into());
        let err = poll
            .registry()
            .register(&mut connect, Token(7), Interest::READABLE)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn loopback_rto_version_threshold_matches_win10_16299() {
        assert!(!supports_no_syn_retransmissions_for_version(10, 16298));
        assert!(supports_no_syn_retransmissions_for_version(10, 16299));
        assert!(!supports_no_syn_retransmissions_for_version(6, 20000));
        assert!(supports_no_syn_retransmissions_for_version(11, 0));
    }
}
