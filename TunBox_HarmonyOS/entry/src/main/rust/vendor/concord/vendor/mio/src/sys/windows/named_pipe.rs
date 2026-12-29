use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
// Concord: `MutexGuard` and `Weak` support the single self-post boundary `deliver`.
use std::sync::{Arc, Mutex, MutexGuard, Weak};
// Concord: `MaybeUninit` avoids constructing `&mut [u8]` over uninitialized `Vec` capacity.
use std::mem::MaybeUninit;
use std::{fmt, mem};

use windows_sys::Wdk::Storage::FileSystem::{
    FileIoCompletionNotificationInformation, NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NO_DATA,
    ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, ERROR_PIPE_NOT_CONNECTED, HANDLE,
    INVALID_HANDLE_VALUE, STATUS_SUCCESS,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, OVERLAPPED, OVERLAPPED_ENTRY,
};

use crate::event::Source;
use crate::sys::windows::iocp::leave_port;
use crate::sys::windows::iocp::CompletionStatus;
use crate::sys::windows::overlapped::{CALLBACK_KEY, PIPE_TAG};
// Concord: the selector that consumes a self-posted event, held weakly.
use crate::sys::windows::selector::SelectorInner;
use crate::sys::windows::{Event, Handle, Overlapped};
use crate::Registry;
use crate::{Interest, Token};

/// Non-blocking windows named pipe.
///
/// This structure internally contains a `HANDLE` which represents the named
/// pipe, and also maintains state associated with the mio event loop and active
/// I/O operations that have been scheduled to translate IOCP to a readiness
/// model.
///
/// Note, IOCP is a *completion* based model whereas mio is a *readiness* based
/// model. To bridge this, `NamedPipe` performs internal buffering. Writes are
/// written to an internal buffer and the buffer is submitted to IOCP. IOCP
/// reads are submitted using internal buffers and `NamedPipe::read` reads from
/// this internal buffer.
///
/// # Trait implementations
///
/// The `Read` and `Write` traits are implemented for `NamedPipe` and for
/// `&NamedPipe`. This represents that a named pipe can be concurrently read and
/// written to and also can be read and written to at all. Typically a named
/// pipe needs to be connected to a client before it can be read or written,
/// however.
///
/// Note that for I/O operations on a named pipe to succeed then the named pipe
/// needs to be associated with an event loop. Until this happens all I/O
/// operations will return a "would block" error.
///
/// # Managing connections
///
/// The `NamedPipe` type supports a `connect` method to connect to a client and
/// a `disconnect` method to disconnect from that client. These two methods only
/// work once a named pipe is associated with an event loop.
///
/// The `connect` method will succeed asynchronously and a completion can be
/// detected once the object receives a writable notification.
///
/// # Named pipe clients
///
/// Currently to create a client of a named pipe server then you can use the
/// `OpenOptions` type in the standard library to create a `File` that connects
/// to a named pipe. Afterwards you can use the `into_raw_handle` method coupled
/// with the `NamedPipe::from_raw_handle` method to convert that to a named pipe
/// that can operate asynchronously. Don't forget to pass the
/// `FILE_FLAG_OVERLAPPED` flag when opening the `File`.
pub struct NamedPipe {
    inner: Arc<Inner>,
}

// Concord: whether a `connect_overlapped` left a completion packet to come.
#[derive(Debug, PartialEq)]
pub(crate) enum Connect {
    Packet,
    Done,
}

/// # Notes
///
/// The memory layout of this structure must be fixed as the
/// `ptr_from_*_overlapped` methods depend on it, see the `ptr_from` test.
#[repr(C)]
struct Inner {
    // NOTE: careful modifying the order of these four fields, the `ptr_from_*`
    // methods depend on the layout!
    connect: Overlapped,
    read: Overlapped,
    write: Overlapped,
    event: Overlapped,
    // END NOTE.
    handle: Handle,
    // Concord: see `Drop for Inner`.
    me: Weak<Inner>,
    io: Mutex<Io>,
    pool: Mutex<BufferPool>,
}

// SAFETY: `Handles`s are, in general, not thread-safe. However, we only used `Handle`s for
// resources that are thread-safe in `Inner`.
unsafe impl Send for Inner {}

// SAFETY: `Handles`s are, in general, not thread-safe. However, we only used `Handle`s for
// resources that are thread-safe in `Inner`.
unsafe impl Sync for Inner {}

/// Whether `overlapped` is the connect, read or write slot of the `Inner` at address `inner`.
/// Only arithmetic: nothing is read through `inner`.
// Concord: the selector reads a packet's callback only once it knows the packet is ours.
pub(crate) fn owns(inner: usize, overlapped: *const OVERLAPPED) -> bool {
    let slot = mem::size_of::<Overlapped>();
    (0..3).any(|n| inner.wrapping_add(n * slot) == overlapped as usize)
}

impl Inner {
    /// Converts a pointer to `Inner.connect` to a pointer to `Inner`.
    ///
    /// # Unsafety
    ///
    /// Caller must ensure `ptr` is pointing to `Inner.connect`.
    unsafe fn ptr_from_conn_overlapped(ptr: *mut OVERLAPPED) -> *const Inner {
        // `connect` is the first field, so the pointer are the same.
        ptr.cast()
    }

    /// Same as [`ptr_from_conn_overlapped`] but for `Inner.read`.
    unsafe fn ptr_from_read_overlapped(ptr: *mut OVERLAPPED) -> *const Inner {
        // `read` is after `connect: Overlapped`.
        (ptr as *mut Overlapped).wrapping_sub(1) as *const Inner
    }

    /// Same as [`ptr_from_conn_overlapped`] but for `Inner.write`.
    unsafe fn ptr_from_write_overlapped(ptr: *mut OVERLAPPED) -> *const Inner {
        // `write` is after `connect: Overlapped` and `read: Overlapped`.
        (ptr as *mut Overlapped).wrapping_sub(2) as *const Inner
    }

    /// Same as [`ptr_from_conn_overlapped`] but for `Inner.event`.
    unsafe fn ptr_from_event_overlapped(ptr: *mut OVERLAPPED) -> *const Inner {
        (ptr as *mut Overlapped).wrapping_sub(3) as *const Inner
    }

    /// Issue a connection request with the specified overlapped operation.
    ///
    /// This function will issue a request to connect a client to this server,
    /// returning immediately after starting the overlapped operation.
    ///
    /// `Ok(Connect::Packet)` means a completion packet will be queued, whether the request
    /// is pending or the call succeeded at once. `Ok(Connect::Done)` means nothing was
    /// submitted because a client is already connected (or gone). Otherwise an error is
    /// returned indicating what went wrong.
    ///
    /// # Unsafety
    ///
    /// This function is unsafe because the kernel requires that the
    /// `overlapped` pointer is valid until the end of the I/O operation. The
    /// kernel also requires that `overlapped` is unique for this I/O operation
    /// and is not in use for any other I/O.
    ///
    /// To safely use this function callers must ensure that this pointer is
    /// valid until the I/O operation is completed, typically via completion
    /// ports and waiting to receive the completion notification on the port.
    pub unsafe fn connect_overlapped(&self, overlapped: *mut OVERLAPPED) -> io::Result<Connect> {
        if ConnectNamedPipe(self.handle.raw(), overlapped) != 0 {
            return Ok(Connect::Packet);
        }

        let err = io::Error::last_os_error();

        match err.raw_os_error().map(|e| e as u32) {
            Some(ERROR_PIPE_CONNECTED) | Some(ERROR_NO_DATA) => Ok(Connect::Done),
            Some(ERROR_IO_PENDING) => Ok(Connect::Packet),
            _ => Err(err),
        }
    }

    /// Issues an overlapped read operation to occur on this pipe.
    ///
    /// This function will issue an asynchronous read to occur in an overlapped
    /// fashion, returning immediately. The `buf` provided will be filled in
    /// with data and the request is tracked by the `overlapped` function
    /// provided.
    ///
    /// `Ok` means the read was submitted, or completed at once, and a completion packet will be
    /// queued either way. `Err` means the operation was not submitted and no completion packet
    /// will be queued.
    ///
    /// Another mechanism must be used to learn how many bytes were transferred (such as looking
    /// at the filed in the IOCP status message).
    ///
    /// # Unsafety
    ///
    /// This function is unsafe because the kernel requires that the `buf` and
    /// `overlapped` pointers to be valid until the end of the I/O operation.
    /// The kernel also requires that `overlapped` is unique for this I/O
    /// operation and is not in use for any other I/O.
    ///
    /// To safely use this function callers must ensure that the pointers are
    /// valid until the I/O operation is completed, typically via completion
    /// ports and waiting to receive the completion notification on the port.
    // Concord: accept `&mut [MaybeUninit<u8>]` so callers pass uninitialized `Vec` spare capacity
    // without fabricating an invalid `&mut [u8]`.
    pub unsafe fn read_overlapped(
        &self,
        buf: &mut [MaybeUninit<u8>],
        overlapped: *mut OVERLAPPED,
    ) -> io::Result<()> {
        let len = std::cmp::min(buf.len(), u32::MAX as usize) as u32;
        let res = ReadFile(
            self.handle.raw(),
            buf.as_mut_ptr().cast(),
            len,
            std::ptr::null_mut(),
            overlapped,
        );
        if res == 0 {
            let err = io::Error::last_os_error();
            // `ERROR_MORE_DATA` is only a warning (the message didn't fit), the
            // read still completes through its packet.
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32)
                && err.raw_os_error() != Some(ERROR_MORE_DATA as i32)
            {
                return Err(err);
            }
        }
        // Submitted or completed, the packet still delivers the outcome, so this must not return
        // Err.
        Ok(())
    }

    /// Issues an overlapped write operation to occur on this pipe.
    ///
    /// This function will issue an asynchronous write to occur in an overlapped
    /// fashion, returning immediately. The `buf` provided will be filled in
    /// with data and the request is tracked by the `overlapped` function
    /// provided.
    ///
    /// If the operation succeeds immediately, `Ok(Some(n))` is returned where
    /// `n` is the number of bytes written. If an asynchronous operation is
    /// enqueued, then `Ok(None)` is returned. `Err` means the operation was not
    /// submitted and no completion packet will be queued.
    ///
    /// When this operation completes (or if it completes immediately), another
    /// mechanism must be used to learn how many bytes were transferred (such as
    /// looking at the filed in the IOCP status message).
    ///
    /// # Unsafety
    ///
    /// This function is unsafe because the kernel requires that the `buf` and
    /// `overlapped` pointers to be valid until the end of the I/O operation.
    /// The kernel also requires that `overlapped` is unique for this I/O
    /// operation and is not in use for any other I/O.
    ///
    /// To safely use this function callers must ensure that the pointers are
    /// valid until the I/O operation is completed, typically via completion
    /// ports and waiting to receive the completion notification on the port.
    pub unsafe fn write_overlapped(
        &self,
        buf: &[u8],
        overlapped: *mut OVERLAPPED,
    ) -> io::Result<Option<usize>> {
        let len = std::cmp::min(buf.len(), u32::MAX as usize) as u32;
        let res = WriteFile(
            self.handle.raw(),
            buf.as_ptr() as *const _,
            len,
            std::ptr::null_mut(),
            overlapped,
        );
        if res == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(err);
            }
            // Submitted: a completion packet will be queued, so this must not return Err.
            return Ok(None);
        }

        // Completed, but the completion still delivers the outcome, so this must not return Err.
        let mut bytes = 0;
        if GetOverlappedResult(self.handle.raw(), overlapped, &mut bytes, 0) == 0 {
            Ok(None)
        } else {
            Ok(Some(bytes as usize))
        }
    }

    /// Calls the `GetOverlappedResult` function to get the result of an
    /// overlapped operation for this handle.
    ///
    /// This function takes the `OVERLAPPED` argument which must have been used
    /// to initiate an overlapped I/O operation, and returns either the
    /// successful number of bytes transferred during the operation or an error
    /// if one occurred.
    ///
    /// # Unsafety
    ///
    /// This function is unsafe as `overlapped` must have previously been used
    /// to execute an operation for this handle, and it must also be a valid
    /// pointer to an `Overlapped` instance.
    #[inline]
    unsafe fn result(&self, overlapped: *mut OVERLAPPED) -> io::Result<usize> {
        let mut transferred = 0;
        let r = GetOverlappedResult(self.handle.raw(), overlapped, &mut transferred, 0);
        if r == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(transferred as usize)
        }
    }
}

#[test]
fn ptr_from() {
    use std::mem::ManuallyDrop;
    use std::ptr;

    let pipe = unsafe { ManuallyDrop::new(NamedPipe::from_raw_handle(ptr::null_mut())) };
    let inner: &Inner = &pipe.inner;
    assert_eq!(
        inner as *const Inner,
        unsafe { Inner::ptr_from_conn_overlapped(&inner.connect as *const _ as *mut OVERLAPPED) },
        "`ptr_from_conn_overlapped` incorrect"
    );
    assert_eq!(
        inner as *const Inner,
        unsafe { Inner::ptr_from_read_overlapped(&inner.read as *const _ as *mut OVERLAPPED) },
        "`ptr_from_read_overlapped` incorrect"
    );
    assert_eq!(
        inner as *const Inner,
        unsafe { Inner::ptr_from_write_overlapped(&inner.write as *const _ as *mut OVERLAPPED) },
        "`ptr_from_write_overlapped` incorrect"
    );
    assert_eq!(
        inner as *const Inner,
        unsafe { Inner::ptr_from_event_overlapped(inner.event.as_ptr() as *mut OVERLAPPED) },
        "`ptr_from_event_overlapped` incorrect"
    );

    let key = inner as *const Inner as usize;
    for slot in [&inner.connect, &inner.read, &inner.write] {
        assert!(owns(key, slot.as_ptr()), "`owns` misses a native slot");
    }
    assert!(
        !owns(key, inner.event.as_ptr()),
        "the self-post slot is never native"
    );
    assert!(
        !owns(key + 1, inner.read.as_ptr()),
        "`owns` must match the key exactly"
    );
}

struct Io {
    // Identifies the selector this pipe is registered with, once the system took the handle
    selector: Option<Weak<SelectorInner>>,
    // Token used to identify events
    token: Option<Token>,
    read: State,
    write: State,
    connecting: Connecting,
}

#[derive(Debug)]
enum Connecting {
    Idle,
    Pending,
    Failed(io::Error),
    // Concord: in flight for a connection `disconnect` ended; `Queued` once a new request waits.
    Orphaned,
    Queued,
}

#[derive(Debug)]
enum State {
    None,
    Pending(Vec<u8>, usize),
    Ok(Vec<u8>, usize),
    Err(io::Error),
    // Concord: in flight for a connection `disconnect` ended; its result goes to nobody.
    Orphaned(Vec<u8>),
}

fn would_block() -> io::Error {
    io::ErrorKind::WouldBlock.into()
}

impl NamedPipe {
    /// Creates a new named pipe at the specified `addr` given a "reasonable
    /// set" of initial configuration options.
    pub fn new<A: AsRef<OsStr>>(addr: A) -> io::Result<NamedPipe> {
        use std::os::windows::ffi::OsStrExt;
        let name: Vec<_> = addr.as_ref().encode_wide().chain(Some(0)).collect();

        // Safety: syscall
        let h = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                std::ptr::null_mut(),
            )
        };

        if h == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            // Safety: nothing actually unsafe about this. The trait fn includes
            // `unsafe`.
            Ok(unsafe { Self::from_raw_handle(h as RawHandle) })
        }
    }

    /// Attempts to call `ConnectNamedPipe`, if possible.
    ///
    /// This function will attempt to connect this pipe to a client in an
    /// asynchronous fashion. If the function immediately establishes a
    /// connection to a client then `Ok(())` is returned. Otherwise if a
    /// connection attempt was issued and is now in progress then a "would
    /// block" error is returned.
    ///
    /// When the connection is finished then this object will be flagged as
    /// being ready for a write, or otherwise in the writable state.
    ///
    /// # Errors
    ///
    /// This function will return a "would block" error if the pipe has not yet
    /// been registered with an event loop, if the connection operation has
    /// previously been issued but has not yet completed, or if the connect
    /// itself was issued and didn't finish immediately.
    ///
    /// Normal I/O errors from the call to `ConnectNamedPipe` are returned
    /// immediately.
    pub fn connect(&self) -> io::Result<()> {
        // Concord: a pipe that is not registered, or whose selector is gone, has nothing to take
        // the completion back, so nothing is submitted. The lock is held through the submission
        // so that a `deregister` cannot slip between the check and `post_registered`.
        let keep;
        let mut io = self.inner.io.lock().unwrap();
        keep = io.consumer();
        let (Some(keep), Some(_)) = (keep.as_deref(), io.token) else {
            return Err(would_block());
        };

        // Make sure we're the only operation that's using the `connect` overlapped instance.
        if matches!(io.connecting, Connecting::Orphaned) {
            io.connecting = Connecting::Queued;
        }
        if matches!(io.connecting, Connecting::Pending | Connecting::Queued) {
            return Err(would_block());
        }
        match Inner::connect(&self.inner, &mut io, keep)? {
            // Nothing was submitted, so let's schedule reads/writes and such.
            Connect::Done => {
                Inner::post_registered(&self.inner, io, None, keep);
                Ok(())
            }
            Connect::Packet => Err(would_block()),
        }
    }

    /// Takes any internal error that has happened after the last I/O operation
    /// which hasn't been retrieved yet.
    ///
    /// This is particularly useful when detecting failed attempts to `connect`.
    /// After a completed `connect` flags this pipe as writable then callers
    /// must invoke this method to determine whether the connection actually
    /// succeeded. If this function returns `None` then a client is connected,
    /// otherwise it returns an error of what happened and a client shouldn't be
    /// connected. While a `connect` is still in flight it returns a "would block" error.
    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        let mut io = self.inner.io.lock().unwrap();
        match mem::replace(&mut io.connecting, Connecting::Idle) {
            Connecting::Failed(e) => return Ok(Some(e)),
            other => io.connecting = other,
        }
        match io.connecting {
            Connecting::Pending | Connecting::Queued => Err(would_block()),
            _ => Ok(None),
        }
    }

    /// Disconnects this named pipe from a connected client.
    ///
    /// This function will disconnect the pipe from a connected client, if any,
    /// transitively calling the `DisconnectNamedPipe` function.
    ///
    /// After a `disconnect` is issued, then a `connect` may be called again to
    /// connect to another client.
    pub fn disconnect(&self) -> io::Result<()> {
        let mut io = self.inner.io.lock().unwrap();
        if unsafe { DisconnectNamedPipe(self.inner.handle.raw()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Concord: nothing the client that left read, wrote or failed at is the next client's.
        io.read = match mem::replace(&mut io.read, State::None) {
            State::Pending(b, _) | State::Orphaned(b) => State::Orphaned(b),
            State::None | State::Ok(..) | State::Err(_) => State::None,
        };
        io.write = match mem::replace(&mut io.write, State::None) {
            State::Pending(b, _) | State::Ok(b, _) | State::Orphaned(b) => State::Orphaned(b),
            State::None | State::Err(_) => State::None,
        };
        io.end_connect();
        Ok(())
    }
}

impl FromRawHandle for NamedPipe {
    unsafe fn from_raw_handle(handle: RawHandle) -> NamedPipe {
        NamedPipe {
            inner: Arc::new_cyclic(|me| Inner {
                handle: Handle::new(handle as HANDLE),
                connect: Overlapped::new(connect_done),
                me: me.clone(),
                read: Overlapped::new(read_done),
                write: Overlapped::new(write_done),
                event: Overlapped::new(event_done),
                io: Mutex::new(Io {
                    selector: None,
                    token: None,
                    read: State::None,
                    write: State::None,
                    connecting: Connecting::Idle,
                }),
                pool: Mutex::new(BufferPool::with_capacity(2)),
            }),
        }
    }
}

impl Read for NamedPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        <&NamedPipe as Read>::read(&mut &*self, buf)
    }
}

impl Write for NamedPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        <&NamedPipe as Write>::write(&mut &*self, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        <&NamedPipe as Write>::flush(&mut &*self)
    }
}

impl<'a> Read for &'a NamedPipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let keep;
        let mut state = self.inner.io.lock().unwrap();
        keep = state.consumer();

        if state.token.is_none() {
            return Err(would_block());
        }

        match mem::replace(&mut state.read, State::None) {
            // Concord: nobody is connected, or the selector is gone and its last result was taken.
            State::None => Err(would_block()),

            // A read is in flight, still waiting for it to finish
            in_flight @ (State::Pending(..) | State::Orphaned(_)) => {
                state.read = in_flight;
                Err(would_block())
            }

            // We previously read something into `data`, try to copy out some
            // data. If we copy out all the data schedule a new read and
            // otherwise store the buffer to get read later.
            State::Ok(data, cur) => {
                let n = {
                    let mut remaining = &data[cur..];
                    remaining.read(buf)?
                };
                let next = cur + n;
                if next != data.len() {
                    state.read = State::Ok(data, next);
                } else {
                    self.inner.put_buffer(data);
                    Inner::read_again(&self.inner, state, keep.as_deref());
                }
                Ok(n)
            }

            // Looks like an in-flight read hit an error, return that here while
            // we schedule a new one.
            State::Err(e) => {
                Inner::read_again(&self.inner, state, keep.as_deref());
                if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
                    Ok(0)
                } else {
                    Err(e)
                }
            }
        }
    }
}

impl<'a> Write for &'a NamedPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Make sure there's no writes pending
        let keep;
        let mut io = self.inner.io.lock().unwrap();
        keep = io.consumer();

        if io.token.is_none() {
            return Err(would_block());
        }

        match io.write {
            State::None => {}
            State::Err(_) => match mem::replace(&mut io.write, State::None) {
                State::Err(e) => return Err(e),
                // `io` is locked, so this branch is unreachable
                _ => unreachable!(),
            },
            // any other state should be handled in `write_done`
            _ => {
                return Err(would_block());
            }
        }

        let Some(keep) = keep.as_deref() else {
            return Err(would_block());
        };

        // Move `buf` onto the heap and fire off the write
        let mut owned_buf = self.inner.get_buffer();
        owned_buf.extend(buf);
        match Inner::maybe_schedule_write(&self.inner, owned_buf, 0, &mut io, keep)? {
            // Some bytes are written immediately
            Some(n) => Ok(n),
            // Write operation is enqueued for whole buffer
            None => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Source for NamedPipe {
    fn register(&mut self, registry: &Registry, token: Token, _: Interest) -> io::Result<()> {
        let mut io = self.inner.io.lock().unwrap();

        io.check_association(registry, false)?;

        if io.token.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "I/O source already registered with a `Registry`",
            ));
        }

        let selector = registry.selector();
        if io.selector.is_none() {
            // Concord: every read, write and connect below counts on its packet, which a handle
            // that skips the packet on success never gets.
            if skips_packet_on_success(self.inner.handle.raw())? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the pipe skips its completion packet on success",
                ));
            }
            // Concord: the key is this pipe's `Inner` address with `PIPE_TAG`, which
            // `selector::dispatch` checks packets against.
            selector
                .inner
                .cp
                .add_handle(Arc::as_ptr(&self.inner) as usize + PIPE_TAG, self)?;
            // Concord: only a handle the system took counts as registered.
            io.selector = Some(Arc::downgrade(&selector.inner));
        }

        io.token = Some(token);
        Inner::post_registered(&self.inner, io, None, &selector.inner);

        Ok(())
    }

    fn reregister(&mut self, registry: &Registry, token: Token, _: Interest) -> io::Result<()> {
        let mut io = self.inner.io.lock().unwrap();

        io.check_association(registry, true)?;

        io.token = Some(token);
        Inner::post_registered(&self.inner, io, None, &registry.selector().inner);

        Ok(())
    }

    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        let mut io = self.inner.io.lock().unwrap();

        io.check_association(registry, true)?;

        if io.token.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "I/O source not registered with `Registry`",
            ));
        }

        io.token = None;
        Ok(())
    }
}

impl AsRawHandle for NamedPipe {
    fn as_raw_handle(&self) -> RawHandle {
        self.inner.handle.raw() as RawHandle
    }
}

impl fmt::Debug for NamedPipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.handle.fmt(f)
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Concord: no packet of ours is in flight now, since each holds a reference. Leave the
        // port before the handle closes and this memory is freed, so that I/O still running on
        // another handle to the pipe queues nothing under our key. That fails while such I/O is
        // in progress; then the allocation is kept for good. Strong references are already
        // gone, so only a `Weak` can keep it, and the contents are dropped as usual.
        let joined = self.io.get_mut().map_or(true, |io| io.selector.is_some());
        if joined && leave_port(self.handle.raw()).is_err() {
            mem::forget(self.me.clone());
        }
    }
}

const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: u32 = 1;

/// Concord: Go 1.27.3 `internal/poll/fd_windows.go:469-483` asks the same and then waits for a
/// packet only when none is skipped; a pipe here counts on every packet, so `register` refuses a
/// handle that skips it.
fn skips_packet_on_success(handle: HANDLE) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: `IO_STATUS_BLOCK` is plain data.
    let mut status_block = unsafe { mem::zeroed() };
    // SAFETY: the handle is open and `flags` is the information class's 4 bytes.
    let status = unsafe {
        NtQueryInformationFile(
            handle,
            &mut status_block,
            (&mut flags as *mut u32).cast(),
            mem::size_of_val(&flags) as u32,
            FileIoCompletionNotificationInformation,
        )
    };
    if status != STATUS_SUCCESS {
        // SAFETY: converts a status code.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(flags & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS != 0)
}

impl Drop for NamedPipe {
    fn drop(&mut self) {
        // Cancel pending reads/connects, but don't cancel writes to ensure that
        // everything is flushed out.
        unsafe {
            let mut io = self.inner.io.lock().unwrap();
            // Concord: a pipe that is gone withdraws its queued connect and starts no new read; the
            // packets still out only return their slots, and an accepted write may still finish.
            io.token = None;
            io.end_connect();
            if matches!(io.connecting, Connecting::Orphaned) {
                drop(cancel(&self.inner.handle, &self.inner.connect));
            }
            if let State::Pending(..) | State::Orphaned(_) = io.read {
                drop(cancel(&self.inner.handle, &self.inner.read));
            }
        }
    }
}

impl Inner {
    /// Issues a connect on the `connect` overlapped, which must be free.
    fn connect(me: &Arc<Inner>, io: &mut Io, _keep: &SelectorInner) -> io::Result<Connect> {
        io.connecting = Connecting::Idle;
        let res = unsafe { me.connect_overlapped(me.connect.as_ptr() as *mut _)? };
        // A packet will come, and `connect_done` takes the reference forgotten here. It
        // waits for the lock we hold, so the reference exists before it runs.
        if res == Connect::Packet {
            io.connecting = Connecting::Pending;
            mem::forget(Arc::clone(me));
        }
        Ok(res)
    }

    /// Schedules a read to happen in the background, executing an overlapped
    /// operation.
    ///
    /// This function returns `true` if either of the following conditions are met:
    /// * A normal error happens
    /// * The read is scheduled in the background
    ///
    /// If the pipe is no longer connected (ERROR_PIPE_LISTENING) then `false` is
    /// returned and no read is scheduled.
    fn schedule_read(me: &Arc<Inner>, io: &mut Io, _keep: &SelectorInner) -> bool {
        // Check to see if a read is already scheduled/completed
        match io.read {
            State::None => {}
            _ => return true,
        }

        // Allocate a buffer and schedule the read.
        let mut buf = me.get_buffer();
        // Concord: `get_buffer` returns an empty `Vec` whose spare capacity begins at offset 0;
        // pass `&mut [MaybeUninit<u8>]` directly to `read_overlapped` instead of building an
        // uninitialized `&mut [u8]`.
        debug_assert!(buf.is_empty());
        let e = unsafe {
            let overlapped = me.read.as_ptr() as *mut _;
            me.read_overlapped(buf.spare_capacity_mut(), overlapped)
        };

        match e {
            // See `NamedPipe::connect` above for the rationale behind `forget`
            Ok(_) => {
                io.read = State::Pending(buf, 0); // 0 is ignored on read side
                mem::forget(me.clone());
                true
            }

            // If ERROR_PIPE_LISTENING happens, or ERROR_PIPE_NOT_CONNECTED after `disconnect`, then
            // it's not a real read error, we just need to wait for a connect.
            Err(ref e) if e.raw_os_error() == Some(ERROR_PIPE_LISTENING as i32) => false,
            Err(ref e) if e.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32) => false,

            // If some other error happened, though, we're now readable to give
            // out the error.
            Err(e) => {
                io.read = State::Err(e);
                true
            }
        }
    }

    /// Maybe schedules overlapped write operation.
    ///
    /// * `None` means that overlapped operation was enqueued
    /// * `Some(n)` means that `n` bytes was immediately written.
    ///   Note, that `write_done` will fire anyway to clean up the state.
    fn maybe_schedule_write(
        me: &Arc<Inner>,
        buf: Vec<u8>,
        pos: usize,
        io: &mut Io,
        _keep: &SelectorInner,
    ) -> io::Result<Option<usize>> {
        // Very similar to `schedule_read` above, just done for the write half.
        let e = unsafe {
            let overlapped = me.write.as_ptr() as *mut _;
            me.write_overlapped(&buf[pos..], overlapped)
        };

        // See `connect` above for the rationale behind `forget`
        match e {
            // `n` bytes are written immediately
            Ok(Some(n)) => {
                io.write = State::Ok(buf, pos);
                mem::forget(me.clone());
                Ok(Some(n))
            }
            // write operation is enqueued
            Ok(None) => {
                io.write = State::Pending(buf, pos);
                mem::forget(me.clone());
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn schedule_write(
        me: &Arc<Inner>,
        buf: Vec<u8>,
        pos: usize,
        io: &mut Io,
        keep: &SelectorInner,
    ) -> bool {
        match Inner::maybe_schedule_write(me, buf, pos, io, keep) {
            Ok(Some(_)) => {
                // immediate result will be handled in `write_done`,
                // so we'll reinterpret the `Ok` state
                let state = mem::replace(&mut io.write, State::None);
                io.write = match state {
                    State::Ok(buf, pos) => State::Pending(buf, pos),
                    // io is locked, so this branch is unreachable
                    _ => unreachable!(),
                };
                // Concord: `maybe_schedule_write` already forgot the single `Arc<Inner>` owned by
                // this completion packet; do not forget a second reference here.
                false
            }
            Ok(None) => false,
            Err(e) => {
                io.write = State::Err(e);
                true
            }
        }
    }

    fn post_registered(
        me: &Arc<Inner>,
        mut io: MutexGuard<'_, Io>,
        events: Option<&mut Vec<Event>>,
        keep: &SelectorInner,
    ) {
        // Concord: a completion that arrives after `deregister` gives back the reference its
        // packet held and starts nothing; the next `register` starts the read.
        if io.token.is_none() {
            return;
        }
        if Inner::schedule_read(me, &mut io, keep) {
            // Concord: what the user can take now, not what changed just now: a result that
            // arrived while the pipe had no token was not announced.
            let read_ready = matches!(io.read, State::Ok(..) | State::Err(_));
            let write_ready = matches!(io.write, State::None | State::Err(_));
            let ready = match (read_ready, write_ready) {
                (true, true) => Some(PipeReady::ReadableWritable),
                (true, false) => Some(PipeReady::Readable),
                (false, true) => Some(PipeReady::Writable),
                (false, false) => None,
            };
            if let Some(ready) = ready {
                deliver(io, me, events, ready);
            }
        }
    }

    /// Starts the read after the last one was taken, if a selector is there to take its packet,
    /// and reports a failure to start it.
    fn read_again(me: &Arc<Inner>, mut io: MutexGuard<'_, Io>, keep: Option<&SelectorInner>) {
        let Some(keep) = keep else {
            return;
        };
        Inner::schedule_read(me, &mut io, keep);
        if matches!(io.read, State::Err(_)) {
            deliver(io, me, None, PipeReady::Readable);
        }
    }

    fn get_buffer(&self) -> Vec<u8> {
        self.pool.lock().unwrap().get(4 * 1024)
    }

    fn put_buffer(&self, buf: Vec<u8>) {
        self.pool.lock().unwrap().put(buf)
    }
}

unsafe fn cancel(handle: &Handle, overlapped: &Overlapped) -> io::Result<()> {
    let ret = CancelIoEx(handle.raw(), overlapped.as_ptr());
    // `CancelIoEx` returns 0 on error:
    // https://docs.microsoft.com/en-us/windows/win32/fileio/cancelioex-func
    if ret == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn connect_done(status: &OVERLAPPED_ENTRY, events: Option<&mut Vec<Event>>) {
    let status = CompletionStatus::from_entry(status);

    // Acquire the `Arc<Inner>`. Note that we should be guaranteed that
    // the refcount is available to us due to the `mem::forget` in
    // `connect` above.
    let me = unsafe { Arc::from_raw(Inner::ptr_from_conn_overlapped(status.overlapped())) };

    let keep;
    let mut io = me.io.lock().unwrap();
    keep = io.consumer();

    // Take the result before the `connect` overlapped can carry the next request.
    debug_assert_eq!(status.bytes_transferred(), 0);
    let mut result = unsafe { me.result(status.overlapped()) };
    match mem::replace(&mut io.connecting, Connecting::Idle) {
        Connecting::Pending => {}
        // Concord: the packet answers nobody; a request taken while it was out goes out now.
        Connecting::Queued => match keep.as_deref().map(|k| Inner::connect(&me, &mut io, k)) {
            Some(Ok(Connect::Done)) => result = Ok(0),
            Some(Ok(Connect::Packet)) | None => return,
            Some(Err(e)) => result = Err(e),
        },
        Connecting::Orphaned => return,
        Connecting::Idle | Connecting::Failed(_) => unreachable!("not connecting"),
    }
    if let Err(e) = result {
        io.connecting = Connecting::Failed(e);
        return deliver(io, &me, events, PipeReady::Writable);
    }

    // We essentially just finished a registration, so kick off a
    // read and register write readiness.
    if let Some(keep) = keep.as_deref() {
        Inner::post_registered(&me, io, events, keep);
    }
}

fn read_done(status: &OVERLAPPED_ENTRY, events: Option<&mut Vec<Event>>) {
    let status = CompletionStatus::from_entry(status);

    // Acquire the `FromRawArc<Inner>`. Note that we should be guaranteed that
    // the refcount is available to us due to the `mem::forget` in
    // `schedule_read` above.
    let me = unsafe { Arc::from_raw(Inner::ptr_from_read_overlapped(status.overlapped())) };

    let keep;
    let mut io = me.io.lock().unwrap();
    keep = io.consumer();
    let mut buf = match mem::replace(&mut io.read, State::None) {
        State::Pending(buf, _) => buf,
        // Concord: the slot is free now, so the next client's read starts here if it is there.
        State::Orphaned(_) => {
            if let Some(keep) = keep.as_deref() {
                Inner::post_registered(&me, io, events, keep);
            }
            return;
        }
        _ => unreachable!("a read packet comes only for a read in flight"),
    };
    unsafe {
        match me.result(status.overlapped()) {
            Ok(n) => {
                debug_assert_eq!(status.bytes_transferred() as usize, n);
                let transferred = status.bytes_transferred() as usize;
                // Concord: bound `set_len` to `buf.capacity()` before exposing the bytes
                // initialized by `ReadFile`.
                assert!(transferred <= buf.capacity());
                buf.set_len(transferred);
                io.read = State::Ok(buf, 0);
            }
            // This is non-fatal. The buffer was simply too small for the entire message.
            // Deliver the bytes we got, and if the caller wants to read the rest of the
            // message, they can initiate another read.
            Err(e) if e.raw_os_error() == Some(ERROR_MORE_DATA as i32) => {
                let transferred = status.bytes_transferred() as usize;
                assert!(transferred <= buf.capacity());
                buf.set_len(transferred);
                io.read = State::Ok(buf, 0);
            }
            Err(e) => {
                debug_assert_eq!(status.bytes_transferred(), 0);
                io.read = State::Err(e);
            }
        }
    }

    // Flag our readiness that we've got data.
    deliver(io, &me, events, PipeReady::Readable);
}

fn write_done(status: &OVERLAPPED_ENTRY, events: Option<&mut Vec<Event>>) {
    let status = CompletionStatus::from_entry(status);

    // Acquire the `Arc<Inner>`. Note that we should be guaranteed that
    // the refcount is available to us due to the `mem::forget` in
    // `schedule_write` above.
    let me = unsafe { Arc::from_raw(Inner::ptr_from_write_overlapped(status.overlapped())) };

    // Make the state change out of `Pending`. If we wrote the entire buffer
    // then we're writable again and otherwise we schedule another write.
    let keep;
    let mut io = me.io.lock().unwrap();
    keep = io.consumer();
    let (buf, pos) = match mem::replace(&mut io.write, State::None) {
        // `Ok` here means, that the operation was completed immediately
        // `bytes_transferred` is already reported to a client.
        // Hence, we don't reset the state to `Ok` but leave it in `None`.
        State::Ok(..) | State::Orphaned(_) => return deliver(io, &me, events, PipeReady::Writable),
        State::Pending(buf, pos) => (buf, pos),
        State::None | State::Err(_) => unreachable!("a write packet with no write in flight"),
    };

    let notify = unsafe {
        match me.result(status.overlapped()) {
            Ok(n) => {
                debug_assert_eq!(status.bytes_transferred() as usize, n);
                let new_pos = pos + (status.bytes_transferred() as usize);
                if new_pos == buf.len() {
                    me.put_buffer(buf);
                    true
                } else if let Some(keep) = keep.as_deref() {
                    Inner::schedule_write(&me, buf, new_pos, &mut io, keep)
                } else {
                    io.write = State::Err(io::ErrorKind::BrokenPipe.into());
                    true
                }
            }
            Err(e) => {
                debug_assert_eq!(status.bytes_transferred(), 0);
                io.write = State::Err(e);
                true
            }
        }
    };
    if notify {
        deliver(io, &me, events, PipeReady::Writable);
    }
}

fn event_done(status: &OVERLAPPED_ENTRY, events: Option<&mut Vec<Event>>) {
    let status = CompletionStatus::from_entry(status);

    // SAFETY: each dequeued self-posted packet owns one Arc given to IOCP by `deliver`.
    let me = unsafe { Arc::from_raw(Inner::ptr_from_event_overlapped(status.overlapped())) };
    let io = me.io.lock().unwrap();
    // The registration now, not the one `deliver` posted under.
    if let (Some(events), Some(token)) = (events, io.token) {
        events.push(Event {
            flags: status.bytes_transferred(),
            data: usize::from(token) as u64,
        });
    }
}

// Concord: readiness bits for the single `NamedPipe::deliver` boundary.
#[derive(Clone, Copy)]
enum PipeReady {
    Readable,
    Writable,
    ReadableWritable,
}

// Concord: single delivery boundary for `NamedPipe` readiness notifications. Consumes the `me.io`
// guard so direct pushes stay in-place while self-posted packets upgrade
// `Weak<SelectorInner>`, release `me.io`, call `selector.cp.post`, and drop `Arc<SelectorInner>`
// strictly outside `me.io`.
fn deliver(
    io: MutexGuard<'_, Io>,
    me: &Arc<Inner>,
    events: Option<&mut Vec<Event>>,
    ready: PipeReady,
) {
    let Some(token) = io.token else {
        return;
    };
    let mut ev = Event::new(token);
    match ready {
        PipeReady::Readable => ev.set_readable(),
        PipeReady::Writable => ev.set_writable(),
        PipeReady::ReadableWritable => {
            ev.set_readable();
            ev.set_writable();
        }
    }
    if let Some(events) = events {
        events.push(ev);
        return;
    }
    // A pipe that outlives its selector posts nowhere: nothing would take the packet.
    let Some(selector) = io.selector.as_ref().and_then(Weak::upgrade) else {
        return;
    };
    // Release `me.io` strictly BEFORE `post` and BEFORE `selector` drops.
    drop(io);

    // The key says what the packet is; `event_done` reads the token from the registration itself.
    ev.data = CALLBACK_KEY as u64;
    let status = ev.to_completion_status_with_overlapped(me.event.as_ptr() as *mut _);
    let packet_ref = Arc::into_raw(Arc::clone(me));
    if selector.cp.post(status).is_err() {
        // SAFETY: IOCP did not enqueue the packet, so the reference still belongs to us.
        drop(unsafe { Arc::from_raw(packet_ref) });
    }
}

impl Io {
    /// Ends the connect request on the slot; a packet still out only returns the slot.
    fn end_connect(&mut self) {
        self.connecting = match mem::replace(&mut self.connecting, Connecting::Idle) {
            Connecting::Idle | Connecting::Failed(_) => Connecting::Idle,
            _ => Connecting::Orphaned,
        };
    }

    /// The selector, if it is still there. The caller declares the result before it locks `io`:
    /// the last strong reference must not drop while the lock is held, since the selector's drop
    /// runs completion callbacks that take it.
    fn consumer(&self) -> Option<Arc<SelectorInner>> {
        self.selector.as_ref().and_then(Weak::upgrade)
    }

    fn check_association(&self, registry: &Registry, required: bool) -> io::Result<()> {
        match self.selector {
            Some(ref selector)
                if !Weak::ptr_eq(selector, &Arc::downgrade(&registry.selector().inner)) =>
            {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "I/O source already registered with a different `Registry`",
                ))
            }
            None if required => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "I/O source not registered with `Registry`",
            )),
            _ => Ok(()),
        }
    }
}

struct BufferPool {
    pool: Vec<Vec<u8>>,
}

impl BufferPool {
    fn with_capacity(cap: usize) -> BufferPool {
        BufferPool {
            pool: Vec::with_capacity(cap),
        }
    }

    fn get(&mut self, default_cap: usize) -> Vec<u8> {
        self.pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(default_cap))
    }

    fn put(&mut self, mut buf: Vec<u8>) {
        if self.pool.len() < self.pool.capacity() {
            unsafe {
                buf.set_len(0);
            }
            self.pool.push(buf);
        }
    }
}

// Concord: Windows regression tests for `NamedPipe` Arc ownership (F160) and uninitialized read
// buffer handling (F161).
#[cfg(all(test, feature = "os-poll"))]
mod concord_tests {
    use super::*;
    use crate::{Events, Poll};
    use std::fs::OpenOptions;
    use std::ptr::null_mut;
    use std::sync::atomic::Ordering::{Relaxed, SeqCst};
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, ERROR_INVALID_PARAMETER, NTSTATUS,
    };
    use windows_sys::Win32::Storage::FileSystem::SetFileCompletionNotificationModes;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::Win32::System::IO::CreateIoCompletionPort;

    static NEXT_PIPE_ID: AtomicU64 = AtomicU64::new(1);

    fn unique_pipe_name(tag: &str) -> String {
        let id = NEXT_PIPE_ID.fetch_add(1, Relaxed);
        format!(r"\\.\pipe\mio-concord-{tag}-{}-{id}", std::process::id())
    }

    fn connected_pipe_pair(tag: &str) -> (Poll, NamedPipe, std::fs::File) {
        let (poll, server, client, _) = named_pipe_pair(tag);
        (poll, server, client)
    }

    fn named_pipe_pair(tag: &str) -> (Poll, NamedPipe, std::fs::File, String) {
        let name = unique_pipe_name(tag);
        let mut server = NamedPipe::new(&name).expect("create named pipe server");
        let mut poll = Poll::new().expect("create poll");
        poll.registry()
            .register(
                &mut server,
                Token(100),
                Interest::READABLE | Interest::WRITABLE,
            )
            .expect("register server pipe");

        match server.connect() {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("unexpected server.connect error: {e}"),
        }

        let client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("open named pipe client");

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        loop {
            {
                let io = server.inner.io.lock().unwrap();
                if matches!(io.connecting, Connecting::Idle)
                    && matches!(io.read, State::Pending(..))
                    && matches!(io.write, State::None)
                {
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for named pipe connect completion"
            );
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll connect");
        }
        (poll, server, client, name)
    }

    fn drain_until_dropped(poll: &mut Poll, weak: &Weak<Inner>) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        while weak.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "NamedPipe Inner Arc leaked after pipe drop and IOCP drain"
            );
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll teardown drain");
        }
    }

    #[test]
    fn schedule_write_immediate_completion_does_not_leak_inner_arc() {
        let (mut poll, server, mut client) = connected_pipe_pair("f160");
        let weak = Arc::downgrade(&server.inner);
        let payload = b"f160-payload";
        let before = Arc::strong_count(&server.inner);
        assert_eq!(before, 2, "expected server handle + pending read ref");

        {
            let mut io = server.inner.io.lock().unwrap();
            let keep = &poll.registry().selector().inner;
            let notify = Inner::schedule_write(&server.inner, payload.to_vec(), 0, &mut io, keep);
            assert!(!notify);
            assert!(matches!(io.write, State::Pending(..)));

            // Confirm `WriteFile` into the empty 64 KiB pipe buffer completed immediately so
            // `schedule_write` actually took the `Ok(Some(_))` branch under test.
            let mut transferred = 0u32;
            // SAFETY: `server.inner.write` was just submitted on `server.inner.handle` and
            // `io` is held, preventing `write_done` from reusing the overlapped slot.
            let immediate = unsafe {
                GetOverlappedResult(
                    server.inner.handle.raw(),
                    server.inner.write.as_ptr(),
                    &mut transferred,
                    0,
                )
            };
            assert_ne!(
                immediate, 0,
                "expected synchronous WriteFile completion into empty 64 KiB pipe"
            );
            assert_eq!(transferred as usize, payload.len());
            assert_eq!(
                Arc::strong_count(&server.inner),
                before + 1,
                "schedule_write must forget exactly one Arc<Inner> for the completion packet"
            );
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        loop {
            if matches!(server.inner.io.lock().unwrap().write, State::None) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for write_done completion"
            );
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll write_done");
        }
        assert_eq!(
            Arc::strong_count(&server.inner),
            before,
            "write_done must reclaim the single Arc<Inner> forgotten by schedule_write"
        );

        let mut got = vec![0u8; payload.len()];
        client.read_exact(&mut got).expect("client read payload");
        assert_eq!(&got[..], payload);

        drop(server);
        drop(client);
        drain_until_dropped(&mut poll, &weak);
    }

    #[test]
    fn read_overlapped_fills_maybe_uninit_spare_capacity_and_sets_len_on_completion() {
        // Part A: direct `Inner::read_overlapped` contract on uninitialized `Vec` spare capacity.
        // Reverting `read_overlapped` back to `&mut [u8]` fails to compile here (E0308).
        let direct_name = unique_pipe_name("f161-direct");
        let direct_server = NamedPipe::new(&direct_name).expect("create direct server pipe");
        let mut direct_client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&direct_name)
            .expect("open direct client pipe");
        // SAFETY: `conn_ov` is zero-initialized and outlives the synchronous `connect_overlapped`
        // call (`ERROR_PIPE_CONNECTED` -> `Connect::Done` because `direct_client` already connected).
        let mut conn_ov: OVERLAPPED = unsafe { mem::zeroed() };
        let connected = unsafe { direct_server.inner.connect_overlapped(&mut conn_ov) }
            .expect("connect direct server");
        assert_eq!(
            connected,
            Connect::Done,
            "expected immediate connect after client open"
        );

        let direct_payload = b"f161-direct-uninit";
        direct_client
            .write_all(direct_payload)
            .expect("client write direct payload");

        let mut buf: Vec<u8> = Vec::with_capacity(64);
        assert_eq!(buf.len(), 0);
        let spare: &mut [MaybeUninit<u8>] = buf.spare_capacity_mut();
        // SAFETY: `read_ov` and `buf` stay alive until the overlapped read completes below.
        let mut read_ov: OVERLAPPED = unsafe { mem::zeroed() };
        unsafe { direct_server.inner.read_overlapped(spare, &mut read_ov) }
            .expect("read_overlapped into MaybeUninit spare capacity");
        let mut got = 0u32;
        // SAFETY: `read_ov` was just submitted on `direct_server.inner.handle` and no other
        // overlapped I/O uses this handle.
        let ok = unsafe {
            GetOverlappedResult(direct_server.inner.handle.raw(), &mut read_ov, &mut got, 1)
        };
        assert_ne!(ok, 0, "GetOverlappedResult failed");
        let n = got as usize;
        assert_eq!(n, direct_payload.len());
        assert!(n <= buf.capacity());
        // SAFETY: `ReadFile` initialized the first `n` bytes of `buf`'s spare capacity.
        unsafe { buf.set_len(n) };
        assert_eq!(&buf[..], direct_payload);
        drop(direct_client);
        drop(direct_server);

        // Part B: full `Poll` + `schedule_read` -> `read_done` -> `NamedPipe::read` across both
        // a freshly allocated `Vec::with_capacity` and a reused pooled buffer.
        let (mut poll, mut server, mut client) = connected_pipe_pair("f161-poll");
        let weak = Arc::downgrade(&server.inner);
        let mut events = Events::with_capacity(16);

        for chunk in [&b"f161-fresh-buffer"[..], &b"f161-pooled-buffer"[..]] {
            client.write_all(chunk).expect("client write chunk");
            let mut got = vec![0u8; chunk.len()];
            let mut filled = 0;
            let deadline = Instant::now() + Duration::from_secs(5);
            while filled < chunk.len() {
                match server.read(&mut got[filled..]) {
                    Ok(0) => panic!("unexpected EOF reading named pipe"),
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "timed out waiting for NamedPipe::read completion"
                        );
                        poll.poll(&mut events, Some(Duration::from_millis(50)))
                            .expect("poll read_done");
                    }
                    Err(e) => panic!("unexpected NamedPipe::read error: {e}"),
                }
            }
            assert_eq!(&got[..], chunk);
        }

        drop(server);
        drop(client);
        drain_until_dropped(&mut poll, &weak);
    }

    #[test]
    fn a_handle_the_port_refused_is_not_registered() {
        let mut server = NamedPipe::new(unique_pipe_name("refused")).expect("create pipe");
        let other = crate::sys::windows::iocp::CompletionPort::new(1).expect("create port");
        other.add_handle(0x1234, &server).expect("take the handle");
        let poll = Poll::new().expect("create poll");
        let mut register = || {
            poll.registry()
                .register(&mut server, Token(1), Interest::READABLE)
        };
        register().unwrap_err();
        register().expect_err("a refused handle must stay unregistered");
    }

    #[test]
    fn a_packet_that_is_not_the_pipes_is_dropped_unread() {
        static CALLED: AtomicBool = AtomicBool::new(false);
        fn called(_: &OVERLAPPED_ENTRY, _: Option<&mut Vec<Event>>) {
            CALLED.store(true, SeqCst);
        }

        let (mut poll, server, _client) = connected_pipe_pair("stranger");
        let other = Box::new(Overlapped::new(called));
        let foreign = &*other as *const Overlapped as *mut Overlapped;
        let cp = &poll.registry().selector().inner.cp;
        // Other I/O on a duplicate of the handle completes under the pipe's own key; a packet
        // under any other key is no better, even one that is the `Inner`'s address untagged.
        let inner = Arc::as_ptr(&server.inner) as usize;
        for key in [inner + PIPE_TAG, inner, 0x1234] {
            cp.post(CompletionStatus::new(0, key, foreign)).unwrap();
        }
        poll.poll(
            &mut Events::with_capacity(4),
            Some(Duration::from_millis(100)),
        )
        .unwrap();
        assert!(!CALLED.load(SeqCst));
        assert!(matches!(
            server.inner.io.lock().unwrap().read,
            State::Pending(..)
        ));
    }

    #[test]
    fn connect_before_register_is_would_block_and_submits_nothing() {
        let server = NamedPipe::new(unique_pipe_name("early")).expect("create pipe");
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // A pending connect would have forgotten a reference for a selector that is not there.
        assert_eq!(Arc::strong_count(&server.inner), 1);
        assert!(matches!(
            server.inner.io.lock().unwrap().connecting,
            Connecting::Idle
        ));
    }

    #[test]
    fn connect_after_deregister_is_would_block_and_submits_nothing() {
        let mut server = NamedPipe::new(unique_pipe_name("withdrawn")).expect("create pipe");
        let poll = Poll::new().expect("create poll");
        poll.registry()
            .register(
                &mut server,
                Token(1),
                Interest::READABLE | Interest::WRITABLE,
            )
            .expect("register");
        poll.registry().deregister(&mut server).expect("deregister");
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(Arc::strong_count(&server.inner), 1);
        assert!(matches!(
            server.inner.io.lock().unwrap().connecting,
            Connecting::Idle
        ));
    }

    #[test]
    fn a_completion_after_deregister_starts_no_read() {
        let name = unique_pipe_name("late");
        let mut server = NamedPipe::new(&name).expect("create pipe");
        let mut poll = Poll::new().expect("create poll");
        poll.registry()
            .register(
                &mut server,
                Token(1),
                Interest::READABLE | Interest::WRITABLE,
            )
            .expect("register");
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let _client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("open client");
        // The connect has completed and its packet is queued; nobody has dequeued it.
        poll.registry().deregister(&mut server).expect("deregister");

        let mut events = Events::with_capacity(4);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !matches!(server.inner.io.lock().unwrap().connecting, Connecting::Idle) {
            assert!(Instant::now() < deadline, "the connect never completed");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll the connect");
        }
        assert!(events.is_empty());
        assert!(matches!(server.inner.io.lock().unwrap().read, State::None));
        assert_eq!(Arc::strong_count(&server.inner), 1);
    }

    /// Registers `server` again as `token` and waits for the first event the token gets.
    fn first_event_after_register(
        poll: &mut Poll,
        server: &mut NamedPipe,
        token: Token,
    ) -> (bool, bool) {
        poll.registry()
            .register(server, token, Interest::READABLE | Interest::WRITABLE)
            .expect("register again");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        loop {
            assert!(Instant::now() < deadline, "no event for the new token");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll the new token");
            if let Some(event) = events.iter().find(|event| event.token() == token) {
                return (event.is_readable(), event.is_writable());
            }
        }
    }

    fn poll_until(poll: &mut Poll, what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll");
        }
    }

    /// Connects the next client to `server` after a `disconnect`, and takes every packet queued
    /// by then.
    fn connect_next(poll: &mut Poll, server: &NamedPipe, name: &str) -> std::fs::File {
        match server.connect() {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("unexpected server.connect error: {e}"),
        }
        let client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(name)
            .expect("open the next client");
        poll_until(poll, "the next client never connected", || {
            matches!(server.inner.io.lock().unwrap().connecting, Connecting::Idle)
        });
        let mut events = Events::with_capacity(16);
        poll.poll(&mut events, Some(Duration::from_millis(100)))
            .expect("poll what is left");
        client
    }

    fn assert_nothing_to_read(server: &NamedPipe) {
        let read = (&*server).read(&mut [0u8; 64]);
        assert!(
            matches!(&read, Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "the next client read {read:?}"
        );
    }

    #[test]
    fn what_the_last_client_left_unread_is_not_the_next_clients() {
        let (mut poll, server, mut first, name) = named_pipe_pair("leftover");
        first.write_all(b"from-first").expect("first writes");
        poll_until(&mut poll, "the bytes never arrived", || {
            matches!(server.inner.io.lock().unwrap().read, State::Ok(..))
        });
        assert_eq!((&server).read(&mut [0u8; 4]).expect("read a prefix"), 4);
        server.disconnect().expect("disconnect");
        drop(first);

        let _next = connect_next(&mut poll, &server, &name);
        assert_nothing_to_read(&server);
    }

    #[test]
    fn a_read_whose_packet_is_queued_at_disconnect_is_not_the_next_clients() {
        let (mut poll, server, mut first, name) = named_pipe_pair("queuedread");
        let before = queued_packets(&poll);
        first.write_all(b"from-first").expect("first writes");
        wait_for_a_packet(&poll, before);
        assert!(matches!(
            server.inner.io.lock().unwrap().read,
            State::Pending(..)
        ));
        server.disconnect().expect("disconnect");
        drop(first);

        let _next = connect_next(&mut poll, &server, &name);
        assert_nothing_to_read(&server);
    }

    #[test]
    fn the_last_clients_end_of_file_is_not_the_next_clients() {
        let (mut poll, server, first, name) = named_pipe_pair("lefteof");
        drop(first);
        poll_until(&mut poll, "the end of file never showed", || {
            matches!(server.inner.io.lock().unwrap().read, State::Err(_))
        });
        server.disconnect().expect("disconnect");

        let _next = connect_next(&mut poll, &server, &name);
        assert_nothing_to_read(&server);
    }

    #[test]
    fn a_read_in_flight_at_disconnect_leaves_nothing_for_the_next_client() {
        let (mut poll, server, first, name) = named_pipe_pair("inflightread");
        server.disconnect().expect("disconnect");
        drop(first);
        poll_until(&mut poll, "the read never came back", || {
            !matches!(
                server.inner.io.lock().unwrap().read,
                State::Pending(..) | State::Orphaned(_)
            )
        });

        let _next = connect_next(&mut poll, &server, &name);
        assert_nothing_to_read(&server);
    }

    /// A registered pipe whose `connect` is in flight with no client, and then disconnected.
    fn ended_connect(tag: &str) -> (Poll, NamedPipe, String) {
        let name = unique_pipe_name(tag);
        let mut server = NamedPipe::new(&name).expect("create pipe");
        let poll = Poll::new().expect("create poll");
        poll.registry()
            .register(
                &mut server,
                Token(1),
                Interest::READABLE | Interest::WRITABLE,
            )
            .expect("register");
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        server.disconnect().expect("disconnect");
        (poll, server, name)
    }

    /// Polls until the ended connect's packet is taken; whether the pipe was announced writable.
    fn take_the_ended_packet(poll: &mut Poll, server: &NamedPipe) -> bool {
        let mut writable = false;
        let mut events = Events::with_capacity(16);
        let deadline = Instant::now() + Duration::from_secs(5);
        while matches!(
            server.inner.io.lock().unwrap().connecting,
            Connecting::Orphaned | Connecting::Queued
        ) {
            assert!(
                Instant::now() < deadline,
                "the ended connect never came back"
            );
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll the ended connect");
            writable |= events
                .iter()
                .any(|event| event.token() == Token(1) && event.is_writable());
        }
        writable
    }

    #[test]
    fn a_connect_in_flight_at_disconnect_answers_nobody() {
        let (mut poll, server, name) = ended_connect("inflightconnect");
        let writable = take_the_ended_packet(&mut poll, &server);
        let error = server.take_error().expect("take_error");
        assert!(error.is_none(), "the ended connect left {error:?}");
        assert!(!writable, "the ended connect announced the pipe writable");

        let _next = connect_next(&mut poll, &server, &name);
        assert!(server.take_error().expect("take_error").is_none());
        assert_nothing_to_read(&server);
    }

    #[test]
    fn a_connect_made_while_the_ended_one_is_out_goes_out_after_it() {
        let (mut poll, server, name) = ended_connect("requeued");
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let writable = take_the_ended_packet(&mut poll, &server);
        let taken = server.take_error();
        assert!(
            matches!(&taken, Err(e) if e.kind() == io::ErrorKind::WouldBlock),
            "with no client yet, take_error gave {taken:?}"
        );
        assert!(!writable, "the ended connect announced the pipe writable");

        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("a client connects");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        while !events
            .iter()
            .any(|event| event.token() == Token(1) && event.is_writable())
        {
            assert!(Instant::now() < deadline, "the connect never completed");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll the connect");
        }
        assert!(server.take_error().expect("take_error").is_none());
        client.write_all(b"hello").expect("client writes");
        poll_until(&mut poll, "the bytes never arrived", || {
            matches!(server.inner.io.lock().unwrap().read, State::Ok(..))
        });
        let mut got = [0u8; 5];
        assert_eq!((&server).read(&mut got).expect("read"), 5);
        assert_eq!(&got, b"hello");
    }

    /// Polls until `weak`'s pipe is freed or a while has passed; whether it was freed.
    fn freed_after_polling(poll: &mut Poll, weak: &Weak<Inner>) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut events = Events::with_capacity(16);
        while weak.upgrade().is_some() && Instant::now() < deadline {
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll the dropped pipe");
        }
        weak.upgrade().is_none()
    }

    #[test]
    fn a_connect_queued_when_the_pipe_is_dropped_never_goes_out() {
        let (mut poll, mut server, name) = ended_connect("droppedqueue");
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        poll.registry().deregister(&mut server).expect("deregister");
        let weak = Arc::downgrade(&server.inner);
        drop(server);

        let freed = freed_after_polling(&mut poll, &weak);
        let client = OpenOptions::new().read(true).write(true).open(&name);
        assert!(client.is_err(), "a client found the dropped pipe");
        assert!(freed, "the dropped pipe was kept");
    }

    #[test]
    fn a_read_slot_returned_after_the_pipe_is_dropped_starts_no_read() {
        let (mut poll, server, first, name) = named_pipe_pair("droppedread");
        let before = queued_packets(&poll);
        server.disconnect().expect("disconnect");
        drop(first);
        wait_for_a_packet(&poll, before);
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // Connected but silent: a read started for it would never complete.
        let _next = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("the next client connects");
        let weak = Arc::downgrade(&server.inner);
        drop(server);

        assert!(
            freed_after_polling(&mut poll, &weak),
            "the dropped pipe was kept"
        );
    }

    fn write_to_next(poll: &mut Poll, server: &NamedPipe, name: &str) {
        let mut next = connect_next(poll, server, name);
        poll_until(poll, "the write slot never came back", || {
            matches!(server.inner.io.lock().unwrap().write, State::None)
        });
        (&*server)
            .write_all(b"to-next")
            .expect("write to the next client");
        let mut got = [0u8; 7];
        next.read_exact(&mut got).expect("the next client reads");
        assert_eq!(&got, b"to-next");
    }

    #[test]
    fn a_write_in_flight_at_disconnect_is_not_continued_to_the_next_client() {
        let (mut poll, server, first, name) = named_pipe_pair("inflightwrite");
        // More than the pipe buffers while nobody reads, so the write is still in flight.
        (&server).write_all(&vec![1u8; 256 * 1024]).expect("write");
        server.disconnect().expect("disconnect");
        drop(first);

        write_to_next(&mut poll, &server, &name);
    }

    #[test]
    fn the_last_clients_write_error_is_not_the_next_clients() {
        let (mut poll, server, first, name) = named_pipe_pair("lefterror");
        (&server).write_all(&vec![1u8; 256 * 1024]).expect("write");
        drop(first);
        poll_until(&mut poll, "the write never failed", || {
            matches!(server.inner.io.lock().unwrap().write, State::Err(_))
        });
        server.disconnect().expect("disconnect");

        write_to_next(&mut poll, &server, &name);
    }

    #[test]
    fn a_read_that_completed_while_unregistered_is_announced_on_register() {
        let (mut poll, mut server, mut client) = connected_pipe_pair("unannounced");
        poll.registry().deregister(&mut server).expect("deregister");
        client.write_all(b"late").expect("client write");
        // The completion is taken with no token, so nothing is posted for it.
        poll_until(&mut poll, "the read never completed", || {
            matches!(server.inner.io.lock().unwrap().read, State::Ok(..))
        });

        let (readable, _) = first_event_after_register(&mut poll, &mut server, Token(2));
        assert!(readable, "the stored read result was not announced");
    }

    #[test]
    fn a_write_that_failed_while_unregistered_is_announced_on_register() {
        let (mut poll, mut server, client) = connected_pipe_pair("unwritten");
        // More than the pipe buffers while nobody reads, so the write is still in flight.
        (&server).write_all(&vec![0u8; 256 * 1024]).expect("write");
        poll.registry().deregister(&mut server).expect("deregister");
        drop(client);
        poll_until(&mut poll, "the write never failed", || {
            matches!(server.inner.io.lock().unwrap().write, State::Err(_))
        });

        let (_, writable) = first_event_after_register(&mut poll, &mut server, Token(2));
        assert!(writable, "the stored write error was not announced");
    }

    #[test]
    fn a_pipe_that_outlives_its_selector_posts_nothing() {
        let (mut poll, server, client) = connected_pipe_pair("outlives");
        let weak = Arc::downgrade(&server.inner);
        drop(client);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        while !matches!(server.inner.io.lock().unwrap().read, State::Err(_)) {
            assert!(Instant::now() < deadline, "the broken pipe never showed");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll the broken pipe");
        }
        drop(poll);

        let before = Arc::strong_count(&server.inner);
        // The stored error is taken, and no read starts for a selector that is gone.
        let _ = (&server).read(&mut [0u8; 8]);
        assert_eq!(Arc::strong_count(&server.inner), before);
        drop(server);
        assert!(weak.upgrade().is_none(), "the pipe leaked");
    }

    #[test]
    fn a_pipe_whose_selector_is_gone_starts_no_io() {
        let mut server = NamedPipe::new(unique_pipe_name("gone")).expect("create pipe");
        let poll = Poll::new().expect("create poll");
        // Nobody is connected, so registering starts no read.
        poll.registry()
            .register(
                &mut server,
                Token(1),
                Interest::READABLE | Interest::WRITABLE,
            )
            .expect("register");
        drop(poll);

        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            (&server).write(b"x").unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(Arc::strong_count(&server.inner), 1);
        let io = server.inner.io.lock().unwrap();
        assert!(matches!(io.connecting, Connecting::Idle));
        assert!(matches!(io.write, State::None));
    }

    windows_link::link!("ntdll.dll" "system" fn NtQueryIoCompletion(
        port: HANDLE,
        class: u32,
        info: *mut i32,
        len: u32,
        returned: *mut u32,
    ) -> NTSTATUS);

    /// The packets queued on the poll's port, as the kernel counts them.
    fn queued_packets(poll: &Poll) -> i32 {
        let port = poll.registry().selector().inner.cp.as_raw_handle();
        let mut depth = 0;
        // SAFETY: the port is open, and `depth` is the 4 bytes of the basic information class.
        let status = unsafe { NtQueryIoCompletion(port as HANDLE, 0, &mut depth, 4, null_mut()) };
        assert_eq!(status, STATUS_SUCCESS);
        depth
    }

    /// Until a packet beyond the `before` that was there is queued on the poll's port.
    fn wait_for_a_packet(poll: &Poll, before: i32) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while queued_packets(poll) <= before {
            assert!(Instant::now() < deadline, "no packet was queued");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_completion_drained_as_the_selector_goes_posts_nothing() {
        let (poll, server, mut client) = connected_pipe_pair("drained");
        let before = queued_packets(&poll);
        client.write_all(b"last").expect("client write");
        wait_for_a_packet(&poll, before);
        drop(poll);

        assert!(matches!(
            server.inner.io.lock().unwrap().read,
            State::Ok(..)
        ));
        assert_eq!(Arc::strong_count(&server.inner), 1);
    }

    #[test]
    fn the_last_read_of_a_pipe_whose_selector_is_gone_starts_no_read() {
        let (mut poll, mut server, mut client) = connected_pipe_pair("lastread");
        client.write_all(b"last").expect("client write");
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Events::with_capacity(16);
        while !matches!(server.inner.io.lock().unwrap().read, State::Ok(..)) {
            assert!(Instant::now() < deadline, "the read never completed");
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .expect("poll the read");
        }
        drop(poll);

        assert_eq!(server.read(&mut [0u8; 8]).expect("read the data"), 4);
        assert!(matches!(server.inner.io.lock().unwrap().read, State::None));
        assert_eq!(Arc::strong_count(&server.inner), 1);
    }

    #[test]
    fn a_connect_that_completes_as_the_selector_goes_starts_no_read() {
        let name = unique_pipe_name("lastconnect");
        let mut server = NamedPipe::new(&name).expect("create pipe");
        let poll = Poll::new().expect("create poll");
        poll.registry()
            .register(
                &mut server,
                Token(1),
                Interest::READABLE | Interest::WRITABLE,
            )
            .expect("register");
        assert_eq!(
            server.connect().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let before = queued_packets(&poll);
        let _client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("open client");
        wait_for_a_packet(&poll, before);
        drop(poll);

        assert!(matches!(
            server.inner.io.lock().unwrap().connecting,
            Connecting::Idle
        ));
        assert!(server.take_error().unwrap().is_none());
        assert!(matches!(server.inner.io.lock().unwrap().read, State::None));
        assert_eq!(Arc::strong_count(&server.inner), 1);
    }

    fn duplicate(handle: RawHandle) -> HANDLE {
        let mut dup = null_mut();
        // SAFETY: both processes are this one and `handle` is open.
        let ok = unsafe {
            let process = GetCurrentProcess();
            DuplicateHandle(
                process,
                handle as HANDLE,
                process,
                &mut dup,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        dup
    }

    /// Whether another port can take `handle`, which it cannot while `handle` is still on one.
    fn joins_a_port(handle: HANDLE) -> bool {
        let other = Poll::new().unwrap();
        let port = other.registry().selector().inner.cp.as_raw_handle();
        // SAFETY: both handles are open.
        let joined = unsafe { CreateIoCompletionPort(handle, port as HANDLE, 1, 0) };
        if joined.is_null() {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(ERROR_INVALID_PARAMETER as i32)
            );
        }
        !joined.is_null()
    }

    #[test]
    fn a_pipe_that_is_gone_has_left_the_port_for_the_other_handles_to_it() {
        let (mut poll, server, mut client) = connected_pipe_pair("alias");
        let weak = Arc::downgrade(&server.inner);
        let alias = duplicate(server.as_raw_handle());
        drop(server);
        drain_until_dropped(&mut poll, &weak);
        // `Inner::drop` has run: I/O on the other handle queues nothing under the old key.
        client.write_all(b"x").unwrap();
        let mut ov: OVERLAPPED = unsafe { mem::zeroed() };
        let ov_ptr: *mut OVERLAPPED = &mut ov;
        let mut buf = [0u8; 1];
        // SAFETY: `ov` and `buf` outlive the call and the packet, which is looked for below.
        unsafe { ReadFile(alias, buf.as_mut_ptr(), 1, null_mut(), ov_ptr) };
        let mut statuses = [CompletionStatus::zero(); 8];
        let queued = poll
            .registry()
            .selector()
            .inner
            .cp
            .get_many(&mut statuses, Some(Duration::from_millis(100)))
            .or_else(|e| match e.kind() {
                io::ErrorKind::TimedOut => Ok(&mut [][..]),
                _ => Err(e),
            })
            .unwrap();
        // The timer's wait packets may be queued; the read's must not be.
        assert!(queued.iter().all(|s| s.overlapped() != ov_ptr));
        assert!(joins_a_port(alias));
        // SAFETY: `alias` is ours.
        unsafe { CloseHandle(alias) };
    }

    #[test]
    fn a_packet_for_a_pipe_that_could_not_leave_the_port_is_dropped_unread() {
        static CALLED: AtomicBool = AtomicBool::new(false);
        fn called(_: &OVERLAPPED_ENTRY, _: Option<&mut Vec<Event>>) {
            CALLED.store(true, SeqCst);
        }

        let (mut poll, server, mut client) = connected_pipe_pair("busy");
        let weak = Arc::downgrade(&server.inner);
        let alias = duplicate(server.as_raw_handle());
        // I/O through the other handle is in progress when the pipe goes.
        let other = Box::new(Overlapped::new(called));
        let mut buf = [0u8; 1];
        // SAFETY: `other` and `buf` outlive the packet, which is taken below.
        let started = unsafe {
            ReadFile(
                alias,
                buf.as_mut_ptr(),
                1,
                null_mut(),
                other.as_ptr() as *mut OVERLAPPED,
            )
        };
        assert_eq!(started, 0);
        drop(server);
        drain_until_dropped(&mut poll, &weak);
        // It could not leave: the packet it will bring still carries the old key.
        assert!(!joins_a_port(alias));
        client.write_all(b"x").unwrap();
        poll.poll(
            &mut Events::with_capacity(4),
            Some(Duration::from_millis(100)),
        )
        .unwrap();
        assert!(!CALLED.load(SeqCst));
        // SAFETY: `alias` is ours.
        unsafe { CloseHandle(alias) };
    }

    #[test]
    fn a_connect_to_a_pipe_that_has_its_client_needs_no_packet() {
        let name = unique_pipe_name("done");
        let mut server = NamedPipe::new(&name).expect("create pipe");
        let poll = Poll::new().expect("create poll");
        poll.registry()
            .register(
                &mut server,
                Token(1),
                Interest::READABLE | Interest::WRITABLE,
            )
            .expect("register");
        let _client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .expect("open client");
        // Nothing was submitted, so the connect is over and no packet is owed for it.
        server.connect().expect("the client is already there");
        assert!(matches!(
            server.inner.io.lock().unwrap().connecting,
            Connecting::Idle
        ));
    }

    #[test]
    fn a_pipe_that_skips_its_packet_on_success_is_refused() {
        let mut server = NamedPipe::new(unique_pipe_name("skip")).expect("create pipe");
        // SAFETY: the handle is open.
        let set = unsafe {
            SetFileCompletionNotificationModes(
                server.as_raw_handle() as HANDLE,
                FILE_SKIP_COMPLETION_PORT_ON_SUCCESS as u8,
            )
        };
        assert_ne!(set, 0);
        let poll = Poll::new().expect("create poll");
        let err = poll
            .registry()
            .register(&mut server, Token(1), Interest::READABLE)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(server.inner.io.lock().unwrap().selector.is_none());
    }
}
