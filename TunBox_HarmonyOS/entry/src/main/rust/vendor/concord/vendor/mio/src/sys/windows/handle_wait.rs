//! Concord: a Windows waitable handle as an event source, through a wait completion packet as in
//! sing-tun (`95b95fdbf4fc` `stack_go_io_windows.go:120-139`).

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{
    GENERIC_ALL, HANDLE, NTSTATUS, RtlNtStatusToDosError, STATUS_SUCCESS,
};
use windows_sys::Win32::System::IO::OVERLAPPED_ENTRY;

use super::hires_timer::{
    NtAssociateWaitCompletionPacket, NtCancelWaitCompletionPacket, NtCreateWaitCompletionPacket,
};
use super::iocp::CompletionPort;
use super::overlapped::CALLBACK_KEY;
use super::{Event, Overlapped};
use crate::{Interest, Registry, Token, event};

/// Each [`arm`](HandleWait::arm) yields at most one readable event.
#[derive(Debug)]
pub struct HandleWait {
    wait: Arc<Wait>,
}

/// `overlapped` comes first: `selector::dispatch` reads the callback through the same pointer.
#[derive(Debug)]
#[repr(C)]
struct Wait {
    overlapped: Overlapped,
    packet: OwnedHandle,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    registered: Option<(Arc<CompletionPort>, Token)>,
    /// An outstanding association owns a strong reference, which `signaled` or `cancel` releases.
    armed: bool,
}

impl HandleWait {
    /// A wait that [`arm`](HandleWait::arm) can use once it is registered.
    pub fn new() -> io::Result<HandleWait> {
        let mut packet: HANDLE = null_mut();
        // SAFETY: `packet` is a writable HANDLE, and null attributes ask for an unnamed object.
        check(unsafe { NtCreateWaitCompletionPacket(&mut packet, GENERIC_ALL, null()) })?;
        // SAFETY: the call succeeded, so `packet` is an open handle that nothing else owns.
        let packet = unsafe { OwnedHandle::from_raw_handle(packet as _) };
        Ok(HandleWait {
            wait: Arc::new(Wait {
                overlapped: Overlapped::new(signaled),
                packet,
                state: Mutex::new(State {
                    registered: None,
                    armed: false,
                }),
            }),
        })
    }

    /// `true`: `target` was already signaled, the signal is consumed and no event follows.
    pub fn arm(&self, target: BorrowedHandle<'_>) -> io::Result<bool> {
        let mut state = self.wait.state.lock().unwrap();
        let port = match &state.registered {
            Some((port, _)) => port.as_raw_handle() as HANDLE,
            None => return Err(io::ErrorKind::NotConnected.into()),
        };
        if state.armed {
            return Ok(false);
        }
        let context = Arc::into_raw(Arc::clone(&self.wait));
        let mut signaled = 0u8;
        // SAFETY: the packet, the port (held by `state`) and the borrowed target are open for the
        // call, `signaled` is writable, and `context` stays valid until the packet is delivered or
        // cancelled because it owns a reference.
        let status = unsafe {
            NtAssociateWaitCompletionPacket(
                self.wait.packet.as_raw_handle() as HANDLE,
                port,
                target.as_raw_handle() as HANDLE,
                CALLBACK_KEY as *const _,
                context.cast(),
                STATUS_SUCCESS,
                0,
                &mut signaled,
            )
        };
        if let Err(err) = check(status) {
            // SAFETY: the association failed, so no packet carries the reference taken above.
            drop(unsafe { Arc::from_raw(context) });
            return Err(err);
        }
        state.armed = true;
        // As sing-tun (`:150-154`); a packet that cannot be taken back is waited for.
        Ok(signaled != 0 && self.wait.cancel(&mut state))
    }
}

impl Wait {
    /// `true` when an outstanding association was withdrawn and its packet will never arrive.
    fn cancel(self: &Arc<Self>, state: &mut State) -> bool {
        if !state.armed {
            return false;
        }
        // SAFETY: the packet handle is open. `1` also removes a packet already queued on the port.
        let status =
            unsafe { NtCancelWaitCompletionPacket(self.packet.as_raw_handle() as HANDLE, 1) };
        // Any other status leaves the packet's fate to the kernel: keeping the reference leaks
        // this allocation at worst, while releasing it could free what a delivery still reads.
        if status != STATUS_SUCCESS {
            return false;
        }
        state.armed = false;
        // SAFETY: `STATUS_SUCCESS` means no packet will be delivered, so the reference `arm` left
        // with it is released here and nowhere else. `self` holds another, so this is not the last.
        unsafe { Arc::decrement_strong_count(Arc::as_ptr(self)) };
        true
    }
}

impl event::Source for HandleWait {
    fn register(&mut self, registry: &Registry, token: Token, _: Interest) -> io::Result<()> {
        let mut state = self.wait.state.lock().unwrap();
        if state.registered.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.registered = Some((registry.selector().clone_port(), token));
        Ok(())
    }

    fn reregister(&mut self, _: &Registry, token: Token, _: Interest) -> io::Result<()> {
        match &mut self.wait.state.lock().unwrap().registered {
            Some((_, held)) => {
                *held = token;
                Ok(())
            }
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }

    fn deregister(&mut self, _: &Registry) -> io::Result<()> {
        let mut state = self.wait.state.lock().unwrap();
        self.wait.cancel(&mut state);
        match state.registered.take() {
            Some(_) => Ok(()),
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }
}

impl Drop for HandleWait {
    fn drop(&mut self) {
        let mut state = self.wait.state.lock().unwrap();
        self.wait.cancel(&mut state);
        state.registered = None;
    }
}

fn signaled(entry: &OVERLAPPED_ENTRY, events: Option<&mut Vec<Event>>) {
    // SAFETY: only `arm` queues a packet with this callback, its `lpOverlapped` being an
    // `Arc<Wait>` reference that this one delivery owns.
    let wait = unsafe { Arc::from_raw(entry.lpOverlapped.cast_const().cast::<Wait>()) };
    let mut state = wait.state.lock().unwrap();
    state.armed = false;
    // A packet that outlives its registration reports nothing: the token may be reused or freed.
    if let (Some(events), Some((_, token))) = (events, &state.registered) {
        let mut event = Event::new(*token);
        event.set_readable();
        events.push(event);
    }
}

fn check(status: NTSTATUS) -> io::Result<()> {
    if status == STATUS_SUCCESS {
        return Ok(());
    }
    // SAFETY: converts a status code.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(code as i32))
}
