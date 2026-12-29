//! Concord: [`HandleWait`].

use crate::io::PollEvented;
use crate::io::interest::Interest;

use std::io;
use std::os::windows::io::BorrowedHandle;
use std::task::{Context, Poll, ready};

/// Concord: a wait on a Windows waitable handle; polling fails once its runtime is gone.
#[derive(Debug)]
pub struct HandleWait {
    io: PollEvented<mio::windows::HandleWait>,
}

impl HandleWait {
    /// Panics outside a runtime with I/O enabled.
    #[track_caller]
    pub fn new() -> io::Result<HandleWait> {
        let wait = mio::windows::HandleWait::new()?;
        Ok(HandleWait {
            io: PollEvented::new_with_interest(wait, Interest::READABLE)?,
        })
    }

    /// `true`: `handle` was already signaled, and `poll_signaled` will not report it.
    pub fn arm(&self, handle: BorrowedHandle<'_>) -> io::Result<bool> {
        self.io.arm(handle)
    }

    /// Only the last task to call this is woken.
    pub fn poll_signaled(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let event = ready!(self.io.registration().poll_read_ready(cx))?;
        self.io.registration().clear_readiness(event);
        Poll::Ready(Ok(()))
    }
}
