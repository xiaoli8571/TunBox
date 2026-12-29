/// A child keeps its parent's signal mask, and tokio's `signal`, unlike Go's `signal.Notify`, leaves it as it is.
/// Call before starting any thread, so that every one inherits the result.
pub fn unblock_control_signals() {
    // SAFETY: `set` is initialised by `sigemptyset` before it is read, the signal numbers are valid, and a null old
    // set asks for nothing back.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
            libc::sigaddset(&mut set, signal);
        }
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
}
