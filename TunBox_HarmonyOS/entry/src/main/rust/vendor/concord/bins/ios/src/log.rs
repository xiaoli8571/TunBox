pub fn info(message: &str) {
    write(Level::Info, message);
}

pub fn error(message: &str) {
    write(Level::Error, message);
}

#[derive(Clone, Copy)]
enum Level {
    Info,
    Error,
}

/// Darwin's `syslog` writes into unified logging, so this needs no `os_log` call site in C.
#[cfg(target_os = "ios")]
fn write(level: Level, message: &str) {
    use std::ffi::CString;

    let priority = match level {
        Level::Info => libc::LOG_NOTICE,
        Level::Error => libc::LOG_ERR,
    };
    let Ok(text) = CString::new(message.replace('\0', " ")) else {
        return;
    };
    // SAFETY: the format and its one string argument are NUL-terminated and outlive the call.
    unsafe { libc::syslog(priority, c"concord: %s".as_ptr(), text.as_ptr()) }
}

#[cfg(not(target_os = "ios"))]
fn write(level: Level, message: &str) {
    let _ = level as u8;
    eprintln!("{message}");
}
