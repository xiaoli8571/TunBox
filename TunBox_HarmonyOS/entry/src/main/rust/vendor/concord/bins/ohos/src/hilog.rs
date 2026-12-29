#[derive(Clone, Copy)]
#[repr(i32)]
enum Level {
    Info = 4,
    Error = 6,
}

pub fn info(message: &str) {
    write(Level::Info, message);
}

pub fn error(message: &str) {
    write(Level::Error, message);
}

#[cfg(target_env = "ohos")]
fn write(level: Level, message: &str) {
    use std::ffi::{CString, c_char, c_int, c_uint};

    #[link(name = "hilog_ndk.z")]
    unsafe extern "C" {
        fn OH_LOG_Print(
            kind: c_int,
            level: c_int,
            domain: c_uint,
            tag: *const c_char,
            format: *const c_char,
            ...
        ) -> c_int;
    }

    let Ok(text) = CString::new(message.replace('\0', " ")) else {
        return;
    };
    // Kind 0 is `LOG_APP`, the only one an app may write. hilog masks an argument not marked public.
    // SAFETY: the tag, the format and its one string argument are NUL-terminated and outlive the call.
    unsafe {
        OH_LOG_Print(
            0,
            level as c_int,
            0,
            c"concord".as_ptr(),
            c"%{public}s".as_ptr(),
            text.as_ptr(),
        );
    }
}

#[cfg(not(target_env = "ohos"))]
fn write(level: Level, message: &str) {
    let _ = level as i32;
    eprintln!("{message}");
}
