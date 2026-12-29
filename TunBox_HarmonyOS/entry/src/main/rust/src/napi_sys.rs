//! Raw OpenHarmony N-API v8, HiLog, and NetConn C-ABI bindings (Phase 1).
//!
//! Linked by CMake against `libace_napi.z.so`, `libhilog_ndk.z.so`, and
//! `libnet_connection.so` on `aarch64-unknown-linux-ohos`.

#![allow(unsafe_code, reason = "HarmonyOS native ABI boundary")]
#![cfg(target_env = "ohos")]
#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_uint, c_void};

pub type napi_env = *mut c_void;
pub type napi_value = *mut c_void;
pub type napi_callback_info = *mut c_void;
pub type napi_deferred = *mut c_void;
pub type napi_async_work = *mut c_void;
pub type napi_status = c_int;

pub const NAPI_OK: napi_status = 0;
pub const NAPI_AUTO_LENGTH: usize = usize::MAX;
pub const NAPI_DEFAULT: c_int = 0;
pub const NAPI_UINT8_ARRAY: c_int = 1;

pub type napi_callback =
    Option<unsafe extern "C" fn(env: napi_env, info: napi_callback_info) -> napi_value>;
pub type napi_async_execute_callback = Option<unsafe extern "C" fn(env: napi_env, data: *mut c_void)>;
pub type napi_async_complete_callback =
    Option<unsafe extern "C" fn(env: napi_env, status: napi_status, data: *mut c_void)>;

#[repr(C)]
pub struct napi_property_descriptor {
    pub utf8name: *const c_char,
    pub name: napi_value,
    pub method: napi_callback,
    pub getter: napi_callback,
    pub setter: napi_callback,
    pub value: napi_value,
    pub attributes: c_int,
    pub data: *mut c_void,
}

#[repr(C)]
pub struct NetConnNetHandle {
    pub net_id: i32,
}

pub const LOG_APP: c_int = 0;
pub const LOG_INFO: c_int = 4;
pub const LOG_ERROR: c_int = 6;

pub const M_FLUSH_THREAD_CACHE: c_int = -1002;
pub const M_DELAYED_FREE: c_int = -1003;
pub const M_DELAYED_FREE_DISABLE: c_int = 0;
pub const M_OHOS_CONFIG: c_int = -1004;
pub const M_TCACHE_NORMAL_MODE: c_int = 103;

#[repr(C)]
#[derive(Default)]
pub struct HiDebug_NativeMemInfo {
    pub pss: u32,
    pub vss: u32,
    pub rss: u32,
    pub shared_dirty: u32,
    pub private_dirty: u32,
    pub shared_clean: u32,
    pub private_clean: u32,
}

unsafe extern "C" {
    pub fn napi_define_properties(
        env: napi_env,
        object: napi_value,
        property_count: usize,
        properties: *const napi_property_descriptor,
    ) -> napi_status;

    pub fn napi_get_cb_info(
        env: napi_env,
        cbinfo: napi_callback_info,
        argc: *mut usize,
        argv: *mut napi_value,
        this_arg: *mut napi_value,
        data: *mut *mut c_void,
    ) -> napi_status;

    pub fn napi_get_undefined(env: napi_env, result: *mut napi_value) -> napi_status;
    pub fn napi_get_boolean(env: napi_env, value: bool, result: *mut napi_value) -> napi_status;
    pub fn napi_get_value_bool(env: napi_env, value: napi_value, result: *mut bool) -> napi_status;

    pub fn napi_create_int32(env: napi_env, value: i32, result: *mut napi_value) -> napi_status;
    pub fn napi_create_int64(env: napi_env, value: i64, result: *mut napi_value) -> napi_status;
    pub fn napi_create_double(env: napi_env, value: f64, result: *mut napi_value) -> napi_status;

    pub fn napi_get_value_int32(env: napi_env, value: napi_value, result: *mut i32) -> napi_status;
    pub fn napi_get_value_int64(env: napi_env, value: napi_value, result: *mut i64) -> napi_status;
    pub fn napi_get_value_double(env: napi_env, value: napi_value, result: *mut f64)
        -> napi_status;

    pub fn napi_create_string_utf8(
        env: napi_env,
        str_ptr: *const c_char,
        length: usize,
        result: *mut napi_value,
    ) -> napi_status;

    pub fn napi_get_value_string_utf8(
        env: napi_env,
        value: napi_value,
        buf: *mut c_char,
        bufsize: usize,
        result: *mut usize,
    ) -> napi_status;

    pub fn napi_create_array_with_length(
        env: napi_env,
        length: usize,
        result: *mut napi_value,
    ) -> napi_status;

    pub fn napi_set_element(
        env: napi_env,
        object: napi_value,
        index: u32,
        value: napi_value,
    ) -> napi_status;

    pub fn napi_is_typedarray(env: napi_env, value: napi_value, result: *mut bool) -> napi_status;

    pub fn napi_get_typedarray_info(
        env: napi_env,
        typedarray: napi_value,
        array_type: *mut c_int,
        length: *mut usize,
        data: *mut *mut c_void,
        arraybuffer: *mut napi_value,
        byte_offset: *mut usize,
    ) -> napi_status;

    pub fn napi_create_arraybuffer(
        env: napi_env,
        byte_length: usize,
        data: *mut *mut c_void,
        result: *mut napi_value,
    ) -> napi_status;

    pub fn napi_create_typedarray(
        env: napi_env,
        array_type: c_int,
        length: usize,
        arraybuffer: napi_value,
        byte_offset: usize,
        result: *mut napi_value,
    ) -> napi_status;

    pub fn napi_create_promise(
        env: napi_env,
        deferred: *mut napi_deferred,
        promise: *mut napi_value,
    ) -> napi_status;

    pub fn napi_resolve_deferred(
        env: napi_env,
        deferred: napi_deferred,
        resolution: napi_value,
    ) -> napi_status;

    pub fn napi_reject_deferred(
        env: napi_env,
        deferred: napi_deferred,
        rejection: napi_value,
    ) -> napi_status;

    pub fn napi_create_async_work(
        env: napi_env,
        async_resource: napi_value,
        async_resource_name: napi_value,
        execute: napi_async_execute_callback,
        complete: napi_async_complete_callback,
        data: *mut c_void,
        result: *mut napi_async_work,
    ) -> napi_status;

    pub fn napi_queue_async_work(env: napi_env, work: napi_async_work) -> napi_status;
    pub fn napi_delete_async_work(env: napi_env, work: napi_async_work) -> napi_status;

    pub fn napi_throw_error(
        env: napi_env,
        code: *const c_char,
        msg: *const c_char,
    ) -> napi_status;

    pub fn OH_NetConn_BindSocket(socket_fd: i32, net_handle: *mut NetConnNetHandle) -> i32;

    pub fn OH_LOG_Print(
        log_type: c_int,
        level: c_int,
        domain: c_uint,
        tag: *const c_char,
        fmt: *const c_char,
        ...
    ) -> c_int;

    pub fn mallopt(param: c_int, value: c_int) -> c_int;
}

pub fn configure_low_memory_allocator() {
    // SAFETY: OpenHarmony musl `mallopt` is thread-safe and disables delayed-free
    // and oversized performance thread caches so freed blocks return to the OS.
    unsafe {
        mallopt(M_DELAYED_FREE, M_DELAYED_FREE_DISABLE);
        mallopt(M_OHOS_CONFIG, M_TCACHE_NORMAL_MODE);
        mallopt(M_FLUSH_THREAD_CACHE, 0);
    }
}

pub fn flush_thread_cache() {
    // SAFETY: Flushes the current thread's musl tcache back to the central heap.
    unsafe {
        mallopt(M_FLUSH_THREAD_CACHE, 0);
    }
}

pub fn hilog_info(msg: &str) {
    if let Ok(cmsg) = std::ffi::CString::new(msg) {
        // SAFETY: static NUL-terminated tag/fmt and valid CString pointer.
        unsafe {
            OH_LOG_Print(
                LOG_APP,
                LOG_INFO,
                0,
                c"TunBoxCoreNapi".as_ptr(),
                c"%{public}s".as_ptr(),
                cmsg.as_ptr(),
            );
        }
    }
}

pub fn hilog_error(msg: &str) {
    if let Ok(cmsg) = std::ffi::CString::new(msg) {
        // SAFETY: static NUL-terminated tag/fmt and valid CString pointer.
        unsafe {
            OH_LOG_Print(
                LOG_APP,
                LOG_ERROR,
                0,
                c"TunBoxCoreNapi".as_ptr(),
                c"%{public}s".as_ptr(),
                cmsg.as_ptr(),
            );
        }
    }
}
