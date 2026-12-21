//! OpenHarmony N-API v8 exports for Phase 1 (Core Bridge), Phase 2, and Phase 3.
//!
//! Compiled only on `target_env = "ohos"` and registered via `napi_module_register.c`.

#![cfg(target_env = "ohos")]

use crate::backup_crypto;
use crate::body_dispatch;
use crate::clash_config_generator::{self, GenerateRequestDto, ProxyNodeDto};
use crate::core_bridge::{
    self, ohos as core_ohos, validate_config_path, validate_fetch_args, validate_profile_text,
    MAX_AGE_KEY_BYTES,
};
use crate::http_body_codec;
use crate::napi_sys::*;
use crate::smart_selector::{self, NodeCandidate, SelectorOptions};
use crate::sub_converter;
use crate::uri_node_parser;
use crate::yaml_merger::{self, MergedProxy, YamlError};
use serde_json::json;
use std::ffi::{c_char, c_int, c_void, CString};
use std::ptr;

// ────────────────────────── N-API Safe Helpers ──────────────────────────

unsafe fn get_args<const N: usize>(
    env: napi_env,
    info: napi_callback_info,
) -> (usize, [napi_value; N]) {
    let mut argc = N;
    let mut argv = [ptr::null_mut(); N];
    napi_get_cb_info(
        env,
        info,
        &mut argc,
        argv.as_mut_ptr(),
        ptr::null_mut(),
        ptr::null_mut(),
    );
    (argc, argv)
}

unsafe fn read_utf8_string(env: napi_env, val: napi_value, max_bytes: usize) -> Option<String> {
    let mut len: usize = 0;
    if napi_get_value_string_utf8(env, val, ptr::null_mut(), 0, &mut len) != NAPI_OK {
        return None;
    }
    if len > max_bytes {
        return None;
    }
    let mut buf = vec![0u8; len + 1];
    let mut copied: usize = 0;
    if napi_get_value_string_utf8(
        env,
        val,
        buf.as_mut_ptr() as *mut c_char,
        buf.len(),
        &mut copied,
    ) != NAPI_OK
    {
        return None;
    }
    if copied != len {
        return None;
    }
    buf.truncate(copied);
    String::from_utf8(buf).ok()
}

unsafe fn read_utf8_string_strict(
    env: napi_env,
    val: napi_value,
    max_bytes: usize,
) -> Option<String> {
    let s = read_utf8_string(env, val, max_bytes)?;
    if s.is_empty() || s.as_bytes().contains(&0) {
        return None;
    }
    Some(s)
}

unsafe fn read_i32(env: napi_env, val: napi_value) -> Option<i32> {
    let mut out = 0i32;
    if napi_get_value_int32(env, val, &mut out) == NAPI_OK {
        Some(out)
    } else {
        None
    }
}

unsafe fn read_f64(env: napi_env, val: napi_value) -> Option<f64> {
    let mut out = 0.0f64;
    if napi_get_value_double(env, val, &mut out) == NAPI_OK {
        Some(out)
    } else {
        None
    }
}

unsafe fn read_bool(env: napi_env, val: napi_value) -> Option<bool> {
    let mut out = false;
    if napi_get_value_bool(env, val, &mut out) == NAPI_OK {
        Some(out)
    } else {
        None
    }
}

unsafe fn read_u8_typedarray(env: napi_env, val: napi_value) -> Option<Vec<u8>> {
    let mut is_ta = false;
    if napi_is_typedarray(env, val, &mut is_ta) != NAPI_OK || !is_ta {
        return None;
    }
    let mut arr_type: c_int = 0;
    let mut length: usize = 0;
    let mut data: *mut c_void = ptr::null_mut();
    let mut ab: napi_value = ptr::null_mut();
    let mut byte_offset: usize = 0;
    if napi_get_typedarray_info(
        env,
        val,
        &mut arr_type,
        &mut length,
        &mut data,
        &mut ab,
        &mut byte_offset,
    ) != NAPI_OK
    {
        return None;
    }
    if arr_type != NAPI_UINT8_ARRAY {
        return None;
    }
    if length == 0 {
        return Some(Vec::new());
    }
    if data.is_null() {
        return None;
    }
    let slice = std::slice::from_raw_parts(data as *const u8, length);
    Some(slice.to_vec())
}

unsafe fn make_u8_typedarray(env: napi_env, bytes: &[u8]) -> napi_value {
    let mut data_ptr: *mut c_void = ptr::null_mut();
    let mut ab: napi_value = ptr::null_mut();
    if napi_create_arraybuffer(env, bytes.len(), &mut data_ptr, &mut ab) != NAPI_OK {
        return make_undefined(env);
    }
    if !bytes.is_empty() && !data_ptr.is_null() {
        ptr::copy_nonoverlapping(bytes.as_ptr(), data_ptr as *mut u8, bytes.len());
    }
    let mut out: napi_value = ptr::null_mut();
    napi_create_typedarray(env, NAPI_UINT8_ARRAY, bytes.len(), ab, 0, &mut out);
    out
}

unsafe fn make_undefined(env: napi_env) -> napi_value {
    let mut out = ptr::null_mut();
    napi_get_undefined(env, &mut out);
    out
}

unsafe fn make_bool(env: napi_env, v: bool) -> napi_value {
    let mut out = ptr::null_mut();
    napi_get_boolean(env, v, &mut out);
    out
}

unsafe fn make_i32(env: napi_env, v: i32) -> napi_value {
    let mut out = ptr::null_mut();
    napi_create_int32(env, v, &mut out);
    out
}

unsafe fn make_i64(env: napi_env, v: i64) -> napi_value {
    let mut out = ptr::null_mut();
    napi_create_int64(env, v, &mut out);
    out
}

unsafe fn make_f64(env: napi_env, v: f64) -> napi_value {
    let mut out = ptr::null_mut();
    napi_create_double(env, v, &mut out);
    out
}

unsafe fn make_string(env: napi_env, s: &str) -> napi_value {
    let mut out = ptr::null_mut();
    napi_create_string_utf8(env, s.as_ptr() as *const c_char, s.len(), &mut out);
    out
}

unsafe fn throw_error(env: napi_env, msg: &str) -> napi_value {
    if let Ok(cmsg) = CString::new(msg) {
        napi_throw_error(env, ptr::null(), cmsg.as_ptr());
    } else {
        napi_throw_error(env, ptr::null(), c"Native error".as_ptr());
    }
    ptr::null_mut()
}

type AsyncCompleteFn<T> =
    Box<dyn FnOnce(napi_env, napi_status, Option<T>) -> Result<napi_value, napi_value>>;

/// Generic safe async work runner for Promise-returning N-API methods.
struct GenericAsyncTask<T> {
    work: napi_async_work,
    deferred: napi_deferred,
    run: Option<Box<dyn FnOnce() -> T + Send>>,
    complete: AsyncCompleteFn<T>,
    result: Option<T>,
}

unsafe extern "C" fn generic_execute<T>(env: napi_env, data: *mut c_void) {
    let _ = env;
    if data.is_null() {
        return;
    }
    let task = &mut *(data as *mut GenericAsyncTask<T>);
    if let Some(run) = task.run.take() {
        task.result = Some(run());
    }
    flush_thread_cache();
}

unsafe extern "C" fn generic_complete<T>(env: napi_env, status: napi_status, data: *mut c_void) {
    if data.is_null() {
        return;
    }
    let task = Box::from_raw(data as *mut GenericAsyncTask<T>);
    match (task.complete)(env, status, task.result) {
        Ok(value) => napi_resolve_deferred(env, task.deferred, value),
        Err(error) => napi_reject_deferred(env, task.deferred, error),
    };
    if !task.work.is_null() {
        napi_delete_async_work(env, task.work);
    }
}

unsafe fn spawn_async_promise<T: Send + 'static>(
    env: napi_env,
    resource_name: &str,
    run: impl FnOnce() -> T + Send + 'static,
    complete: impl FnOnce(napi_env, napi_status, T) -> napi_value + 'static,
    on_queue_fail: impl FnOnce(napi_env, napi_deferred),
) -> napi_value {
    queue_async_work(
        env, resource_name, run,
        move |env, status, result| Ok(match result {
            Some(value) => complete(env, status, value),
            None => make_undefined(env),
        }),
        on_queue_fail,
    )
}

// Keep queue failure separate from completion: each API has its own fallback.
// An absent worker result resolves to undefined for ordinary jobs, but rejects decompression.
unsafe fn queue_async_work<T: Send + 'static>(
    env: napi_env,
    resource_name: &str,
    run: impl FnOnce() -> T + Send + 'static,
    complete: impl FnOnce(napi_env, napi_status, Option<T>) -> Result<napi_value, napi_value> + 'static,
    on_queue_fail: impl FnOnce(napi_env, napi_deferred),
) -> napi_value {
    let mut deferred = ptr::null_mut();
    let mut promise = ptr::null_mut();
    if napi_create_promise(env, &mut deferred, &mut promise) != NAPI_OK {
        return ptr::null_mut();
    }
    let task = Box::new(GenericAsyncTask {
        work: ptr::null_mut(),
        deferred,
        run: Some(Box::new(run)),
        complete: Box::new(complete),
        result: None,
    });
    let raw = Box::into_raw(task);
    let rname = make_string(env, resource_name);
    let mut work = ptr::null_mut();
    let created = napi_create_async_work(
        env,
        ptr::null_mut(),
        rname,
        Some(generic_execute::<T>),
        Some(generic_complete::<T>),
        raw as *mut c_void,
        &mut work,
    );
    (*raw).work = work;
    if created != NAPI_OK || napi_queue_async_work(env, work) != NAPI_OK {
        if !work.is_null() {
            napi_delete_async_work(env, work);
        }
        let boxed = Box::from_raw(raw);
        on_queue_fail(env, boxed.deferred);
    }
    promise
}

unsafe fn spawn_string_promise(
    env: napi_env,
    resource_name: &str,
    run: impl FnOnce() -> String + Send + 'static,
    queue_fallback: &str,
) -> napi_value {
    spawn_async_promise(
        env, resource_name, run,
        |env, _status, out| make_string(env, &out),
        |env, deferred| {
            napi_resolve_deferred(env, deferred, make_string(env, queue_fallback));
        },
    )
}

// ────────────────────────── Phase 1: Core Bridge Exports (18) ──────────────────────────

unsafe fn start_bridge_failure(env: napi_env, reason: &str) -> napi_value {
    make_string(env, &json!({ "ok": false, "diagnostic": format!("stage=bridge; reason={reason}") }).to_string())
}

unsafe fn resolve_start_bridge_failure(env: napi_env, reason: &str) -> napi_value {
    let mut deferred = ptr::null_mut();
    let mut promise = ptr::null_mut();
    if napi_create_promise(env, &mut deferred, &mut promise) != NAPI_OK {
        return ptr::null_mut();
    }
    napi_resolve_deferred(env, deferred, start_bridge_failure(env, reason));
    promise
}

unsafe extern "C" fn napi_start_core(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let config_path = if argc >= 2 {
        read_utf8_string_strict(env, argv[0], core_bridge::MAX_CONFIG_PATH_BYTES)
    } else {
        None
    };
    let tun_fd_arg = if argc >= 2 {
        read_i32(env, argv[1])
    } else {
        None
    };
    let (Some(config_path), Some(tun_fd_arg)) = (config_path, tun_fd_arg) else {
        return resolve_start_bridge_failure(env, "invalid native startup arguments");
    };
    if !validate_config_path(&config_path) {
        return resolve_start_bridge_failure(env, "configuration path is not allowed");
    }
    let Some(dup_fd) = core_ohos::dup_tun_fd_for_start(tun_fd_arg) else {
        return resolve_start_bridge_failure(env, "TUN descriptor duplication failed");
    };
    let ticket = core_ohos::begin_operation();
    spawn_async_promise(
        env,
        "TunBoxStartCore",
        move || core_ohos::execute_start_core(&config_path, dup_fd, ticket),
        |env, status, result| {
            if status != NAPI_OK {
                return start_bridge_failure(env, "native startup worker did not complete");
            }
            make_string(env, &json!(result).to_string())
        },
        |env, deferred| {
            napi_resolve_deferred(env, deferred, start_bridge_failure(env, "native startup worker unavailable"));
        },
    )
}

unsafe extern "C" fn napi_stop_core(env: napi_env, _info: napi_callback_info) -> napi_value {
    let ticket = core_ohos::begin_operation();
    core_ohos::close_tun_template_fd();
    spawn_async_promise(
        env,
        "StopCore",
        move || core_ohos::execute_stop_core(ticket),
        |env, _status, _| make_undefined(env),
        |env, deferred| {
            let msg = make_string(env, "Stop worker unavailable");
            napi_reject_deferred(env, deferred, msg);
        },
    )
}

unsafe extern "C" fn napi_update_network(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let payload = if argc == 2 {
        read_utf8_string_strict(env, argv[0], core_bridge::MAX_CONFIG_PATH_BYTES)
    } else {
        None
    };
    let reset_flows = if argc == 2 {
        read_bool(env, argv[1])
    } else {
        None
    };
    let (Some(payload), Some(reset_flows)) = (payload, reset_flows) else {
        return throw_error(env, "Invalid network snapshot");
    };
    spawn_async_promise(
        env,
        "UpdateNetwork",
        move || core_ohos::execute_update_network(&payload, reset_flows),
        |env, status, ok| make_bool(env, status == NAPI_OK && ok),
        |env, deferred| {
            let val = make_bool(env, false);
            napi_resolve_deferred(env, deferred, val);
        },
    )
}

unsafe fn profile_symbol_call(
    env: napi_env,
    info: napi_callback_info,
    symbol: &'static str,
    rname: &'static str,
    max_len: usize,
    arg_err: &'static str,
    worker_err: &'static str,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let runtime_document = if argc == 2 && symbol == "TunBoxPrepareProfile" {
        match read_bool(env, argv[1]) {
            Some(value) => value,
            None => return throw_error(env, "Expected a runtime validation flag"),
        }
    } else { false };
    let text = if argc == 1 || (argc == 2 && symbol == "TunBoxPrepareProfile") {
        read_utf8_string_strict(env, argv[0], max_len)
    } else {
        None
    };
    let Some(text) = text else {
        return throw_error(env, arg_err);
    };
    spawn_async_promise(
        env,
        rname,
        move || {
            if symbol == "TunBoxPrepareProfile" {
                core_ohos::execute_prepare_profile(&text, runtime_document)
            } else {
                core_ohos::execute_profile_symbol(symbol, &text)
            }
        },
        |env, _status, out| make_string(env, &out),
        move |env, deferred| {
            let msg = make_string(env, worker_err);
            napi_reject_deferred(env, deferred, msg);
        },
    )
}

unsafe extern "C" fn napi_prepare_profile(env: napi_env, info: napi_callback_info) -> napi_value {
    profile_symbol_call(
        env,
        info,
        "TunBoxPrepareProfile",
        "PrepareProfile",
        core_bridge::MAX_PROFILE_BYTES,
        "Profile size out of range",
        "Profile worker unavailable",
    )
}

unsafe extern "C" fn napi_get_profile_base(env: napi_env, info: napi_callback_info) -> napi_value {
    profile_symbol_call(
        env,
        info,
        "TunBoxGetProfileBase",
        "GetProfileBase",
        core_bridge::MAX_CONFIG_PATH_BYTES,
        "Invalid profile path",
        "Profile base worker unavailable",
    )
}

unsafe extern "C" fn napi_decode_yaml(env: napi_env, info: napi_callback_info) -> napi_value {
    profile_symbol_call(
        env,
        info,
        "TunBoxDecodeYaml",
        "DecodeYaml",
        core_bridge::MAX_PROFILE_BYTES,
        "YAML size out of range",
        "Decode worker unavailable",
    )
}

unsafe extern "C" fn napi_get_profile_outbounds(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    profile_symbol_call(
        env,
        info,
        "TunBoxGetProfileOutbounds",
        "GetProfileOutbounds",
        core_bridge::MAX_CONFIG_PATH_BYTES,
        "Invalid profile path",
        "Profile outbounds worker unavailable",
    )
}

unsafe extern "C" fn napi_validate_profile(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<3>(env, info);
    if argc != 3 {
        return throw_error(env, "Invalid validateProfile arguments");
    }
    let Some(text) = read_utf8_string(env, argv[0], core_bridge::MAX_PROFILE_BYTES) else {
        return throw_error(env, "Invalid validateProfile arguments");
    };
    let Some(age_key) = read_utf8_string(env, argv[1], MAX_AGE_KEY_BYTES) else {
        return throw_error(env, "Invalid validateProfile arguments");
    };
    let Some(profile_path) = read_utf8_string(env, argv[2], core_bridge::MAX_CONFIG_PATH_BYTES)
    else {
        return throw_error(env, "Invalid validateProfile arguments");
    };
    if !validate_profile_text(&text) || !validate_config_path(&profile_path) {
        return throw_error(env, "Invalid validateProfile arguments");
    }
    spawn_async_promise(
        env,
        "ValidateProfile",
        move || core_ohos::execute_validate_profile(&text, &age_key, &profile_path),
        |env, _status, out| make_string(env, &out),
        |env, deferred| {
            let msg = make_string(env, "Profile validate worker unavailable");
            napi_reject_deferred(env, deferred, msg);
        },
    )
}

unsafe extern "C" fn napi_fetch_text(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<5>(env, info);
    if argc != 4 && argc != 5 {
        return throw_error(env, "Invalid fetch arguments");
    }
    let Some(url) = read_utf8_string(env, argv[0], core_bridge::MAX_URL_BYTES) else {
        return throw_error(env, "Invalid fetch arguments");
    };
    let Some(ua) = read_utf8_string(env, argv[1], core_bridge::MAX_UA_BYTES) else {
        return throw_error(env, "Invalid fetch arguments");
    };
    let Some(auth) = read_utf8_string(env, argv[2], core_bridge::MAX_AUTH_BYTES) else {
        return throw_error(env, "Invalid fetch arguments");
    };
    let Some(proxy_port) = read_i32(env, argv[3]) else {
        return throw_error(env, "Invalid fetch arguments");
    };
    let physical_net_id = if argc == 5 {
        read_i32(env, argv[4]).unwrap_or(0)
    } else {
        0
    };
    if !validate_fetch_args(&url, &ua, &auth, proxy_port) {
        return throw_error(env, "Invalid fetch arguments");
    }
    spawn_string_promise(
        env,
        "FetchText",
        move || core_ohos::execute_fetch_text(&url, &ua, &auth, proxy_port, physical_net_id),
        "{\"body\":\"\",\"error\":\"fetch worker unavailable\"}",
    )
}

unsafe extern "C" fn napi_is_core_alive(env: napi_env, _info: napi_callback_info) -> napi_value {
    make_bool(env, core_ohos::is_core_alive())
}

unsafe extern "C" fn napi_core_version(env: napi_env, _info: napi_callback_info) -> napi_value {
    make_string(env, &core_ohos::core_version())
}

unsafe extern "C" fn napi_last_error(env: napi_env, _info: napi_callback_info) -> napi_value {
    make_string(env, &core_ohos::last_error())
}

unsafe extern "C" fn napi_attach_tun_fd(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let ok = if argc >= 2 {
        match (read_i32(env, argv[0]), read_i32(env, argv[1])) {
            (Some(fd), Some(mtu)) => core_ohos::attach_tun_fd(fd, mtu),
            _ => false,
        }
    } else {
        false
    };
    make_bool(env, ok)
}

unsafe extern "C" fn napi_set_physical_net_id(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let ok = if argc >= 1 {
        let dns = if argc == 2 { read_utf8_string_strict(env, argv[1], core_bridge::MAX_CONFIG_PATH_BYTES) }
            else { Some("[]".to_owned()) };
        match (read_i32(env, argv[0]), dns) {
            (Some(id), Some(dns)) => core_ohos::set_physical_net_id(id, &dns),
            _ => false,
        }
    } else { false };
    make_bool(env, ok)
}



// ────────────────────────── Phase 2: Rust Logic Exports ──────────────────────────

const MAX_LOGIC_STR_BYTES: usize = 32 * 1024 * 1024;

unsafe fn arg_string<const N: usize>(
    env: napi_env,
    argc: usize,
    argv: &[napi_value; N],
    idx: usize,
) -> String {
    arg_string_limited(env, argc, argv, idx, MAX_LOGIC_STR_BYTES)
}

unsafe fn arg_string_limited(
    env: napi_env, argc: usize, argv: &[napi_value], idx: usize, limit: usize,
) -> String {
    if argc > idx {
        read_utf8_string(env, argv[idx], limit).unwrap_or_default()
    } else {
        String::new()
    }
}

unsafe fn first_string(env: napi_env, info: napi_callback_info) -> String {
    let (argc, argv) = get_args::<1>(env, info);
    arg_string(env, argc, &argv, 0)
}

unsafe fn arg_number(env: napi_env, argc: usize, argv: &[napi_value], idx: usize) -> f64 {
    if argc > idx {
        read_f64(env, argv[idx]).unwrap_or(0.0)
    } else {
        0.0
    }
}

unsafe extern "C" fn napi_backup_encrypt(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let plain = arg_string(env, argc, &argv, 0);
    let pw = arg_string_limited(env, argc, &argv, 1, 4096);
    make_string(env, &backup_crypto::encrypt_json(&plain, &pw))
}

unsafe extern "C" fn napi_backup_encrypt_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let plain = arg_string(env, argc, &argv, 0);
    let pw = arg_string_limited(env, argc, &argv, 1, 4096);
    spawn_string_promise(
        env,
        "BackupEncrypt",
        move || backup_crypto::encrypt_json(&plain, &pw),
        "{\"ok\":false,\"text\":\"\",\"message\":\"加密失败，请重试\",\"err\":\"worker unavailable\"}",
    )
}

unsafe extern "C" fn napi_backup_decrypt(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let envelope = arg_string(env, argc, &argv, 0);
    let pw = arg_string_limited(env, argc, &argv, 1, 4096);
    make_string(env, &backup_crypto::decrypt_json(&envelope, &pw))
}

unsafe extern "C" fn napi_backup_decrypt_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let envelope = arg_string(env, argc, &argv, 0);
    let pw = arg_string_limited(env, argc, &argv, 1, 4096);
    spawn_string_promise(
        env,
        "BackupDecrypt",
        move || backup_crypto::decrypt_json(&envelope, &pw),
        "{\"ok\":false,\"text\":\"\",\"message\":\"解密失败：密码错误或文件已损坏\",\"err\":\"worker unavailable\"}",
    )
}

unsafe extern "C" fn napi_backup_is_encrypted(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let text = first_string(env, info);
    make_bool(env, backup_crypto::is_encrypted(&text))
}

unsafe extern "C" fn napi_http_body_looks_compressed(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<1>(env, info);
    let bytes = if argc >= 1 {
        read_u8_typedarray(env, argv[0]).unwrap_or_default()
    } else {
        Vec::new()
    };
    make_bool(env, http_body_codec::looks_compressed(&bytes))
}

unsafe extern "C" fn napi_http_body_decompress(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<1>(env, info);
    if argc < 1 {
        return throw_error(env, "Expected Uint8Array");
    }
    let Some(bytes) = read_u8_typedarray(env, argv[0]) else {
        return throw_error(env, "Expected Uint8Array");
    };
    if !http_body_codec::looks_compressed(&bytes) {
        return argv[0];
    }
    match http_body_codec::decompress(&bytes) {
        Ok(out) => make_u8_typedarray(env, &out),
        Err(msg) => throw_error(env, &msg),
    }
}

unsafe extern "C" fn napi_http_body_decompress_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<1>(env, info);
    let bytes = if argc > 0 { read_u8_typedarray(env, argv[0]) } else { None };
    let valid = bytes.is_some();
    if let Some(bytes) = bytes {
        if http_body_codec::looks_compressed(&bytes) {
            return queue_async_work(
                env,
                "HttpBodyDecompress",
                move || http_body_codec::decompress(&bytes),
                |env, _status, result| match result {
                    Some(Ok(out)) => Ok(make_u8_typedarray(env, &out)),
                    Some(Err(msg)) => Err(make_string(env, &msg)),
                    None => Err(make_string(env, "async worker failed")),
                },
                |env, deferred| {
                    napi_reject_deferred(env, deferred, make_string(env, "worker unavailable"));
                },
            );
        }
    }
    let mut deferred = ptr::null_mut();
    let mut promise = ptr::null_mut();
    if napi_create_promise(env, &mut deferred, &mut promise) != NAPI_OK {
        return ptr::null_mut();
    }
    if valid {
        napi_resolve_deferred(env, deferred, argv[0]);
    } else {
        napi_reject_deferred(env, deferred, make_string(env, "Expected Uint8Array"));
    }
    promise
}

unsafe extern "C" fn napi_body_dispatch_classify(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let body = first_string(env, info);
    let res = body_dispatch::classify(&body);
    let json = serde_json::to_string(&res).unwrap_or_default();
    make_string(env, &json)
}

unsafe extern "C" fn napi_uri_parse(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let uri = arg_string_limited(env, argc, &argv, 0, 256 * 1024);
    let sub_id = arg_string_limited(env, argc, &argv, 1, 1024);
    let res = uri_node_parser::parse(&uri, &sub_id);
    let json = serde_json::to_string(&res).unwrap_or_default();
    make_string(env, &json)
}

unsafe extern "C" fn napi_uri_parse_batch_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let uris_json = arg_string(env, argc, &argv, 0);
    let sub_id = arg_string_limited(env, argc, &argv, 1, 1024);
    spawn_string_promise(
        env,
        "UriParseBatch",
        move || {
            let uris: Vec<String> = serde_json::from_str(&uris_json).unwrap_or_default();
            let results: Vec<_> = uris
                .iter()
                .map(|uri| uri_node_parser::parse(uri, &sub_id))
                .collect();
            serde_json::to_string(&results).unwrap_or_else(|_| "[]".to_string())
        },
        "[]",
    )
}

unsafe extern "C" fn napi_uri_base64_decode(env: napi_env, info: napi_callback_info) -> napi_value {
    let input = first_string(env, info);
    make_string(env, &uri_node_parser::base64_decode(&input))
}

unsafe extern "C" fn napi_uri_is_base64_text(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let input = first_string(env, info);
    make_bool(env, uri_node_parser::is_base64_text(&input))
}

unsafe extern "C" fn napi_uri_percent_decode(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let input = first_string(env, info);
    make_string(env, &uri_node_parser::percent_decode(&input))
}

unsafe extern "C" fn napi_uri_split_port_hopping(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<1>(env, info);
    let input = arg_string_limited(env, argc, &argv, 0, 4096);
    let (a, b) = uri_node_parser::split_port_hopping(&input);
    let json = serde_json::to_string(&[a, b]).unwrap_or_else(|_| "[\"\",\"\"]".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_smart_score_of(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<3>(env, info);
    let cand_json = arg_string_limited(env, argc, &argv, 0, 65536);
    let now_ms = arg_number(env, argc, &argv, 1);
    let opts_json = arg_string_limited(env, argc, &argv, 2, 65536);
    let cand: NodeCandidate = serde_json::from_str(&cand_json).unwrap_or_default();
    let opts: Option<SelectorOptions> = serde_json::from_str(&opts_json).ok();
    make_f64(env, smart_selector::score_of(&cand, now_ms, opts.as_ref()))
}

unsafe extern "C" fn napi_smart_rank_nodes(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<3>(env, info);
    let list_json = arg_string(env, argc, &argv, 0);
    let now_ms = arg_number(env, argc, &argv, 1);
    let opts_json = arg_string_limited(env, argc, &argv, 2, 65536);
    let list: Vec<NodeCandidate> = serde_json::from_str(&list_json).unwrap_or_default();
    let opts: Option<SelectorOptions> = serde_json::from_str(&opts_json).ok();
    let ranked = smart_selector::rank_nodes(&list, now_ms, opts.as_ref());
    let json = serde_json::to_string(&ranked).unwrap_or_else(|_| "[]".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_smart_next_best_node(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<4>(env, info);
    let cur_json = arg_string_limited(env, argc, &argv, 0, 65536);
    let list_json = arg_string(env, argc, &argv, 1);
    let now_ms = arg_number(env, argc, &argv, 2);
    let opts_json = arg_string_limited(env, argc, &argv, 3, 65536);
    let cur: Option<NodeCandidate> = if cur_json.is_empty() || cur_json == "null" {
        None
    } else {
        serde_json::from_str(&cur_json).ok()
    };
    let list: Vec<NodeCandidate> = serde_json::from_str(&list_json).unwrap_or_default();
    let opts: Option<SelectorOptions> = serde_json::from_str(&opts_json).ok();
    let next = smart_selector::next_best_node(cur.as_ref(), &list, now_ms, opts.as_ref());
    let json = serde_json::to_string(&next).unwrap_or_else(|_| "null".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_smart_failover_allowed(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<4>(env, info);
    let cur_json = arg_string_limited(env, argc, &argv, 0, 65536);
    let consec = arg_number(env, argc, &argv, 1);
    let now_ms = arg_number(env, argc, &argv, 2);
    let opts_json = arg_string_limited(env, argc, &argv, 3, 65536);
    let cur: Option<NodeCandidate> = if cur_json.is_empty() || cur_json == "null" {
        None
    } else {
        serde_json::from_str(&cur_json).ok()
    };
    let opts: Option<SelectorOptions> = serde_json::from_str(&opts_json).ok();
    make_bool(
        env,
        smart_selector::failover_allowed(cur.as_ref(), consec, now_ms, opts.as_ref()),
    )
}

unsafe extern "C" fn napi_smart_mark_success(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let cand_json = arg_string_limited(env, argc, &argv, 0, 65536);
    let now_ms = arg_number(env, argc, &argv, 1);
    let cand: NodeCandidate = serde_json::from_str(&cand_json).unwrap_or_default();
    let res = smart_selector::mark_success(&cand, now_ms);
    let json = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_smart_mark_failure(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<3>(env, info);
    let cand_json = arg_string_limited(env, argc, &argv, 0, 65536);
    let now_ms = arg_number(env, argc, &argv, 1);
    let opts_json = arg_string_limited(env, argc, &argv, 2, 65536);
    let cand: NodeCandidate = serde_json::from_str(&cand_json).unwrap_or_default();
    let opts: Option<SelectorOptions> = serde_json::from_str(&opts_json).ok();
    let res = smart_selector::mark_failure(&cand, now_ms, opts.as_ref());
    let json = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
    make_string(env, &json)
}

// ────────────────────────── Phase 3: YamlMerger / SubConverter / ClashConfigGenerator ──────────────────────────

fn yaml_response<T: serde::Serialize>(key: &str, value: Result<T, YamlError>) -> String {
    match value {
        Ok(data) => json!({ "ok": true, (key): data }),
        Err(YamlError::Node(msg)) => json!({ "ok": false, "kind": "node", "message": msg }),
        Err(YamlError::Merge(msg)) => json!({ "ok": false, "kind": "input", "message": msg }),
    }
    .to_string()
}

const YAML_WORKER_UNAVAILABLE: &str =
    r#"{"ok":false,"kind":"input","message":"worker unavailable"}"#;

unsafe extern "C" fn napi_yaml_sequence_item_names(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let yaml = arg_string(env, argc, &argv, 0);
    let section = arg_string(env, argc, &argv, 1);
    let out = yaml_merger::sequence_item_names(&yaml, &section);
    let json = serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_yaml_extract_section(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let yaml = arg_string(env, argc, &argv, 0);
    let section = arg_string(env, argc, &argv, 1);
    make_string(env, &yaml_merger::extract_section(&yaml, &section))
}

unsafe extern "C" fn napi_yaml_extract_dns_proxy_servers(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let dns_text = first_string(env, info);
    let out = yaml_merger::extract_dns_proxy_servers(&dns_text);
    let json = serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_yaml_extract_dns_policy_pairs(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let dns_text = first_string(env, info);
    let out = yaml_merger::extract_dns_policy_pairs(&dns_text);
    let json = serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_yaml_remove_section(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let yaml = arg_string(env, argc, &argv, 0);
    let section = arg_string(env, argc, &argv, 1);
    make_string(env, &yaml_merger::remove_section(&yaml, &section))
}

unsafe extern "C" fn napi_yaml_proxy_item_groups(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let yaml = first_string(env, info);
    let groups = yaml_merger::proxy_item_groups(&yaml);
    let json = serde_json::to_string(&groups).unwrap_or_else(|_| "[]".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_yaml_parse_proxy_item(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let lines_json = first_string(env, info);
    let lines: Vec<String> = serde_json::from_str(&lines_json).unwrap_or_default();
    let payload = yaml_response("proxy", yaml_merger::parse_proxy_item(&lines));
    make_string(env, &payload)
}

unsafe extern "C" fn napi_yaml_to_yaml(env: napi_env, info: napi_callback_info) -> napi_value {
    let proxies_json = first_string(env, info);
    let proxies: Vec<MergedProxy> = serde_json::from_str(&proxies_json).unwrap_or_default();
    let payload = yaml_response("yaml", yaml_merger::to_yaml(&proxies));
    make_string(env, &payload)
}

unsafe extern "C" fn napi_yaml_merge(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<3>(env, info);
    let yamls_json = arg_string(env, argc, &argv, 0);
    let source_name = arg_string(env, argc, &argv, 1);
    let previous_yaml = arg_string(env, argc, &argv, 2);
    let yamls: Vec<String> = serde_json::from_str(&yamls_json).unwrap_or_default();
    let payload = yaml_response("result", yaml_merger::merge(&yamls, &source_name, &previous_yaml));
    let out = make_string(env, &payload);
    drop(payload);
    drop(yamls);
    flush_thread_cache();
    out
}

unsafe extern "C" fn napi_yaml_parse_all_proxies_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let yaml = first_string(env, info);
    spawn_string_promise(
        env,
        "YamlParseAllProxies",
        move || {
            yaml_response("result", yaml_merger::parse_all_proxies(&yaml))
        },
        YAML_WORKER_UNAVAILABLE,
    )
}

unsafe extern "C" fn napi_yaml_to_yaml_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let proxies_json = first_string(env, info);
    spawn_string_promise(
        env,
        "YamlToYaml",
        move || {
            let proxies: Vec<MergedProxy> = serde_json::from_str(&proxies_json).unwrap_or_default();
            yaml_response("yaml", yaml_merger::to_yaml(&proxies))
        },
        YAML_WORKER_UNAVAILABLE,
    )
}

unsafe extern "C" fn napi_yaml_merge_async(env: napi_env, info: napi_callback_info) -> napi_value {
    let (argc, argv) = get_args::<3>(env, info);
    let yamls_json = arg_string(env, argc, &argv, 0);
    let source_name = arg_string(env, argc, &argv, 1);
    let previous_yaml = arg_string(env, argc, &argv, 2);
    spawn_string_promise(
        env,
        "YamlMerge",
        move || {
            let yamls: Vec<String> = serde_json::from_str(&yamls_json).unwrap_or_default();
            yaml_response("result", yaml_merger::merge(&yamls, &source_name, &previous_yaml))
        },
        YAML_WORKER_UNAVAILABLE,
    )
}

unsafe extern "C" fn napi_sub_convert(env: napi_env, info: napi_callback_info) -> napi_value {
    let text = first_string(env, info);
    let out = sub_converter::convert(&text);
    let json = serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string());
    let js_val = make_string(env, &json);
    drop(json);
    drop(out);
    drop(text);
    flush_thread_cache();
    js_val
}

unsafe extern "C" fn napi_sub_convert_to_json(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let text = first_string(env, info);
    let json = sub_converter::convert_to_json(&text);
    let js_val = make_string(env, &json);
    drop(json);
    drop(text);
    flush_thread_cache();
    js_val
}

unsafe extern "C" fn napi_sub_convert_async(env: napi_env, info: napi_callback_info) -> napi_value {
    let text = first_string(env, info);
    spawn_string_promise(
        env,
        "SubConvert",
        move || {
            let out = sub_converter::convert(&text);
            serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string())
        },
        "{\"count\":0,\"yaml\":\"\",\"error\":\"worker unavailable\"}",
    )
}

unsafe extern "C" fn napi_sub_convert_to_json_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let text = first_string(env, info);
    spawn_string_promise(
        env,
        "SubConvertToJson",
        move || sub_converter::convert_to_json(&text),
        "[]",
    )
}

unsafe extern "C" fn napi_sub_count(env: napi_env, info: napi_callback_info) -> napi_value {
    let text = first_string(env, info);
    make_i32(env, sub_converter::count(&text) as i32)
}

unsafe extern "C" fn napi_clash_generate(env: napi_env, info: napi_callback_info) -> napi_value {
    let req_json = first_string(env, info);
    let req: GenerateRequestDto = serde_json::from_str(&req_json).unwrap_or_default();
    let resp = clash_config_generator::generate(&req);
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
    let js_val = make_string(env, &json);
    drop(json);
    drop(resp);
    drop(req);
    drop(req_json);
    flush_thread_cache();
    js_val
}

unsafe extern "C" fn napi_clash_generate_async(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let req_json = first_string(env, info);
    spawn_string_promise(
        env,
        "ClashGenerate",
        move || {
            let req: GenerateRequestDto = serde_json::from_str(&req_json).unwrap_or_default();
            let resp = clash_config_generator::generate(&req);
            serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string())
        },
        "{\"ok\":false,\"error\":\"worker unavailable\"}",
    )
}

unsafe extern "C" fn napi_clash_validate_yaml_override(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let text = first_string(env, info);
    make_bool(env, clash_config_generator::validate_yaml_override(&text))
}

unsafe extern "C" fn napi_clash_normalize_rule_line(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let rule = first_string(env, info);
    make_string(env, &clash_config_generator::normalize_rule_line(&rule))
}

unsafe extern "C" fn napi_clash_safe_group_url(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let raw = first_string(env, info);
    make_string(env, &clash_config_generator::safe_group_url(&raw))
}

unsafe extern "C" fn napi_clash_clamp_group_interval(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<1>(env, info);
    let sec = if argc >= 1 {
        read_i32(env, argv[0]).unwrap_or(0)
    } else {
        0
    };
    make_i32(env, clash_config_generator::clamp_group_interval(sec))
}

unsafe extern "C" fn napi_clash_normalize_custom_rules(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let values_json = first_string(env, info);
    let values: Vec<String> = serde_json::from_str(&values_json).unwrap_or_default();
    let out = clash_config_generator::normalize_custom_rules(&values);
    let json = serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_string());
    make_string(env, &json)
}

unsafe extern "C" fn napi_clash_validate_custom_rule_detailed(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let rule = first_string(env, info);
    make_string(
        env,
        &clash_config_generator::validate_custom_rule_detailed(&rule),
    )
}

unsafe extern "C" fn napi_clash_debug_domain_match(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let (argc, argv) = get_args::<2>(env, info);
    let domain = arg_string(env, argc, &argv, 0);
    let rules_json = arg_string(env, argc, &argv, 1);
    let rules: Vec<String> = serde_json::from_str(&rules_json).unwrap_or_default();
    make_string(env, &clash_config_generator::debug_domain_match(&domain, &rules))
}

unsafe extern "C" fn napi_clash_proxy_yaml_line(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let node_json = first_string(env, info);
    let node: ProxyNodeDto = serde_json::from_str(&node_json).unwrap_or_default();
    make_string(env, &clash_config_generator::proxy_yaml_line(&node))
}

unsafe extern "C" fn napi_clash_escape_yaml(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let val = first_string(env, info);
    make_string(env, &clash_config_generator::escape_yaml(&val))
}

unsafe extern "C" fn napi_clash_sanitize_file_key(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let name = first_string(env, info);
    make_string(env, &clash_config_generator::sanitize_file_key(&name))
}

unsafe extern "C" fn napi_clash_sanitize_control_chars(
    env: napi_env,
    info: napi_callback_info,
) -> napi_value {
    let val = first_string(env, info);
    make_string(env, &clash_config_generator::sanitize_control_chars(&val))
}

unsafe extern "C" fn napi_sample_process_pss(
    env: napi_env,
    _info: napi_callback_info,
) -> napi_value {
    spawn_async_promise(
        env,
        "SampleProcessPss",
        core_ohos::sample_process_pss_kb,
        |env, status, kb| {
            if status == NAPI_OK && kb > 0 {
                make_i64(env, kb)
            } else {
                make_i64(env, 0)
            }
        },
        |env, deferred| {
            let val = make_i64(env, 0);
            napi_resolve_deferred(env, deferred, val);
        },
    )
}

unsafe extern "C" fn napi_reclaim_native_memory(
    env: napi_env,
    _info: napi_callback_info,
) -> napi_value {
    crate::napi_sys::flush_thread_cache();
    make_bool(env, true)
}

fn prop(name: &'static [u8], method: unsafe extern "C" fn(napi_env, napi_callback_info) -> napi_value) -> napi_property_descriptor {
    napi_property_descriptor {
        utf8name: name.as_ptr() as *const c_char,
        name: ptr::null_mut(),
        method: Some(method),
        getter: None,
        setter: None,
        value: ptr::null_mut(),
        attributes: NAPI_DEFAULT,
        data: ptr::null_mut(),
    }
}

/// OpenHarmony N-API module entry point invoked by `napi_module_register.c`.
///
/// # Safety
/// `env` and `exports` must be valid N-API handles supplied by the ArkTS runtime.
#[no_mangle]
pub unsafe extern "C" fn tunbox_rust_napi_init(env: napi_env, exports: napi_value) -> napi_value {
    configure_low_memory_allocator();
    let desc = [
        // Phase 1: 18 core exports (identical names & signatures to tunbox_core_napi.cpp)
        prop(b"setPhysicalNetId\0", napi_set_physical_net_id),
        prop(b"startCore\0", napi_start_core),
        prop(b"prepareProfile\0", napi_prepare_profile),
        prop(b"getProfileBase\0", napi_get_profile_base),
        prop(b"validateProfile\0", napi_validate_profile),
        prop(b"getProfileOutbounds\0", napi_get_profile_outbounds),
        prop(b"decodeYaml\0", napi_decode_yaml),
        prop(b"fetchText\0", napi_fetch_text),
        prop(b"updateNetwork\0", napi_update_network),
        prop(b"stopCore\0", napi_stop_core),
        prop(b"isCoreAlive\0", napi_is_core_alive),
        prop(b"coreVersion\0", napi_core_version),
        prop(b"lastError\0", napi_last_error),
        prop(b"attachTunFd\0", napi_attach_tun_fd),
        prop(b"sampleProcessPss\0", napi_sample_process_pss),
        prop(b"reclaimNativeMemory\0", napi_reclaim_native_memory),
        // Phase 2: Rust native logic exports
        prop(b"backupEncrypt\0", napi_backup_encrypt),
        prop(b"backupEncryptAsync\0", napi_backup_encrypt_async),
        prop(b"backupDecrypt\0", napi_backup_decrypt),
        prop(b"backupDecryptAsync\0", napi_backup_decrypt_async),
        prop(b"backupIsEncrypted\0", napi_backup_is_encrypted),
        prop(b"httpBodyLooksCompressed\0", napi_http_body_looks_compressed),
        prop(b"httpBodyDecompress\0", napi_http_body_decompress),
        prop(b"httpBodyDecompressAsync\0", napi_http_body_decompress_async),
        prop(b"bodyDispatchClassify\0", napi_body_dispatch_classify),
        prop(b"uriParse\0", napi_uri_parse),
        prop(b"uriParseBatchAsync\0", napi_uri_parse_batch_async),
        prop(b"uriBase64Decode\0", napi_uri_base64_decode),
        prop(b"uriIsBase64Text\0", napi_uri_is_base64_text),
        prop(b"uriPercentDecode\0", napi_uri_percent_decode),
        prop(b"uriSplitPortHopping\0", napi_uri_split_port_hopping),
        prop(b"smartScoreOf\0", napi_smart_score_of),
        prop(b"smartRankNodes\0", napi_smart_rank_nodes),
        prop(b"smartNextBestNode\0", napi_smart_next_best_node),
        prop(b"smartFailoverAllowed\0", napi_smart_failover_allowed),
        prop(b"smartMarkSuccess\0", napi_smart_mark_success),
        prop(b"smartMarkFailure\0", napi_smart_mark_failure),
        // Phase 3: YamlMerger / SubConverter / ClashConfigGenerator exports
        prop(b"yamlSequenceItemNames\0", napi_yaml_sequence_item_names),
        prop(b"yamlExtractSection\0", napi_yaml_extract_section),
        prop(b"yamlExtractDnsProxyServers\0", napi_yaml_extract_dns_proxy_servers),
        prop(b"yamlExtractDnsPolicyPairs\0", napi_yaml_extract_dns_policy_pairs),
        prop(b"yamlRemoveSection\0", napi_yaml_remove_section),
        prop(b"yamlProxyItemGroups\0", napi_yaml_proxy_item_groups),
        prop(b"yamlParseProxyItem\0", napi_yaml_parse_proxy_item),
        prop(b"yamlParseAllProxiesAsync\0", napi_yaml_parse_all_proxies_async),
        prop(b"yamlToYaml\0", napi_yaml_to_yaml),
        prop(b"yamlToYamlAsync\0", napi_yaml_to_yaml_async),
        prop(b"yamlMerge\0", napi_yaml_merge),
        prop(b"yamlMergeAsync\0", napi_yaml_merge_async),
        prop(b"subConvert\0", napi_sub_convert),
        prop(b"subConvertAsync\0", napi_sub_convert_async),
        prop(b"subConvertToJson\0", napi_sub_convert_to_json),
        prop(b"subConvertToJsonAsync\0", napi_sub_convert_to_json_async),
        prop(b"subCount\0", napi_sub_count),
        prop(b"clashGenerate\0", napi_clash_generate),
        prop(b"clashGenerateAsync\0", napi_clash_generate_async),
        prop(b"clashValidateYamlOverride\0", napi_clash_validate_yaml_override),
        prop(b"clashNormalizeRuleLine\0", napi_clash_normalize_rule_line),
        prop(b"clashSafeGroupUrl\0", napi_clash_safe_group_url),
        prop(b"clashClampGroupInterval\0", napi_clash_clamp_group_interval),
        prop(b"clashNormalizeCustomRules\0", napi_clash_normalize_custom_rules),
        prop(b"clashValidateCustomRuleDetailed\0", napi_clash_validate_custom_rule_detailed),
        prop(b"clashDebugDomainMatch\0", napi_clash_debug_domain_match),
        prop(b"clashProxyYamlLine\0", napi_clash_proxy_yaml_line),
        prop(b"clashEscapeYaml\0", napi_clash_escape_yaml),
        prop(b"clashSanitizeFileKey\0", napi_clash_sanitize_file_key),
        prop(b"clashSanitizeControlChars\0", napi_clash_sanitize_control_chars),
    ];
    napi_define_properties(env, exports, desc.len(), desc.as_ptr());
    exports
}
