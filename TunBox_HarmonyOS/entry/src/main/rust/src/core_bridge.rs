//! TunBox native bridge: Meow owns the data plane. The old C ABI is
//! isolated to profile import/validation and subscription HTTP compatibility.

use std::sync::atomic::{AtomicI32, Ordering};

pub const MAX_CONFIG_PATH_BYTES: usize = 4096;
pub const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_URL_BYTES: usize = 8192;
pub const MAX_UA_BYTES: usize = 512;
pub const MAX_AUTH_BYTES: usize = 4096;
pub const MAX_AGE_KEY_BYTES: usize = 512;

/// Decode an 8-byte protect pipe packet: `fd(u32 LE) + seq(u32 LE)`.
/// Returns `(socket_fd, seq)`, or `(-1, -1)` if `fd > i32::MAX`.
pub fn decode_protect_record(encoded: [u8; 8]) -> (i32, i64) {
    let raw_fd = u32::from_le_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
    let seq = u32::from_le_bytes([encoded[4], encoded[5], encoded[6], encoded[7]]) as i64;
    let socket_fd = if raw_fd <= i32::MAX as u32 {
        raw_fd as i32
    } else {
        -1
    };
    (socket_fd, seq)
}

/// Validate config path string: non-empty, <= MAX_CONFIG_PATH_BYTES, no interior NULs.
pub fn validate_config_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= MAX_CONFIG_PATH_BYTES && !path.as_bytes().contains(&0)
}

/// Validate profile text payload: non-empty, <= MAX_PROFILE_BYTES, no interior NULs.
pub fn validate_profile_text(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_PROFILE_BYTES && !text.as_bytes().contains(&0)
}

/// Validate fetch arguments matching the original C++ contract.
pub fn validate_fetch_args(url: &str, user_agent: &str, auth_header: &str, proxy_port: i32) -> bool {
    !url.is_empty()
        && url.len() <= MAX_URL_BYTES
        && !url.as_bytes().contains(&0)
        && user_agent.len() <= MAX_UA_BYTES
        && !user_agent.as_bytes().contains(&0)
        && auth_header.len() <= MAX_AUTH_BYTES
        && !auth_header.as_bytes().contains(&0)
        && (0..=65535).contains(&proxy_port)
}

/// Parse `/proc/self/smaps_rollup` and sum `Pss:` + `SwapPss:` (in KiB),
/// matching OpenHarmony `hidebug.getPss()` semantics without spawning an
/// ArkTS TaskPool worker `EcmaVM`.
pub fn parse_smaps_rollup_pss_kb(content: &str) -> i64 {
    let mut pss_kb: i64 = 0;
    let mut swap_pss_kb: i64 = 0;
    let mut found = false;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("Pss:") {
            if let Some(num_str) = rest.split_whitespace().next() {
                if let Ok(v) = num_str.parse::<i64>() {
                    pss_kb = v;
                    found = true;
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("SwapPss:") {
            if let Some(num_str) = rest.split_whitespace().next() {
                if let Ok(v) = num_str.parse::<i64>() {
                    swap_pss_kb = v;
                    found = true;
                }
            }
        }
    }
    if found {
        pss_kb.saturating_add(swap_pss_kb)
    } else {
        0
    }
}

/// Platform-agnostic physical socket binder state machine (directly unit-tested
/// on Windows host and invoked by the OHOS NAPI layer).
pub struct PhysicalNetState {
    net_id: AtomicI32,
}

impl PhysicalNetState {
    pub const fn new() -> Self {
        Self {
            net_id: AtomicI32::new(-1),
        }
    }

    pub fn current_net_id(&self) -> i32 {
        self.net_id.load(Ordering::SeqCst)
    }

    /// Update physical netId with probe & fail-closed ordering:
    /// - `net_id > 0`: probe first; if probe succeeds, store `net_id` then install `binder_fn_addr`.
    /// - `net_id <= 0`: clear callback (`set_binder(0)`) FIRST, then clear `net_id = -1`.
    pub fn apply<FProbe, FSetBinder>(
        &self,
        net_id: i32,
        binder_fn_addr: usize,
        probe: FProbe,
        set_binder: FSetBinder,
    ) -> bool
    where
        FProbe: FnOnce(i32) -> bool,
        FSetBinder: FnOnce(usize),
    {
        if net_id > 0 {
            if !probe(net_id) {
                return false;
            }
            self.net_id.store(net_id, Ordering::SeqCst);
            set_binder(binder_fn_addr);
            true
        } else {
            // Remove callback before invalidating net_id so concurrent Go DNS
            // resolver dials never observe a stale callback with net_id == -1.
            set_binder(0);
            self.net_id.store(-1, Ordering::SeqCst);
            true
        }
    }
}

impl Default for PhysicalNetState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_env = "ohos")]
pub mod ohos {
    use super::*;
    use crate::meow_native;
    use crate::napi_sys::{flush_thread_cache, hilog_error, HiDebug_NativeMemInfo, NetConnNetHandle, OH_NetConn_BindSocket};
    use std::ffi::{c_char, c_int, c_void, CStr, CString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::{Mutex, OnceLock};

    const COMPAT_LIB: &[u8] = b"libgojni.so\0";
    const CACHE_HOME_DIR: &[u8] = b"/data/storage/el2/base/haps/entry/cache\0";
    const DEFAULT_CONFIG_FILE: &[u8] = b"mihomo_config.yaml\0";
    type InitFn = unsafe extern "C" fn(*mut c_char, *mut c_char);
    type Str1Fn = unsafe extern "C" fn(*mut c_char) -> *mut c_char;
    type ValidateProfileFn = unsafe extern "C" fn(*mut c_char, *mut c_char, *mut c_char) -> *mut c_char;
    type FetchTextFn = unsafe extern "C" fn(*mut c_char, *mut c_char, *mut c_char, c_int) -> *mut c_char;
    type FreeStringFn = unsafe extern "C" fn(*mut c_char);
    struct CoreHandles { handle: *mut c_void }
    // SAFETY: the module handle is retained for the process lifetime.
    unsafe impl Send for CoreHandles {}
    static CORE_MUTEX: Mutex<Option<CoreHandles>> = Mutex::new(None);
    static TUN_TEMPLATE: Mutex<Option<(OwnedFd, u16)>> = Mutex::new(None);

    pub fn close_tun_template_fd() {
        TUN_TEMPLATE.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    fn dlsym_ptr(handle: *mut c_void, symbol: &[u8]) -> *mut c_void {
        // SAFETY: `handle` is valid from `dlopen` and `symbol` is NUL-terminated.
        unsafe { libc::dlsym(handle, symbol.as_ptr() as *const c_char) }
    }

    fn ensure_core_loaded() -> bool {
        let mut guard = CORE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() { return true; }
        let handle = unsafe { libc::dlopen(COMPAT_LIB.as_ptr().cast(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            hilog_error("profile compatibility library unavailable");
            return false;
        }
        let init_ptr = dlsym_ptr(handle, b"TunBoxInit\0");
        if init_ptr.is_null() || dlsym_ptr(handle, b"TunBoxFreeString\0").is_null() {
            unsafe { libc::dlclose(handle); }
            hilog_error("profile compatibility library ABI mismatch");
            return false;
        }
        unsafe {
            let init = std::mem::transmute::<*mut c_void, InitFn>(init_ptr);
            let mut home = CACHE_HOME_DIR.to_vec();
            let mut cfg = DEFAULT_CONFIG_FILE.to_vec();
            init(home.as_mut_ptr().cast(), cfg.as_mut_ptr().cast());
        }
        *guard = Some(CoreHandles { handle });
        true
    }

    fn with_handles<T>(f: impl FnOnce(&CoreHandles) -> T) -> Option<T> {
        if !ensure_core_loaded() {
            return None;
        }
        let guard = match CORE_MUTEX.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.as_ref().map(f)
    }

    fn duplicate(fd: i32) -> Option<OwnedFd> {
        let value = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        (value >= 0).then(|| unsafe { OwnedFd::from_raw_fd(value) })
    }

    pub fn attach_tun_fd(fd: i32, mtu: i32) -> bool {
        if fd < 0 || !(1280..=65535).contains(&mtu) { return false; }
        let Some(owned) = duplicate(fd) else { return false };
        *TUN_TEMPLATE.lock().unwrap_or_else(|e| e.into_inner()) = Some((owned, mtu as u16));
        true
    }

    pub fn dup_tun_fd_for_start(fd: i32) -> Option<Option<(OwnedFd, u16)>> {
        if fd == -1 { return Some(None); }
        if fd < 0 { return None; }
        let guard = TUN_TEMPLATE.lock().unwrap_or_else(|e| e.into_inner());
        let (template, mtu) = guard.as_ref()?;
        Some(Some((duplicate(template.as_raw_fd())?, *mtu)))
    }

    pub fn begin_operation() -> u64 { meow_native::begin_operation() }

    pub fn execute_start_core(path: &str, tun: Option<(OwnedFd, u16)>, ticket: u64) -> bool {
        let (fd, mtu) = match tun {
            Some((fd, mtu)) => (Some(fd), Some(mtu)),
            None => (None, None),
        };
        meow_native::start(path, fd, mtu, ticket)
    }

    pub fn execute_stop_core(ticket: u64) { meow_native::stop(ticket); }
    pub fn is_core_alive() -> bool { meow_native::alive() }
    pub fn core_version() -> String { meow_native::VERSION.to_owned() }
    pub fn last_error() -> String { meow_native::last_error() }

    type GetNativeMemInfoFn = unsafe extern "C" fn(*mut HiDebug_NativeMemInfo);

    fn resolve_hidebug_mem_fn() -> Option<GetNativeMemInfoFn> {
        static HIDEBUG_FN: OnceLock<Option<usize>> = OnceLock::new();
        let addr = *HIDEBUG_FN.get_or_init(|| {
            // SAFETY: loading system NDK library `libohhidebug.so` lazily.
            let handle = unsafe {
                libc::dlopen(
                    c"libohhidebug.so".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            if handle.is_null() {
                return None;
            }
            let sym = dlsym_ptr(handle, b"OH_HiDebug_GetAppNativeMemInfo\0");
            if sym.is_null() {
                None
            } else {
                Some(sym as usize)
            }
        });
        addr.map(|a| unsafe { std::mem::transmute::<usize, GetNativeMemInfoFn>(a) })
    }

    /// Sample current process PSS+SwapPss (in KiB) on a native worker thread
    /// without initializing an ArkTS `taskpool` worker `EcmaVM`.
    pub fn sample_process_pss_kb() -> i64 {
        flush_thread_cache();
        if let Ok(content) = std::fs::read_to_string("/proc/self/smaps_rollup") {
            let kb = parse_smaps_rollup_pss_kb(&content);
            if kb > 0 {
                return kb;
            }
        }
        if let Some(get_mem_info) = resolve_hidebug_mem_fn() {
            let mut info = HiDebug_NativeMemInfo::default();
            // SAFETY: passing valid pointer to `HiDebug_NativeMemInfo`.
            unsafe {
                get_mem_info(&mut info);
            }
            if info.pss > 0 {
                return info.pss as i64;
            }
        }
        0
    }

    pub fn execute_update_network(payload: &str, reset_flows: bool) -> bool {
        meow_native::update_network(payload, reset_flows)
    }

    pub fn execute_profile_symbol(symbol: &str, text: &str) -> String {
        let (Ok(csym), Ok(ctext)) = (CString::new(symbol), CString::new(text)) else {
            return String::new();
        };
        let Some((call_ptr, free_ptr)) = with_handles(|h| {
            let c = dlsym_ptr(h.handle, csym.as_bytes_with_nul());
            let f = dlsym_ptr(h.handle, b"TunBoxFreeString\0");
            (c, f)
        }) else {
            return String::new();
        };
        if call_ptr.is_null() || free_ptr.is_null() {
            return String::new();
        }
        let mut buf = ctext.into_bytes_with_nul();
        // SAFETY: `call_ptr` and `free_ptr` validated non-null and match Go c-shared string ABI.
        unsafe {
            let call = std::mem::transmute::<*mut c_void, Str1Fn>(call_ptr);
            let release = std::mem::transmute::<*mut c_void, FreeStringFn>(free_ptr);
            let res = call(buf.as_mut_ptr() as *mut c_char);
            if res.is_null() {
                return String::new();
            }
            let out = CStr::from_ptr(res).to_string_lossy().into_owned();
            release(res);
            out
        }
    }

    pub fn execute_validate_profile(text: &str, age_key: &str, profile_path: &str) -> String {
        let (Ok(ctext), Ok(ckey), Ok(cpath)) = (
            CString::new(text),
            CString::new(age_key),
            CString::new(profile_path),
        ) else {
            return String::new();
        };
        let Some((call_ptr, free_ptr)) = with_handles(|h| {
            let c = dlsym_ptr(h.handle, b"TunBoxValidateProfile\0");
            let f = dlsym_ptr(h.handle, b"TunBoxFreeString\0");
            (c, f)
        }) else {
            return String::new();
        };
        if call_ptr.is_null() || free_ptr.is_null() {
            return String::new();
        }
        let mut b_text = ctext.into_bytes_with_nul();
        let mut b_key = ckey.into_bytes_with_nul();
        let mut b_path = cpath.into_bytes_with_nul();
        // SAFETY: validated non-null Go c-shared symbols.
        unsafe {
            let call = std::mem::transmute::<*mut c_void, ValidateProfileFn>(call_ptr);
            let release = std::mem::transmute::<*mut c_void, FreeStringFn>(free_ptr);
            let res = call(
                b_text.as_mut_ptr() as *mut c_char,
                b_key.as_mut_ptr() as *mut c_char,
                b_path.as_mut_ptr() as *mut c_char,
            );
            if res.is_null() {
                return String::new();
            }
            let out = CStr::from_ptr(res).to_string_lossy().into_owned();
            release(res);
            out
        }
    }

    pub fn execute_fetch_text(
        url: &str,
        user_agent: &str,
        auth_header: &str,
        proxy_port: i32,
    ) -> String {
        let (Ok(curl), Ok(cua), Ok(cauth)) = (
            CString::new(url),
            CString::new(user_agent),
            CString::new(auth_header),
        ) else {
            return String::new();
        };
        let Some((fetch_ptr, free_ptr)) = with_handles(|h| {
            let c = dlsym_ptr(h.handle, b"TunBoxFetchText\0");
            let f = dlsym_ptr(h.handle, b"TunBoxFreeString\0");
            (c, f)
        }) else {
            return String::new();
        };
        if fetch_ptr.is_null() || free_ptr.is_null() {
            return String::new();
        }
        let mut b_url = curl.into_bytes_with_nul();
        let mut b_ua = cua.into_bytes_with_nul();
        let mut b_auth = cauth.into_bytes_with_nul();
        // SAFETY: validated non-null Go c-shared symbols.
        unsafe {
            let fetch = std::mem::transmute::<*mut c_void, FetchTextFn>(fetch_ptr);
            let release = std::mem::transmute::<*mut c_void, FreeStringFn>(free_ptr);
            let res = fetch(
                b_url.as_mut_ptr() as *mut c_char,
                b_ua.as_mut_ptr() as *mut c_char,
                b_auth.as_mut_ptr() as *mut c_char,
                proxy_port as c_int,
            );
            if res.is_null() {
                return String::new();
            }
            let out = CStr::from_ptr(res).to_string_lossy().into_owned();
            release(res);
            out
        }
    }

    fn can_bind_physical_network(net_id: i32) -> bool {
        // SAFETY: probing socket creation and binding on HarmonyOS NetConn.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return false;
        }
        let mut handle = NetConnNetHandle { net_id };
        // SAFETY: valid fd and `NetConnNetHandle` pointer.
        let result = unsafe { OH_NetConn_BindSocket(fd, &mut handle) };
        // SAFETY: closing probe socket fd.
        unsafe {
            libc::close(fd);
        }
        result == 0
    }

    pub fn set_physical_net_id(net_id: i32, dns_json: &str) -> bool {
        let Ok(servers) = serde_json::from_str::<Vec<String>>(dns_json) else { return false };
        if net_id > 0 && !can_bind_physical_network(net_id) {
            meow_native::set_physical_network(0, Vec::new());
            return false;
        }
        meow_native::set_physical_network(net_id, servers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn protect_record_decoding() {
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&42u32.to_le_bytes());
        buf[4..8].copy_from_slice(&999u32.to_le_bytes());
        assert_eq!(decode_protect_record(buf), (42, 999));

        // Out-of-range fd > i32::MAX yields -1
        buf[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        buf[4..8].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(decode_protect_record(buf), (-1, 7));
    }

    #[test]
    fn physical_socket_lifecycle_fail_closed_and_cleanup_order() {
        let state = PhysicalNetState::new();
        let events: RefCell<Vec<String>> = RefCell::new(Vec::new());

        // 1. Probe failure must NOT install binder or update net_id
        let ok = state.apply(
            100,
            0xdead_beef,
            |_| false,
            |addr| events.borrow_mut().push(format!("binder:{addr:#x}")),
        );
        assert!(!ok);
        assert_eq!(state.current_net_id(), -1);
        assert!(events.borrow().is_empty());

        // 2. Valid probe stores net_id BEFORE installing binder
        let ok = state.apply(
            101,
            0xdead_beef,
            |id| id == 101,
            |addr| {
                assert_eq!(state.current_net_id(), 101);
                events.borrow_mut().push(format!("binder:{addr:#x}"));
            },
        );
        assert!(ok);
        assert_eq!(state.current_net_id(), 101);

        // 3. Cleanup (net_id <= 0) removes callback BEFORE clearing net_id
        let ok = state.apply(
            -1,
            0xdead_beef,
            |_| unreachable!("probe must not run on cleanup"),
            |addr| {
                assert_eq!(addr, 0);
                // net_id is still 101 at the moment set_binder(0) runs
                assert_eq!(state.current_net_id(), 101);
                events.borrow_mut().push("binder:0".to_string());
            },
        );
        assert!(ok);
        assert_eq!(state.current_net_id(), -1);
        assert_eq!(
            *events.borrow(),
            vec!["binder:0xdeadbeef".to_string(), "binder:0".to_string()]
        );
    }

    #[test]
    fn argument_validators() {
        assert!(!validate_config_path(""));
        assert!(!validate_config_path("a\0b"));
        assert!(validate_config_path("/data/storage/el2/base/haps/entry/cache/mihomo.yaml"));
        assert!(validate_fetch_args("https://example.com", "Clash", "", 0));
        assert!(!validate_fetch_args("", "Clash", "", 0));
        assert!(!validate_fetch_args("https://example.com", "Clash", "", 70000));
        let sample = "Rss:               38400 kB\nPss:               30108 kB\nShared_Clean:       6000 kB\nSwapPss:           12400 kB\n";
        assert_eq!(parse_smaps_rollup_pss_kb(sample), 42508);
        assert_eq!(parse_smaps_rollup_pss_kb(""), 0);
    }
}
