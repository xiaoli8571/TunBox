//! TunBox native bridge: Concord owns the data plane. Profile import,
//! subscription HTTP helpers run beside it in this crate.

#![allow(unsafe_code, reason = "HarmonyOS native ABI boundary")]
pub const MAX_CONFIG_PATH_BYTES: usize = 4096;
pub const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_URL_BYTES: usize = 8192;
pub const MAX_UA_BYTES: usize = 512;
pub const MAX_AUTH_BYTES: usize = 4096;
pub const MAX_AGE_KEY_BYTES: usize = 512;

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

#[cfg(target_env = "ohos")]
pub mod ohos {
    use super::parse_smaps_rollup_pss_kb;
    use crate::concord_core;
    use crate::napi_sys::{
        flush_thread_cache, HiDebug_NativeMemInfo, NetConnNetHandle, OH_NetConn_BindSocket,
    };
    use std::ffi::{c_char, c_void};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::{Mutex, OnceLock};

    static TUN_TEMPLATE: Mutex<Option<(OwnedFd, u16)>> = Mutex::new(None);

    pub fn close_tun_template_fd() {
        TUN_TEMPLATE.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    fn dlsym_ptr(handle: *mut c_void, symbol: &[u8]) -> *mut c_void {
        // SAFETY: `handle` is valid from `dlopen` and `symbol` is NUL-terminated.
        unsafe { libc::dlsym(handle, symbol.as_ptr() as *const c_char) }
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

    pub fn begin_operation() -> u64 { concord_core::begin_operation() }

    pub(crate) fn execute_start_core(path: &str, tun: Option<(OwnedFd, u16)>, ticket: u64) -> concord_core::StartResult {
        let (fd, mtu) = match tun {
            Some((fd, mtu)) => (Some(fd), Some(mtu)),
            None => (None, None),
        };
        concord_core::start(path, fd, mtu, ticket)
    }

    pub fn execute_stop_core(ticket: u64) { concord_core::stop(ticket); }
    pub fn is_core_alive() -> bool { concord_core::alive() }
    pub fn core_version() -> String { concord_core::core_version() }
    pub fn last_error() -> String { concord_core::last_error() }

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
        concord_core::update_network(payload, reset_flows)
    }

    pub fn execute_profile_symbol(symbol: &str, text: &str) -> String {
        match symbol {
            "TunBoxPrepareProfile" => crate::profile_compat::prepare_profile(text, false),
            "TunBoxGetProfileBase" => crate::profile_compat::get_profile_base(text),
            "TunBoxGetProfileOutbounds" => crate::profile_compat::get_profile_outbounds(text),
            "TunBoxDecodeYaml" => crate::profile_compat::decode_yaml(text),
            _ => String::new(),
        }
    }

    pub fn execute_prepare_profile(text: &str, runtime_document: bool) -> String {
        crate::profile_compat::prepare_profile(text, runtime_document)
    }

    pub fn execute_validate_profile(text: &str, age_key: &str, profile_path: &str) -> String {
        crate::profile_compat::validate_profile(text, age_key, profile_path)
    }

    pub fn execute_fetch_text(
        url: &str,
        user_agent: &str,
        auth_header: &str,
        proxy_port: i32,
        physical_net_id: i32,
    ) -> String {
        crate::subscription_fetch::fetch_text(
            url,
            user_agent,
            auth_header,
            proxy_port,
            physical_net_id,
        )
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
            concord_core::set_physical_network(0, Vec::new());
            return false;
        }
        concord_core::set_physical_network(net_id, servers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
