#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessMemory {
    pub rss_anon_bytes: Option<u64>,
    pub rss_file_bytes: Option<u64>,
    pub rss_shmem_bytes: Option<u64>,
    pub physical_footprint_bytes: Option<u64>,
    pub private_commit_bytes: Option<u64>,
    pub native_heap_in_use_bytes: Option<u64>,
    pub native_heap_reserved_bytes: Option<u64>,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn status_memory(status: &str) -> (u64, ProcessMemory) {
    (
        status_bytes(status, "VmRSS:").unwrap_or(0),
        ProcessMemory {
            rss_anon_bytes: status_bytes(status, "RssAnon:"),
            rss_file_bytes: status_bytes(status, "RssFile:"),
            rss_shmem_bytes: status_bytes(status, "RssShmem:"),
            ..Default::default()
        },
    )
}

pub fn process_memory() -> (u64, ProcessMemory) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let (rss, details) = std::fs::read_to_string("/proc/self/status")
            .map(|status| status_memory(&status))
            .unwrap_or_default();
        #[cfg(target_os = "android")]
        let details = ProcessMemory {
            // SAFETY: Bionic returns the calling process's allocator statistics by value.
            native_heap_in_use_bytes: Some(unsafe { libc::mallinfo() }.uordblks as u64),
            ..details
        };
        (rss, details)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: A null zone requests all zones. The output contains only integer fields.
        let heap = unsafe {
            let mut heap: libc::malloc_statistics_t = std::mem::zeroed();
            libc::malloc_zone_statistics(std::ptr::null_mut(), &mut heap);
            heap
        };
        (
            resident_memory(),
            ProcessMemory {
                physical_footprint_bytes: process_memory_footprint(),
                native_heap_in_use_bytes: Some(heap.size_in_use as u64),
                native_heap_reserved_bytes: Some(heap.size_allocated as u64),
                ..Default::default()
            },
        )
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
            Threading::GetCurrentProcess,
        };
        // SAFETY: The extended integer counters have the base layout as a prefix and cb is their full size.
        unsafe {
            let mut info: PROCESS_MEMORY_COUNTERS_EX = std::mem::zeroed();
            info.cb = std::mem::size_of_val(&info) as u32;
            if K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                std::ptr::from_mut(&mut info).cast(),
                info.cb,
            ) != 0
            {
                return (
                    info.WorkingSetSize as u64,
                    ProcessMemory {
                        private_commit_bytes: Some(info.PrivateUsage as u64),
                        ..Default::default()
                    },
                );
            }
        }
        (resident_memory(), ProcessMemory::default())
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "android",
        windows
    )))]
    (resident_memory(), ProcessMemory::default())
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn status_bytes(status: &str, key: &str) -> Option<u64> {
    let line = status.lines().find_map(|line| line.strip_prefix(key))?;
    let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
    kib.checked_mul(1024)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn resident_memory() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| status_bytes(&status, "VmRSS:"))
        .unwrap_or(0)
}

#[cfg(target_os = "macos")]
pub fn resident_memory() -> u64 {
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: all-zero is a valid `proc_taskinfo`, and the kernel fills at most `size` bytes.
    unsafe {
        let mut info: libc::proc_taskinfo = std::mem::zeroed();
        let pid = std::process::id() as libc::c_int;
        let out = std::ptr::from_mut(&mut info).cast();
        let written = libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, out, size);
        if written == size {
            info.pti_resident_size
        } else {
            0
        }
    }
}

#[cfg(windows)]
fn windows_working_set_bytes() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: all-zero is a valid counters struct and `cb` carries its real size.
    unsafe {
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let ok = K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb);
        (ok != 0).then_some(counters.WorkingSetSize as u64)
    }
}

#[cfg(windows)]
pub fn resident_memory() -> u64 {
    windows_working_set_bytes().unwrap_or(0)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub fn resident_memory() -> u64 {
    0
}

/// Parses the resident-set page count (2nd field) from Linux `/proc/self/statm`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_statm_rss(bytes: &[u8], page_size: u64) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    let pages: u64 = text.split_ascii_whitespace().nth(1)?.parse().ok()?;
    pages.checked_mul(page_size)
}

/// Parses a Linux cgroup memory integer (`"max"` maps to `u64::MAX`), matching
/// `sing/common/memory/memory_linux.go:106-116`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_cgroup_uint(text: &str) -> Option<u64> {
    let text = text.trim();
    if text == "max" {
        return Some(u64::MAX);
    }
    text.parse().ok()
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
const CGROUP_LIMITS: [(&str, &str); 2] = [
    ("memory.max", "memory.current"),
    (
        "memory/memory.limit_in_bytes",
        "memory/memory.usage_in_bytes",
    ),
];

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn read_cgroup_limit(path: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| parse_cgroup_uint(&text))
        .filter(|&limit| limit != u64::MAX)
}

/// Resolves available bytes from Linux cgroup v2/v1 or `meminfo`, matching
/// `sing/common/memory/memory_linux.go:82-104`: a finite cgroup limit with unreadable usage
/// returns `Some(0)` rather than falling back to host `MemAvailable`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn available_memory_in(
    cgroup_root: &std::path::Path,
    meminfo_path: &std::path::Path,
) -> Option<u64> {
    for (limit_rel, usage_rel) in CGROUP_LIMITS {
        if let Some(limit) = read_cgroup_limit(&cgroup_root.join(limit_rel)) {
            let usage = std::fs::read_to_string(cgroup_root.join(usage_rel))
                .ok()
                .and_then(|text| parse_cgroup_uint(&text));
            return Some(match usage {
                Some(usage) if limit > usage => limit - usage,
                _ => 0,
            });
        }
    }
    let meminfo = std::fs::read_to_string(meminfo_path).ok()?;
    parse_meminfo_available(&meminfo)
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_meminfo_available(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?;
    let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
    kib.checked_mul(1024)
}

/// Process physical memory footprint for memory-pressure decisions, matching
/// `sing/common/memory` (`statm` RSS on Linux/Android, `TASK_VM_INFO.phys_footprint` on Apple,
/// `WorkingSetSize` on Windows). Kept separate from [`resident_memory`] so `core.stats.rss`
/// keeps its existing reporting semantics. Returns `None` when the OS query fails.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn process_memory_footprint() -> Option<u64> {
    use std::io::Read;

    let mut file = std::fs::File::open("/proc/self/statm").ok()?;
    let mut buf = [0u8; 128];
    let read = file.read(&mut buf).ok()?;
    // SAFETY: `sysconf(_SC_PAGESIZE)` takes a plain constant and has no pointer arguments.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = u64::try_from(page_size).ok()?;
    parse_statm_rss(buf.get(..read).unwrap_or_default(), page_size)
}

#[cfg(target_vendor = "apple")]
pub fn process_memory_footprint() -> Option<u64> {
    const TASK_VM_INFO: u32 = 22;

    // Prefix of `struct task_vm_info` through rev1 (`phys_footprint`) from `<mach/task_info.h>`.
    #[repr(C)]
    struct TaskVmInfoRev1 {
        virtual_size: u64,
        region_count: i32,
        page_size: i32,
        resident_size: u64,
        resident_size_peak: u64,
        device: u64,
        device_peak: u64,
        internal: u64,
        internal_peak: u64,
        external: u64,
        external_peak: u64,
        reusable: u64,
        reusable_peak: u64,
        purgeable_volatile_pmap: u64,
        purgeable_volatile_resident: u64,
        purgeable_volatile_virtual: u64,
        compressed: u64,
        compressed_peak: u64,
        compressed_lifetime: u64,
        phys_footprint: u64,
    }

    unsafe extern "C" {
        fn mach_task_self() -> u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut i32,
            task_info_out_cnt: *mut u32,
        ) -> i32;
    }

    const REV1_COUNT: u32 =
        (std::mem::size_of::<TaskVmInfoRev1>() / std::mem::size_of::<u32>()) as u32;

    // SAFETY: all-zero is a valid `TaskVmInfoRev1`, and `REV1_COUNT` matches its exact size in
    // 32-bit `natural_t` words.
    unsafe {
        let mut info: TaskVmInfoRev1 = std::mem::zeroed();
        let mut count = REV1_COUNT;
        let kr = task_info(
            mach_task_self(),
            TASK_VM_INFO,
            std::ptr::from_mut(&mut info).cast(),
            &raw mut count,
        );
        (kr == 0 && count >= REV1_COUNT).then_some(info.phys_footprint)
    }
}

#[cfg(windows)]
pub fn process_memory_footprint() -> Option<u64> {
    windows_working_set_bytes()
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
pub fn process_memory_footprint() -> Option<u64> {
    None
}

#[cfg(any(target_os = "ios", test))]
fn apple_available_from(value: usize) -> Option<u64> {
    Some(value as u64)
}

#[cfg(target_os = "ios")]
fn resolve_os_proc_available_memory() -> Option<unsafe extern "C" fn() -> libc::size_t> {
    // SAFETY: `dlsym` is given a NUL-terminated symbol name; `os_proc_available_memory` takes
    // no arguments and returns `size_t` (jetsam headroom on iOS; macOS desktop exports a stub
    // that always returns 0, so macOS deliberately uses the unsupported branch below).
    unsafe {
        let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"os_proc_available_memory".as_ptr());
        if symbol.is_null() {
            None
        } else {
            Some(std::mem::transmute::<
                *mut libc::c_void,
                unsafe extern "C" fn() -> libc::size_t,
            >(symbol))
        }
    }
}

/// Memory currently available to this process before OS/cgroup pressure, matching
/// `sing/common/memory` (`Available()`). Returns `Some(0)` when memory is exhausted (including
/// iOS `os_proc_available_memory() == 0` and finite Linux cgroups with unreadable usage), and
/// `None` when the platform exposes no figure or a read fails. Ordinary macOS desktop has none:
/// its `os_proc_available_memory` stub returns 0.
/// Linux/Android read the root cgroup paths and `/proc/meminfo`, matching
/// `sing/common/memory/memory_linux.go:56-67` (non-root cgroup paths and `RLIMIT` are not read).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn available_memory() -> Option<u64> {
    available_memory_in(
        std::path::Path::new("/sys/fs/cgroup"),
        std::path::Path::new("/proc/meminfo"),
    )
}

#[cfg(windows)]
pub fn available_memory() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    // SAFETY: all-zero is a valid `MEMORYSTATUSEX` and `dwLength` carries its exact size.
    unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) != 0 {
            Some(status.ullAvailPhys)
        } else {
            None
        }
    }
}

#[cfg(target_os = "ios")]
pub fn available_memory() -> Option<u64> {
    let func = resolve_os_proc_available_memory()?;
    // SAFETY: `os_proc_available_memory` takes no arguments and returns available bytes (`0` is
    // a valid exhausted-memory reading on iOS).
    apple_available_from(unsafe { func() })
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "ios", windows)))]
pub fn available_memory() -> Option<u64> {
    None
}

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
fn purge_jemalloc() -> libc::c_int {
    // Flush the calling thread's tcache if the user enabled tcache via `_RJEM_MALLOC_CONF`.
    // Returns `EFAULT` when `tcache:false`, which is harmless.
    // SAFETY: `thread.tcache.flush` is NUL-terminated and neither reads nor writes buffers.
    unsafe {
        let _ = tikv_jemalloc_sys::mallctl(
            c"thread.tcache.flush".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        );
    }
    // `4096` is `MALLCTL_ARENAS_ALL` (`jemalloc_macros.h.in`), purging all arenas.
    // SAFETY: `arena.4096.purge` is NUL-terminated and neither reads nor writes buffers.
    unsafe {
        tikv_jemalloc_sys::mallctl(
            c"arena.4096.purge".as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    }
}

pub fn release_free_memory() {
    #[cfg(target_vendor = "apple")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        // SAFETY: a null zone stands for all of them, and a goal of 0 for all they can return.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `malloc_trim` takes no pointers.
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
    {
        let _ = purge_jemalloc();
    }
    #[cfg(target_os = "android")]
    {
        // The libc stub of API 24 and 25 has no `mallopt`, and a direct reference would fail to load there.
        type Mallopt = unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int;
        const M_PURGE: libc::c_int = -101;
        // SAFETY: `dlsym` is given a NUL-terminated name; `mallopt` takes plain integers.
        unsafe {
            let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"mallopt".as_ptr());
            if !symbol.is_null() {
                std::mem::transmute::<*mut libc::c_void, Mallopt>(symbol)(M_PURGE, 0);
            }
        }
    }
}

/// Disables transparent huge pages for this process on Linux glibc so per-thread malloc arenas do
/// not fault 2 MiB pages for small allocations. Inherited across `fork`/`exec`.
pub fn disable_thp() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: `PR_SET_THP_DISABLE` takes plain integer flags on the calling process's `mm_struct`.
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_fields_distinguish_zero_from_unavailable() {
        let (rss, details) = status_memory(
            "VmRSS: 7 kB\nRssAnon: 0 kB\nRssFile: 7 kB\nRssShmem: 18446744073709551615 kB\n",
        );
        assert_eq!(rss, 7168);
        assert_eq!(details.rss_anon_bytes, Some(0));
        assert_eq!(details.rss_file_bytes, Some(7168));
        assert_eq!(details.rss_shmem_bytes, None);
        assert_eq!(status_memory("RssAnon: ?"), (0, ProcessMemory::default()));
    }

    #[test]
    fn rss_is_read_from_the_status_file() {
        let status = "Name:\tcore\nVmPeak:\t 200 kB\nVmRSS:\t   1234 kB\nThreads:\t4\n";
        assert_eq!(status_bytes(status, "VmRSS:"), Some(1234 * 1024));
        assert_eq!(status_bytes("Name:\tcore\n", "VmRSS:"), None);
    }

    #[test]
    fn statm_cgroup_and_meminfo_production_paths_match_kernel_formats() {
        assert_eq!(
            parse_statm_rss(b"12345 678 200 10 0 400 0\n", 4096),
            Some(678 * 4096)
        );
        assert_eq!(parse_statm_rss(b"12345\n", 4096), None);

        let dir = tempfile::tempdir().unwrap();
        let cg = dir.path().join("cgroup");
        let v1 = cg.join("memory");
        std::fs::create_dir_all(&v1).unwrap();
        let meminfo = dir.path().join("meminfo");
        std::fs::write(
            &meminfo,
            "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n",
        )
        .unwrap();

        std::fs::write(cg.join("memory.max"), "max\n").unwrap();
        std::fs::write(v1.join("memory.limit_in_bytes"), format!("{}\n", u64::MAX)).unwrap();
        assert_eq!(available_memory_in(&cg, &meminfo), Some(8192000 * 1024));

        let missing = dir.path().join("missing-meminfo");
        let unreadable_v2 = dir.path().join("cg-dir");
        std::fs::create_dir_all(unreadable_v2.join("memory.max")).unwrap();
        assert_eq!(available_memory_in(&unreadable_v2, &missing), None);

        let limit_64: u64 = 12 * (1 << 30);
        let usage_64: u64 = 4 * (1 << 30);
        std::fs::write(v1.join("memory.limit_in_bytes"), format!("{limit_64}\n")).unwrap();
        std::fs::write(v1.join("memory.usage_in_bytes"), format!("{usage_64}\n")).unwrap();
        assert_eq!(
            available_memory_in(&cg, &meminfo),
            Some(limit_64 - usage_64)
        );

        std::fs::write(cg.join("memory.max"), "104857600\n").unwrap();
        std::fs::write(cg.join("memory.current"), "41943040\n").unwrap();
        assert_eq!(available_memory_in(&cg, &meminfo), Some(62914560));

        std::fs::write(cg.join("memory.current"), "200000000\n").unwrap();
        assert_eq!(available_memory_in(&cg, &meminfo), Some(0));

        std::fs::write(cg.join("memory.current"), "not-a-number\n").unwrap();
        assert_eq!(available_memory_in(&cg, &meminfo), Some(0));
        std::fs::remove_file(cg.join("memory.current")).unwrap();
        assert_eq!(available_memory_in(&cg, &meminfo), Some(0));

        assert_eq!(apple_available_from(0), Some(0));
        assert_eq!(apple_available_from(4096), Some(4096));
        assert_eq!(parse_meminfo_available("MemTotal: 100 kB\n"), None);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn the_running_test_has_resident_memory() {
        assert!(resident_memory() > 1024 * 1024);
        assert!(process_memory_footprint().is_some_and(|bytes| bytes > 1024 * 1024));
        #[cfg(any(target_os = "linux", windows))]
        assert!(available_memory().is_some_and(|bytes| bytes > 0));
        #[cfg(target_os = "macos")]
        assert_eq!(available_memory(), None);
        release_free_memory();
    }

    #[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "musl"))]
    #[test]
    fn release_free_memory_purges_jemalloc_dirty_pages() {
        fn read_rss_anon() -> u64 {
            let status =
                std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
            let line = status
                .lines()
                .find_map(|line| line.strip_prefix("RssAnon:"))
                .expect("RssAnon line present");
            let kib: u64 = line
                .split_whitespace()
                .next()
                .expect("RssAnon value")
                .parse()
                .expect("RssAnon integer");
            kib * 1024
        }

        fn set_dirty_decay(ms: libc::ssize_t) -> libc::ssize_t {
            let mut arena: libc::c_uint = 0;
            let mut arena_len = std::mem::size_of::<libc::c_uint>();
            // SAFETY: `arena` is a valid `c_uint` matching `arena_len`.
            let rc_arena = unsafe {
                tikv_jemalloc_sys::mallctl(
                    c"thread.arena".as_ptr(),
                    std::ptr::from_mut(&mut arena).cast(),
                    &raw mut arena_len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            assert_eq!(rc_arena, 0, "thread.arena mallctl failed");
            let mut prev: libc::ssize_t = 0;
            let mut prev_len = std::mem::size_of::<libc::ssize_t>();
            let mut next = ms;
            let key = std::ffi::CString::new(format!("arena.{arena}.dirty_decay_ms"))
                .expect("valid mallctl name");
            // SAFETY: both pointers refer to valid `ssize_t` values matching the passed lengths.
            let rc_arena_decay = unsafe {
                tikv_jemalloc_sys::mallctl(
                    key.as_ptr(),
                    std::ptr::from_mut(&mut prev).cast(),
                    &raw mut prev_len,
                    std::ptr::from_mut(&mut next).cast(),
                    std::mem::size_of::<libc::ssize_t>(),
                )
            };
            assert_eq!(
                rc_arena_decay, 0,
                "arena.{arena}.dirty_decay_ms mallctl failed"
            );
            prev
        }

        struct DecayGuard(libc::ssize_t);
        impl Drop for DecayGuard {
            fn drop(&mut self) {
                let _ = set_dirty_decay(self.0);
            }
        }

        let _guard = DecayGuard(set_dirty_decay(60_000));
        assert_eq!(purge_jemalloc(), 0);
        let baseline = read_rss_anon();

        // Allocate 32 x 512 KiB (16 MiB), below jemalloc's 8 MiB oversize_threshold and above
        // 32 KiB tcache_max, so freed pages land directly in arena dirty extents.
        const BLOCKS: usize = 32;
        const BLOCK_SIZE: usize = 512 * 1024;
        let mut ptrs = Vec::with_capacity(BLOCKS);
        for _ in 0..BLOCKS {
            // SAFETY: non-zero allocation size; result is checked for null before use.
            let ptr = unsafe { tikv_jemalloc_sys::malloc(BLOCK_SIZE) }.cast::<u8>();
            assert!(!ptr.is_null(), "jemalloc allocation failed");
            for offset in (0..BLOCK_SIZE).step_by(4096) {
                // SAFETY: `offset < BLOCK_SIZE` lies within the allocated block.
                unsafe {
                    ptr.add(offset).write_volatile(0xA5);
                }
            }
            ptrs.push(ptr);
        }
        for ptr in ptrs {
            // SAFETY: each pointer came from `tikv_jemalloc_sys::malloc` and is freed once.
            unsafe {
                tikv_jemalloc_sys::free(ptr.cast());
            }
        }

        let after_free = read_rss_anon();
        assert!(
            after_free >= baseline + 12 * 1024 * 1024,
            "expected jemalloc dirty pages to stay resident before purge: baseline={baseline} after_free={after_free}"
        );

        release_free_memory();
        let after_purge = read_rss_anon();
        assert!(
            after_free.saturating_sub(after_purge) >= 8 * 1024 * 1024,
            "expected release_free_memory() to purge jemalloc dirty pages: after_free={after_free} after_purge={after_purge}"
        );
    }

    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    #[test]
    fn disable_thp_is_a_no_op_off_linux_gnu() {
        disable_thp();
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn disable_thp_prevents_huge_pages_on_new_mappings() {
        const CHILD: &str = "CONCORD_TEST_DISABLE_THP_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD, "1")
                .args([
                    "--exact",
                    "mem::tests::disable_thp_prevents_huge_pages_on_new_mappings",
                    "--test-threads=1",
                ])
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stdout}\n{stderr}");
            assert!(
                stdout.contains("test result: ok. 1 passed; 0 failed;"),
                "child did not run the assertion body: {stdout}\n{stderr}"
            );
            return;
        }
        disable_thp();
        // SAFETY: `PR_GET_THP_DISABLE` reads a process flag and takes no pointers.
        let disabled = unsafe { libc::prctl(libc::PR_GET_THP_DISABLE, 0, 0, 0, 0) };
        assert_eq!(disabled, 1);

        // Allocate a fresh 4 MiB mapping so an aligned 2 MiB slice mirrors glibc's
        // `alloc_new_heap` (`madvise(MADV_HUGEPAGE)` + first-byte touch) without reusing an
        // arena pre-faulted by `libtest` before `disable_thp()`.
        const WINDOW: usize = 2 << 20;
        const MAP_LEN: usize = WINDOW * 2;
        // SAFETY: fresh private anonymous mapping of `MAP_LEN` bytes.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                MAP_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(raw, libc::MAP_FAILED);
        let base = raw as usize;
        let aligned = (base + WINDOW - 1) & !(WINDOW - 1);
        // SAFETY: `[aligned, aligned + WINDOW)` lies wholly within `[raw, raw + MAP_LEN)`.
        unsafe {
            libc::madvise(aligned as *mut libc::c_void, WINDOW, libc::MADV_HUGEPAGE);
            std::ptr::write_volatile(aligned as *mut u8, 1);
        }

        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut inside = false;
        let (mut huge, mut eligible, mut rss) = (None, None, None);
        for line in smaps.lines() {
            let range = line.split_whitespace().next().unwrap_or_default();
            if let Some((lo, hi)) = range.split_once('-')
                && let (Ok(lo), Ok(hi)) =
                    (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
            {
                inside = (lo..hi).contains(&aligned);
                continue;
            }
            if inside {
                if let Some(rest) = line.strip_prefix("AnonHugePages:") {
                    huge = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok());
                } else if let Some(rest) = line.strip_prefix("THPeligible:") {
                    eligible = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok());
                } else if let Some(rest) = line.strip_prefix("Rss:") {
                    rss = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse::<u64>().ok());
                }
            }
        }
        // SAFETY: `raw` and `MAP_LEN` match the successful `mmap` above.
        unsafe {
            libc::munmap(raw, MAP_LEN);
        }
        assert_eq!(huge, Some(0));
        assert_eq!(eligible, Some(0));
        assert!(rss.is_some_and(|kib| kib <= 64), "rss={rss:?} kB");
    }
}
