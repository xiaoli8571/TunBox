#![allow(
    unsafe_code,
    reason = "the Tailscale node is a Go library behind a C ABI, loaded at run time"
)]

//! The Tailscale node runs in a Go library (`go/`, tsnet from sagernet/tailscale) that is only
//! loaded when a profile has a tailscale node. Packets cross the C ABI in batches: Concord's
//! userspace stack is the node's TUN device, so TCP, UDP and their lifetimes stay in Rust and
//! the library sees IP packets only.

use std::ffi::{c_char, c_void};
use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use concord_common::{IpVersion, RawSocket};

mod host;
mod rx_ring;
#[cfg(feature = "test-support")]
mod test_support;

pub use host::{Conns, Event, Host, Io, LoadError, Through, Waker};
#[cfg(any(test, feature = "test-support"))]
pub use rx_ring::testing as rx_ring_testing;
pub use rx_ring::{RX_SLOTS, RX_STRIDE, RxRing};
#[cfg(feature = "test-support")]
pub use test_support::{
    StubFfiHooks, clear_stub_library_hooks, install_stub_library, take_wakes, test_waker, wait_wake,
};

const ABI_VERSION: i32 = 13;
/// The most packets one `Node::send_gso` or RX ring slot carries (`CTS_BATCH`).
pub const BATCH: usize = 128;
const EVENT_STATE: i32 = 1;
const EVENT_LOGIN: i32 = 2;
const EVENT_ADDRS: i32 = 3;
const EVENT_LOG: i32 = 4;
const EVENT_ERROR: i32 = 5;
const EVENT_DEBUG: i32 = 6;
const EVENT_FAILED: i32 = 7;
const EVENT_NETMAP: i32 = 8;
const CONTROL_OK: i32 = 0;
const CONTROL_TIMEOUT: i32 = 2;
const IO_AGAIN: i64 = -1;
const IO_FAILED: i64 = -2;
const IO_CLOSED: i64 = -3;
const CONN_DATAGRAM: i32 = 1;
const CONN_TAILNET: i32 = 2;
/// Where peers reach the node's `PeerAPI`; `go/cts.h`'s `CTS_PEERAPI_PORT`.
pub const PEERAPI_PORT: u16 = 1;
const IO_READ: i32 = 1;
const IO_WRITE: i32 = 2;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub const LIBRARY_NAME: &str = "libconcord_tsnet.so";
#[cfg(target_os = "macos")]
pub const LIBRARY_NAME: &str = "libconcord_tsnet.dylib";
#[cfg(windows)]
pub const LIBRARY_NAME: &str = "concord_tsnet.dll";
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows
)))]
pub const LIBRARY_NAME: &str = "libconcord_tsnet.so";

#[repr(C)]
struct Callbacks {
    user: *const c_void,
    readable: unsafe extern "C" fn(*const c_void),
    writable: unsafe extern "C" fn(*const c_void),
    prepare_socket: unsafe extern "C" fn(*const c_void, i64, i32, i32, *const c_char, usize) -> i32,
    event: unsafe extern "C" fn(*const c_void, i32, *const c_char, usize),
    dns_answer: unsafe extern "C" fn(*const c_void, u64, *const u8, usize, *const c_char, usize),
    lookup:
        unsafe extern "C" fn(*const c_void, *const c_char, usize, i32, *mut c_char, usize) -> i64,
    verbose: unsafe extern "C" fn(*const c_void) -> i32,
    conn_open: unsafe extern "C" fn(*const c_void, i32, *const c_char, usize, i64) -> i64,
    conn_status: unsafe extern "C" fn(*const c_void, i64) -> i64,
    conn_read:
        unsafe extern "C" fn(*const c_void, i64, *mut u8, usize, *mut c_char, *mut usize) -> i64,
    conn_write:
        unsafe extern "C" fn(*const c_void, i64, *const u8, usize, *const c_char, usize) -> i64,
    conn_close: unsafe extern "C" fn(*const c_void, i64),
    control_reply: unsafe extern "C" fn(*const c_void, u64, i32, *const c_char, usize),
}

type StartFn =
    unsafe extern "C" fn(*const c_char, usize, *const Callbacks, *mut c_char, *mut usize) -> i64;
type RxRingAcquireFn = unsafe extern "C" fn(i64) -> *mut rx_ring::RawRxRing;
type RxRingReleaseFn = rx_ring::ReleaseRingFn;
type RxSpaceFn = rx_ring::SpaceRingFn;
type SendFn = unsafe extern "C" fn(i64, *const *const u8, *const usize, *const u16, usize) -> usize;
type QueryFn = unsafe extern "C" fn(i64, u64, *const u8, usize) -> i32;
type ControlFn = unsafe extern "C" fn(i64, u64, *const c_char, usize) -> i32;
type PeerApiFn = unsafe extern "C" fn(i64, i64, *const c_char, usize, *const c_char, usize) -> i32;
type LinkFn = unsafe extern "C" fn(i64);
type StopFn = unsafe extern "C" fn(i64);
type RuntimeBytesFn = extern "C" fn() -> i64;
type ReadyFn = unsafe extern "C" fn(i64, i32);

/// The loaded library. A Go runtime cannot be unloaded, so it stays for the life of the process
/// once a node needed it; with no node running it holds only idle Go threads and its heap.
pub struct Library {
    start: StartFn,
    rx_ring_acquire: RxRingAcquireFn,
    rx_ring_release: RxRingReleaseFn,
    rx_space: RxSpaceFn,
    send: SendFn,
    query_dns: QueryFn,
    control: ControlFn,
    serve_peerapi: PeerApiFn,
    link_changed: LinkFn,
    stop: StopFn,
    conn_ready: ReadyFn,
    runtime_bytes: Option<RuntimeBytesFn>,
    _lib: Option<concord_dylib::Library>,
}

static LOADED: OnceLock<Result<Library, LoadError>> = OnceLock::new();

/// `CONCORD_TSNET_SHA256` when Concord was built: `build.rs` sets it for a `CONCORD_TSNET_REQUIRED`
/// build, to nothing where the library cannot be swapped; else the host, whose empty value
/// `build.rs` refuses. Unset in development, where the library loads unchecked.
const PINNED: Option<&str> = concord_dylib::pin(option_env!("CONCORD_TSNET_SHA256"));

const SPEC: concord_dylib::Spec = concord_dylib::Spec {
    file_name: LIBRARY_NAME,
    stage_prefix: "concord-tsnet-",
    memfd_name: c"concord-tsnet",
};

/// Elevated, only paths beside the core remain, which on macOS its caller can still redirect.
fn candidates(elevated: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(path) = std::env::var_os("CONCORD_TSNET_LIB").filter(|_| !elevated) {
        out.push(PathBuf::from(path));
    }
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(PathBuf::from))
    {
        out.push(dir.join(LIBRARY_NAME));
        #[cfg(target_os = "macos")]
        out.push(dir.join("../Frameworks").join(LIBRARY_NAME));
    }
    // Windows looks a bare name up along PATH too, where anyone may put a DLL of that name.
    #[cfg(not(windows))]
    if !elevated {
        out.push(PathBuf::from(LIBRARY_NAME));
    }
    out
}

/// Process-wide, even when several nodes share this runtime.
pub fn runtime_bytes() -> Option<u64> {
    let read = Library::loaded()?.ok()?.runtime_bytes?;
    read().try_into().ok()
}

impl Library {
    /// Loads the library on first use, which blocks; later calls return the same result.
    pub fn get() -> Result<&'static Library, &'static LoadError> {
        LOADED.get_or_init(Library::load).as_ref()
    }

    /// What `get` returned, once it has.
    pub fn loaded() -> Option<Result<&'static Library, &'static LoadError>> {
        LOADED.get().map(Result::as_ref)
    }

    /// Runs once; a library that fails its check is not replaced by another candidate.
    fn load() -> Result<Library, LoadError> {
        let mut causes = Vec::new();
        let elevated = concord_platform::is_setuid_elevated();
        let loaded = candidates(elevated).into_iter().find_map(|path| {
            // SAFETY: `candidates` gives only the places Concord ships this library to, and
            // `PINNED` is the hash of the library this build was made with.
            match unsafe { concord_dylib::open(&SPEC, &path, PINNED, elevated) } {
                Ok(concord_dylib::Opened::Loaded(lib)) => Some(
                    kept_on_error(lib, |lib| Library::bind(lib))
                        .map(|(fns, lib)| fns.into_library(lib)),
                ),
                Ok(concord_dylib::Opened::Missing(why)) => {
                    causes.push(why);
                    None
                }
                Err(err) => Some(Err(err.into())),
            }
        });
        let result = loaded.unwrap_or_else(|| {
            Err(LoadError::NotFound {
                name: LIBRARY_NAME.to_string(),
                cause: causes.join("; "),
            })
        });
        if let Err(err) = &result {
            tracing::warn!("[Tailscale] {err}");
        }
        result
    }

    fn bind(lib: &libloading::Library) -> Result<Bound, LoadError> {
        // SAFETY: each symbol is looked up with the signature `go/cts.h` and `go/main.go`
        // export it with, checked against the ABI version and RX ring layout below.
        Self::bind_with(|name| unsafe {
            lib.get::<*const c_void>(name.as_bytes())
                .map(|found| *found)
                .map_err(|err| LoadError::Symbol {
                    name: LIBRARY_NAME.to_string(),
                    symbol: name,
                    cause: err.to_string(),
                })
        })
    }

    /// Resolves and validates ABI version, RX ring layout, and all entry points before any node or
    /// ring handle can be acquired.
    fn bind_with(
        mut get_ptr: impl FnMut(&'static str) -> Result<*const c_void, LoadError>,
    ) -> Result<Bound, LoadError> {
        let version_ptr = get_ptr("cts_abi_version")?;
        // SAFETY: `cts_abi_version` takes no arguments and returns `i32`.
        let version: unsafe extern "C" fn() -> i32 = unsafe { std::mem::transmute(version_ptr) };
        // SAFETY: takes no arguments and returns a constant.
        let found = unsafe { version() };
        if found != ABI_VERSION {
            return Err(LoadError::Version { found });
        }
        let layout_ptr = get_ptr("cts_rx_ring_layout")?;
        // SAFETY: `cts_rx_ring_layout` writes a `RawRxLayout` describing the library's compiled
        // `cts_rx_ring` and `cts_rx_slot` sizes, alignments, and field offsets.
        let layout_fn: rx_ring::RxLayoutFn = unsafe { std::mem::transmute(layout_ptr) };
        let mut found_layout = rx_ring::RawRxLayout::default();
        // SAFETY: `found_layout` is a valid writable `RawRxLayout`.
        unsafe { layout_fn(&raw mut found_layout) };
        let expected_layout = rx_ring::RawRxLayout::expected();
        if found_layout != expected_layout {
            return Err(LoadError::Layout {
                detail: format!("found {found_layout:?}, expected {expected_layout:?}"),
            });
        }
        let start_ptr = get_ptr("cts_start")?;
        let acquire_ptr = get_ptr("cts_rx_ring_acquire")?;
        let release_ptr = get_ptr("cts_rx_ring_release")?;
        let space_ptr = get_ptr("cts_rx_space")?;
        let send_ptr = get_ptr("cts_send")?;
        let query_ptr = get_ptr("cts_query_dns")?;
        let control_ptr = get_ptr("cts_control")?;
        let peerapi_ptr = get_ptr("cts_serve_peerapi")?;
        let link_ptr = get_ptr("cts_link_changed")?;
        let stop_ptr = get_ptr("cts_stop")?;
        let ready_ptr = get_ptr("cts_conn_ready")?;
        // SAFETY: ABI version and RX ring layout matched above; each remaining symbol matches its
        // `go/cts.h` and `go/main.go` signature.
        Ok(unsafe {
            Bound {
                runtime_bytes: get_ptr("cts_runtime_bytes")
                    .ok()
                    .map(|ptr| std::mem::transmute::<*const c_void, RuntimeBytesFn>(ptr)),
                start: std::mem::transmute::<*const c_void, StartFn>(start_ptr),
                rx_ring_acquire: std::mem::transmute::<*const c_void, RxRingAcquireFn>(acquire_ptr),
                rx_ring_release: std::mem::transmute::<*const c_void, RxRingReleaseFn>(release_ptr),
                rx_space: std::mem::transmute::<*const c_void, RxSpaceFn>(space_ptr),
                send: std::mem::transmute::<*const c_void, SendFn>(send_ptr),
                query_dns: std::mem::transmute::<*const c_void, QueryFn>(query_ptr),
                control: std::mem::transmute::<*const c_void, ControlFn>(control_ptr),
                serve_peerapi: std::mem::transmute::<*const c_void, PeerApiFn>(peerapi_ptr),
                link_changed: std::mem::transmute::<*const c_void, LinkFn>(link_ptr),
                stop: std::mem::transmute::<*const c_void, StopFn>(stop_ptr),
                conn_ready: std::mem::transmute::<*const c_void, ReadyFn>(ready_ptr),
            }
        })
    }
}

struct Bound {
    start: StartFn,
    rx_ring_acquire: RxRingAcquireFn,
    rx_ring_release: RxRingReleaseFn,
    rx_space: RxSpaceFn,
    send: SendFn,
    query_dns: QueryFn,
    control: ControlFn,
    serve_peerapi: PeerApiFn,
    link_changed: LinkFn,
    stop: StopFn,
    conn_ready: ReadyFn,
    runtime_bytes: Option<RuntimeBytesFn>,
}

impl Bound {
    fn into_library(self, lib: concord_dylib::Library) -> Library {
        self.with_optional_lib(Some(lib))
    }

    fn with_optional_lib(self, lib: Option<concord_dylib::Library>) -> Library {
        Library {
            runtime_bytes: self.runtime_bytes,
            start: self.start,
            rx_ring_acquire: self.rx_ring_acquire,
            rx_ring_release: self.rx_ring_release,
            rx_space: self.rx_space,
            send: self.send,
            query_dns: self.query_dns,
            control: self.control,
            serve_peerapi: self.serve_peerapi,
            link_changed: self.link_changed,
            stop: self.stop,
            conn_ready: self.conn_ready,
            _lib: lib,
        }
    }
}

/// Binds a loaded library, and keeps it loaded when it does not fit: loading started its Go
/// runtime, whose threads run its code from then on. Go marks an ELF c-shared library nodelete,
/// but a DLL or dylib would be unmapped under them.
fn kept_on_error<L, T>(
    lib: L,
    bind: impl FnOnce(&L) -> Result<T, LoadError>,
) -> Result<(T, L), LoadError> {
    match bind(&lib) {
        Ok(bound) => Ok((bound, lib)),
        Err(err) => {
            std::mem::forget(lib);
            Err(err)
        }
    }
}

struct Shared {
    host: Arc<dyn Host>,
    ready: ReadyFn,
}

/// One running node. Dropping it stops the node and waits for its Go side to finish, so drop it
/// where blocking for a moment is allowed.
pub struct Node {
    lib: &'static Library,
    handle: i64,
    rx_ring: Option<RxRing>,
    callbacks: *mut Callbacks,
    shared: *const Shared,
}

// SAFETY: the raw pointers are owned by the node and only freed in Drop, after cts_stop
// returned; the Go side synchronises its own state. Not Sync: cts_send's batch views are
// one caller's at a time.
unsafe impl Send for Node {}

#[derive(Debug, thiserror::Error)]
#[error("the Tailscale library refused the node: {0}")]
pub struct StartError(String);

impl Node {
    /// Starts bringing a node up from `config` (JSON with `go/main.go`'s `nodeConfig` fields) and
    /// returns at once; progress arrives as events.
    pub fn start(
        lib: &'static Library,
        config: &str,
        host: Arc<dyn Host>,
    ) -> Result<Node, StartError> {
        let shared = Box::into_raw(Box::new(Shared {
            host,
            ready: lib.conn_ready,
        }));
        let callbacks = Box::into_raw(Box::new(Callbacks {
            user: shared.cast(),
            readable: on_readable,
            writable: on_writable,
            prepare_socket: on_prepare_socket,
            event: on_event,
            dns_answer: on_dns_answer,
            lookup: on_lookup,
            verbose: on_verbose,
            conn_open: on_conn_open,
            conn_status: on_conn_status,
            conn_read: on_conn_read,
            conn_write: on_conn_write,
            conn_close: on_conn_close,
            control_reply: on_control_reply,
        }));
        let mut why = [0u8; 512];
        let mut why_len = why.len();
        // SAFETY: `config` is valid for the call and copied by Go, as is `why`, which Go writes
        // at most `why_len` bytes into; `callbacks` and the `Shared` it points to live until
        // Drop, after cts_stop guarantees no callback runs.
        let handle = unsafe {
            (lib.start)(
                config.as_ptr().cast(),
                config.len(),
                callbacks,
                why.as_mut_ptr().cast(),
                &raw mut why_len,
            )
        };
        if handle <= 0 {
            // SAFETY: Go did not keep the pointers when it refused the node.
            unsafe {
                drop(Box::from_raw(callbacks));
                drop(Box::from_raw(shared));
            }
            let why = why.get(..why_len).unwrap_or_default();
            return Err(StartError(String::from_utf8_lossy(why).into_owned()));
        }
        // SAFETY: `handle` belongs to this live node; Go increments the ring's refcount once and
        // refuses any second acquisition. If Go provides no ring, return a ringless `Node` so the
        // caller tears it down through `Node::drop` (`close_all` before `cts_stop`) off-lock
        // rather than calling `cts_stop` synchronously inside `start`.
        let rx_ring =
            std::ptr::NonNull::new(unsafe { (lib.rx_ring_acquire)(handle) }).map(|raw_ring| {
                // SAFETY: `raw_ring` is non-null with its own refcount and matching `'static`
                // library functions.
                unsafe { RxRing::from_raw(raw_ring, handle, lib.rx_ring_release, lib.rx_space) }
            });
        Ok(Node {
            lib,
            handle,
            rx_ring,
            callbacks,
            shared,
        })
    }

    /// Takes the node's sole SPSC RX ring consumer handle. Returns `None` if already taken so
    /// safe Rust cannot construct a second concurrent consumer.
    pub fn take_rx_ring(&mut self) -> Option<RxRing> {
        self.rx_ring.take()
    }

    /// Offers up to `BATCH` packets for the tailnet, passing a TCP GSO segment payload size per
    /// packet (0 for a plain packet), and returns how many were taken; Go copies them before it
    /// returns. A short count is followed by one `Host::writable`. A segment size may be given
    /// only where the packet's TCP payload > segment: Go does not checksum a shorter one.
    pub fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
        let mut ptrs = [std::ptr::null::<u8>(); BATCH];
        let mut lens = [0usize; BATCH];
        let mut gso_sizes = [0u16; BATCH];
        let mut count = 0;
        for ((packet, gso), ((ptr, len), gso_out)) in packets
            .into_iter()
            .zip(ptrs.iter_mut().zip(&mut lens).zip(&mut gso_sizes))
        {
            (*ptr, *len, *gso_out) = (packet.as_ptr(), packet.len(), gso);
            count += 1;
        }
        // SAFETY: all arrays and the packets they point to outlive the call; Go copies them.
        unsafe {
            (self.lib.send)(
                self.handle,
                ptrs.as_ptr(),
                lens.as_ptr(),
                gso_sizes.as_ptr(),
                count,
            )
        }
    }

    /// Asks the node's resolver; the answer comes as `Host::dns_answer` with `id`, unless this
    /// returns false because the node is gone.
    pub fn query_dns(&self, id: u64, query: &[u8]) -> bool {
        // SAFETY: Go copies the query before it returns.
        unsafe { (self.lib.query_dns)(self.handle, id, query.as_ptr(), query.len()) == 0 }
    }

    /// Asks the running node for one thing: `request` is JSON with `go/control.go`'s
    /// `controlRequest` fields. The answer comes as `Host::control_reply` with `id`, unless this
    /// returns false because the node is gone.
    pub fn control(&self, id: u64, request: &str) -> bool {
        // SAFETY: Go copies the request before it returns.
        unsafe { (self.lib.control)(self.handle, id, request.as_ptr().cast(), request.len()) == 0 }
    }

    /// Hands the node the stream `conn` of `Host::conns`, which a peer at `remote` opened to
    /// `local`'s `PeerAPI`. The node owns it when this returns true.
    pub fn serve_peerapi(&self, conn: i64, remote: SocketAddr, local: SocketAddr) -> bool {
        let (remote, local) = (remote.to_string(), local.to_string());
        // SAFETY: Go copies both addresses before it returns.
        unsafe {
            (self.lib.serve_peerapi)(
                self.handle,
                conn,
                remote.as_ptr().cast(),
                remote.len(),
                local.as_ptr().cast(),
                local.len(),
            ) == 0
        }
    }

    /// The device's network changed under the node; it reopens its sockets and finds its paths
    /// again, in the background.
    pub fn link_changed(&self) {
        // SAFETY: takes the handle only and returns at once.
        unsafe { (self.lib.link_changed)(self.handle) }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.rx_ring.take();
        // SAFETY: `shared` lives until the end of this function.
        unsafe { &*self.shared }.host.conns().close_all();
        // SAFETY: cts_stop returns only after the node's goroutines and its calls through
        // `Conns` ended, so no callback can use the pointers freed after it.
        unsafe {
            (self.lib.stop)(self.handle);
            drop(Box::from_raw(self.callbacks));
            drop(Box::from_raw(self.shared.cast_mut()));
        }
    }
}

fn guarded<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

/// # Safety
/// `user` is the `Shared` a live `Node` owns.
unsafe fn shared<'a>(user: *const c_void) -> &'a Shared {
    // SAFETY: the caller's contract.
    unsafe { &*user.cast::<Shared>() }
}

/// # Safety
/// `ptr` is null or points to `len` readable bytes, valid for `'a`.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() {
        return &[];
    }
    // SAFETY: the caller's contract.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

/// # Safety
/// `ptr` is null or points to `len` bytes, valid and not otherwise borrowed for `'a`.
unsafe fn bytes_mut<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
    if ptr.is_null() {
        return &mut [];
    }
    // SAFETY: the caller's contract.
    unsafe { std::slice::from_raw_parts_mut(ptr, len) }
}

/// # Safety
/// `text` is null or points to `len` readable bytes.
unsafe fn text<'a>(text: *const c_char, len: usize) -> &'a str {
    if text.is_null() {
        return "";
    }
    // SAFETY: the caller's contract.
    let bytes = unsafe { std::slice::from_raw_parts(text.cast::<u8>(), len) };
    std::str::from_utf8(bytes).unwrap_or("")
}

unsafe extern "C" fn on_readable(user: *const c_void) {
    // SAFETY: `user` belongs to a live node.
    guarded((), || unsafe { shared(user) }.host.readable());
}

unsafe extern "C" fn on_writable(user: *const c_void) {
    // SAFETY: `user` belongs to a live node.
    guarded((), || unsafe { shared(user) }.host.writable());
}

unsafe extern "C" fn on_prepare_socket(
    user: *const c_void,
    fd: i64,
    family: i32,
    datagram: i32,
    addr: *const c_char,
    addr_len: usize,
) -> i32 {
    guarded(-1, || {
        // SAFETY: Go passes `addr_len` bytes valid for this call.
        let dest = Some(unsafe { text(addr, addr_len) }).filter(|addr| !addr.is_empty());
        // SAFETY: `user` belongs to a live node.
        let host = &unsafe { shared(user) }.host;
        if host.prepare_socket(RawSocket(fd), family == 6, datagram != 0, dest) {
            0
        } else {
            -1
        }
    })
}

unsafe extern "C" fn on_event(user: *const c_void, kind: i32, raw: *const c_char, len: usize) {
    guarded((), || {
        // SAFETY: Go passes `len` bytes valid for this call.
        let body = unsafe { text(raw, len) };
        let event = match kind {
            EVENT_STATE => Event::State(body),
            EVENT_LOGIN => Event::Login(body),
            EVENT_ADDRS => Event::Addrs(body),
            EVENT_LOG => Event::Log(body),
            EVENT_ERROR => Event::Error(body),
            EVENT_DEBUG => Event::Debug(body),
            EVENT_FAILED => Event::Failed(body),
            EVENT_NETMAP => Event::Netmap(body),
            _ => return,
        };
        // SAFETY: `user` belongs to a live node.
        unsafe { shared(user) }.host.event(event);
    });
}

unsafe extern "C" fn on_dns_answer(
    user: *const c_void,
    id: u64,
    msg: *const u8,
    len: usize,
    err: *const c_char,
    err_len: usize,
) {
    guarded((), || {
        // SAFETY: `user` belongs to a live node.
        let host = &unsafe { shared(user) }.host;
        if err_len > 0 {
            // SAFETY: Go passes `err_len` bytes valid for this call.
            host.dns_answer(id, Err(unsafe { text(err, err_len) }));
        } else if !msg.is_null() {
            // SAFETY: Go passes `len` bytes valid for this call.
            host.dns_answer(id, Ok(unsafe { std::slice::from_raw_parts(msg, len) }));
        }
    });
}

unsafe extern "C" fn on_control_reply(
    user: *const c_void,
    id: u64,
    result: i32,
    reply: *const c_char,
    len: usize,
) {
    guarded((), || {
        // SAFETY: `user` belongs to a live node.
        let host = &unsafe { shared(user) }.host;
        // SAFETY: Go passes `len` bytes valid for this call.
        let text = unsafe { text(reply, len) };
        let failed = |kind| Err(io::Error::new(kind, text));
        host.control_reply(
            id,
            match result {
                CONTROL_OK => Ok(text),
                CONTROL_TIMEOUT => failed(io::ErrorKind::TimedOut),
                _ => failed(io::ErrorKind::Other),
            },
        );
    });
}

unsafe extern "C" fn on_lookup(
    user: *const c_void,
    host: *const c_char,
    host_len: usize,
    family: i32,
    out: *mut c_char,
    out_cap: usize,
) -> i64 {
    guarded(-1, || {
        let version = match family {
            0 => IpVersion::Dual,
            4 => IpVersion::Ipv4,
            6 => IpVersion::Ipv6,
            _ => return -1,
        };
        // SAFETY: Go passes `host_len` bytes valid for this call.
        let host = unsafe { text(host, host_len) };
        // SAFETY: `user` belongs to a live node.
        let Some(found) = unsafe { shared(user) }.host.lookup(host, version) else {
            return -1;
        };
        // SAFETY: Go passes a buffer of `out_cap` writable bytes, valid for this call.
        let out = unsafe { std::slice::from_raw_parts_mut(out.cast::<u8>(), out_cap) };
        let mut used = 0;
        for ip in found {
            let line = format!("{ip}\n");
            let Some(slot) = out.get_mut(used..used + line.len()) else {
                break;
            };
            slot.copy_from_slice(line.as_bytes());
            used += line.len();
        }
        i64::try_from(used).unwrap_or(-1)
    })
}

unsafe extern "C" fn on_verbose(user: *const c_void) -> i32 {
    // SAFETY: `user` belongs to a live node.
    guarded(0, || i32::from(unsafe { shared(user) }.host.verbose()))
}

fn timeout(ms: i64) -> Option<Duration> {
    u64::try_from(ms).ok().map(Duration::from_millis)
}

unsafe extern "C" fn on_conn_open(
    user: *const c_void,
    flags: i32,
    addr: *const c_char,
    addr_len: usize,
    timeout_ms: i64,
) -> i64 {
    guarded(0, || {
        // SAFETY: Go passes `addr_len` bytes valid for this call.
        let addr = unsafe { text(addr, addr_len) };
        // SAFETY: `user` belongs to a live node.
        let conns = unsafe { shared(user) }.host.conns();
        let through = if flags & CONN_TAILNET == 0 {
            Through::DialerProxy
        } else {
            Through::Tailnet
        };
        conns
            .open(
                through,
                flags & CONN_DATAGRAM != 0,
                addr,
                timeout(timeout_ms),
            )
            .unwrap_or(0)
    })
}

unsafe extern "C" fn on_conn_read(
    user: *const c_void,
    conn: i64,
    buf: *mut u8,
    cap: usize,
    from: *mut c_char,
    from_len: *mut usize,
) -> i64 {
    guarded(IO_FAILED, || {
        // SAFETY: Go passes a buffer of `cap` bytes and one of `*from_len` bytes, both valid
        // for this call, and `from_len` itself.
        let (buf, from) = unsafe { (bytes_mut(buf, cap), bytes_mut(from.cast(), *from_len)) };
        // SAFETY: `user` belongs to a live node.
        let shared = unsafe { shared(user) };
        let waker = Waker::new(shared.ready, conn);
        let (io, written) = shared.host.conns().read(conn, buf, from, waker);
        // SAFETY: as above.
        unsafe { *from_len = written };
        io.code()
    })
}

unsafe extern "C" fn on_conn_write(
    user: *const c_void,
    conn: i64,
    data: *const u8,
    len: usize,
    to: *const c_char,
    to_len: usize,
) -> i64 {
    guarded(IO_FAILED, || {
        // SAFETY: Go passes `len` and `to_len` bytes valid for this call.
        let (data, to) = unsafe { (bytes(data, len), text(to, to_len)) };
        // SAFETY: `user` belongs to a live node.
        let shared = unsafe { shared(user) };
        let waker = Waker::new(shared.ready, conn);
        shared.host.conns().write(conn, data, to, waker).code()
    })
}

unsafe extern "C" fn on_conn_status(user: *const c_void, conn: i64) -> i64 {
    guarded(IO_FAILED, || {
        // SAFETY: `user` belongs to a live node.
        let shared = unsafe { shared(user) };
        let waker = Waker::new(shared.ready, conn);
        shared.host.conns().status(conn, waker).code()
    })
}

unsafe extern "C" fn on_conn_close(user: *const c_void, conn: i64) {
    // SAFETY: `user` belongs to a live node.
    guarded((), || unsafe { shared(user) }.host.conns().close(conn));
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn an_elevated_core_looks_for_the_library_only_beside_itself() {
        let elevated = candidates(true);
        assert!(!elevated.is_empty());
        assert!(elevated.iter().all(|path| path.is_absolute()));
        #[cfg(not(windows))]
        assert!(candidates(false).contains(&PathBuf::from(LIBRARY_NAME)));
    }

    struct Loaded(Arc<AtomicBool>);

    impl Drop for Loaded {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_library_that_does_not_fit_stays_loaded() {
        let unloaded = Arc::new(AtomicBool::new(false));
        let bound = kept_on_error(Loaded(unloaded.clone()), |_| {
            Err::<(), _>(LoadError::Version {
                found: ABI_VERSION - 1,
            })
        });
        let Err(err) = bound else {
            panic!("expected version mismatch");
        };
        assert!(matches!(err, LoadError::Version { found } if found == ABI_VERSION - 1));
        assert!(
            err.to_string()
                .contains(&format!("ABI {}", ABI_VERSION - 1))
        );
        assert!(err.to_string().contains(&format!("needs {ABI_VERSION}")));
        assert!(!unloaded.load(Ordering::SeqCst));
    }

    #[test]
    fn a_library_that_fits_is_kept_with_its_functions() {
        let unloaded = Arc::new(AtomicBool::new(false));
        let bound = kept_on_error(Loaded(unloaded.clone()), |_| Ok(7));
        let Ok((7, lib)) = bound else {
            panic!("did not bind");
        };
        drop(lib);
        assert!(unloaded.load(Ordering::SeqCst));
    }

    #[test]
    fn the_constants_are_those_of_cts_h() {
        let header = include_str!("../go/cts.h");
        let define = |name: &str| -> i64 {
            header
                .lines()
                .find_map(|line| {
                    let rest = line.strip_prefix("#define ")?.strip_prefix(name)?;
                    rest.strip_prefix(' ')?.trim().parse().ok()
                })
                .unwrap_or_else(|| panic!("{name} is not defined in cts.h"))
        };
        assert_eq!(define("CTS_ABI_VERSION"), i64::from(ABI_VERSION));
        assert_eq!(define("CTS_BATCH"), BATCH as i64);
        assert_eq!(define("CTS_RX_SLOTS"), RX_SLOTS as i64);
        assert_eq!(define("CTS_RX_STRIDE"), RX_STRIDE as i64);
        for (name, value) in [
            ("CTS_EVENT_STATE", EVENT_STATE),
            ("CTS_EVENT_LOGIN", EVENT_LOGIN),
            ("CTS_EVENT_ADDRS", EVENT_ADDRS),
            ("CTS_EVENT_LOG", EVENT_LOG),
            ("CTS_EVENT_ERROR", EVENT_ERROR),
            ("CTS_EVENT_DEBUG", EVENT_DEBUG),
            ("CTS_EVENT_FAILED", EVENT_FAILED),
            ("CTS_EVENT_NETMAP", EVENT_NETMAP),
            ("CTS_CONTROL_OK", CONTROL_OK),
            ("CTS_CONTROL_TIMEOUT", CONTROL_TIMEOUT),
            ("CTS_IO_READ", IO_READ),
            ("CTS_IO_WRITE", IO_WRITE),
            ("CTS_CONN_DATAGRAM", CONN_DATAGRAM),
            ("CTS_CONN_TAILNET", CONN_TAILNET),
            ("CTS_PEERAPI_PORT", i32::from(PEERAPI_PORT)),
        ] {
            assert_eq!(define(name), i64::from(value), "{name}");
        }
        assert_eq!(define("CTS_IO_AGAIN"), IO_AGAIN);
        assert_eq!(define("CTS_IO_FAILED"), IO_FAILED);
        assert_eq!(define("CTS_IO_CLOSED"), IO_CLOSED);
    }

    #[test]
    fn a_control_result_decides_the_reply_whatever_its_text_is() {
        type Got = Vec<Result<String, io::ErrorKind>>;
        #[derive(Default)]
        struct Replies(std::sync::Mutex<Got>);
        impl Host for Replies {
            fn control_reply(&self, _: u64, reply: io::Result<&str>) {
                let reply = reply.map(str::to_string).map_err(|err| err.kind());
                concord_common::sync::lock(&self.0).push(reply);
            }
            fn readable(&self) {}
            fn writable(&self) {}
            fn prepare_socket(&self, _: RawSocket, _: bool, _: bool, _: Option<&str>) -> bool {
                true
            }
            fn event(&self, _: Event<'_>) {}
            fn dns_answer(&self, _: u64, _: Result<&[u8], &str>) {}
            fn lookup(&self, _: &str, _: IpVersion) -> Option<Vec<std::net::IpAddr>> {
                None
            }
            fn verbose(&self) -> bool {
                false
            }
            fn conns(&self) -> &dyn Conns {
                unreachable!()
            }
        }
        let replies = Arc::new(Replies::default());
        let shared = Shared {
            host: replies.clone(),
            ready: stub_ready,
        };
        let user = (&raw const shared).cast::<c_void>();
        for (result, text) in [(CONTROL_TIMEOUT, ""), (1, ""), (1, "i/o timeout")] {
            // SAFETY: `shared` and `text` outlive the call.
            unsafe { on_control_reply(user, 1, result, text.as_ptr().cast(), text.len()) };
        }
        assert_eq!(
            *concord_common::sync::lock(&replies.0),
            [
                Err(io::ErrorKind::TimedOut),
                Err(io::ErrorKind::Other),
                Err(io::ErrorKind::Other)
            ]
        );
    }

    unsafe extern "C" fn stub_abi_current() -> i32 {
        ABI_VERSION
    }

    unsafe extern "C" fn stub_layout_expected(out: *mut rx_ring::RawRxLayout) {
        // SAFETY: test passes a valid writable `RawRxLayout`.
        unsafe { *out = rx_ring::RawRxLayout::expected() };
    }

    unsafe extern "C" fn stub_layout_mismatched(out: *mut rx_ring::RawRxLayout) {
        let mut old = rx_ring::RawRxLayout::expected();
        let ptr_sz = std::mem::size_of::<*mut u8>() as u32;
        old.slot_size = 3 * ptr_sz + 8;
        old.ring_size = 144 + (RX_SLOTS as u32) * old.slot_size;
        // SAFETY: test passes a valid writable `RawRxLayout`.
        unsafe { *out = old };
    }

    unsafe extern "C" fn stub_start(
        _: *const c_char,
        _: usize,
        _: *const Callbacks,
        _: *mut c_char,
        _: *mut usize,
    ) -> i64 {
        0
    }
    unsafe extern "C" fn stub_acquire(_: i64) -> *mut rx_ring::RawRxRing {
        std::ptr::null_mut()
    }
    unsafe extern "C" fn stub_release(_: *mut rx_ring::RawRxRing) {}
    unsafe extern "C" fn stub_space(_: i64) {}
    unsafe extern "C" fn stub_send(
        _: i64,
        _: *const *const u8,
        _: *const usize,
        _: *const u16,
        _: usize,
    ) -> usize {
        0
    }
    unsafe extern "C" fn stub_query(_: i64, _: u64, _: *const u8, _: usize) -> i32 {
        0
    }
    unsafe extern "C" fn stub_control(_: i64, _: u64, _: *const c_char, _: usize) -> i32 {
        0
    }
    unsafe extern "C" fn stub_peerapi(
        _: i64,
        _: i64,
        _: *const c_char,
        _: usize,
        _: *const c_char,
        _: usize,
    ) -> i32 {
        0
    }
    unsafe extern "C" fn stub_link(_: i64) {}
    unsafe extern "C" fn stub_stop(_: i64) {}
    unsafe extern "C" fn stub_ready(_: i64, _: i32) {}

    #[test]
    fn neither_side_of_the_dialer_proxy_udp_change_binds_the_other() {
        const WITH_PROXY_UDP: i32 = 12;
        unsafe extern "C" fn with_proxy_udp() -> i32 {
            WITH_PROXY_UDP
        }
        let older_library = Library::bind_with(|name| {
            assert_eq!(name, "cts_abi_version");
            Ok(with_proxy_udp as *const c_void)
        });
        assert!(matches!(
            older_library,
            Err(LoadError::Version {
                found: WITH_PROXY_UDP
            })
        ));
        let define = format!("#define CTS_ABI_VERSION {WITH_PROXY_UDP}");
        let header = include_str!("../go/cts.h");
        assert!(
            !header.lines().any(|line| line == define),
            "a core from before the change would bind this library"
        );
    }

    #[test]
    fn lookup_abi_mismatch_is_rejected_before_loading_other_symbols() {
        unsafe extern "C" fn previous() -> i32 {
            ABI_VERSION - 1
        }
        unsafe extern "C" fn newer() -> i32 {
            ABI_VERSION + 1
        }
        for (expected, version) in [
            (ABI_VERSION - 1, previous as *const c_void),
            (ABI_VERSION + 1, newer as *const c_void),
        ] {
            let result = Library::bind_with(|name| {
                assert_eq!(name, "cts_abi_version");
                Ok(version)
            });
            assert!(matches!(result, Err(LoadError::Version { found }) if found == expected));
        }
    }

    #[test]
    fn lookup_callback_rejects_unknown_families_before_resolving() {
        use concord_common::sync::lock;
        #[derive(Default)]
        struct Lookups(std::sync::Mutex<Vec<IpVersion>>);
        impl Host for Lookups {
            fn readable(&self) {}
            fn writable(&self) {}
            fn prepare_socket(&self, _: RawSocket, _: bool, _: bool, _: Option<&str>) -> bool {
                unreachable!()
            }
            fn event(&self, _: Event<'_>) {}
            fn dns_answer(&self, _: u64, _: Result<&[u8], &str>) {}
            fn control_reply(&self, _: u64, _: io::Result<&str>) {}
            fn lookup(&self, _: &str, version: IpVersion) -> Option<Vec<std::net::IpAddr>> {
                lock(&self.0).push(version);
                Some(Vec::new())
            }
            fn verbose(&self) -> bool {
                false
            }
            fn conns(&self) -> &dyn Conns {
                unreachable!()
            }
        }
        let host = Arc::new(Lookups::default());
        let shared = Shared {
            host: host.clone(),
            ready: stub_ready,
        };
        let name = b"relay.test";
        for (family, expected) in [(0, 0), (4, 0), (6, 0), (-1, -1), (5, -1), (260, -1)] {
            let mut out = [0; 32];
            // SAFETY: the shared host and both buffers are live throughout the callback.
            let written = unsafe {
                on_lookup(
                    (&raw const shared).cast(),
                    name.as_ptr().cast(),
                    name.len(),
                    family,
                    out.as_mut_ptr(),
                    out.len(),
                )
            };
            assert_eq!(written, expected);
        }
        assert_eq!(
            *lock(&host.0),
            [IpVersion::Dual, IpVersion::Ipv4, IpVersion::Ipv6]
        );
    }

    #[test]
    fn library_missing_layout_symbol_is_rejected_before_ring_acquire() {
        let res = Library::bind_with(|name| match name {
            "cts_abi_version" => Ok(stub_abi_current as *const c_void),
            "cts_rx_ring_layout" => Err(LoadError::Symbol {
                name: LIBRARY_NAME.to_string(),
                symbol: name,
                cause: "symbol not found".to_string(),
            }),
            other => panic!("must not resolve {other} after layout symbol is missing"),
        });
        assert!(
            matches!(
                res,
                Err(LoadError::Symbol {
                    symbol: "cts_rx_ring_layout",
                    ..
                })
            ),
            "expected missing cts_rx_ring_layout symbol error"
        );
    }

    #[test]
    fn mismatched_slot_layout_is_rejected_before_ring_acquire() {
        let res = Library::bind_with(|name| match name {
            "cts_abi_version" => Ok(stub_abi_current as *const c_void),
            "cts_rx_ring_layout" => Ok(stub_layout_mismatched as *const c_void),
            other => panic!("must not resolve {other} after layout mismatch"),
        });
        assert!(
            matches!(res, Err(LoadError::Layout { .. })),
            "expected layout mismatch error before cts_rx_ring_acquire"
        );
    }

    #[test]
    fn matching_current_abi_layout_binds_all_symbols() {
        let res = Library::bind_with(|name| match name {
            "cts_abi_version" => Ok(stub_abi_current as *const c_void),
            "cts_rx_ring_layout" => Ok(stub_layout_expected as *const c_void),
            "cts_start" => Ok(stub_start as *const c_void),
            "cts_rx_ring_acquire" => Ok(stub_acquire as *const c_void),
            "cts_rx_ring_release" => Ok(stub_release as *const c_void),
            "cts_rx_space" => Ok(stub_space as *const c_void),
            "cts_send" => Ok(stub_send as *const c_void),
            "cts_query_dns" => Ok(stub_query as *const c_void),
            "cts_control" => Ok(stub_control as *const c_void),
            "cts_serve_peerapi" => Ok(stub_peerapi as *const c_void),
            "cts_link_changed" => Ok(stub_link as *const c_void),
            "cts_stop" => Ok(stub_stop as *const c_void),
            "cts_conn_ready" => Ok(stub_ready as *const c_void),
            other => Err(LoadError::Symbol {
                name: LIBRARY_NAME.to_string(),
                symbol: other,
                cause: "unexpected symbol".to_string(),
            }),
        });
        assert!(
            res.expect("current ABI library without runtime stats should bind")
                .runtime_bytes
                .is_none()
        );
    }

    #[test]
    fn node_start_missing_rx_ring_returns_ringless_node_and_drop_closes_conns_before_stop() {
        use std::net::IpAddr;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicI64, Ordering};

        use concord_common::sync::lock;

        static STOPPED_HANDLE: AtomicI64 = AtomicI64::new(0);
        static EVENTS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
        unsafe extern "C" fn stub_start_ok(
            _: *const c_char,
            _: usize,
            _: *const Callbacks,
            _: *mut c_char,
            _: *mut usize,
        ) -> i64 {
            42
        }
        unsafe extern "C" fn stub_acquire_null(_: i64) -> *mut rx_ring::RawRxRing {
            std::ptr::null_mut()
        }
        unsafe extern "C" fn stub_stop_record(handle: i64) {
            STOPPED_HANDLE.store(handle, Ordering::SeqCst);
            lock(&EVENTS).push("cts_stop");
        }

        struct RecordingHost;
        impl Host for RecordingHost {
            fn readable(&self) {}
            fn writable(&self) {}
            fn prepare_socket(&self, _: RawSocket, _: bool, _: bool, _: Option<&str>) -> bool {
                true
            }
            fn event(&self, _: Event<'_>) {}
            fn dns_answer(&self, _: u64, _: Result<&[u8], &str>) {}
            fn control_reply(&self, _: u64, _: io::Result<&str>) {}
            fn lookup(&self, _: &str, _: IpVersion) -> Option<Vec<IpAddr>> {
                None
            }
            fn verbose(&self) -> bool {
                false
            }
            fn conns(&self) -> &dyn Conns {
                struct RecordingConns;
                impl Conns for RecordingConns {
                    fn open(
                        &self,
                        _: Through,
                        _: bool,
                        _: &str,
                        _: Option<Duration>,
                    ) -> Option<i64> {
                        None
                    }
                    fn status(&self, _: i64, _: Waker) -> Io {
                        Io::Closed
                    }
                    fn read(&self, _: i64, _: &mut [u8], _: &mut [u8], _: Waker) -> (Io, usize) {
                        (Io::Closed, 0)
                    }
                    fn write(&self, _: i64, _: &[u8], _: &str, _: Waker) -> Io {
                        Io::Closed
                    }
                    fn close(&self, _: i64) {}
                    fn close_all(&self) {
                        lock(&EVENTS).push("close_all");
                    }
                }
                static CONNS: RecordingConns = RecordingConns;
                &CONNS
            }
        }

        let bound = Library::bind_with(|name| match name {
            "cts_abi_version" => Ok(stub_abi_current as *const c_void),
            "cts_rx_ring_layout" => Ok(stub_layout_expected as *const c_void),
            "cts_start" => Ok(stub_start_ok as *const c_void),
            "cts_rx_ring_acquire" => Ok(stub_acquire_null as *const c_void),
            "cts_rx_ring_release" => Ok(stub_release as *const c_void),
            "cts_rx_space" => Ok(stub_space as *const c_void),
            "cts_send" => Ok(stub_send as *const c_void),
            "cts_query_dns" => Ok(stub_query as *const c_void),
            "cts_control" => Ok(stub_control as *const c_void),
            "cts_serve_peerapi" => Ok(stub_peerapi as *const c_void),
            "cts_link_changed" => Ok(stub_link as *const c_void),
            "cts_stop" => Ok(stub_stop_record as *const c_void),
            "cts_conn_ready" => Ok(stub_ready as *const c_void),
            other => Err(LoadError::Symbol {
                name: LIBRARY_NAME.to_string(),
                symbol: other,
                cause: "unexpected symbol".to_string(),
            }),
        })
        .expect("stub library should bind");
        let lib: &'static Library = Box::leak(Box::new(bound.with_optional_lib(None)));
        let host = Arc::new(RecordingHost);
        STOPPED_HANDLE.store(0, Ordering::SeqCst);
        lock(&EVENTS).clear();

        let mut node = Node::start(lib, "{}", host.clone())
            .expect("Node::start must return a ringless Node instead of synchronously stopping");
        assert_eq!(
            STOPPED_HANDLE.load(Ordering::SeqCst),
            0,
            "Node::start must not synchronously call cts_stop when RX ring acquisition fails"
        );
        assert!(
            node.take_rx_ring().is_none(),
            "missing RX ring must leave Node with rx_ring == None"
        );
        assert!(
            lock(&EVENTS).is_empty(),
            "neither close_all nor cts_stop may run inside Node::start"
        );

        drop(node);
        assert_eq!(
            STOPPED_HANDLE.load(Ordering::SeqCst),
            42,
            "Node::drop must stop the handle"
        );
        assert_eq!(
            *lock(&EVENTS),
            vec!["close_all", "cts_stop"],
            "Node::drop must close_all before cts_stop"
        );
        assert_eq!(
            Arc::strong_count(&host),
            1,
            "Node::drop must free callbacks and shared host state"
        );
    }
}
