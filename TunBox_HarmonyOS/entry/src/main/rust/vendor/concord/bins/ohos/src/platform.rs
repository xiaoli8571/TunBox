use std::ffi::c_void;
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use concord_common::{FlowKey, ProcessInfo, RawSocket};
use concord_platform::{FdPressure, InterfaceInfo, Platform, Protection};

/// The VPN extension's side as C callbacks, called with `context` from any core thread.
#[repr(C)]
pub struct ConcordOhosHost {
    pub context: *mut c_void,
    /// Keeps `fd` out of the VPN and says whether it did; on `false` the core does not use the
    /// socket. The calling thread waits for the answer and the core cannot interrupt
    /// it, so a host that answers from another thread bounds that wait and returns `false` past it.
    /// Null when the VPN already excludes the app's sockets: each one then counts as protected.
    pub protect: Option<unsafe extern "C" fn(context: *mut c_void, fd: i32) -> bool>,
    /// Runs with `context` once the core no longer holds this host.
    pub release: Option<unsafe extern "C" fn(context: *mut c_void)>,
}

pub struct CHost(pub ConcordOhosHost);

// SAFETY: `concord_set_platform_host` requires callbacks that may run on any thread.
unsafe impl Send for CHost {}
// SAFETY: as above; the struct is only read.
unsafe impl Sync for CHost {}

impl Drop for CHost {
    fn drop(&mut self) {
        if let Some(release) = self.0.release {
            // SAFETY: the host handed `context` over with the callbacks; this is its last use.
            unsafe { release(self.0.context) }
        }
    }
}

impl CHost {
    fn protect(&self, fd: i32) -> bool {
        let Some(protect) = self.0.protect else {
            return true;
        };
        // The host answers from its JS thread. On a runtime worker, the worker's other tasks move
        // to another thread for the wait.
        // SAFETY: a callback of the registered host, called with its own context.
        tokio::task::block_in_place(|| unsafe { protect(self.0.context, fd) })
    }
}

pub struct OhosPlatform {
    host: ArcSwapOption<CHost>,
    pressure: FdPressure,
}

impl OhosPlatform {
    pub fn new() -> Self {
        OhosPlatform {
            host: ArcSwapOption::empty(),
            pressure: FdPressure::new(),
        }
    }

    pub fn set_host(&self, host: Option<Arc<CHost>>) {
        self.host.store(host);
    }
}

#[async_trait]
impl Platform for OhosPlatform {
    fn protect(&self, socket: RawSocket) -> Protection {
        let protected = self
            .host
            .load_full()
            .is_some_and(|host| i32::try_from(socket.0).is_ok_and(|fd| host.protect(fd)));
        if protected {
            Protection::Protected
        } else {
            Protection::Refused
        }
    }

    async fn find_owner(&self, _flow: &FlowKey) -> Option<ProcessInfo> {
        None
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        None
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(Vec::new())
    }

    fn fd_pressure(&self) -> bool {
        self.pressure.should_block()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver as Inbox, Sender, channel};
    use std::time::Duration;

    use concord_common::Network;
    use concord_common::sync::lock;

    use super::*;

    unsafe extern "C" fn refuse_nine(_context: *mut c_void, fd: i32) -> bool {
        fd != 9
    }

    fn host(protect: Option<unsafe extern "C" fn(*mut c_void, i32) -> bool>) -> Arc<CHost> {
        Arc::new(CHost(ConcordOhosHost {
            context: std::ptr::null_mut(),
            protect,
            release: None,
        }))
    }

    #[test]
    fn protect_reaches_the_host_only_while_it_is_set_and_reports_its_answer() {
        let platform = OhosPlatform::new();
        assert_eq!(platform.protect(RawSocket(7)), Protection::Refused);
        platform.set_host(Some(host(Some(refuse_nine))));
        assert_eq!(platform.protect(RawSocket(7)), Protection::Protected);
        assert_eq!(platform.protect(RawSocket(9)), Protection::Refused);
        platform.set_host(None);
        assert_eq!(platform.protect(RawSocket(7)), Protection::Refused);
    }

    #[test]
    fn a_host_without_a_callback_protects_every_socket() {
        let platform = OhosPlatform::new();
        platform.set_host(Some(host(None)));
        assert_eq!(platform.protect(RawSocket(9)), Protection::Protected);
    }

    struct Gate {
        entered: Mutex<Sender<()>>,
        answer: Mutex<Inbox<bool>>,
    }

    unsafe extern "C" fn wait_for_the_gate(context: *mut c_void, _fd: i32) -> bool {
        // SAFETY: `context` is the `Gate` the test hands over, which outlives the call.
        let gate = unsafe { &*context.cast::<Gate>() };
        lock(&gate.entered).send(()).unwrap();
        lock(&gate.answer)
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or(false)
    }

    #[test]
    fn a_protect_that_waits_leaves_the_worker_to_the_other_tasks() {
        let (entered, inside) = channel();
        let (answer, answers) = channel();
        let gate = Arc::new(Gate {
            entered: Mutex::new(entered),
            answer: Mutex::new(answers),
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let held = gate.clone();
        let asked = runtime.spawn(async move {
            CHost(ConcordOhosHost {
                context: Arc::as_ptr(&held).cast_mut().cast(),
                protect: Some(wait_for_the_gate),
                release: None,
            })
            .protect(7)
        });
        inside.recv_timeout(Duration::from_secs(10)).unwrap();
        runtime.spawn(async move { answer.send(true) });
        assert!(runtime.block_on(asked).unwrap());
    }

    #[tokio::test]
    async fn the_platform_names_no_owner_interface_or_system_dns() {
        let platform = OhosPlatform::new();
        let flow = FlowKey {
            network: Network::Tcp,
            src: "10.0.0.2:41000".parse().unwrap(),
            dst: "203.0.113.1:443".parse().unwrap(),
        };
        assert!(platform.find_owner(&flow).await.is_none());
        assert!(platform.default_interface().is_none());
        assert_eq!(platform.system_dns(), Some(Vec::new()));
    }
}
