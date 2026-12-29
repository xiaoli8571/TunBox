#![allow(
    unsafe_code,
    reason = "resolves and calls the C ABI of the EasyTier library"
)]

//! The library that runs EasyTier nodes, loaded the first time a node is used. What a node needs
//! from Concord is a [`Host`]; nothing outside this crate sees a pointer of the ABI.

mod callbacks;
mod load;
#[cfg(feature = "testing")]
mod testing;
#[cfg(test)]
mod tests;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};

use concord_easytier_abi as abi;

pub use load::{LIBRARY_NAME, LoadError};

/// How an operation that does not wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Io<T> {
    Done(T),
    /// Not yet; a notification follows.
    Again,
    Eof,
    Closed,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Open {
    Connect,
    /// A listener peers connect to.
    Listen {
        shared: bool,
    },
    /// A listener that only holds a local port for the node's own use.
    Reserve {
        shared: bool,
    },
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    V4,
    V6,
    Both,
    Txt,
    Srv,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    Started([u8; 16]),
    Failed(&'a str),
    Ended,
    /// The overlay address DHCP assigned, or took away.
    Address(Option<Ipv4Addr>),
    /// One `address hostname` line per node of the network, this one included.
    Peers(&'a str),
    /// [`Notifier::send`] may take packets again.
    Writable,
}

/// What a running node asks of Concord. Every method is called on the library's threads and
/// returns without waiting; a method that answers [`Io::Again`] owes a [`Notifier`] call once the
/// operation may be tried again.
pub trait Host: Send + Sync + 'static {
    /// A handle above zero, with the address a listener or UDP socket is bound to. A connection
    /// completes through [`Host::connected`].
    fn open(&self, what: Open, addr: SocketAddr) -> Option<(i64, SocketAddr)>;
    /// The local and peer address once the connection stands.
    fn connected(&self, handle: i64) -> Io<(SocketAddr, SocketAddr)>;
    /// The next connection's handle, local address and peer address.
    fn accept(&self, handle: i64) -> Io<(i64, SocketAddr, SocketAddr)>;
    /// Bytes of a connection, or one datagram with its source.
    fn read(&self, handle: i64, buf: &mut [u8]) -> Io<(usize, Option<SocketAddr>)>;
    fn write(&self, handle: i64, data: &[u8], to: Option<SocketAddr>) -> Io<usize>;
    fn flush(&self, handle: i64) -> Io<()>;
    /// Closes a connection's write side. [`Io::Done`] once the transport has.
    fn shutdown(&self, handle: i64) -> Io<()>;
    fn release(&self, handle: i64);
    fn local_addr_for(&self, dest: SocketAddr) -> Option<SocketAddr>;
    /// False when the lookup could not start; otherwise [`Notifier::answer`] follows.
    fn lookup(&self, request: i64, what: Lookup, name: &str) -> bool;
    fn cancel_lookup(&self, request: i64);
    /// IP packets for this device. [`Io::Done`] is how many were taken from the front.
    fn packets(&self, packets: &[&[u8]]) -> Io<usize>;
    fn event(&self, event: Event<'_>);
}

/// Tells one instance that something it was told to wait for has moved. Calls for an instance
/// that has stopped do nothing.
#[derive(Clone, Copy)]
pub struct Notifier {
    id: i64,
    ready: abi::ReadyFn,
    answer: abi::DnsAnswerFn,
    send: abi::SendFn,
}

impl Notifier {
    /// Gives the node IP packets from this device. [`Io::Done`] is how many it took from the
    /// front; after [`Io::Again`], [`Event::Writable`] follows.
    pub fn send(self, packets: &[&[u8]]) -> Io<usize> {
        let pointers: Vec<*const u8> = packets.iter().map(|p| p.as_ptr()).collect();
        let lens: Vec<usize> = packets.iter().map(|p| p.len()).collect();
        // SAFETY: both arrays hold `packets.len()` entries describing slices that outlive the call,
        // and `cet_send` answers for an id that is not running.
        let code = unsafe { (self.send)(self.id, pointers.as_ptr(), lens.as_ptr(), packets.len()) };
        match usize::try_from(code) {
            Ok(taken) if taken <= packets.len() => Io::Done(taken),
            Err(_) if code == abi::AGAIN => Io::Again,
            Err(_) if code == abi::CLOSED => Io::Closed,
            _ => Io::Failed,
        }
    }

    pub fn ready(self, handle: i64, read: bool, write: bool) {
        let direction = if read { abi::READ } else { 0 } | if write { abi::WRITE } else { 0 };
        // SAFETY: `cet_ready` takes any ids from any thread and only wakes waiters.
        unsafe { (self.ready)(self.id, handle, direction) }
    }

    /// [`Host::packets`] may take packets again.
    pub fn packets_ready(self) {
        self.ready(abi::PACKETS, false, true);
    }

    /// The answer to a [`Host::lookup`]: addresses one per line, a TXT record's text, or one
    /// `priority weight port target` line per SRV record.
    pub fn answer(self, request: i64, answer: Result<&str, &str>) {
        let (text, failed) = match answer {
            Ok(text) => (text, 0),
            Err(why) => (why, 1),
        };
        // SAFETY: `text` outlives the call, and `cet_dns_answer` copies what it keeps.
        unsafe { (self.answer)(self.id, request, text.as_ptr(), text.len(), failed) }
    }
}

struct Functions {
    start: abi::StartFn,
    stop: abi::StopFn,
    send: abi::SendFn,
    ready: abi::ReadyFn,
    answer: abi::DnsAnswerFn,
}

pub struct Library {
    fns: Functions,
    _lib: Option<concord_dylib::Library>,
}

impl Library {
    /// Loads the library on first use, which blocks; later calls return the same result.
    ///
    /// # Errors
    ///
    /// Why the library cannot be used, for the life of the process.
    pub fn get() -> Result<&'static Library, &'static LoadError> {
        static LOADED: OnceLock<Result<Library, LoadError>> = OnceLock::new();
        LOADED
            .get_or_init(|| {
                let loaded = load::load();
                if let Err(err) = &loaded {
                    tracing::warn!("[EasyTier] {err}");
                }
                loaded
            })
            .as_ref()
    }

    /// An instance that is yet to start, under a number no other has.
    pub fn instance(&'static self) -> Unstarted {
        static NEXT: AtomicI64 = AtomicI64::new(1);
        Unstarted {
            library: self,
            notifier: Notifier {
                id: NEXT.fetch_add(1, Ordering::Relaxed),
                ready: self.fns.ready,
                answer: self.fns.answer,
                send: self.fns.send,
            },
        }
    }
}

/// An instance's number before it has started. Starting consumes it, so the library never sees
/// one number twice and a stop answers for the callbacks of its own instance.
pub struct Unstarted {
    library: &'static Library,
    notifier: Notifier,
}

impl Unstarted {
    /// The instance's notifier, for its [`Host`] to hold.
    pub fn notifier(&self) -> Notifier {
        self.notifier
    }

    /// Starts the node `toml` describes, answering to `host`. Whether it came up is an
    /// [`Event`].
    ///
    /// # Errors
    ///
    /// Why the library refused to start it; `host` was not and will not be called.
    pub fn start(
        self,
        toml: &str,
        instance_id: Option<[u8; 16]>,
        host: Arc<dyn Host>,
    ) -> Result<Instance, StartError> {
        let Unstarted { library, notifier } = self;
        let user = Box::into_raw(Box::new(host));
        let callbacks = callbacks::table(user);
        let mut error = [0u8; 1024];
        let mut error_len = 0;
        let id_ptr = instance_id
            .as_ref()
            .map_or(std::ptr::null(), |id| id.as_ptr());
        // SAFETY: every pointer is valid for the call, `error` for its stated capacity, and
        // `user` stays valid until `cet_stop` answers that no callback remains.
        let code = unsafe {
            (library.fns.start)(
                notifier.id,
                toml.as_ptr(),
                toml.len(),
                id_ptr,
                &raw const callbacks,
                error.as_mut_ptr(),
                error.len(),
                &raw mut error_len,
            )
        };
        if code == abi::OK {
            return Ok(Instance {
                library,
                id: notifier.id,
                user: user as usize,
            });
        }
        // SAFETY: a failed start made no callback and will make none, so this is the last use.
        drop(unsafe { Box::from_raw(user) });
        let why = error.get(..error_len).unwrap_or_default();
        Err(StartError(String::from_utf8_lossy(why).into_owned()))
    }
}

/// The library's own words for why it did not start a node.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct StartError(String);

/// The library could not say that an instance's callbacks have ended, so what they use is kept
/// for the life of the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

/// A started node. It runs until [`Instance::stop`].
pub struct Instance {
    library: &'static Library,
    id: i64,
    /// The `Box<Arc<dyn Host>>` the callbacks read, as an address.
    user: usize,
}

impl Instance {
    /// Stops the node, which blocks until the library has, and releases the host.
    ///
    /// # Errors
    ///
    /// [`Broken`] when the library could not confirm it; the host is then never released.
    pub fn stop(self) -> Result<(), Broken> {
        // SAFETY: `cet_stop` takes any id and blocks until it can answer for that instance.
        if unsafe { (self.library.fns.stop)(self.id) } != abi::OK {
            return Err(Broken);
        }
        // SAFETY: `OK` is the library's word that no callback runs or will, and `self` is consumed,
        // so this is the only release.
        drop(unsafe { Box::from_raw(self.user as *mut Arc<dyn Host>) });
        Ok(())
    }
}
