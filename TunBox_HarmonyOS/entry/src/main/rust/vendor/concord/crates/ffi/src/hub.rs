use std::collections::HashMap;
use std::io;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use concord_api::Control;
use concord_common::sync::lock;
use concord_rpc::{Incoming, MessageChannel, MessageReader, MessageWriter, SendError, Server};
use tokio::runtime::Handle;
use tokio::sync::mpsc;

/// Where one session's outgoing messages go. `false` says the host is gone: the
/// session ends and the subscriptions it held leave their topics.
pub trait Receiver: Send + 'static {
    fn deliver(&mut self, message: Vec<u8>) -> bool;
}

struct HostReader(mpsc::UnboundedReceiver<Incoming>);

struct HostWriter {
    id: u64,
    receiver: Box<dyn Receiver>,
}

struct HostChannel {
    id: u64,
    input: mpsc::UnboundedReceiver<Incoming>,
    receiver: Box<dyn Receiver>,
}

impl MessageReader for HostReader {
    async fn recv(&mut self) -> io::Result<Option<Incoming>> {
        Ok(self.0.recv().await)
    }
}

impl MessageWriter for HostWriter {
    async fn send(&mut self, message: Vec<u8>) -> Result<(), SendError> {
        if self.receiver.deliver(message) {
            Ok(())
        } else {
            notice(
                true,
                format!("session {}: the receiver is gone, ending it", self.id),
            );
            Err(SendError::Broken(io::ErrorKind::BrokenPipe.into()))
        }
    }
}

impl MessageChannel for HostChannel {
    type Reader = HostReader;
    type Writer = HostWriter;

    fn split(self) -> (HostReader, HostWriter) {
        (
            HostReader(self.input),
            HostWriter {
                id: self.id,
                receiver: self.receiver,
            },
        )
    }
}

pub(crate) fn next_id(ids: &AtomicU64) -> u64 {
    ids.fetch_add(1, Ordering::Relaxed) + 1
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    lock(mutex)
}

/// The sessions of one core. Each is a connection of the RPC server that lives
/// until its host closes it or its receiver reports the host gone.
pub struct Hub {
    pub(crate) handle: Handle,
    pub(crate) server: Arc<Server<Control>>,
    sessions: Mutex<HashMap<u64, mpsc::UnboundedSender<Incoming>>>,
    pub(crate) next: Arc<AtomicU64>,
    #[cfg(all(unix, feature = "listen"))]
    pub(crate) listener: crate::listen::Listener,
}

impl Hub {
    pub fn new(handle: Handle, server: Arc<Server<Control>>) -> Arc<Hub> {
        Arc::new(Hub {
            handle,
            server,
            sessions: Mutex::new(HashMap::new()),
            next: Arc::default(),
            #[cfg(all(unix, feature = "listen"))]
            listener: crate::listen::Listener::default(),
        })
    }

    /// The id of the new session, which is never 0.
    pub fn open(self: &Arc<Self>, receiver: Box<dyn Receiver>) -> u64 {
        let id = next_id(&self.next);
        let (input, frames) = mpsc::unbounded_channel();
        locked(&self.sessions).insert(id, input);
        notice(false, format!("session {id} opened"));
        let hub = self.clone();
        self.handle.spawn(async move {
            hub.server
                .serve(HostChannel {
                    id,
                    input: frames,
                    receiver,
                })
                .await;
            locked(&hub.sessions).remove(&id);
            notice(false, format!("session {id} ended"));
        });
        id
    }

    /// One complete message. `false` when the session is gone. A message above the server's
    /// limit is not copied: the session answers it `payload_too_large`, as the IPC framing does.
    pub fn send(&self, session: u64, message: &[u8]) -> bool {
        let Some(input) = locked(&self.sessions).get(&session).cloned() else {
            return false;
        };
        let len = message.len() as u64;
        let incoming = if len > self.server.max_message() {
            Incoming::Oversized { len }
        } else {
            Incoming::Message(message.to_vec())
        };
        input.send(incoming).is_ok()
    }

    /// Ends the session, cancelling everything it started. Closing twice is harmless.
    pub fn close(&self, session: u64) {
        locked(&self.sessions).remove(&session);
    }

    /// A descriptor the host opened for the core, to be named by `tun.start`. Ownership moves to the core.
    #[cfg(unix)]
    pub fn adopt_fd(&self, fd: OwnedFd) -> u64 {
        self.server.service().adopted_fds().adopt(fd)
    }
}

static HUB: OnceLock<Arc<Hub>> = OnceLock::new();
static NOTICE: OnceLock<fn(&str)> = OnceLock::new();

/// Routes session lifecycle lines to the host's own log. The log stream to Flutter is gone exactly when they matter,
/// and the host's `tracing` subscriber may filter them out.
pub fn set_notice(sink: fn(&str)) {
    let _ = NOTICE.set(sink);
}

pub(crate) fn notice(warn: bool, message: String) {
    let logged = std::panic::catch_unwind(|| match NOTICE.get() {
        Some(sink) => sink(&message),
        None if warn => tracing::warn!("{message}"),
        None => tracing::info!("{message}"),
    });
    if let Err(payload) = logged {
        // The payload's destructor is the logger's code and may panic again, outside this guard.
        std::mem::forget(payload);
    }
}

/// Makes `hub` the one the exported functions use. `false` when one is installed already.
pub fn install(hub: Arc<Hub>) -> bool {
    HUB.set(hub).is_ok()
}

pub fn hub() -> Option<&'static Arc<Hub>> {
    HUB.get()
}
