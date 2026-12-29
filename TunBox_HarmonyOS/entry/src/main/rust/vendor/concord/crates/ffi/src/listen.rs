//! Sessions for a host whose core runs in another process of its app, such as a VPN extension: the
//! core listens on a Unix socket, the app dials it, and after the token handshake a connection is a
//! session like any other.
//!
//! A core listens once, and stopping is part of ending it: `stop` does not wait for requests already
//! running, and that no old session changes the core afterwards comes from the core ending with it.

use std::ffi::{CStr, OsStr, c_char};
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::SocketAddr;
use std::panic::catch_unwind;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

use concord_api::Control;
use concord_common::sync::lock;
use concord_ipc::{FramedChannel, FramedReader, FramedWriter, Token};
use concord_rpc::{Incoming, MessageChannel, MessageReader, Server};
use tokio::net::{UnixListener, UnixSocket, UnixStream};
use tokio::runtime::Handle;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::abi::guarded;
use crate::hub::{Hub, hub, next_id, notice};

#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    #[error("the core is not running")]
    NotRunning,
    #[error("the path is empty or the session token is not 32 lowercase hex digits")]
    InvalidArgument,
    #[error("the path does not fit in a Unix socket address")]
    PathTooLong,
    #[error("the core is listening already")]
    AlreadyListening,
    #[error("the path holds a file that is not a socket")]
    NotASocket,
    #[error("the core has stopped listening, and it listens once")]
    Stopped,
    #[error("cannot listen: {0}")]
    Io(#[from] io::Error),
}

impl ListenError {
    fn code(&self) -> i32 {
        match self {
            ListenError::NotRunning => -1,
            ListenError::InvalidArgument => -2,
            ListenError::PathTooLong => -3,
            ListenError::AlreadyListening => -4,
            ListenError::NotASocket => -5,
            ListenError::Io(_) => -6,
            ListenError::Stopped => -7,
        }
    }
}

struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn bind(path: &Path) -> Result<(UnixListener, SocketFile), ListenError> {
    if path.as_os_str().is_empty() {
        return Err(ListenError::InvalidArgument);
    }
    SocketAddr::from_pathname(path).map_err(|_| ListenError::PathTooLong)?;
    match fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => return Err(ListenError::NotASocket),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let socket = UnixSocket::new_stream()?;
    socket.bind(path)?;
    let file = SocketFile(path.to_owned());
    // Before `listen`: nobody can connect while the file still has the mode the umask gave it.
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    let listener = socket.listen(concord_inbound::LISTEN_BACKLOG.unsigned_abs())?;
    Ok((listener, file))
}

#[derive(Default)]
enum Slot {
    #[default]
    Unused,
    Listening {
        _cancel_on_drop: DropGuard,
        _file: SocketFile,
    },
    Stopped,
}

/// The one listening socket of a hub.
#[derive(Default)]
pub(crate) struct Listener(Mutex<Slot>);

impl Listener {
    fn start(
        &self,
        handle: &Handle,
        server: &Arc<Server<Control>>,
        ids: &Arc<AtomicU64>,
        path: &Path,
        token: Token,
    ) -> Result<(), ListenError> {
        let mut slot = lock(&self.0);
        match *slot {
            Slot::Unused => {}
            Slot::Listening { .. } => return Err(ListenError::AlreadyListening),
            Slot::Stopped => return Err(ListenError::Stopped),
        }
        let _entered = handle.enter();
        let (listener, file) = bind(path)?;
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let (runtime, server, ids) = (handle.clone(), server.clone(), ids.clone());
        handle.spawn(async move {
            concord_inbound::accept_loop_with(
                || listener.accept(),
                cancel.clone(),
                |stream, _| {
                    let id = next_id(&ids);
                    runtime.spawn(session(
                        server.clone(),
                        id,
                        stream,
                        token.clone(),
                        cancel.clone(),
                    ));
                },
            )
            .await;
        });
        *slot = Slot::Listening {
            _cancel_on_drop: stop.drop_guard(),
            _file: file,
        };
        Ok(())
    }

    fn stop(&self) {
        let mut slot = lock(&self.0);
        if let Slot::Listening { .. } = *slot {
            *slot = Slot::Stopped;
        }
    }
}

impl Hub {
    /// Serves a session to every connection to the Unix socket at `path` that proves it holds
    /// `token`, until [`Hub::listen_stop`] or until the hub is dropped.
    pub fn listen(&self, path: &Path, token: Token) -> Result<(), ListenError> {
        self.listener
            .start(&self.handle, &self.server, &self.next, path, token)
    }

    /// Stops accepting, ends the sessions accepted and removes the socket. For good: a later
    /// [`Hub::listen`] is refused.
    pub fn listen_stop(&self) {
        self.listener.stop();
    }
}

async fn session(
    server: Arc<Server<Control>>,
    id: u64,
    mut stream: UnixStream,
    token: Token,
    stop: CancellationToken,
) {
    let proved = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        proved = concord_ipc::respond(&mut stream, &token) => proved,
    };
    if let Err(err) = proved {
        notice(true, format!("session {id} refused: {err}"));
        return;
    }
    notice(false, format!("session {id} opened"));
    server
        .serve(Stoppable {
            channel: FramedChannel::new(stream),
            stop,
        })
        .await;
    notice(false, format!("session {id} ended"));
}

/// Ends like a connection its peer closed, so the server unwinds the session's requests and
/// subscriptions; dropping the `serve` future would skip that.
struct Stoppable {
    channel: FramedChannel<UnixStream>,
    stop: CancellationToken,
}

struct StoppableReader {
    reader: FramedReader<UnixStream>,
    stop: CancellationToken,
}

impl MessageChannel for Stoppable {
    type Reader = StoppableReader;
    type Writer = FramedWriter<UnixStream>;

    fn split(self) -> (StoppableReader, FramedWriter<UnixStream>) {
        let (reader, writer) = self.channel.split();
        let stop = self.stop;
        (StoppableReader { reader, stop }, writer)
    }
}

impl MessageReader for StoppableReader {
    async fn recv(&mut self) -> io::Result<Option<Incoming>> {
        tokio::select! {
            biased;
            () = self.stop.cancelled() => Ok(None),
            received = self.reader.recv() => received,
        }
    }
}

/// Serves sessions on the Unix socket at `path` to clients that prove they hold `token`, 32
/// lowercase hex digits the host generates anew for every tunnel it starts, until
/// `concord_listen_stop`. The socket is created readable and writable by its owner alone, and a
/// socket already at `path` is replaced. Both strings are NUL-terminated and copied.
///
/// Returns 0 once connections are accepted, or:
/// - -1 the core is not running
/// - -2 a null or empty path, or a token that is not 32 lowercase hex digits
/// - -3 the path does not fit in a Unix socket address (103 bytes on Apple systems)
/// - -4 the core is listening already
/// - -5 the path holds a file that is not a socket, which is left alone
/// - -6 the socket could not be created; the log says why
/// - -7 the core has listened and stopped already: a core listens once
///
/// # Safety
/// `path` and `token` are null or point to NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn concord_listen(path: *const c_char, token: *const c_char) -> i32 {
    if path.is_null() || token.is_null() {
        return ListenError::InvalidArgument.code();
    }
    // SAFETY: both are non-null, and the caller guarantees NUL-terminated strings.
    let (path, token) = unsafe { (CStr::from_ptr(path), CStr::from_ptr(token)) };
    let listened = catch_unwind(|| {
        let token = token
            .to_str()
            .ok()
            .and_then(|text| Token::parse(text).ok())
            .ok_or(ListenError::InvalidArgument)?;
        let hub = hub().ok_or(ListenError::NotRunning)?;
        hub.listen(Path::new(OsStr::from_bytes(path.to_bytes())), token)
    })
    .unwrap_or_else(|_| Err(io::Error::other("panicked").into()));
    match listened {
        Ok(()) => 0,
        Err(err) => {
            notice(true, format!("listen: {err}"));
            err.code()
        }
    }
}

/// Stops what `concord_listen` started: ends the sessions accepted and removes the socket, without
/// waiting for requests already running. For the end of the core's life, as it cannot listen again.
/// Harmless when not listening.
#[unsafe(no_mangle)]
pub extern "C" fn concord_listen_stop() {
    guarded(|| {
        if let Some(hub) = hub() {
            hub.listen_stop();
        }
    });
}

#[cfg(test)]
mod tests;
