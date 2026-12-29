//! The sockets, listeners and connections one running node holds. Each operation is polled once,
//! on the library's thread, with a waker that tells the node to try again.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};

use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxStream, PacketBuf, PacketSession, Tasks, recv_packet};
use concord_easytier_host::{Io, Notifier};
use tokio::io::{AsyncRead as _, AsyncWrite as _, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::AbortHandle;

use super::underlay::Reach;

/// Destinations one socket behind a `dialer-proxy` keeps a session for at once.
pub(super) const VIA_PATHS: usize = 256;
/// Datagrams received for one socket behind a `dialer-proxy` and not yet read by the node; more
/// are dropped, as a full socket buffer drops them.
const VIA_INBOX: usize = 256;

struct Signal {
    notifier: Notifier,
    handle: i64,
    read: bool,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.notifier.ready(self.handle, self.read, !self.read);
    }
}

struct Wakers {
    read: Waker,
    write: Waker,
}

impl Wakers {
    fn new(notifier: Notifier, handle: i64) -> Wakers {
        let waker = |read| {
            Waker::from(Arc::new(Signal {
                notifier,
                handle,
                read,
            }))
        };
        Wakers {
            read: waker(true),
            write: waker(false),
        }
    }
}

enum Stream {
    Connecting,
    Open {
        io: BoxStream,
        local: SocketAddr,
        peer: SocketAddr,
    },
    Failed,
}

enum Kind {
    Tcp(Mutex<Stream>),
    Listener(TcpListener),
    Udp(UdpSocket),
    ViaUdp(ViaUdp),
}

struct Resource {
    kind: Kind,
    wakers: Wakers,
    tasks: Mutex<Vec<AbortHandle>>,
}

impl Drop for Resource {
    fn drop(&mut self) {
        for task in lock(&self.tasks).drain(..) {
            task.abort();
        }
    }
}

struct ViaUdp {
    paths: Mutex<Paths>,
    inbox: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
    /// Holds the port the node was told it has; no traffic uses it.
    _reservation: UdpSocket,
}

#[derive(Default)]
struct Paths {
    open: HashMap<SocketAddr, Path>,
    used: u64,
}

/// One destination's session. Only the socket's writer adds or removes a `Path`; the task that
/// opens the session and reads from it reports into `carrier`.
struct Path {
    carrier: Arc<Mutex<Carrier>>,
    used: u64,
    task: AbortHandle,
    ticket: Ticket,
}

impl Drop for Path {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Carrier {
    Opening,
    Open(Arc<dyn PacketSession>),
    /// It never opened or has stopped receiving. The next send to the destination takes this as
    /// its answer.
    Ended,
}

/// One generation's handles. Dropping the table closes everything in it.
pub(super) struct Handles {
    notifier: Notifier,
    reach: Arc<Reach>,
    tasks: Tasks,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    last: i64,
    open: HashMap<i64, Arc<Resource>>,
}

impl Handles {
    pub(super) fn new(notifier: Notifier, reach: Arc<Reach>, tasks: Tasks) -> Arc<Handles> {
        Arc::new(Handles {
            notifier,
            reach,
            tasks,
            table: Mutex::default(),
        })
    }

    fn insert(&self, kind: Kind) -> (i64, Arc<Resource>) {
        let mut table = lock(&self.table);
        table.last += 1;
        let handle = table.last;
        let resource = Arc::new(Resource {
            kind,
            wakers: Wakers::new(self.notifier, handle),
            tasks: Mutex::default(),
        });
        table.open.insert(handle, resource.clone());
        (handle, resource)
    }

    fn get(&self, handle: i64) -> Option<Arc<Resource>> {
        lock(&self.table).open.get(&handle).cloned()
    }

    /// Closes every handle and tells the node to look at each again.
    pub(super) fn close_all(&self) {
        let open = std::mem::take(&mut lock(&self.table).open);
        let handles: Vec<i64> = open.keys().copied().collect();
        drop(open);
        for handle in handles {
            self.notifier.ready(handle, true, true);
        }
    }

    pub(super) fn connect(self: &Arc<Self>, peer: SocketAddr) -> (i64, SocketAddr) {
        let (handle, resource) = self.insert(Kind::Tcp(Mutex::new(Stream::Connecting)));
        let owner: Weak<Handles> = Arc::downgrade(self);
        let reach = self.reach.clone();
        let task = self.tasks.spawn(async move {
            let dialed = reach.connect(peer).await;
            let Some(owner) = owner.upgrade() else { return };
            let Some(resource) = owner.get(handle) else {
                return;
            };
            let Kind::Tcp(stream) = &resource.kind else {
                return;
            };
            *lock(stream) = match dialed {
                Ok(io) => Stream::Open {
                    local: io
                        .tcp()
                        .and_then(|tcp| tcp.local_addr().ok())
                        .unwrap_or_else(|| super::unspecified(peer.is_ipv6())),
                    io,
                    peer,
                },
                Err(err) => {
                    tracing::debug!("[EasyTier]({}) connect {peer}: {err}", reach.name());
                    Stream::Failed
                }
            };
            owner.notifier.ready(handle, true, true);
        });
        lock(&resource.tasks).push(task.abort_handle());
        (handle, super::unspecified(peer.is_ipv6()))
    }

    pub(super) fn listen(&self, local: SocketAddr, shared: bool) -> io::Result<(i64, SocketAddr)> {
        let _context = self.tasks.enter();
        let listener = self.reach.listen(local, shared)?;
        let bound = listener.local_addr()?;
        Ok((self.insert(Kind::Listener(listener)).0, bound))
    }

    pub(super) fn udp(&self, local: SocketAddr) -> io::Result<(i64, SocketAddr)> {
        let _context = self.tasks.enter();
        let socket = self.reach.bind_udp(local)?;
        let bound = socket.local_addr()?;
        let kind = if self.reach.via() {
            Kind::ViaUdp(ViaUdp {
                paths: Mutex::default(),
                inbox: Mutex::default(),
                _reservation: socket,
            })
        } else {
            Kind::Udp(socket)
        };
        Ok((self.insert(kind).0, bound))
    }

    pub(super) fn connected(&self, handle: i64) -> Io<(SocketAddr, SocketAddr)> {
        let Some(resource) = self.get(handle) else {
            return Io::Closed;
        };
        let Kind::Tcp(stream) = &resource.kind else {
            return Io::Failed;
        };
        match &*lock(stream) {
            Stream::Connecting => Io::Again,
            Stream::Open { local, peer, .. } => Io::Done((*local, *peer)),
            Stream::Failed => Io::Failed,
        }
    }

    pub(super) fn accept(&self, handle: i64) -> Io<(i64, SocketAddr, SocketAddr)> {
        let Some(resource) = self.get(handle) else {
            return Io::Closed;
        };
        let Kind::Listener(listener) = &resource.kind else {
            return Io::Failed;
        };
        let _context = self.tasks.enter();
        let mut cx = Context::from_waker(&resource.wakers.read);
        match listener.poll_accept(&mut cx) {
            Poll::Pending => Io::Again,
            Poll::Ready(Err(_)) => Io::Failed,
            Poll::Ready(Ok((stream, peer))) => {
                let Ok(local) = stream.local_addr() else {
                    return Io::Failed;
                };
                let _ = stream.set_nodelay(true);
                let child = Kind::Tcp(Mutex::new(Stream::Open {
                    io: Box::new(stream),
                    local,
                    peer,
                }));
                Io::Done((self.insert(child).0, local, peer))
            }
        }
    }

    pub(super) fn read(&self, handle: i64, buf: &mut [u8]) -> Io<(usize, Option<SocketAddr>)> {
        let Some(resource) = self.get(handle) else {
            return Io::Closed;
        };
        let _context = self.tasks.enter();
        let mut cx = Context::from_waker(&resource.wakers.read);
        match &resource.kind {
            Kind::Tcp(stream) => {
                let mut stream = lock(stream);
                let Stream::Open { io, .. } = &mut *stream else {
                    return Io::Failed;
                };
                let mut into = ReadBuf::new(buf);
                match Pin::new(io).poll_read(&mut cx, &mut into) {
                    Poll::Pending => Io::Again,
                    Poll::Ready(Err(_)) => Io::Failed,
                    Poll::Ready(Ok(())) if into.filled().is_empty() => Io::Eof,
                    Poll::Ready(Ok(())) => Io::Done((into.filled().len(), None)),
                }
            }
            Kind::Udp(socket) => {
                let mut into = ReadBuf::new(buf);
                loop {
                    into.clear();
                    match socket.poll_recv_from(&mut cx, &mut into) {
                        Poll::Pending => return Io::Again,
                        // An ICMP error for an earlier datagram is reported once, on a socket
                        // that goes on receiving.
                        Poll::Ready(Err(err))
                            if matches!(
                                err.kind(),
                                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                            ) => {}
                        Poll::Ready(Err(_)) => return Io::Failed,
                        Poll::Ready(Ok(from)) => {
                            return Io::Done((into.filled().len(), Some(from)));
                        }
                    }
                }
            }
            Kind::ViaUdp(socket) => {
                let Some((from, data)) = lock(&socket.inbox).pop_front() else {
                    return Io::Again;
                };
                let len = data.len().min(buf.len());
                if let (Some(into), Some(data)) = (buf.get_mut(..len), data.get(..len)) {
                    into.copy_from_slice(data);
                }
                Io::Done((len, Some(from)))
            }
            Kind::Listener(_) => Io::Failed,
        }
    }

    pub(super) fn write(
        self: &Arc<Self>,
        handle: i64,
        data: &[u8],
        to: Option<SocketAddr>,
    ) -> Io<usize> {
        let Some(resource) = self.get(handle) else {
            return Io::Closed;
        };
        let _context = self.tasks.enter();
        let mut cx = Context::from_waker(&resource.wakers.write);
        match (&resource.kind, to) {
            (Kind::Tcp(stream), _) => {
                let mut stream = lock(stream);
                let Stream::Open { io, .. } = &mut *stream else {
                    return Io::Failed;
                };
                match Pin::new(io).poll_write(&mut cx, data) {
                    Poll::Pending => Io::Again,
                    Poll::Ready(Ok(len)) if len > 0 => Io::Done(len),
                    Poll::Ready(_) => Io::Failed,
                }
            }
            (Kind::Udp(socket), Some(to)) if self.reach.send_allowed(to) => {
                match socket.poll_send_to(&mut cx, data, to) {
                    Poll::Pending => Io::Again,
                    Poll::Ready(Ok(len)) => Io::Done(len),
                    Poll::Ready(Err(_)) => Io::Failed,
                }
            }
            (Kind::ViaUdp(_), Some(to)) => self.write_via(handle, &resource, data, to),
            _ => Io::Failed,
        }
    }

    fn write_via(
        self: &Arc<Self>,
        handle: i64,
        resource: &Resource,
        data: &[u8],
        to: SocketAddr,
    ) -> Io<usize> {
        let Kind::ViaUdp(socket) = &resource.kind else {
            return Io::Failed;
        };
        let mut paths = lock(&socket.paths);
        paths.used += 1;
        let now = paths.used;
        let Some(path) = paths.open.get_mut(&to) else {
            let oldest = (paths.open.len() >= VIA_PATHS)
                .then(|| paths.open.iter().min_by_key(|(_, path)| path.used))
                .flatten()
                .map(|(peer, _)| *peer);
            let evicted = oldest.and_then(|peer| paths.open.remove(&peer));
            let carrier = Arc::new(Mutex::new(Carrier::Opening));
            let task = self.tasks.spawn(carry(
                Arc::downgrade(self),
                handle,
                to,
                Arc::downgrade(&carrier),
            ));
            paths.open.insert(
                to,
                Path {
                    carrier,
                    used: now,
                    task: task.abort_handle(),
                    ticket: Ticket::default(),
                },
            );
            drop(paths);
            if evicted.is_some() {
                // A send may be waiting on the evicted destination, which now reports nothing.
                self.notifier.ready(handle, false, true);
            }
            return Io::Again;
        };
        path.used = now;
        let session = match &*lock(&path.carrier) {
            Carrier::Opening => return Io::Again,
            Carrier::Open(session) => Some(session.clone()),
            Carrier::Ended => None,
        };
        let Some(session) = session else {
            paths.open.remove(&to);
            return Io::Failed;
        };
        let mut packet = PacketBuf::with_headroom(session.headroom());
        packet.extend_from_slice(data);
        let mut cx = Context::from_waker(&resource.wakers.write);
        // Polled under `paths`: an eviction before this returned would take the waker back out,
        // and the node would wait for a wake that never comes.
        let sent = session.poll_send_with(
            &mut cx,
            Some(&mut path.ticket),
            &mut packet,
            &Address::Socket(to),
        );
        let failed = match &sent {
            Poll::Ready(Err(_)) => paths.open.remove(&to),
            _ => None,
        };
        drop(paths);
        drop(failed);
        match sent {
            Poll::Pending => Io::Again,
            Poll::Ready(Ok(())) => Io::Done(data.len()),
            Poll::Ready(Err(_)) => Io::Failed,
        }
    }

    pub(super) fn flush(&self, handle: i64) -> Io<()> {
        self.poll_write_side(handle, |io, cx| io.poll_flush(cx))
    }

    pub(super) fn shutdown(&self, handle: i64) -> Io<()> {
        self.poll_write_side(handle, |io, cx| io.poll_shutdown(cx))
    }

    fn poll_write_side(
        &self,
        handle: i64,
        poll: impl FnOnce(Pin<&mut BoxStream>, &mut Context<'_>) -> Poll<io::Result<()>>,
    ) -> Io<()> {
        let Some(resource) = self.get(handle) else {
            return Io::Closed;
        };
        let Kind::Tcp(stream) = &resource.kind else {
            return Io::Failed;
        };
        let _context = self.tasks.enter();
        let mut cx = Context::from_waker(&resource.wakers.write);
        let mut stream = lock(stream);
        let Stream::Open { io, .. } = &mut *stream else {
            return Io::Failed;
        };
        match poll(Pin::new(io), &mut cx) {
            Poll::Pending => Io::Again,
            Poll::Ready(Ok(())) => Io::Done(()),
            Poll::Ready(Err(_)) => Io::Failed,
        }
    }

    pub(super) fn release(&self, handle: i64) {
        let released = lock(&self.table).open.remove(&handle);
        // Some transports spawn as they close.
        let _context = self.tasks.enter();
        drop(released);
    }
}

/// Opens the session for one destination of a socket behind a `dialer-proxy`, then reads its
/// replies into the socket's inbox until either is gone.
async fn carry(owner: Weak<Handles>, handle: i64, to: SocketAddr, carrier: Weak<Mutex<Carrier>>) {
    let report = |now: Carrier| {
        let (Some(owner), Some(carrier)) = (owner.upgrade(), carrier.upgrade()) else {
            return false;
        };
        *lock(&carrier) = now;
        owner.notifier.ready(handle, false, true);
        true
    };
    let Some(reach) = owner.upgrade().map(|owner| owner.reach.clone()) else {
        return;
    };
    let session = match reach.carrier(to).await {
        Ok(session) => session,
        Err(err) => {
            tracing::debug!("[EasyTier]({}) UDP to {to}: {err}", reach.name());
            report(Carrier::Ended);
            return;
        }
    };
    if !report(Carrier::Open(session.clone())) {
        return;
    }
    loop {
        let Ok((data, from)) = recv_packet(&*session).await else {
            report(Carrier::Ended);
            return;
        };
        let Some((notifier, resource)) = owner
            .upgrade()
            .and_then(|owner| Some((owner.notifier, owner.get(handle)?)))
        else {
            return;
        };
        let Kind::ViaUdp(socket) = &resource.kind else {
            return;
        };
        let from = match from {
            Address::Socket(from) => from,
            Address::Domain(..) => to,
        };
        {
            let mut inbox = lock(&socket.inbox);
            if inbox.len() < VIA_INBOX {
                inbox.push_back((from, data.as_slice().to_vec()));
            }
        }
        notifier.ready(handle, true, false);
    }
}
