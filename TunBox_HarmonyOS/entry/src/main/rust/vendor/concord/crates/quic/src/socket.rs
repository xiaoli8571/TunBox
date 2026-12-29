use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_common::waiters::{Ticket, Waiters};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngExt;
use tokio::task::JoinHandle;

use crate::obfs::{Gecko, Opened, Seal};

pub(crate) enum Obfs {
    None,
    Seal(Box<dyn Seal>),
    Gecko(Mutex<Gecko>),
}

/// Opens a replacement local UDP socket for each port hop.
pub type SocketOpener = Arc<dyn Fn() -> io::Result<Arc<dyn AsyncUdpSocket>> + Send + Sync>;

/// The port-hopping schedule. The connection keeps its first server address
/// while datagrams leave for whichever port and local socket the schedule picked last.
#[derive(Clone)]
pub struct Hop {
    pub ports: Vec<u16>,
    pub min: Duration,
    pub max: Duration,
}

struct HopSockets {
    generation: u64,
    port: u16,
    current: Arc<dyn AsyncUdpSocket>,
    prev: Option<Arc<dyn AsyncUdpSocket>>,
    recv_waker: Option<Waker>,
    write_wakers: Waiters,
}

struct HopShared {
    base_port: u16,
    prefer_prev: AtomicBool,
    sockets: Mutex<HopSockets>,
}

struct HopState {
    shared: Arc<HopShared>,
    task: JoinHandle<()>,
}

impl Drop for HopState {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl HopState {
    fn start(
        base_port: u16,
        initial: Arc<dyn AsyncUdpSocket>,
        hop: Hop,
        opener: Option<SocketOpener>,
        tasks: &Tasks,
    ) -> Self {
        let shared = Arc::new(HopShared {
            base_port,
            prefer_prev: AtomicBool::new(false),
            sockets: Mutex::new(HopSockets {
                generation: 0,
                port: base_port,
                current: initial,
                prev: None,
                recv_waker: None,
                write_wakers: Waiters::default(),
            }),
        });
        let task = tasks.spawn(hop_loop(Arc::downgrade(&shared), hop, opener));
        HopState { shared, task }
    }
}

async fn hop_loop(shared: Weak<HopShared>, hop: Hop, opener: Option<SocketOpener>) {
    loop {
        let wait = if hop.max > hop.min {
            let span = u64::try_from((hop.max - hop.min).as_millis()).unwrap_or(0);
            hop.min + Duration::from_millis(rand::rng().random_range(0..=span))
        } else {
            hop.min
        };
        tokio::time::sleep(wait).await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let pick = rand::rng().random_range(0..hop.ports.len().max(1));
        let Some(&port) = hop.ports.get(pick) else {
            continue;
        };
        rotate_hop(&shared, port, opener.as_ref());
    }
}

fn rotate_hop(shared: &HopShared, port: u16, opener: Option<&SocketOpener>) {
    let Some(opener) = opener else {
        lock(&shared.sockets).port = port;
        return;
    };
    let Ok(next_socket) = opener() else {
        return;
    };
    let (old_prev, recv_waker, write_wakers) = {
        let mut state = lock(&shared.sockets);
        state.port = port;
        state.generation = state.generation.wrapping_add(1);
        let prev = std::mem::replace(&mut state.current, next_socket);
        let old_prev = state.prev.replace(prev);
        let recv_waker = state.recv_waker.take();
        let write_wakers = state.write_wakers.take();
        (old_prev, recv_waker, write_wakers)
    };
    drop(old_prev);
    if let Some(waker) = recv_waker {
        waker.wake();
    }
    for waker in write_wakers {
        waker.wake();
    }
}

struct HopPoller {
    shared: Arc<HopShared>,
    cached: Option<(u64, Pin<Box<dyn UdpPoller>>)>,
    ticket: Ticket,
}

impl fmt::Debug for HopPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for HopPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            let (epoch, socket) = {
                let state = lock(&this.shared.sockets);
                (state.generation, state.current.clone())
            };
            if this
                .cached
                .as_ref()
                .is_some_and(|(cached, _)| *cached != epoch)
            {
                this.cached = None;
            }
            let (_, poller) = this
                .cached
                .get_or_insert_with(|| (epoch, socket.create_io_poller()));
            match poller.as_mut().poll_writable(cx) {
                Poll::Ready(result) => {
                    if result.is_err() && lock(&this.shared.sockets).generation != epoch {
                        continue;
                    }
                    return Poll::Ready(result);
                }
                Poll::Pending => {
                    let state = lock(&this.shared.sockets);
                    if state.generation != epoch {
                        continue;
                    }
                    state
                        .write_wakers
                        .register(Some(&mut this.ticket), cx.waker());
                    return Poll::Pending;
                }
            }
        }
    }
}

enum SocketTransport {
    Fixed(Arc<dyn AsyncUdpSocket>),
    Hopping(HopState),
}

struct RecvTarget<'a> {
    socket: &'a dyn AsyncUdpSocket,
    is_prev: bool,
    epoch: u64,
}

/// Obfuscates datagrams and hops the server port (and local UDP socket when an opener is
/// given) over whatever socket the factory produced, so quinn sees one peer address throughout.
pub(crate) struct WrappedSocket {
    transport: SocketTransport,
    obfs: Obfs,
    scratch: Mutex<Vec<u8>>,
}

impl fmt::Debug for WrappedSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedSocket").finish_non_exhaustive()
    }
}

impl WrappedSocket {
    pub(crate) fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        obfs: Obfs,
        hop: Option<(u16, Hop, Option<SocketOpener>)>,
        tasks: &Tasks,
    ) -> Arc<Self> {
        let transport = match hop.filter(|(_, hop, _)| !hop.ports.is_empty()) {
            Some((base, hop, opener)) => {
                SocketTransport::Hopping(HopState::start(base, inner, hop, opener, tasks))
            }
            None => SocketTransport::Fixed(inner),
        };
        Arc::new(WrappedSocket {
            transport,
            obfs,
            scratch: Mutex::new(Vec::new()),
        })
    }

    fn obfuscating(&self) -> bool {
        !matches!(self.obfs, Obfs::None)
    }

    fn current_socket(&self) -> Arc<dyn AsyncUdpSocket> {
        match &self.transport {
            SocketTransport::Fixed(inner) => inner.clone(),
            SocketTransport::Hopping(hop) => lock(&hop.shared.sockets).current.clone(),
        }
    }

    fn send_target(&self, wanted: SocketAddr) -> (Arc<dyn AsyncUdpSocket>, SocketAddr) {
        match &self.transport {
            SocketTransport::Fixed(inner) => (inner.clone(), wanted),
            SocketTransport::Hopping(hop) => {
                let state = lock(&hop.shared.sockets);
                let mut to = wanted;
                to.set_port(state.port);
                (state.current.clone(), to)
            }
        }
    }

    fn send_raw(
        socket: &dyn AsyncUdpSocket,
        original: &Transmit<'_>,
        destination: SocketAddr,
        data: &[u8],
        segment_size: Option<usize>,
    ) -> io::Result<()> {
        socket.try_send(&Transmit {
            destination,
            ecn: original.ecn,
            contents: data,
            segment_size,
            src_ip: original.src_ip,
        })
    }

    fn filter_batch(
        &self,
        received: usize,
        base_port: Option<u16>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> usize {
        if !self.obfuscating() && base_port.is_none() {
            return received;
        }
        let mut kept = 0;
        for index in 0..received {
            let (Some(buf), Some(mut info)) = (bufs.get_mut(index), meta.get(index).copied())
            else {
                break;
            };
            if !self.open_received(buf, &mut info) {
                continue;
            }
            if let Some(port) = base_port {
                info.addr.set_port(port);
            }
            if let Some(slot) = meta.get_mut(kept) {
                *slot = info;
            }
            if kept != index {
                bufs.swap(kept, index);
            }
            kept += 1;
        }
        kept
    }

    fn poll_one_hopping(
        &self,
        hop: &HopState,
        target: RecvTarget<'_>,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Option<io::Result<usize>> {
        loop {
            match target.socket.poll_recv(cx, bufs, meta) {
                Poll::Pending => return None,
                Poll::Ready(Ok(received)) => {
                    let kept = self.filter_batch(received, Some(hop.shared.base_port), bufs, meta);
                    if kept > 0 {
                        return Some(Ok(kept));
                    }
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                Poll::Ready(Err(err)) => {
                    if target.is_prev {
                        let dropped = {
                            let mut state = lock(&hop.shared.sockets);
                            if state.generation == target.epoch {
                                state.prev.take()
                            } else {
                                None
                            }
                        };
                        drop(dropped);
                        return None;
                    }
                    if lock(&hop.shared.sockets).generation != target.epoch {
                        return None;
                    }
                    return Some(Err(err));
                }
            }
        }
    }

    fn poll_recv_hopping(
        &self,
        hop: &HopState,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            let (epoch, first, second, first_is_prev) = {
                let state = lock(&hop.shared.sockets);
                let epoch = state.generation;
                let current = state.current.clone();
                match state.prev.clone() {
                    Some(prev) => {
                        if hop.shared.prefer_prev.load(Ordering::Relaxed) {
                            (epoch, prev, Some(current), true)
                        } else {
                            (epoch, current, Some(prev), false)
                        }
                    }
                    None => (epoch, current, None, false),
                }
            };
            for (socket, is_prev) in [
                Some((first, first_is_prev)),
                second.map(|s| (s, !first_is_prev)),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(result) = self.poll_one_hopping(
                    hop,
                    RecvTarget {
                        socket: &*socket,
                        is_prev,
                        epoch,
                    },
                    cx,
                    bufs,
                    meta,
                ) {
                    if result.is_ok() {
                        hop.shared.prefer_prev.store(!is_prev, Ordering::Relaxed);
                    }
                    return Poll::Ready(result);
                }
            }
            let mut state = lock(&hop.shared.sockets);
            if state.generation != epoch {
                continue;
            }
            state.recv_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
    }

    fn open_received(&self, buf: &mut [u8], meta: &mut RecvMeta) -> bool {
        let len = meta.len.min(buf.len());
        let stride = if meta.stride == 0 || meta.stride > len {
            len
        } else {
            meta.stride
        };
        let Some(data) = buf.get_mut(..len) else {
            return false;
        };
        let from = meta.addr;
        match &self.obfs {
            Obfs::None => true,
            Obfs::Seal(seal) => {
                let (mut read, mut write) = (0, 0);
                while read < len {
                    let end = (read + stride).min(len);
                    let Some(opened) = data
                        .get_mut(read..end)
                        .and_then(|segment| seal.open(segment))
                    else {
                        break;
                    };
                    data.copy_within(read..read + opened, write);
                    write += opened;
                    read = end;
                }
                if write == 0 {
                    return false;
                }
                meta.len = write;
                meta.stride = if len > stride {
                    stride - seal.overhead()
                } else {
                    write
                };
                true
            }
            Obfs::Gecko(gecko) => {
                let mut gecko = lock(gecko);
                let (mut read, mut write) = (0, 0);
                while read < len {
                    let end = (read + stride).min(len);
                    let opened = match data.get_mut(read..end) {
                        Some(segment) => gecko.open(segment, from),
                        None => Opened::Dropped,
                    };
                    match opened {
                        Opened::Whole(opened) => {
                            data.copy_within(read..read + opened, write);
                            write += opened;
                        }
                        Opened::Joined(joined) if len == stride => {
                            drop(gecko);
                            let Some(target) = buf.get_mut(..joined.len()) else {
                                return false;
                            };
                            target.copy_from_slice(&joined);
                            meta.len = joined.len();
                            meta.stride = joined.len();
                            return true;
                        }
                        Opened::Joined(_) => return false,
                        Opened::Dropped if len > stride => return false,
                        Opened::Dropped => {}
                    }
                    read = end;
                }
                if write == 0 {
                    return false;
                }
                meta.len = write;
                meta.stride = if len > stride { stride - 8 } else { write };
                true
            }
        }
    }
}

/// quinn-udp keeps URO off on Windows yet sizes every receive for 64 coalesced datagrams,
/// so each `WSARecvMsg` would be handed about 94 KB for a single packet.
#[cfg(windows)]
#[derive(Debug)]
pub(crate) struct SingleReceive(pub(crate) Arc<dyn AsyncUdpSocket>);

#[cfg(windows)]
impl AsyncUdpSocket for SingleReceive {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

impl AsyncUdpSocket for WrappedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        match &self.transport {
            SocketTransport::Fixed(inner) => inner.clone().create_io_poller(),
            SocketTransport::Hopping(hop) => Box::pin(HopPoller {
                shared: hop.shared.clone(),
                cached: None,
                ticket: Ticket::default(),
            }),
        }
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let (socket, to) = self.send_target(transmit.destination);
        match &self.obfs {
            Obfs::None => Self::send_raw(
                &*socket,
                transmit,
                to,
                transmit.contents,
                transmit.segment_size,
            ),
            Obfs::Seal(seal) => {
                let mut scratch = lock(&self.scratch);
                scratch.clear();
                seal.seal(transmit.contents, &mut scratch);
                Self::send_raw(&*socket, transmit, to, &scratch, None)
            }
            Obfs::Gecko(gecko) => {
                let mut datagrams = Vec::new();
                lock(gecko).seal(transmit.contents, &mut datagrams);
                for (index, datagram) in datagrams.iter().enumerate() {
                    match Self::send_raw(&*socket, transmit, to, datagram, None) {
                        Ok(()) => {}
                        Err(err) if index == 0 => return Err(err),
                        Err(_) => break,
                    }
                }
                Ok(())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match &self.transport {
            SocketTransport::Fixed(inner) => loop {
                let received = ready!(inner.poll_recv(cx, bufs, meta))?;
                let kept = self.filter_batch(received, None, bufs, meta);
                if kept > 0 {
                    return Poll::Ready(Ok(kept));
                }
            },
            SocketTransport::Hopping(hop) => self.poll_recv_hopping(hop, cx, bufs, meta),
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current_socket().local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        if self.obfuscating() {
            1
        } else {
            self.current_socket().max_transmit_segments()
        }
    }

    fn max_receive_segments(&self) -> usize {
        if cfg!(windows) {
            1
        } else {
            self.current_socket().max_receive_segments()
        }
    }

    fn may_fragment(&self) -> bool {
        self.current_socket().may_fragment()
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "the tests talk to loopback sockets directly"
)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicU16, AtomicUsize};

    use quinn::{Runtime, TokioRuntime};
    use tokio::sync::oneshot::{self, error::TryRecvError};

    use super::*;
    use crate::obfs::Salamander;

    const PAUSED_RECV_LIMIT: Duration = Duration::from_secs(1);
    const REAL_RECV_LIMIT: Duration = Duration::from_secs(5);

    #[derive(Default, Debug)]
    struct NetInbox {
        packets: VecDeque<(SocketAddr, Vec<u8>)>,
        waker: Option<Waker>,
    }

    #[derive(Debug)]
    struct TestNet {
        next_port: AtomicU16,
        endpoints: Mutex<HashMap<u16, Weak<Mutex<NetInbox>>>>,
    }

    impl TestNet {
        fn new() -> Arc<Self> {
            Arc::new(TestNet {
                next_port: AtomicU16::new(41_000),
                endpoints: Mutex::new(HashMap::new()),
            })
        }

        fn bind_socket(self: &Arc<Self>) -> Arc<dyn AsyncUdpSocket> {
            let port = self.next_port.fetch_add(1, Ordering::Relaxed);
            let inbox = Arc::new(Mutex::new(NetInbox::default()));
            lock(&self.endpoints).insert(port, Arc::downgrade(&inbox));
            Arc::new(NetSocket {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                inbox,
                net: self.clone(),
            })
        }

        fn bind_held(self: &Arc<Self>) -> (Arc<dyn AsyncUdpSocket>, oneshot::Receiver<()>) {
            crate::release::hold(self.bind_socket())
        }

        fn bind_peer(self: &Arc<Self>) -> NetPeer {
            let port = self.next_port.fetch_add(1, Ordering::Relaxed);
            let inbox = Arc::new(Mutex::new(NetInbox::default()));
            lock(&self.endpoints).insert(port, Arc::downgrade(&inbox));
            NetPeer {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                inbox,
                net: self.clone(),
            }
        }

        fn opener(self: &Arc<Self>) -> SocketOpener {
            let net = self.clone();
            Arc::new(move || Ok(net.bind_socket()))
        }

        fn deliver(&self, from: SocketAddr, to: SocketAddr, data: &[u8]) {
            let target = lock(&self.endpoints)
                .get(&to.port())
                .and_then(Weak::upgrade);
            if let Some(inbox) = target {
                let waker = {
                    let mut guard = lock(&inbox);
                    guard.packets.push_back((from, data.to_vec()));
                    guard.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
        }
    }

    #[derive(Debug)]
    struct NetSocket {
        addr: SocketAddr,
        inbox: Arc<Mutex<NetInbox>>,
        net: Arc<TestNet>,
    }

    impl AsyncUdpSocket for NetSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(ReadyPoller)
        }

        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            self.net
                .deliver(self.addr, transmit.destination, transmit.contents);
            Ok(())
        }

        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut guard = lock(&self.inbox);
            let Some((from, packet)) = guard.packets.pop_front() else {
                guard.waker = Some(cx.waker().clone());
                return Poll::Pending;
            };
            drop(guard);
            let (Some(buf), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
                return Poll::Ready(Ok(0));
            };
            let len = packet.len().min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..len), packet.get(..len)) {
                dst.copy_from_slice(src);
            }
            *slot = RecvMeta {
                addr: from,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.addr)
        }
    }

    struct NetPeer {
        addr: SocketAddr,
        inbox: Arc<Mutex<NetInbox>>,
        net: Arc<TestNet>,
    }

    impl NetPeer {
        fn send_to(&self, data: &[u8], to: SocketAddr) {
            self.net.deliver(self.addr, to, data);
        }

        async fn recv_from(&self, limit: Duration) -> (Vec<u8>, SocketAddr) {
            tokio::time::timeout(
                limit,
                std::future::poll_fn(|cx| {
                    let mut guard = lock(&self.inbox);
                    if let Some((from, data)) = guard.packets.pop_front() {
                        Poll::Ready((data, from))
                    } else {
                        guard.waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                }),
            )
            .await
            .expect("test peer receive timed out")
        }
    }

    fn wrap(
        socket: tokio::net::UdpSocket,
        obfs: Obfs,
        hop: Option<(u16, Hop, Option<SocketOpener>)>,
    ) -> Arc<WrappedSocket> {
        let inner = TokioRuntime
            .wrap_udp_socket(socket.into_std().unwrap())
            .unwrap();
        WrappedSocket::new(
            inner,
            obfs,
            hop,
            &concord_common::Tasks::current(Default::default(), Default::default()),
        )
    }

    async fn advance_hop(period: Duration) {
        tokio::task::yield_now().await;
        tokio::time::advance(period).await;
        tokio::task::yield_now().await;
    }

    async fn send_within(
        socket: &Arc<WrappedSocket>,
        to: SocketAddr,
        data: &[u8],
        limit: Duration,
    ) {
        let mut poller = socket.clone().create_io_poller();
        tokio::time::timeout(
            limit,
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .expect("socket writable poll timed out")
        .unwrap();
        socket
            .try_send(&Transmit {
                destination: to,
                ecn: None,
                contents: data,
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
    }

    async fn send(socket: &Arc<WrappedSocket>, to: SocketAddr, data: &[u8]) {
        send_within(socket, to, data, PAUSED_RECV_LIMIT).await;
    }

    async fn try_receive(socket: &Arc<WrappedSocket>) -> (Vec<u8>, SocketAddr) {
        std::future::poll_fn(|cx| {
            let mut buf = vec![0u8; 2048];
            let mut meta = [RecvMeta::default()];
            let mut bufs = [IoSliceMut::new(&mut buf)];
            let count = ready!(socket.poll_recv(cx, &mut bufs, &mut meta))?;
            assert_eq!(count, 1);
            let got = meta.first().copied().unwrap_or_default();
            Poll::Ready(io::Result::Ok((
                buf.get(..got.len).unwrap_or_default().to_vec(),
                got.addr,
            )))
        })
        .await
        .unwrap()
    }

    async fn receive_within(socket: &Arc<WrappedSocket>, limit: Duration) -> (Vec<u8>, SocketAddr) {
        tokio::time::timeout(limit, try_receive(socket))
            .await
            .expect("wrapped socket receive timed out")
    }

    async fn receive(socket: &Arc<WrappedSocket>) -> (Vec<u8>, SocketAddr) {
        receive_within(socket, PAUSED_RECV_LIMIT).await
    }

    #[tokio::test(start_paused = true)]
    async fn datagrams_follow_the_hop_schedule_but_replies_keep_the_base_port() {
        let net = TestNet::new();
        let (client, mut gone0) = net.bind_held();
        let first = net.bind_peer();
        let second = net.bind_peer();
        let base = first.addr;
        let other = second.addr;
        let period = Duration::from_secs(5);
        let hop = Hop {
            ports: vec![other.port()],
            min: period,
            max: period,
        };
        let socket = WrappedSocket::new(
            client,
            Obfs::None,
            Some((base.port(), hop, Some(net.opener()))),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        send(&socket, base, b"one").await;
        let (data, from0) = first.recv_from(PAUSED_RECV_LIMIT).await;
        assert_eq!(data, b"one");

        advance_hop(period).await;
        send(&socket, base, b"two").await;
        let (data, from1) = second.recv_from(PAUSED_RECV_LIMIT).await;
        assert_eq!(data, b"two");
        assert_ne!(
            from1.port(),
            from0.port(),
            "a hop should send from a new local UDP port"
        );
        assert_eq!(gone0.try_recv(), Err(TryRecvError::Empty));

        // Even after a reply arrives on the new socket, a delayed reply to the previous
        // source port still reaches the connection until the next hop.
        second.send_to(b"fresh", from1);
        let (data, source) = receive(&socket).await;
        assert_eq!(data, b"fresh");
        assert_eq!(source.port(), base.port());

        first.send_to(b"delayed", from0);
        let (data, source) = receive(&socket).await;
        assert_eq!(data, b"delayed");
        assert_eq!(source.port(), base.port());

        advance_hop(period).await;
        assert_eq!(
            gone0.try_recv(),
            Err(TryRecvError::Closed),
            "the earlier previous socket should close on the next hop"
        );
        send(&socket, base, b"three").await;
        let (data, from2) = second.recv_from(PAUSED_RECV_LIMIT).await;
        assert_eq!(data, b"three");
        assert_ne!(from2.port(), from1.port());

        second.send_to(b"prev-reply", from1);
        let (data, source) = receive(&socket).await;
        assert_eq!(data, b"prev-reply");
        assert_eq!(source.port(), base.port());
    }

    #[tokio::test(start_paused = true)]
    async fn hop_skips_when_socket_opener_fails() {
        let net = TestNet::new();
        let client = net.bind_socket();
        let first = net.bind_peer();
        let second = net.bind_peer();
        let base = first.addr;
        let other = second.addr;
        let period = Duration::from_secs(5);
        let attempts = Arc::new(AtomicUsize::new(0));
        let opener: SocketOpener = Arc::new({
            let attempts = attempts.clone();
            let net = net.clone();
            move || {
                if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(io::Error::other("simulated bind failure"));
                }
                Ok(net.bind_socket())
            }
        });
        let hop = Hop {
            ports: vec![other.port()],
            min: period,
            max: period,
        };
        let socket = WrappedSocket::new(
            client,
            Obfs::None,
            Some((base.port(), hop, Some(opener))),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );

        send(&socket, base, b"one").await;
        let (data, from0) = first.recv_from(PAUSED_RECV_LIMIT).await;
        assert_eq!(data, b"one");

        advance_hop(period).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        send(&socket, base, b"still-first").await;
        let (data, still_from0) = first.recv_from(PAUSED_RECV_LIMIT).await;
        assert_eq!(data, b"still-first");
        assert_eq!(still_from0, from0);

        advance_hop(period).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        send(&socket, base, b"now-second").await;
        let (data, from1) = second.recv_from(PAUSED_RECV_LIMIT).await;
        assert_eq!(data, b"now-second");
        assert_ne!(from1.port(), from0.port());
    }

    #[derive(Debug)]
    struct QueueSocket {
        addr: SocketAddr,
        from: SocketAddr,
        inbox: Mutex<VecDeque<io::Result<Vec<u8>>>>,
        poller_creates: AtomicUsize,
    }

    impl QueueSocket {
        fn new(port: u16, from: SocketAddr) -> Arc<Self> {
            Arc::new(QueueSocket {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                from,
                inbox: Mutex::new(VecDeque::new()),
                poller_creates: AtomicUsize::new(0),
            })
        }

        fn push(&self, payload: &[u8]) {
            lock(&self.inbox).push_back(Ok(payload.to_vec()));
        }

        fn push_error(&self, kind: io::ErrorKind) {
            lock(&self.inbox).push_back(Err(io::Error::from(kind)));
        }

        fn poller_creates(&self) -> usize {
            self.poller_creates.load(Ordering::SeqCst)
        }
    }

    #[derive(Debug)]
    struct FullSocket;

    #[derive(Debug)]
    struct FullPoller;

    impl UdpPoller for FullPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncUdpSocket for FullSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(FullPoller)
        }

        fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
            Err(io::ErrorKind::WouldBlock.into())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _bufs: &mut [IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 1)))
        }
    }

    #[tokio::test]
    async fn a_dropped_hop_poller_withdraws_its_waiter() {
        struct Unwoken;
        #[allow(
            clippy::manual_noop_waker,
            reason = "the test counts who holds the waker"
        )]
        impl std::task::Wake for Unwoken {
            fn wake(self: Arc<Self>) {}
        }

        let hop = Hop {
            ports: vec![1],
            min: Duration::from_secs(3600),
            max: Duration::from_secs(3600),
        };
        let socket = WrappedSocket::new(
            Arc::new(FullSocket),
            Obfs::None,
            Some((1, hop, None)),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut poller = socket.clone().create_io_poller();
        let waiter = Arc::new(Unwoken);
        let waker = Waker::from(waiter.clone());
        let polled = poller
            .as_mut()
            .poll_writable(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        assert!(Arc::strong_count(&waiter) > 2);
        drop((poller, waker));
        assert_eq!(Arc::strong_count(&waiter), 1);
    }

    #[derive(Debug)]
    struct ReadyPoller;

    impl UdpPoller for ReadyPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for QueueSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            self.poller_creates.fetch_add(1, Ordering::SeqCst);
            Box::pin(ReadyPoller)
        }

        fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
            Ok(())
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let Some(item) = lock(&self.inbox).pop_front() else {
                return Poll::Pending;
            };
            let packet = match item {
                Ok(packet) => packet,
                Err(err) => return Poll::Ready(Err(err)),
            };
            let (Some(buf), Some(slot)) = (bufs.first_mut(), meta.first_mut()) else {
                return Poll::Ready(Ok(0));
            };
            let len = packet.len().min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..len), packet.get(..len)) {
                dst.copy_from_slice(src);
            }
            *slot = RecvMeta {
                addr: self.from,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.addr)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn poll_recv_does_not_starve_current_while_prev_is_busy() {
        let base = SocketAddr::from(([127, 0, 0, 1], 4433));
        let hopped = SocketAddr::from(([127, 0, 0, 1], 5544));
        let prev = QueueSocket::new(40000, base);
        let curr = QueueSocket::new(40001, hopped);
        let period = Duration::from_secs(5);
        let hop = Hop {
            ports: vec![hopped.port()],
            min: period,
            max: period,
        };
        let next = curr.clone();
        let opener: SocketOpener = Arc::new(move || Ok(next.clone()));
        let socket = WrappedSocket::new(
            prev.clone(),
            Obfs::None,
            Some((base.port(), hop, Some(opener))),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        advance_hop(period).await;
        assert_eq!(socket.local_addr().unwrap(), curr.local_addr().unwrap());

        // First serve `prev` when `current` is empty, then make both continuously ready:
        // `current` must be polled next instead of letting `prev` win twice in a row.
        prev.push(b"prev-0");
        assert_eq!(receive(&socket).await.0, b"prev-0");

        prev.push(b"prev-flood");
        curr.push(b"curr-0");
        assert_eq!(receive(&socket).await.0, b"curr-0");

        for i in 1..=3 {
            prev.push(b"prev-flood");
            curr.push(format!("curr-{i}").as_bytes());
            let (first, src_first) = receive(&socket).await;
            assert_eq!(first, b"prev-flood");
            assert_eq!(src_first.port(), base.port());
            prev.push(b"prev-flood");
            let (second, src_second) = receive(&socket).await;
            assert_eq!(second, format!("curr-{i}").as_bytes());
            assert_eq!(src_second.port(), base.port());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn prev_socket_ignores_connection_reset_and_keeps_receiving() {
        let base = SocketAddr::from(([127, 0, 0, 1], 4433));
        let hopped = SocketAddr::from(([127, 0, 0, 1], 5544));
        let prev = QueueSocket::new(40010, base);
        let curr = QueueSocket::new(40011, hopped);
        let (held_prev, mut gone_prev) = crate::release::hold(prev.clone());
        let period = Duration::from_secs(5);
        let hop = Hop {
            ports: vec![hopped.port()],
            min: period,
            max: period,
        };
        let next = curr.clone();
        let opener: SocketOpener = Arc::new(move || Ok(next.clone()));
        let socket = WrappedSocket::new(
            held_prev,
            Obfs::None,
            Some((base.port(), hop, Some(opener))),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        advance_hop(period).await;

        prev.push_error(io::ErrorKind::ConnectionReset);
        prev.push(b"after-reset");
        let Ok((data, src)) = tokio::time::timeout(PAUSED_RECV_LIMIT, try_receive(&socket)).await
        else {
            panic!("prev should keep receiving after ConnectionReset");
        };
        assert_eq!(data, b"after-reset");
        assert_eq!(src.port(), base.port());
        assert_eq!(gone_prev.try_recv(), Err(TryRecvError::Empty));

        prev.push_error(io::ErrorKind::BrokenPipe);
        prev.push(b"after-broken-pipe");
        assert!(
            tokio::time::timeout(PAUSED_RECV_LIMIT, try_receive(&socket))
                .await
                .is_err(),
            "non-ConnectionReset error should drop prev without delivering later packets"
        );
        assert_eq!(
            gone_prev.try_recv(),
            Err(TryRecvError::Closed),
            "non-ConnectionReset error should drop prev"
        );

        curr.push(b"from-curr");
        let Ok((data, src)) = tokio::time::timeout(PAUSED_RECV_LIMIT, try_receive(&socket)).await
        else {
            panic!("current should still receive after prev drops");
        };
        assert_eq!(data, b"from-curr");
        assert_eq!(src.port(), base.port());
    }

    #[tokio::test(start_paused = true)]
    async fn hop_poller_releases_old_socket_on_next_poll() {
        let peer = SocketAddr::from(([127, 0, 0, 1], 4433));
        let sock0 = QueueSocket::new(40100, peer);
        let sock1 = QueueSocket::new(40101, peer);
        let sock2 = QueueSocket::new(40102, peer);
        let (held0, mut gone0) = crate::release::hold(sock0.clone());
        let (held1, mut gone1) = crate::release::hold(sock1.clone());
        let (held2, _gone2) = crate::release::hold(sock2.clone());
        let queue = Arc::new(Mutex::new(VecDeque::from([held1, held2])));
        let opener: SocketOpener = Arc::new({
            let queue = queue.clone();
            move || {
                lock(&queue)
                    .pop_front()
                    .ok_or_else(|| io::Error::other("no more test sockets"))
            }
        });
        let period = Duration::from_secs(5);
        let hop = Hop {
            ports: vec![peer.port()],
            min: period,
            max: period,
        };
        let socket = WrappedSocket::new(
            held0,
            Obfs::None,
            Some((peer.port(), hop, Some(opener))),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut poller = socket.clone().create_io_poller();
        tokio::time::timeout(
            PAUSED_RECV_LIMIT,
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .expect("initial poll_writable timed out")
        .unwrap();
        assert_eq!(sock0.poller_creates(), 1);
        assert_eq!(sock1.poller_creates(), 0);
        assert_eq!(sock2.poller_creates(), 0);
        assert_eq!(gone0.try_recv(), Err(TryRecvError::Empty));

        advance_hop(period).await;
        assert_eq!(gone0.try_recv(), Err(TryRecvError::Empty));
        advance_hop(period).await;
        assert_eq!(
            gone0.try_recv(),
            Err(TryRecvError::Empty),
            "the idle poller still owns its cached socket"
        );
        assert_eq!(gone1.try_recv(), Err(TryRecvError::Empty));
        assert_eq!(sock2.poller_creates(), 0);

        tokio::time::timeout(
            PAUSED_RECV_LIMIT,
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .expect("post-hop poll_writable timed out")
        .unwrap();
        assert_eq!(gone0.try_recv(), Err(TryRecvError::Closed));
        assert_eq!(sock0.poller_creates(), 1);
        assert_eq!(sock1.poller_creates(), 0);
        assert_eq!(
            sock2.poller_creates(),
            1,
            "HopPoller must create its next poller on the post-hop current socket"
        );
    }

    #[tokio::test]
    async fn salamander_datagrams_cross_the_wire_sealed() {
        let near = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let far = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let far_addr = far.local_addr().unwrap();
        let socket = wrap(near, Obfs::Seal(Box::new(Salamander::new(b"pw"))), None);
        send_within(&socket, far_addr, b"hello salamander", REAL_RECV_LIMIT).await;
        let mut buf = [0u8; 64];
        let (len, from) = tokio::time::timeout(REAL_RECV_LIMIT, far.recv_from(&mut buf))
            .await
            .expect("salamander peer receive timed out")
            .unwrap();
        assert_eq!(len, b"hello salamander".len() + 8);
        assert_ne!(buf.get(8..len), Some(&b"hello salamander"[..]));
        let mut sealed = buf.get(..len).unwrap_or_default().to_vec();
        let opened = Salamander::new(b"pw").open(&mut sealed).unwrap();
        assert_eq!(sealed.get(..opened), Some(&b"hello salamander"[..]));

        let mut sealed = Vec::new();
        Salamander::new(b"pw").seal(b"reply", &mut sealed);
        far.send_to(&sealed, from).await.unwrap();
        let (data, _) = receive_within(&socket, REAL_RECV_LIMIT).await;
        assert_eq!(data, b"reply");
    }
}
