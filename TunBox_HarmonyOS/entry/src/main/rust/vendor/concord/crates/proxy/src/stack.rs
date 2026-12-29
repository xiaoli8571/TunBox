//! The user-space IP stack a tunnel runs its connections on. What is `pub` here is what a crate
//! that joins a network builds its own tunnel from; the rest serves the outbounds in this crate.

mod buffers;
mod direct;
pub mod dns;
mod egress;
mod inbound;
mod session;
mod stream;
use buffers::tcp_config;
pub use concord_netstack::TcpBufferCeilings;
use direct::{Direct, RxSource};
pub use direct::{DirectRx, RxReturn};
use egress::TxState;
pub use egress::{GSO_MAX_SEGMENTS, OUTBOUND_QUEUE, Outbound, StackRecv, TAILSCALE_MTU};
pub use inbound::Retired;
pub use session::{SessionTunnel, StackSession};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;
pub use stream::IpStream;

use concord_common::waiters::{Ticket, Waiters, send_future};
use concord_common::{Stream, Tasks};
use concord_netstack::frag::Reassembler;
use concord_netstack::wire::{IpView, L4Kind, Parsed, build_echo_reply, parse_packet, parse_udp};
use concord_netstack::{Admit, Egress, Gather, NetReadHalf, NetWriteHalf, TcpStack};
use gotatun::packet::{Ip, Packet};
use gotatun::tun::{IpSend, MtuWatcher};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::util::lock;

pub use concord_netstack::{Congestion, INLINE_RX_SUPPORTED, NetStream};

#[cfg(test)]
mod serve;
#[cfg(test)]
mod tests;

const UDP_RECEIVE_CAPACITY: usize = 212_992;
const RX_BATCH: usize = 64;
const EPHEMERAL_START: u16 = 32768;
const EPHEMERAL_END: u16 = 60999;

pub struct StackConfig {
    pub addrs: Vec<IpAddr>,
    pub mtu: usize,
    pub gso: bool,
}

#[derive(Default)]
struct UdpSlot {
    queue: VecDeque<(SocketAddr, Vec<u8>)>,
    queued_bytes: usize,
    waker: Option<Waker>,
}

fn datagram_cost(data: &[u8]) -> usize {
    data.len() + size_of::<(SocketAddr, Vec<u8>)>()
}

struct Inner {
    tcp: TcpStack,
    udp: HashMap<u16, UdpSlot>,
    listeners: HashMap<u16, mpsc::UnboundedSender<NetStream>>,
    inbound: inbound::Admitted,
    fragments: Reassembler,
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
    rx: VecDeque<Packet>,
    direct: Option<Direct>,
    tx: TxState,
    next_port: u16,
    send_wakers: Waiters,
}

impl Inner {
    fn live(&self) -> io::Result<()> {
        if self.inbound.stopped {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    fn local_for(&self, remote: IpAddr) -> io::Result<IpAddr> {
        let local = if remote.is_ipv4() { self.v4 } else { self.v6 };
        local.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no route inside the tunnel",
            )
        })
    }

    fn port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = if port >= EPHEMERAL_END {
            EPHEMERAL_START
        } else {
            port + 1
        };
        port
    }

    fn feed_packets<'a>(&mut self, packets: impl Iterator<Item = &'a [u8]>, whole: &mut Vec<u8>) {
        let mut gather = Gather::default();
        let mut now = self.tcp.now();
        self.tcp.set_batch_now(Some(now));
        for (index, packet) in packets.enumerate() {
            if index > 0 && index % RX_BATCH == 0 {
                now = self.tcp.now();
                self.tcp.set_batch_now(Some(now));
            }
            match parse_packet(packet) {
                Ok(Parsed::Packet(view)) => self.dispatch(&view, &mut gather),
                Ok(Parsed::Fragment(frag)) => {
                    self.tcp.flush(&mut gather);
                    if self.fragments.push(&frag, now, whole)
                        && let Ok(Parsed::Packet(view)) = parse_packet(whole)
                    {
                        let mut own = Gather::default();
                        self.dispatch(&view, &mut own);
                        self.tcp.flush(&mut own);
                    }
                }
                Err(_) => {}
            }
        }
        self.tcp.set_batch_now(None);
        self.tcp.flush(&mut gather);
    }

    fn handle_rx(&mut self) {
        let mut whole = Vec::new();
        if !self.rx.is_empty() {
            let mut packets = std::mem::take(&mut self.rx);
            self.feed_packets(packets.iter().map(Packet::as_ref), &mut whole);
            packets.clear();
            self.rx = packets;
        }
        if let Some(mut direct) = self.direct.take() {
            direct.source.drain_batches(&mut |slices| {
                self.feed_packets(slices.iter().copied(), &mut whole);
            });
            self.direct = Some(direct);
        }
    }

    fn dispatch<'a>(&mut self, view: &IpView<'a>, gather: &mut Gather<'a>) {
        match view.kind {
            L4Kind::Tcp => {
                let (listeners, inbound) = (&self.listeners, &self.inbound);
                let own = [self.v4, self.v6];
                let mut out = self.tx.out();
                self.tcp.input_gathered(
                    view.src,
                    view.dst,
                    view.l4,
                    &mut out,
                    |remote, local| {
                        if listeners.contains_key(&local.port()) {
                            Admit::Accept(u32::from(local.port()))
                        } else {
                            let admitted = inbound.syn(local, remote.ip(), own);
                            admitted.unwrap_or(Admit::Reject)
                        }
                    },
                    gather,
                );
            }
            L4Kind::Udp => {
                let Ok(udp) = parse_udp(view) else {
                    return;
                };
                let from = SocketAddr::new(view.src, udp.src_port);
                let Some(slot) = self.udp.get_mut(&udp.dst_port) else {
                    let to = SocketAddr::new(view.dst, udp.dst_port);
                    let own = [self.v4, self.v6];
                    self.inbound.datagram(from, to, udp.payload, own);
                    return;
                };
                if slot.queued_bytes < UDP_RECEIVE_CAPACITY {
                    slot.queued_bytes += datagram_cost(udp.payload);
                    slot.queue.push_back((from, udp.payload.to_vec()));
                    if let Some(waker) = slot.waker.take() {
                        waker.wake();
                    }
                }
            }
            L4Kind::Icmp if [self.v4, self.v6].contains(&Some(view.dst)) => {
                self.tcp.flush(gather);
                let mut out = self.tx.out();
                if !self.tcp.icmp_error(view, &mut out) {
                    // Pings of the stack's own address, as the peer's `ping` expects.
                    out.send(&mut |buf| build_echo_reply(buf, view));
                }
            }
            L4Kind::Icmp => {}
        }
    }

    fn poll_tcp(&mut self) -> Option<Instant> {
        let mut out = self.tx.out();
        let next = self.tcp.poll(&mut out);
        while let Some(accepted) = self.tcp.take_accepted() {
            if inbound::is_tag(accepted.tag) {
                let (local, remote) = (accepted.local, accepted.remote);
                if !self.inbound.established(accepted) {
                    self.tcp.abort(local, remote, &mut out);
                }
                continue;
            }
            let port = u16::try_from(accepted.tag).unwrap_or_default();
            if let Some(listener) = self.listeners.get(&port) {
                let _ = listener.send(accepted.stream);
            }
        }
        next.map(|at| self.tcp.instant_at(at))
    }

    fn drain(&mut self, out: &mpsc::Sender<Outbound>, channel_units: &AtomicUsize) {
        while let Some(front) = self.tx.queue.front() {
            let units = front.units();
            if self.tx.gso {
                let queued = channel_units.load(Ordering::Acquire);
                if queued > 0 && queued + units > OUTBOUND_QUEUE {
                    break;
                }
            }
            let Some(packet) = self.tx.pop() else {
                break;
            };
            match out.try_send(packet) {
                Ok(()) => {
                    if self.tx.gso {
                        channel_units.fetch_add(units, Ordering::Release);
                    }
                }
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    self.tx.push_front(packet);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
        if self.tx.has_room() {
            self.send_wakers.wake_all();
        }
    }
}

pub struct Stack {
    inner: Mutex<Inner>,
    wake: Arc<Notify>,
    tx_space: Arc<Notify>,
    channel_units: Arc<AtomicUsize>,
    gso: bool,
    active: AtomicUsize,
}

struct NotifyWake(Arc<Notify>);

impl Wake for NotifyWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

#[derive(Clone)]
pub struct StackDriver {
    stop: CancellationToken,
    done: watch::Receiver<bool>,
}

impl StackDriver {
    pub fn stop(&self) {
        self.stop.cancel();
    }

    pub fn is_finished(&self) -> bool {
        *self.done.borrow()
    }

    pub async fn wait_finished(&self, timeout: Duration) -> bool {
        self.wait_finished_until(Instant::now() + timeout).await
    }

    pub async fn wait_finished_until(&self, deadline: Instant) -> bool {
        let mut done = self.done.clone();
        tokio::time::timeout_at(deadline, done.wait_for(|done| *done))
            .await
            .is_ok_and(|res| res.is_ok())
    }

    pub async fn wait_exited(&self) {
        let mut done = self.done.clone();
        let _ = done.wait_for(|done| *done).await;
    }
}

/// The two halves gotatun talks to, and the handle the application side uses.
pub struct Wired {
    pub stack: Arc<Stack>,
    pub send: StackSend,
    pub recv: StackRecv,
    pub driver: StackDriver,
    /// Delivers the owned `DirectRx` back once `drive_loop` exits and closes it, guaranteeing no
    /// old consumer can still borrow ring slots when a replacement stack takes ownership. Only
    /// this reports a lost source, by erring; `driver` says no more than that it has finished.
    pub rx_return: RxReturn,
}

#[derive(Clone)]
pub struct StackSend {
    tx: mpsc::Sender<Packet>,
}

impl StackSend {
    /// Queues `packet` for the stack without waiting; a full queue drops it.
    pub(crate) fn offer(&self, packet: Packet) {
        let _ = self.tx.try_send(packet);
    }
}

#[cfg(test)]
impl StackSend {
    pub(crate) fn channel(capacity: usize) -> (Self, mpsc::Receiver<Packet>) {
        let (tx, rx) = mpsc::channel(capacity);
        (Self { tx }, rx)
    }
}

impl IpSend for StackSend {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.tx
            .send(packet.into_bytes())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

impl Stack {
    pub fn start_within(
        config: &StackConfig,
        buffers: Option<TcpBufferCeilings>,
        tasks: &Tasks,
    ) -> Wired {
        Stack::wire(config, buffers, tasks, None)
    }

    pub fn start_with_rx(
        config: &StackConfig,
        tasks: &Tasks,
        direct_rx: Option<Box<dyn DirectRx>>,
    ) -> Wired {
        Stack::wire(config, None, tasks, direct_rx)
    }

    fn wire(
        config: &StackConfig,
        buffers: Option<TcpBufferCeilings>,
        tasks: &Tasks,
        direct_rx: Option<Box<dyn DirectRx>>,
    ) -> Wired {
        let (to_wg, from_stack) = mpsc::channel(OUTBOUND_QUEUE);
        let (to_stack, from_wg) = mpsc::channel(OUTBOUND_QUEUE);
        let mut tcp = TcpStack::new(concord_netstack::StackConfig {
            tcp: tcp_config(config, buffers),
            verify_tcp_checksum: true,
            ..concord_netstack::StackConfig::default()
        });
        let gso_pool = Arc::new(Mutex::new(Vec::new()));
        let tx_space = Arc::new(Notify::new());
        let channel_units = Arc::new(AtomicUsize::new(0));
        let (rx_return_tx, rx_return) = oneshot::channel();
        let (wake, direct, rx_source) = match direct_rx {
            Some(mut source) => {
                let wake = source.wake();
                tcp.enable_inline_rx();
                source.open();
                (
                    wake,
                    Some(Direct {
                        source,
                        return_tx: rx_return_tx,
                    }),
                    RxSource::Direct,
                )
            }
            None => (Arc::new(Notify::new()), None, RxSource::Channel(from_wg)),
        };
        let stack = Arc::new(Stack {
            inner: Mutex::new(Inner {
                tcp,
                udp: HashMap::new(),
                listeners: HashMap::new(),
                inbound: inbound::Admitted::default(),
                fragments: Reassembler::default(),
                v4: config.addrs.iter().copied().find(IpAddr::is_ipv4),
                v6: config.addrs.iter().copied().find(IpAddr::is_ipv6),
                rx: VecDeque::new(),
                direct,
                tx: TxState::new(gso_pool.clone(), config.mtu, config.gso),
                next_port: rand::random_range(EPHEMERAL_START..=EPHEMERAL_END),
                send_wakers: Waiters::default(),
            }),
            wake,
            tx_space: tx_space.clone(),
            channel_units: channel_units.clone(),
            gso: config.gso,
            active: AtomicUsize::new(0),
        });
        let stop = CancellationToken::new();
        let (done_tx, done_rx) = watch::channel(false);
        let stopped = Stopped {
            stack: stack.clone(),
            done: done_tx,
        };
        let task = drive(stopped, to_wg, rx_source, stop.clone());
        tasks.spawn_to_end(task);
        Wired {
            stack,
            send: StackSend { tx: to_stack },
            recv: StackRecv {
                rx: from_stack,
                gso_pool,
                channel_units,
                tx_space,
                gso: config.gso,
                mtu: MtuWatcher::new(u16::try_from(config.mtu).unwrap_or(u16::MAX)),
            },
            driver: StackDriver {
                stop,
                done: done_rx,
            },
            rx_return,
        }
    }

    /// Moves the stack's IPv4 address, for a tunnel that is assigned one after it starts, as
    /// EasyTier's DHCP does.
    pub(crate) fn set_v4(&self, addr: Option<std::net::Ipv4Addr>) {
        lock(&self.inner).v4 = addr.map(IpAddr::V4);
    }

    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Attempts non-blocking single-packet inline TCP write via `try_lock`; defers to `drive_loop`
    /// if locked, queued, batched, or already closed.
    pub fn try_inline_rx(&self) -> bool {
        let Ok(mut inner) = self.inner.try_lock() else {
            return false;
        };
        let Inner {
            tcp, rx, direct, ..
        } = &mut *inner;
        if !rx.is_empty() {
            return false;
        }
        let Some(Direct { source, .. }) = direct else {
            return false;
        };
        source.try_drain_single(&mut |pkt| tcp.try_inline_packet(pkt))
    }

    fn poke(&self) {
        self.wake.notify_one();
    }

    pub fn connect_tcp(
        self: &Arc<Self>,
        remote: SocketAddr,
        congestion: Congestion,
    ) -> io::Result<TcpConn> {
        let mut inner = lock(&self.inner);
        inner.live()?;
        let ip = inner.local_for(remote.ip())?;
        let mut local = SocketAddr::new(ip, inner.port());
        while inner.tcp.is_bound(local, remote) {
            local.set_port(inner.port());
        }
        let stream = inner.tcp.connect(local, remote, congestion)?;
        drop(inner);
        self.poke();
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok(TcpConn {
            stream,
            active: Active(self.clone()),
        })
    }

    /// The connections peers open to `port` from now on, until the stack stops.
    pub fn listen_tcp(&self, port: u16) -> mpsc::UnboundedReceiver<NetStream> {
        let (accepted, streams) = mpsc::unbounded_channel();
        let mut inner = lock(&self.inner);
        if inner.live().is_ok() {
            inner.listeners.insert(port, accepted);
        }
        streams
    }

    pub fn bind_udp(self: &Arc<Self>) -> io::Result<UdpPort> {
        let mut inner = lock(&self.inner);
        inner.live()?;
        for _ in EPHEMERAL_START..=EPHEMERAL_END {
            let port = inner.port();
            if inner.udp.contains_key(&port) || inner.inbound.holds_udp(port) {
                continue;
            }
            inner.udp.insert(port, UdpSlot::default());
            drop(inner);
            return Ok(self.udp_port(port));
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "every UDP port of the tunnel is taken",
        ))
    }

    fn udp_port(self: &Arc<Self>, port: u16) -> UdpPort {
        self.active.fetch_add(1, Ordering::Relaxed);
        UdpPort {
            stack: self.clone(),
            port,
        }
    }
}

/// Nothing drains the transmit queue once the stack stops, so the resets `TcpStack::shutdown`
/// builds are not sent.
struct Unsent;

impl Egress for Unsent {
    fn send(&mut self, _: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        false
    }
}

/// Sole owner of `DirectRx` close/return, TCP shutdown, UDP waiter wakeup, and `finished`
/// publication. Constructed before spawning so dropping an unpolled driver future still cleans up.
struct Stopped {
    stack: Arc<Stack>,
    done: watch::Sender<bool>,
}

impl Drop for Stopped {
    fn drop(&mut self) {
        let admitted;
        let senders;
        {
            let mut inner = lock(&self.stack.inner);
            admitted = inner.inbound.stop();
            senders = inner.send_wakers.take();
            if let Some(direct) = inner.direct.take() {
                direct.close_and_return();
            }
            inner.tcp.shutdown(&mut Unsent);
            inner.listeners.clear();
            for slot in inner.udp.values_mut() {
                if let Some(waker) = slot.waker.take() {
                    waker.wake();
                }
            }
        }
        drop(admitted);
        senders.into_iter().for_each(Waker::wake);
        let _ = self.done.send(true);
    }
}

async fn drive(
    stopped: Stopped,
    out: mpsc::Sender<Outbound>,
    mut rx_source: RxSource,
    stop: CancellationToken,
) {
    let disconnected = stop
        .run_until_cancelled(drive_loop(&stopped.stack, &out, &mut rx_source, &stop))
        .await
        .is_some();
    drop(stopped);
    if disconnected {
        let drain = async {
            tokio::join!(out.closed(), rx_source.drain_channel_to_end());
        };
        let _ = stop.run_until_cancelled(drain).await;
    }
}

async fn drive_loop(
    stack: &Arc<Stack>,
    out: &mpsc::Sender<Outbound>,
    rx_source: &mut RxSource,
    stop: &CancellationToken,
) {
    let waker = Waker::from(Arc::new(NotifyWake(stack.wake.clone())));
    loop {
        let (deadline, backlog, blocked, need_drain, arrivals) = {
            let mut inner = lock(&stack.inner);
            if let Some(direct) = &mut inner.direct {
                direct.source.unpark();
            }
            inner.tcp.register_waker(&waker);
            inner.handle_rx();
            if stop.is_cancelled() {
                break;
            }
            let deadline = inner.poll_tcp();
            inner.drain(out, &stack.channel_units);
            let backlog = !inner.tx.queue.is_empty();
            let blocked = inner.tcp.has_blocked() && inner.tx.has_room();
            let need_drain = !blocked
                && inner
                    .direct
                    .as_mut()
                    .is_some_and(|direct| direct.source.prepare_park());
            let arrivals = inner.inbound.take_arrivals();
            (deadline, backlog, blocked, need_drain, arrivals)
        };
        inbound::deliver(stack, arrivals);
        if blocked || need_drain {
            tokio::task::coop::consume_budget().await;
            continue;
        }
        tokio::select! {
            packet = rx_source.recv_channel() => {
                let Some(packet) = packet else { break };
                let mut inner = lock(&stack.inner);
                inner.rx.push_back(packet);
                rx_source.drain_channel_ready(&mut inner.rx, RX_BATCH);
            }
            permit = out.reserve(), if backlog && !stack.gso => {
                let Ok(permit) = permit else { break };
                if let Some(packet) = lock(&stack.inner).tx.pop() {
                    permit.send(packet);
                }
            }
            () = stack.tx_space.notified(), if backlog && stack.gso => {}
            () = out.closed(), if backlog && stack.gso => break,
            () = stack.wake.notified() => {}
            () = async {
                match deadline {
                    Some(deadline) => sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
}

pub struct TcpConn {
    stream: NetStream,
    active: Active,
}

/// Keeps the stack's count of live connections.
pub(crate) struct Active(Arc<Stack>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TcpConn {
    pub(crate) fn into_split(self) -> (NetReadHalf, NetWriteHalf, Active) {
        let (read, write) = self.stream.into_split();
        (read, write, self.active)
    }

    pub fn poll_established(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_established(cx)
    }
}

impl AsyncRead for TcpConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Stream for TcpConn {
    concord_common::stream_policy!(stream;
        forward: direct;
        default: into_split, read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, into_tcp);
}

pub struct UdpPort {
    stack: Arc<Stack>,
    port: u16,
}

impl UdpPort {
    pub(crate) fn close(&self) {
        let mut inner = lock(&self.stack.inner);
        if let Some(mut slot) = inner.udp.remove(&self.port)
            && let Some(waker) = slot.waker.take()
        {
            waker.wake();
        }
        inner.send_wakers.wake_all();
    }

    pub(crate) async fn send_to(&self, data: &[u8], dst: SocketAddr) -> io::Result<()> {
        send_future(move |cx, ticket| self.poll_send_with(cx, ticket, data, dst)).await
    }

    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        data: &[u8],
        dst: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let port = self.port;
        let src = |inner: &Inner| Ok(SocketAddr::new(inner.local_for(dst.ip())?, port));
        self.stack.poll_send_udp(cx, ticket, data, src, dst)
    }

    pub(crate) fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut inner = lock(&self.stack.inner);
        inner.live()?;
        let Some(slot) = inner.udp.get_mut(&self.port) else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        let Some((from, data)) = slot.queue.pop_front() else {
            slot.waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        slot.queued_bytes -= datagram_cost(&data);
        let Some(dst) = buf.get_mut(..data.len()) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram larger than the buffer",
            )));
        };
        dst.copy_from_slice(&data);
        Poll::Ready(Ok((data.len(), from)))
    }
}

impl Drop for UdpPort {
    fn drop(&mut self) {
        lock(&self.stack.inner).udp.remove(&self.port);
        self.stack.active.fetch_sub(1, Ordering::Relaxed);
    }
}
