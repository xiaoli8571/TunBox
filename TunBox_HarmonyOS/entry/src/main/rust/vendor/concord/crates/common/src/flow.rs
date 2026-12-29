use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio_util::sync::CancellationToken;

use crate::addr::Address;
use crate::meta::{FlowMeta, UdpFlow};
use crate::packet::{SendFuture, UdpPayload};
use crate::stream::BoxStream;

pub trait FlowHandler: Send + Sync + 'static {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream);

    /// [`handle_tcp`](Self::handle_tcp) for a flow that serves one request: it is routed and
    /// relayed the same way, half-closes included, and the dial and the relay also end once
    /// `scope` is cancelled, however its peers hold their halves.
    fn handle_tcp_scoped(&self, meta: FlowMeta, stream: BoxStream, _scope: CancellationToken) {
        self.handle_tcp(meta, stream);
    }

    /// [`handle_tcp`](Self::handle_tcp) for a flow whose client waits to hear whether it
    /// connects; the default only hands the flow to `handle_tcp`. `stream` answers success on
    /// its first read, write or flush, so a handler that dials first does none of these until
    /// the dial is done. For a stream it could not connect, it refuses `answer` with the dial's
    /// error and then shuts `stream` down, which sends the refusal while no reply has begun; a
    /// stream dropped instead only closes.
    fn handle_tcp_answering(&self, meta: FlowMeta, stream: BoxStream, _answer: Box<dyn Answer>) {
        self.handle_tcp(meta, stream);
    }

    /// `reply` is borrowed: a handler clones it only when it keeps a different one.
    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>);

    /// An echo request, `message` being the ICMP message without its IP header. `true` means
    /// the handler calls `answer` once the destination has replied; `false` leaves the stack
    /// to answer as if the destination had.
    fn handle_icmp(&self, _dst: IpAddr, _message: &[u8], _answer: IcmpAnswer) -> bool {
        false
    }

    /// Runs `round`, whose `handle_udp` calls on this thread may hold datagrams back so they
    /// leave together when it returns. Rounds do not nest.
    fn udp_round(&self, round: &mut dyn FnMut()) {
        round();
    }

    /// Opens an explicit UDP association handle whose flows and sessions end on
    /// [`UdpAssoc::close`]. Handlers that do not track associations return `None`.
    fn open_udp_assoc(&self) -> Option<Arc<dyn UdpAssoc>> {
        None
    }

    /// Relays `stream` to exactly `meta.dst`, a socket address, from a socket of the device's
    /// own: no name, rule, sniffer, interceptor or joined network changes where it goes. The
    /// dial and the relay both end once `scope` is cancelled. A handler that carries no such
    /// flow drops the stream.
    fn handle_tcp_fixed(&self, _meta: FlowMeta, _stream: BoxStream, _scope: CancellationToken) {}

    /// The UDP counterpart of [`handle_tcp_fixed`](Self::handle_tcp_fixed): every flow handed
    /// to the association goes to its own `dst`, and only that address answers it.
    fn open_udp_assoc_fixed(&self) -> Option<Arc<dyn UdpAssoc>> {
        None
    }
}

/// Dedicated UDP association handle bound to one inbound association (such as SOCKS5 UDP
/// ASSOCIATE). Every flow handed to it carries a `conn` that is this association's alone.
///
/// Closing or dropping it refuses further packets and starts no further send or reply write. It
/// waits for nothing, so it is safe from any callback; work another thread is already running
/// may finish, and the sessions, their connection events included, end shortly after.
pub trait UdpAssoc: Send + Sync + 'static {
    fn handle(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>);
    fn close(&self);
}

/// Puts the echo reply for one request on the device.
pub type IcmpAnswer = Box<dyn FnOnce() + Send>;

/// What an inbound tells its client when the flow it handed off cannot connect, as a SOCKS5
/// reply code (sing `protocol/socks/lazy.go`).
pub trait Answer: Send + 'static {
    fn refuse(&self, err: &io::Error);
}

pub trait UdpReply: Send + Sync + 'static {
    /// `from` is the address the application sent to, restored from fake-ip.
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>>;

    fn write_back<'a>(&'a self, payload: &'a [u8], from: &'a Address) -> SendFuture<'a> {
        Box::pin(poll_fn(move |cx| self.poll_write_back(cx, payload, from)))
    }

    /// The session behind this reply has ended, so what it holds for the client can go.
    fn session_ended(&self) {}

    /// Mints a dedicated writer owned exclusively by one newly created UDP NAT session.
    fn open_session(&self) -> Option<Arc<dyn UdpReply>> {
        None
    }

    /// Hands the receiving side of the session behind this reply to whoever writes its
    /// replies, which then polls `source` instead of the session running a receive task.
    /// `Err` gives `source` back for the session to receive itself.
    fn adopt(&self, source: Arc<dyn ReplySource>) -> Result<(), Arc<dyn ReplySource>> {
        Err(source)
    }
}

/// A session's arriving datagrams, polled by the writer that adopted it.
pub trait ReplySource: Send + Sync + 'static {
    /// Receives until the socket is empty or `out` is full and puts each datagram into `out`.
    /// `Pending` means none arrived and `cx` is woken when one does or when the session ends.
    fn poll_replies(&self, cx: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies>;

    /// Offers the writer's own readiness watch for the session's socket.
    fn watch(&self, _watcher: &dyn SocketWatcher) {}
}

/// Read readiness of a socket watched outside Tokio's reactor. It has one waiter, the writer
/// that asked for the watch. Writes are not watched: a sender uses the descriptor directly and
/// never waits, so no other task holds a waker the watch would have to keep alive when the
/// socket moves between pollers.
pub trait SocketWatch: Send + Sync {
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;

    /// Runs a read; `WouldBlock` clears the readiness.
    fn try_read(&self, read: &mut dyn FnMut() -> io::Result<usize>) -> io::Result<usize>;
}

pub trait SocketWatcher {
    /// Watches `socket`, which must already be out of Tokio's reactor, until the watch drops.
    fn watch(&self, socket: Arc<std::net::UdpSocket>) -> io::Result<Arc<dyn SocketWatch>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replies {
    /// `out` is full; more may be waiting, so poll again.
    Received,
    /// Some arrived and the socket is empty; `cx` is woken as for `Pending`.
    Drained,
    /// The session is over and the source can go.
    Ended,
}

/// Where a [`ReplySource`] puts what it receives. Past its [`room`](Self::room), a source reads
/// a datagram only once [`fits`](Self::fits) says its length does, so one that does not stays
/// queued in its socket.
pub trait ReplyOut {
    /// How many datagrams it takes without asking their lengths.
    fn room(&mut self) -> usize;

    /// Whether it holds room for one more datagram of `len` bytes.
    fn fits(&mut self, len: usize) -> bool;

    /// `from` is the address the application sent to. An error of kind `BrokenPipe` means
    /// the client is gone; any other loses this datagram only.
    fn put(&mut self, payload: &[u8], from: &Address) -> io::Result<()>;
}
