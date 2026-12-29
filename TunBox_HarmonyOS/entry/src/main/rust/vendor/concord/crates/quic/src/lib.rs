#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod bbr;
mod congestion;
mod obfs;
mod release;
mod session_socket;
mod sessions;
mod shared;
mod socket;
mod tasks;
mod transport;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::{BoxRead, BoxWrite, Stream, Tasks};
use quinn::congestion::{CubicConfig, NewRenoConfig};
use quinn::{AsyncUdpSocket, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub use self::bbr::{BbrProfile, factory as bbr_factory};
pub use self::congestion::{Brutal, SwitchFactory};
pub use self::obfs::GeckoRange;
use self::obfs::{Gecko, Salamander, WeChat, XPlus};
pub use self::release::{Released, release_endpoint};
pub use self::session_socket::SessionSocket;
pub use self::sessions::{Fragment, Inbox, Sessions};
pub use self::shared::{DatagramHub, SharedConn};
pub use self::socket::{Hop, SocketOpener};
use self::socket::{Obfs, WrappedSocket};
pub use self::tasks::{TrackedRuntime, close_on_stop};
pub use self::transport::{
    CONN_WINDOW, DEFAULT_CWND, DEFAULT_SEND_WINDOW, MAX_IDLE, SERVER_STREAMS, STREAM_WINDOW,
    Transport, bbr_window, limit_windows, or_default,
};

/// quic-go's starting point, which mihomo's QUIC clients share: a 100 ms initial RTT
/// (`DefaultInitialRTT`) and Cubic with a 32-packet initial window
/// (`initialCongestionWindow` of 1280-byte packets).
pub fn transport_config() -> quinn::TransportConfig {
    let mut config = quinn::TransportConfig::default();
    config
        .initial_rtt(INITIAL_RTT)
        .congestion_controller_factory(Arc::new(cubic()));
    config
}

pub(crate) const INITIAL_RTT: Duration = Duration::from_millis(100);

/// quic-go's `InitialPacketSize`, the datagram size its congestion controllers count in.
pub const INITIAL_PACKET_SIZE: u64 = 1280;
const INITIAL_WINDOW: u64 = 32 * INITIAL_PACKET_SIZE;
/// quic-go's `maxDatagramRcvQueueLen`: datagrams a connection holds for the reader.
const DATAGRAM_QUEUE: usize = 128;

/// The largest `max_udp_payload_size` of RFC 9000 §18.2: no packet brings a larger frame,
/// whatever size a connection advertises.
const MAX_UDP_PAYLOAD: u16 = 65_527;

/// quinn counts its datagram receive buffer in bytes, so quic-go's queue of datagrams
/// becomes that many frames of the size the connection advertises, or of the largest one
/// that can arrive if that is smaller.
fn datagram_buffer(frame: u64) -> usize {
    let frame = u16::try_from(frame).map_or(MAX_UDP_PAYLOAD, |frame| frame.min(MAX_UDP_PAYLOAD));
    DATAGRAM_QUEUE.saturating_mul(usize::from(frame))
}

/// Configures DATAGRAM receive buffering and explicit `max_datagram_frame_size` on `config`
/// from one frame budget (saturating above `VarInt::MAX`).
pub fn configure_datagrams(config: &mut quinn::TransportConfig, frame: u64) {
    let limit = quinn::VarInt::from_u64(frame).unwrap_or(quinn::VarInt::MAX);
    config
        .datagram_receive_buffer_size(Some(datagram_buffer(frame)))
        .max_datagram_frame_size(limit);
}

pub fn cubic() -> CubicConfig {
    let mut config = CubicConfig::default();
    config.initial_window(INITIAL_WINDOW);
    config
}

pub fn new_reno() -> NewRenoConfig {
    let mut config = NewRenoConfig::default();
    config.initial_window(INITIAL_WINDOW);
    config
}

pub fn io_error(err: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::other(err)
}

/// A QUIC connection and the endpoint that carries it.
pub struct QuicConn {
    pub conn: quinn::Connection,
    endpoint: Endpoint,
    pub tasks: Tasks,
    congestion: Option<Arc<SwitchFactory>>,
}

impl QuicConn {
    pub fn new(conn: quinn::Connection, endpoint: Endpoint, tasks: Tasks) -> Self {
        QuicConn {
            conn,
            endpoint,
            tasks,
            congestion: None,
        }
    }

    pub fn with_congestion(mut self, congestion: Arc<SwitchFactory>) -> Self {
        self.congestion = Some(congestion);
        self
    }

    pub fn congestion(&self) -> Option<&Arc<SwitchFactory>> {
        self.congestion.as_ref()
    }
}

impl Drop for QuicConn {
    fn drop(&mut self) {
        self.conn.close(quinn::VarInt::from_u32(0), b"");
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// What a link keeps of its obfuscation; each connection builds its own state.
#[derive(Clone)]
pub enum ObfsSpec {
    None,
    Salamander(Vec<u8>),
    XPlus(Vec<u8>),
    WeChat(Option<Vec<u8>>),
    Gecko {
        password: Vec<u8>,
        min: usize,
        max: usize,
    },
}

impl ObfsSpec {
    fn build(&self) -> Obfs {
        match self {
            ObfsSpec::None => Obfs::None,
            ObfsSpec::Salamander(password) => Obfs::Seal(Box::new(Salamander::new(password))),
            ObfsSpec::XPlus(key) => Obfs::Seal(Box::new(XPlus::new(key))),
            ObfsSpec::WeChat(key) => Obfs::Seal(Box::new(WeChat::new(key.as_deref()))),
            ObfsSpec::Gecko { password, min, max } => match Gecko::new(password, *min, *max) {
                Ok(gecko) => Obfs::Gecko(Mutex::new(gecko)),
                Err(_) => Obfs::None,
            },
        }
    }

    pub fn check(&self) -> Result<(), GeckoRange> {
        match self {
            ObfsSpec::Gecko { password, min, max } => Gecko::new(password, *min, *max).map(drop),
            _ => Ok(()),
        }
    }
}

pub fn wrap_socket(
    raw: Arc<dyn AsyncUdpSocket>,
    obfs: &ObfsSpec,
    hop: Option<(u16, Hop, Option<SocketOpener>)>,
    tasks: &Tasks,
) -> Arc<dyn AsyncUdpSocket> {
    match (obfs, hop) {
        #[cfg(windows)]
        (ObfsSpec::None, None) => Arc::new(socket::SingleReceive(raw)),
        #[cfg(not(windows))]
        (ObfsSpec::None, None) => raw,
        (obfs, hop) => WrappedSocket::new(raw, obfs.build(), hop, tasks),
    }
}

/// Runs a QUIC server on the listener's socket and returns its release notification.
/// `setup` builds the endpoint and server configs, caller state, and any raw-socket
/// wrapper that must run below `obfs`.
pub fn server_endpoint_custom<F, T>(
    socket: std::net::UdpSocket,
    obfs: &ObfsSpec,
    tasks: &Tasks,
    setup: F,
) -> io::Result<(Endpoint, Released, T)>
where
    F: FnOnce(
        Arc<dyn AsyncUdpSocket>,
    ) -> (
        Arc<dyn AsyncUdpSocket>,
        quinn::EndpointConfig,
        quinn::ServerConfig,
        T,
    ),
{
    use quinn::Runtime;
    let (raw, gone) = release::hold(quinn::TokioRuntime.wrap_udp_socket(socket)?);
    let (raw, endpoint_config, config, state) = setup(raw);
    let wrapped = wrap_socket(raw, obfs, None, tasks);
    let endpoint = Endpoint::new_with_abstract_socket(
        endpoint_config,
        Some(config),
        wrapped.clone(),
        Arc::new(TrackedRuntime(tasks.clone())),
    )?;
    Ok((endpoint, Released::new(wrapped, gone), state))
}

/// A bidirectional QUIC stream as a byte stream.
pub struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    _hold: Box<dyn Send + Sync>,
}

impl QuicStream {
    /// `hold` lives as long as the stream: the connection or the slot it counts against.
    pub fn new(send: SendStream, recv: RecvStream, hold: Box<dyn Send + Sync>) -> Self {
        QuicStream {
            send,
            recv,
            _hold: hold,
        }
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, data)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

impl Stream for QuicStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let QuicStream { send, recv, _hold } = *self;
        let hold: Arc<dyn Send + Sync> = Arc::from(_hold);
        (
            Box::new(QuicRead {
                recv,
                _hold: hold.clone(),
            }),
            Box::new(QuicWrite { send, _hold: hold }),
        )
    }
}

struct QuicRead {
    recv: RecvStream,
    _hold: Arc<dyn Send + Sync>,
}

impl AsyncRead for QuicRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

struct QuicWrite {
    send: SendStream,
    _hold: Arc<dyn Send + Sync>,
}

impl AsyncWrite for QuicWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, data)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "loopback sockets exercise Quinn's receive-storage contract"
)]
mod receive_scratch_tests;
