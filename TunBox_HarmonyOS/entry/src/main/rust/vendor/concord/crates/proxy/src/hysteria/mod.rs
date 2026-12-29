mod stream;
mod udp;
mod wire;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{HysteriaOpts, ProxyDef};
use concord_quic::{
    Brutal, CONN_WINDOW, Hop, MAX_IDLE, ObfsSpec, QuicConn, QuicStream, STREAM_WINDOW, SharedConn,
    Transport, io_error,
};
use quinn::VarInt;
use tokio::io::AsyncWriteExt;

use self::stream::fast_open;
use self::udp::{Hub, Hy1Packets};
use self::wire::{client_hello, client_request, read_server_hello, read_server_response};
use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, node_crypto};
use crate::session_slot::SessionSlot;
use crate::util::{parse_bps, parse_ports};

const QUIC_STREAM_WINDOW: u64 = 6 * 1024 * 1024;
const KEEP_ALIVE: Duration = Duration::from_secs(10);
const PROTOCOL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_HOP_SECS: u64 = 10;
/// A hysteria 1 server sizes its datagrams by the advertised
/// `max_datagram_frame_size` alone, never by the packet size, so anything above
/// what quic-go itself advertises leaves a reply that fits no packet at the head
/// of the server's queue.
const DATAGRAM_FRAME: u64 = 1200;
const MBPS: u64 = 125_000;
const CLOSE_PROTOCOL: u32 = 1;
const CLOSE_AUTH: u32 = 2;

struct Hy1Conn {
    shared: SharedConn<Hub>,
    _control: QuicStream,
}

impl Hy1Conn {
    fn alive(&self) -> bool {
        self.shared.alive()
    }

    fn close(&self) {
        self.shared.close();
    }
}

struct Hysteria {
    info: OutboundInfo,
    link: QuicLink,
    auth: Vec<u8>,
    up: u64,
    down: u64,
    fast_open: bool,
    current: SessionSlot<Hy1Conn>,
}

impl Hysteria {
    async fn handshake(&self, quic: &QuicConn) -> io::Result<QuicStream> {
        let (send, recv) = tokio::time::timeout(PROTOCOL_TIMEOUT, quic.conn.open_bi())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            .map_err(io_error)?;
        let mut control = QuicStream::new(send, recv, Box::new(()));
        control
            .write_all(&client_hello(self.up, self.down, &self.auth)?)
            .await?;
        control.flush().await?;
        let hello = read_server_hello(&mut control).await?;
        if !hello.ok {
            quic.conn.close(VarInt::from_u32(CLOSE_AUTH), b"auth error");
            return Err(io::Error::other(format!("auth error: {}", hello.message)));
        }
        let rate = if hello.recv_bps == 0 {
            self.up
        } else {
            hello.recv_bps
        };
        if let Some(controllers) = quic.congestion() {
            controllers.replace_brutal(Brutal::hysteria(rate, quic.conn.rtt(), Instant::now()));
        }
        Ok(control)
    }

    async fn establish(&self, cx: &DialCx<'_>) -> io::Result<Arc<Hy1Conn>> {
        let quic = self.link.connect(cx).await?;
        let control = match self.handshake(&quic).await {
            Ok(control) => control,
            Err(err) => {
                quic.conn
                    .close(VarInt::from_u32(CLOSE_PROTOCOL), b"protocol error");
                return Err(err);
            }
        };
        Ok(Arc::new(Hy1Conn {
            shared: SharedConn::new(quic, Hub::default()),
            _control: control,
        }))
    }

    async fn offer(&self, cx: &DialCx<'_>) -> io::Result<Arc<Hy1Conn>> {
        self.current
            .offer(
                cx,
                Hy1Conn::alive,
                async |cx| self.establish(cx).await,
                |conn| conn.close(),
            )
            .await
    }

    async fn request(
        &self,
        cx: &DialCx<'_>,
        udp: bool,
        host: &str,
        port: u16,
    ) -> io::Result<(Arc<Hy1Conn>, QuicStream)> {
        let (conn, send, recv) = crate::quic::open_bi(
            &self.current,
            cx,
            || self.offer(cx),
            |conn| &conn.shared.quic.conn,
        )
        .await?;
        let mut stream = QuicStream::new(send, recv, Box::new(conn.clone()));
        stream.write_all(&client_request(udp, host, port)?).await?;
        Ok((conn, stream))
    }
}

#[async_trait]
impl Outbound for Hysteria {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let (_conn, mut stream) = self
            .request(cx, false, &dst.host_string(), dst.port())
            .await?;
        if self.fast_open {
            return Ok(Box::new(fast_open(stream)));
        }
        let response = read_server_response(&mut stream).await?;
        if !response.ok {
            return Err(io::Error::other(format!(
                "connection rejected: {}",
                response.message
            )));
        }
        Ok(Box::new(stream))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let (conn, mut stream) = self.request(cx, true, "", 0).await?;
        let response = read_server_response(&mut stream).await?;
        if !response.ok {
            return Err(io::Error::other(format!(
                "connection rejected: {}",
                response.message
            )));
        }
        Ok(Arc::new(Hy1Packets::new(
            conn.shared.quic.conn.clone(),
            conn.shared.hub.clone(),
            response.session,
            stream,
            conn,
            &self.link.tasks,
        )))
    }

    fn reset_sessions(&self) {
        if let Some(conn) = self.current.reset() {
            conn.close();
        }
    }
}

fn transport(opts: &HysteriaOpts, limit: Option<concord_common::QuicWindowLimit>) -> Transport {
    let (stream_window, conn_window) = if opts.recv_window == 0 {
        (STREAM_WINDOW, CONN_WINDOW)
    } else if opts.recv_window_conn == 0 {
        (QUIC_STREAM_WINDOW, u64::from(opts.recv_window))
    } else {
        (
            u64::from(opts.recv_window_conn),
            u64::from(opts.recv_window),
        )
    };
    Transport {
        stream_window,
        conn_window,
        peer_bounded_send: true,
        idle: MAX_IDLE,
        keep_alive: Some(KEEP_ALIVE),
        datagram_frame: DATAGRAM_FRAME,
        streams: None,
        mtu_discovery: !opts.disable_mtu_discovery,
        congestion: None,
        limit,
    }
}

fn auth(opts: &HysteriaOpts) -> Result<Vec<u8>, BuildError> {
    if opts.auth.is_empty() {
        return Ok(opts.auth_str.as_bytes().to_vec());
    }
    STANDARD
        .decode(&opts.auth)
        .map_err(|err| BuildError::invalid(format!("hysteria auth: {err}")))
}

fn rates(opts: &HysteriaOpts) -> Result<(u64, u64), BuildError> {
    let up = parse_bps(&opts.up);
    if up == 0 {
        return Err(BuildError::invalid(format!(
            "invaild upload speed: {}",
            opts.up
        )));
    }
    let down = parse_bps(&opts.down);
    if down == 0 {
        return Err(BuildError::invalid(format!(
            "invaild download speed: {}",
            opts.down
        )));
    }
    let mbps = |value: u32, fallback: u64| {
        if value == 0 {
            fallback
        } else {
            u64::from(value) * MBPS
        }
    };
    Ok((mbps(opts.up_speed, up), mbps(opts.down_speed, down)))
}

fn protocol(opts: &HysteriaOpts) -> &str {
    [opts.obfs_protocol.as_str(), opts.protocol.as_str()]
        .into_iter()
        .find(|name| !name.is_empty())
        .unwrap_or("udp")
}

fn obfs_spec(opts: &HysteriaOpts) -> Result<ObfsSpec, BuildError> {
    let key = Some(opts.obfs.as_bytes().to_vec()).filter(|key| !key.is_empty());
    match protocol(opts) {
        "udp" => Ok(key.map_or(ObfsSpec::None, ObfsSpec::XPlus)),
        "wechat-video" => Ok(ObfsSpec::WeChat(key)),
        "faketcp" => Err(BuildError::unsupported(
            "hysteria protocol faketcp needs raw sockets and is not implemented",
        )),
        other => Err(BuildError::invalid(format!(
            "unsupported protocol: {other}"
        ))),
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &HysteriaOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let (up, down) = rates(opts)?;
    let auth = auth(opts)?;
    let obfs = obfs_spec(opts)?;
    let hopping = matches!(obfs, ObfsSpec::None | ObfsSpec::XPlus(_));
    let ports = if hopping {
        parse_ports(&opts.ports)?
    } else {
        Vec::new()
    };
    if opts.port == 0 && ports.is_empty() {
        return Err(BuildError::invalid("invalid port"));
    }
    let hop = (!ports.is_empty()).then(|| {
        let every = Duration::from_secs(match opts.hop_interval {
            0 => DEFAULT_HOP_SECS,
            secs => u64::from(secs),
        });
        Hop {
            ports: ports.clone(),
            min: every,
            max: every,
        }
    });
    let (server_name, tls) = node_crypto(&opts.tls, &opts.server, "hysteria", ctx)?;
    let port = if opts.port == 0 {
        ports.first().copied().unwrap_or(0)
    } else {
        opts.port
    };
    let link = QuicLink {
        egress: Egress::new(&def.name, &def.common),
        server: Address::new(&opts.server, port),
        server_name: Some(server_name),
        crypto: tls,
        transport: LinkTransport::Switchable {
            transport: transport(opts, ctx.quic_windows),
            initial: Arc::new(concord_quic::cubic()),
        },
        obfs,
        hop,
        tasks: ctx.tasks.clone(),
    };
    Ok(Arc::new(Hysteria {
        info: link
            .egress
            .info(OutboundKind::Hysteria, &opts.server, opts.port, true),
        link,
        auth,
        up,
        down,
        fast_open: opts.fast_open,
        current: SessionSlot::default(),
    }))
}
