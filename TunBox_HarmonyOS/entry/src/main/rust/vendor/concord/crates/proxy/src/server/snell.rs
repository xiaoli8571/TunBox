use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_common::{Address, BoxStream, FlowMeta, InboundKind, Network, Stream};
use concord_config::listener::SnellServer;
use concord_transport::{ObfsMode, wrap_simple_obfs_server};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

use super::front::AuthFront;
use super::salt::SaltFilter;
use super::{ServerError, bounded, obfs_mode, packets, user};
use crate::snell::{
    CONNECT, CONNECT_V2, Chunk, Decode, Encode, MAX_CHUNK, Opener, PING, PONG, PROTOCOL,
    READ_CHUNK, REPLY_ERROR, REPLY_TUNNEL, Scheme, Sealer, SnellPackets, UDP, V6Mode, V6Opener,
    V6Sealer,
};
use crate::util::invalid_data;

const ERR_REMOTE_EOF: u8 = 0x65;

enum CodecSpec {
    Legacy(Scheme),
    V6(V6Mode),
}

pub(super) struct Snell {
    psk: Vec<u8>,
    codec: CodecSpec,
    udp: bool,
    simple_obfs: Option<ObfsMode>,
    front: Option<AuthFront>,
    salts: Arc<SaltFilter>,
}

pub(super) fn build(
    server: &SnellServer,
    salts: &Arc<SaltFilter>,
    front: Option<AuthFront>,
) -> Result<Arc<Snell>, ServerError> {
    let psk = server.psk.as_bytes().to_vec();
    let codec = match server.version {
        1 => CodecSpec::Legacy(Scheme::Chacha),
        2 | 3 => CodecSpec::Legacy(Scheme::Aes),
        4 | 5 => CodecSpec::Legacy(Scheme::V4),
        6 => CodecSpec::V6(
            V6Mode::new(&server.psk, &server.mode)
                .map_err(|err| ServerError::Invalid(err.to_string()))?,
        ),
        other => {
            return Err(ServerError::Invalid(format!(
                "snell inbound version {other} is not supported"
            )));
        }
    };
    Ok(Arc::new(Snell {
        psk,
        codec,
        udp: server.udp,
        simple_obfs: server.simple_obfs.map(obfs_mode),
        front,
        salts: salts.clone(),
    }))
}

impl StreamService for Snell {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        if let Some(front) = &self.front {
            let snell = self.clone();
            return front.serve(stream, peer.src, cx, move |stream, signed, cx| {
                snell.serve_stream(stream, signed, peer, cx)
            });
        }
        Box::pin(async move {
            self.serve_stream(Box::new(stream), None, peer, cx).await;
        })
    }
}

impl Snell {
    pub(super) async fn serve_stream(
        self: Arc<Self>,
        stream: BoxStream,
        signed: Option<Arc<str>>,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) {
        let stream = match self.simple_obfs {
            Some(mode) => wrap_simple_obfs_server(stream, mode),
            None => stream,
        };
        match &self.codec {
            CodecSpec::Legacy(scheme) => {
                let sealer = Sealer::new(*scheme, &self.psk);
                let opener = Opener::new(*scheme, &self.psk);
                self.serve_conn(stream, sealer, opener, signed, peer, cx)
                    .await;
            }
            CodecSpec::V6(mode) => {
                let Ok(sealer) = V6Sealer::new(mode.clone(), &self.psk) else {
                    return;
                };
                let opener = V6Opener::new(mode.clone(), &self.psk);
                self.serve_conn(stream, sealer, opener, signed, peer, cx)
                    .await;
            }
        }
    }

    async fn serve_conn<E: Encode, D: Decode>(
        self: Arc<Self>,
        stream: BoxStream,
        sealer: E,
        opener: D,
        signed: Option<Arc<str>>,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) {
        let mut conn = SnellConn::new(stream, sealer, opener, self.salts.clone());
        let Some(first) = bounded(async { conn.read_request().await.ok().flatten() }).await else {
            return;
        };
        cx.tasks
            .spawn(self.run_requests(conn, first, signed, peer, cx.clone()));
    }

    async fn run_requests<E: Encode, D: Decode>(
        self: Arc<Self>,
        mut conn: SnellConn<E, D>,
        mut req: Request,
        signed: Option<Arc<str>>,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) {
        loop {
            match req {
                Request::Ping => {
                    let _ = conn.write_plain(&[PONG]).await;
                    return;
                }
                Request::Udp { client_id } => {
                    if !self.udp {
                        return;
                    }
                    if conn.write_plain(&[REPLY_TUNNEL]).await.is_err() {
                        return;
                    }
                    let inbound = cx.inbound(
                        InboundKind::Snell,
                        peer.local,
                        effective_user(signed, client_id),
                    );
                    let session = Arc::new(conn.into_packets(&cx.tasks));
                    packets::serve_session(session, inbound.over_tcp(), peer.src, cx).await;
                    return;
                }
                Request::Tcp {
                    dst,
                    client_id,
                    mode,
                } => {
                    let inbound = cx.inbound(
                        InboundKind::Snell,
                        peer.local,
                        effective_user(signed.clone(), client_id),
                    );
                    let (tx, rx) = oneshot::channel();
                    let flow = SnellFlowStream::new(conn, mode, tx);
                    cx.handler.handle_tcp(
                        FlowMeta {
                            network: Network::Tcp,
                            inbound,
                            src: peer.src,
                            dst,
                            dscp: 0,
                        },
                        Box::new(flow),
                    );
                    let Ok(done) = rx.await else {
                        return;
                    };
                    conn = done.conn;
                    match done.reply.finalize(mode) {
                        Finalize::Abort => return,
                        Finalize::Send(tail) => {
                            if conn.write_tail(tail).await.is_err() {
                                return;
                            }
                        }
                        Finalize::Done => {}
                    }
                    if mode != RequestMode::Reuse || !done.peer_zero {
                        return;
                    }
                }
            }
            match conn.read_next_request().await {
                Ok(Some(next)) => req = next,
                Ok(None) | Err(_) => return,
            }
        }
    }
}

fn effective_user(signed: Option<Arc<str>>, client_id: Option<Arc<str>>) -> Option<Arc<str>> {
    signed.or(client_id)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestMode {
    Single,
    Reuse,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyState {
    None,
    Streaming,
    Sent,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Finalize {
    Abort,
    Send(Tail),
    Done,
}

/// What closes a reply on the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tail {
    RemoteEof,
    Zero,
}

impl ReplyState {
    fn finalize(self, mode: RequestMode) -> Finalize {
        match self {
            Self::Failed => Finalize::Abort,
            Self::None => Finalize::Send(Tail::RemoteEof),
            Self::Streaming if mode == RequestMode::Reuse => Finalize::Send(Tail::Zero),
            Self::Streaming | Self::Sent => Finalize::Done,
        }
    }
}

impl Tail {
    /// Sent by whichever of the flow's shutdown and the request loop gets to it first.
    fn seal(self, sealer: &mut impl Encode, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::RemoteEof => sealer.seal_stream(out, &remote_eof_frame()),
            Self::Zero => sealer.seal_zero(out),
        }
    }
}

enum FlowWrite {
    Idle {
        reply: ReplyState,
        scratch: Vec<u8>,
    },
    Pending {
        buf: Vec<u8>,
        sent: usize,
        after: ReplyState,
    },
}

impl FlowWrite {
    fn idle_reply(&self) -> Option<ReplyState> {
        match self {
            Self::Idle { reply, .. } => Some(*reply),
            Self::Pending { .. } => None,
        }
    }

    fn mark_failed(&mut self) {
        let mut scratch = match self {
            Self::Idle { scratch, .. } => std::mem::take(scratch),
            Self::Pending { buf, .. } => std::mem::take(buf),
        };
        scratch.clear();
        *self = Self::Idle {
            reply: ReplyState::Failed,
            scratch,
        };
    }

    fn seal(
        &mut self,
        after: ReplyState,
        f: impl FnOnce(&mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<()> {
        let Self::Idle { scratch, .. } = self else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let mut buf = std::mem::take(scratch);
        buf.clear();
        if let Err(err) = f(&mut buf) {
            buf.clear();
            *self = Self::Idle {
                reply: ReplyState::Failed,
                scratch: buf,
            };
            return Err(err);
        }
        *self = Self::Pending {
            buf,
            sent: 0,
            after,
        };
        Ok(())
    }
}

enum Request {
    Ping,
    Tcp {
        dst: Address,
        client_id: Option<Arc<str>>,
        mode: RequestMode,
    },
    Udp {
        client_id: Option<Arc<str>>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filled {
    Data,
    Zero,
    Eof,
}

struct SnellConn<E, D> {
    io: BoxStream,
    sealer: E,
    opener: D,
    input: BytesMut,
    plain: BytesMut,
    salt_checked: bool,
    salts: Arc<SaltFilter>,
}

impl<E: Encode, D: Decode> SnellConn<E, D> {
    fn new(io: BoxStream, sealer: E, opener: D, salts: Arc<SaltFilter>) -> Self {
        SnellConn {
            io,
            sealer,
            opener,
            input: BytesMut::new(),
            plain: BytesMut::new(),
            salt_checked: false,
            salts,
        }
    }

    fn into_packets(self, tasks: &concord_common::Tasks) -> SnellPackets<E, D> {
        SnellPackets::server(
            self.io,
            self.sealer,
            self.opener,
            self.input,
            self.plain,
            tasks,
        )
    }

    fn check_salt(&mut self) -> io::Result<()> {
        if self.salt_checked {
            return Ok(());
        }
        self.salt_checked = true;
        if let Some(salt) = self.opener.salt()
            && !self.salts.record(&salt)
        {
            return Err(invalid_data("replayed snell salt"));
        }
        Ok(())
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Filled>> {
        loop {
            if !self.plain.is_empty() {
                return Poll::Ready(Ok(Filled::Data));
            }
            match self.opener.open(&mut self.input, &mut self.plain)? {
                Some(Chunk::Data) => {
                    self.check_salt()?;
                    continue;
                }
                Some(Chunk::Zero) => {
                    self.check_salt()?;
                    return Poll::Ready(Ok(Filled::Zero));
                }
                None => {}
            }
            let cap = if self.salt_checked {
                READ_CHUNK
            } else {
                self.opener.wanted(self.input.len()).min(READ_CHUNK)
            };
            let mut chunk = [0u8; READ_CHUNK];
            let slice = if cap < chunk.len() {
                chunk.split_at_mut(cap).0
            } else {
                &mut chunk[..]
            };
            let mut read = ReadBuf::new(slice);
            ready!(Pin::new(&mut self.io).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                if self.input.is_empty() && self.opener.at_chunk_boundary() {
                    return Poll::Ready(Ok(Filled::Eof));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.input.extend_from_slice(read.filled());
        }
    }

    /// Whether plain bytes are at hand; `false` at a zero chunk or a clean end.
    async fn fill_plain(&mut self) -> io::Result<bool> {
        Ok(poll_fn(|cx| self.poll_fill(cx)).await? == Filled::Data)
    }

    async fn read_byte_opt(&mut self) -> io::Result<Option<u8>> {
        if !self.fill_plain().await? {
            return Ok(None);
        }
        let byte = self.plain.first().copied().unwrap_or(0);
        self.plain.advance(1);
        Ok(Some(byte))
    }

    async fn read_exact(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            if !self.fill_plain().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let take = self.plain.len().min(dst.len());
            if let (Some(src), Some(out)) = (self.plain.get(..take), dst.get_mut(..take)) {
                out.copy_from_slice(src);
            }
            self.plain.advance(take);
            dst = dst.get_mut(take..).unwrap_or_default();
        }
        Ok(())
    }

    async fn read_u8(&mut self) -> io::Result<u8> {
        let mut byte = [0u8; 1];
        self.read_exact(&mut byte).await?;
        Ok(byte[0])
    }

    async fn read_request(&mut self) -> io::Result<Option<Request>> {
        let Some(version) = self.read_byte_opt().await? else {
            return Ok(None);
        };
        self.read_request_after_version(version).await.map(Some)
    }

    async fn wait_next_wire_byte(&mut self) -> io::Result<bool> {
        if !self.plain.is_empty() || !self.input.is_empty() || !self.opener.at_chunk_boundary() {
            return Ok(true);
        }
        let mut buf = [0u8; READ_CHUNK];
        let n = tokio::time::timeout(concord_transport::server::IDLE, self.io.read(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "snell reuse idle timeout"))??;
        if n == 0 {
            return Ok(false);
        }
        self.input
            .extend_from_slice(buf.get(..n).unwrap_or_default());
        Ok(true)
    }

    /// Waits up to `IDLE` for the first wire bytes of the next reused request, then bounds
    /// decrypting and reading the full request header with [`HANDSHAKE_TIMEOUT`].
    async fn read_next_request(&mut self) -> io::Result<Option<Request>> {
        if !self.wait_next_wire_byte().await? {
            return Ok(None);
        }
        bounded(async { self.read_request().await.ok() })
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "snell request timeout"))
    }

    async fn read_request_after_version(&mut self, version: u8) -> io::Result<Request> {
        if version != PROTOCOL {
            return Err(invalid_data("snell invalid protocol version"));
        }
        let command = self.read_u8().await?;
        if command == PING {
            return Ok(Request::Ping);
        }
        let id_len = usize::from(self.read_u8().await?);
        let client_id = if id_len == 0 {
            None
        } else {
            let mut id = vec![0u8; id_len];
            self.read_exact(&mut id).await?;
            user(&String::from_utf8_lossy(&id))
        };
        match command {
            CONNECT | CONNECT_V2 => {
                let host_len = usize::from(self.read_u8().await?);
                if host_len == 0 {
                    return Err(invalid_data("snell connect host is empty"));
                }
                let mut host_bytes = vec![0u8; host_len];
                self.read_exact(&mut host_bytes).await?;
                let mut port_bytes = [0u8; 2];
                self.read_exact(&mut port_bytes).await?;
                let port = u16::from_be_bytes(port_bytes);
                let host = String::from_utf8_lossy(&host_bytes);
                let dst = match host.parse::<IpAddr>() {
                    Ok(ip) => Address::Socket(SocketAddr::new(ip.to_canonical(), port)),
                    Err(_) => Address::new(host.as_ref(), port),
                };
                Ok(Request::Tcp {
                    dst,
                    client_id,
                    mode: if command == CONNECT_V2 {
                        RequestMode::Reuse
                    } else {
                        RequestMode::Single
                    },
                })
            }
            UDP => Ok(Request::Udp { client_id }),
            _ => Err(invalid_data("snell unknown command")),
        }
    }

    async fn write_plain(&mut self, data: &[u8]) -> io::Result<()> {
        let mut out = Vec::new();
        self.sealer.seal_stream(&mut out, data)?;
        self.io.write_all(&out).await?;
        self.io.flush().await
    }

    async fn write_tail(&mut self, tail: Tail) -> io::Result<()> {
        let mut out = Vec::new();
        tail.seal(&mut self.sealer, &mut out)?;
        self.io.write_all(&out).await?;
        self.io.flush().await
    }
}

fn remote_eof_frame() -> Vec<u8> {
    const MESSAGE: &[u8] = b"Remote EOF";
    let mut plain = vec![REPLY_ERROR, ERR_REMOTE_EOF, MESSAGE.len() as u8];
    plain.extend_from_slice(MESSAGE);
    plain
}

struct FlowDone<E, D> {
    conn: SnellConn<E, D>,
    reply: ReplyState,
    peer_zero: bool,
}

struct SnellFlowStream<E, D> {
    conn: Option<SnellConn<E, D>>,
    mode: RequestMode,
    write: FlowWrite,
    peer_zero: bool,
    return_tx: Option<oneshot::Sender<FlowDone<E, D>>>,
}

impl<E, D> SnellFlowStream<E, D> {
    fn new(
        conn: SnellConn<E, D>,
        mode: RequestMode,
        return_tx: oneshot::Sender<FlowDone<E, D>>,
    ) -> Self {
        SnellFlowStream {
            conn: Some(conn),
            mode,
            write: FlowWrite::Idle {
                reply: ReplyState::None,
                scratch: Vec::new(),
            },
            peer_zero: false,
            return_tx: Some(return_tx),
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(conn) = self.conn.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let FlowWrite::Pending { buf, sent, after } = &mut self.write else {
            return Poll::Ready(Ok(()));
        };
        while let Some(rest) = buf.get(*sent..).filter(|rest| !rest.is_empty()) {
            let n = match ready!(Pin::new(&mut conn.io).poll_write(cx, rest)) {
                Ok(n) => n,
                Err(err) => {
                    self.write.mark_failed();
                    return Poll::Ready(Err(err));
                }
            };
            if n == 0 {
                self.write.mark_failed();
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            *sent += n;
        }
        let reply = *after;
        let mut scratch = std::mem::take(buf);
        scratch.clear();
        self.write = FlowWrite::Idle { reply, scratch };
        Poll::Ready(Ok(()))
    }
}

impl<E, D> Drop for SnellFlowStream<E, D> {
    fn drop(&mut self) {
        if let (Some(conn), Some(tx)) = (self.conn.take(), self.return_tx.take()) {
            let reply = match self.write {
                FlowWrite::Idle { reply, .. } => reply,
                FlowWrite::Pending { .. } => ReplyState::Failed,
            };
            let _ = tx.send(FlowDone {
                conn,
                reply,
                peer_zero: self.peer_zero,
            });
        }
    }
}

impl<E: Encode, D: Decode> AsyncRead for SnellFlowStream<E, D> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.peer_zero {
            return Poll::Ready(Ok(()));
        }
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match ready!(conn.poll_fill(cx)) {
            Ok(Filled::Data) => {
                let take = conn.plain.len().min(buf.remaining());
                buf.put_slice(conn.plain.get(..take).unwrap_or_default());
                conn.plain.advance(take);
            }
            Ok(Filled::Zero) => this.peer_zero = true,
            Ok(Filled::Eof) => {}
            Err(err) => {
                this.write.mark_failed();
                return Poll::Ready(Err(err));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<E: Encode, D: Decode> AsyncWrite for SnellFlowStream<E, D> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let take = data.len().min(4 * MAX_CHUNK);
        let slice = data.get(..take).unwrap_or_default();
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        match this.write.idle_reply() {
            Some(ReplyState::None) => {
                this.write.seal(ReplyState::Streaming, |out| {
                    let mut prefixed = Vec::with_capacity(1 + slice.len());
                    prefixed.push(REPLY_TUNNEL);
                    prefixed.extend_from_slice(slice);
                    conn.sealer.seal_stream(out, &prefixed)
                })?;
            }
            Some(ReplyState::Streaming) => {
                this.write.seal(ReplyState::Streaming, |out| {
                    conn.sealer.seal_stream(out, slice)
                })?;
            }
            _ => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
        if let Poll::Ready(Err(err)) = this.drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(&mut conn.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let Some(reply) = this.write.idle_reply() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if let Finalize::Send(tail) = reply.finalize(this.mode) {
            let Some(conn) = this.conn.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            this.write
                .seal(ReplyState::Sent, |out| tail.seal(&mut conn.sealer, out))?;
        }
        ready!(this.drain(cx))?;
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        if this.mode == RequestMode::Reuse {
            Pin::new(&mut conn.io).poll_flush(cx)
        } else {
            Pin::new(&mut conn.io).poll_shutdown(cx)
        }
    }
}

impl<E: Encode, D: Decode> Stream for SnellFlowStream<E, D> {
    concord_common::stream_policy!(default: all);
}

#[cfg(test)]
#[path = "snell_tests.rs"]
mod tests;
