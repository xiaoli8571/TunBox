//! Mux.Cool, which a VMess or VLESS client opens with the mux command, served as
//! sing-vmess's `HandleMuxConnection` serves it (`mux.go:22-387`): each session the client
//! opens is a TCP request or a UDP association of its own, and XUDP is its UDP session.

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};

use concord_common::serve::{InboundCx, Peer};
use concord_common::{Address, BoxStream, InboundInfo, Stream};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadBuf, ReadHalf,
    WriteHalf, split,
};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, Semaphore, oneshot};
use tokio_util::sync::DropGuard;

use super::flows;
use super::mux::Mux;
use super::packets;
use crate::addr_codec::{MAX_ADDR_LEN, VMESS};
use crate::uot::AddrFrames;
use crate::util::{invalid_data, lock};
use crate::v2ray::{
    MUX_META_MIN_LEN, NETWORK_UDP, OPTION_DATA, OPTION_ERROR, STATUS_END, STATUS_KEEP,
    STATUS_KEEP_ALIVE, STATUS_NEW, mux_min_frame_header, udp_meta_len,
};

const NETWORK_TCP: u8 = 1;
/// One frame's data each way between the connection and a session's flow.
const PIPE: usize = 65535;
/// What the client's frames may hold between the connection and all its sessions' flows:
/// one frame with its datagram header, as sing-vmess's `recv` writes each frame into an
/// `io.Pipe` and waits for the flow to take it (`mux.go:213-225`).
const IN_FLIGHT: usize = PIPE + MAX_ADDR_LEN + 2;
/// The most of a flow's output one frame carries.
const CHUNK: usize = 32 * 1024;

type Writer = Arc<AsyncMutex<WriteHalf<BoxStream>>>;
type Sessions = Arc<Mutex<HashMap<u16, Session>>>;
type WeakSessions = Weak<Mutex<HashMap<u16, Session>>>;
type Pipe = Arc<AsyncMutex<WriteHalf<DuplexStream>>>;
/// Resolves when its session is dropped. Not the session's token: a wait on that takes a lock
/// each time, and a pump waits once a frame.
type Ended = oneshot::Receiver<Infallible>;

struct Session {
    to: Delivery,
    /// Which session under its id this is, so that a pump ends only its own.
    generation: u64,
    /// Dropped when the session ends or is replaced, stopping its pump's reads and waits for
    /// the connection.
    _pump: oneshot::Sender<Infallible>,
    /// Dropped with it, stopping what carries a TCP session.
    _stop: DropGuard,
}

/// Where a session's data from the client goes.
#[derive(Clone)]
struct Delivery {
    pipe: Pipe,
    /// Bytes in the pipe the flow has not read, which hold that much of [`IN_FLIGHT`].
    held: Arc<AtomicUsize>,
    network: u8,
    destination: Address,
}

fn with_tasks(cx: &InboundCx, tasks: concord_common::Tasks) -> Arc<InboundCx> {
    Arc::new(InboundCx {
        name: cx.name.clone(),
        special: cx.special.clone(),
        handler: cx.handler.clone(),
        tasks,
    })
}

/// Runs the connection until the client ends it. A session's flow sees its end when the
/// client ends the session or the connection; the client sees one when the flow stops
/// writing.
pub(super) async fn serve(
    stream: BoxStream,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    mux: Mux,
) {
    let stop = cx.tasks.child_token();
    let (child_tasks, scope) = cx.tasks.child_scope(stop.clone());
    let (reader, writer) = split(stream);
    let mut conn = Conn {
        reader: BufReader::new(reader),
        writer: Arc::new(AsyncMutex::new(writer)),
        sessions: Arc::default(),
        budget: Arc::new(Semaphore::new(IN_FLIGHT)),
        generations: 0,
        inbound,
        peer,
        cx: with_tasks(&cx, child_tasks),
        mux,
        _stop: stop.drop_guard(),
    };
    let ended = conn.receive().await;
    let name = conn.inbound.name.clone();
    drop(conn);
    scope.close();
    scope.wait().await;
    if let Err(err) = ended {
        tracing::debug!("{name}: mux.cool: {err}");
    }
}

struct Conn {
    reader: BufReader<ReadHalf<BoxStream>>,
    writer: Writer,
    sessions: Sessions,
    budget: Arc<Semaphore>,
    generations: u64,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    mux: Mux,
    _stop: DropGuard,
}

impl Conn {
    /// `recv` (`mux.go:77-218`), frame by frame.
    async fn receive(&mut self) -> std::io::Result<()> {
        let mut meta = Vec::new();
        let mut data = Vec::new();
        loop {
            let len = match self.reader.read_u16().await {
                Ok(len) => usize::from(len),
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(err) => return Err(err),
            };
            if len < MUX_META_MIN_LEN {
                return Err(invalid_data("short mux.cool frame"));
            }
            let id = self.reader.read_u16().await?;
            let status = self.reader.read_u8().await?;
            let option = self.reader.read_u8().await?;
            meta.resize(len - MUX_META_MIN_LEN, 0);
            self.reader.read_exact(&mut meta).await?;
            let (network, destination) = match meta.split_first() {
                None => (0, None),
                Some((&network, addr)) => {
                    let (addr, _) = VMESS
                        .parse(addr)?
                        .ok_or_else(|| invalid_data("short mux.cool address"))?;
                    (network, Some(addr))
                }
            };
            let session = match status {
                STATUS_NEW => self.open(id, network, destination.clone())?,
                STATUS_KEEP => {
                    let session = self.pipe_of(id);
                    if session.is_none() {
                        write(&self.writer, &close_frame(id, CloseKind::Error)).await?;
                    }
                    session
                }
                STATUS_END => {
                    let old = lock(&self.sessions).remove(&id);
                    drop(old);
                    None
                }
                STATUS_KEEP_ALIVE => None,
                _ => return Err(invalid_data("bad mux.cool session status")),
            };
            if option & OPTION_DATA == 0 {
                continue;
            }
            let len = usize::from(self.reader.read_u16().await?);
            data.resize(len, 0);
            self.reader.read_exact(&mut data).await?;
            let Some(to) = session else {
                continue;
            };
            if len == 0 {
                continue;
            }
            let delivered = match to.network {
                NETWORK_TCP => deliver(&self.budget, &to, &data).await,
                _ => {
                    let addr = destination.as_ref().unwrap_or(&to.destination);
                    let mut packet = vec![0; VMESS.len(addr)];
                    VMESS.write_into(addr, &mut packet)?;
                    packet.extend_from_slice(&(len as u16).to_be_bytes());
                    packet.extend_from_slice(&data);
                    deliver(&self.budget, &to, &packet).await
                }
            };
            if delivered.is_err() && lock(&self.sessions).remove(&id).is_some() {
                write(&self.writer, &close_frame(id, CloseKind::Error)).await?;
            }
        }
    }

    /// A new session replaces one the client opened under the same id, as sing-vmess's
    /// map does.
    fn open(
        &mut self,
        id: u16,
        network: u8,
        destination: Option<Address>,
    ) -> std::io::Result<Option<Delivery>> {
        if network != NETWORK_TCP && network != NETWORK_UDP {
            return Err(invalid_data("bad mux.cool network"));
        }
        let destination =
            destination.ok_or_else(|| invalid_data("a mux.cool session without a destination"))?;
        let (near, far) = tokio::io::duplex(PIPE);
        let (far_read, far_write) = split(far);
        let pipe: Pipe = Arc::new(AsyncMutex::new(far_write));
        let held = Arc::new(AtomicUsize::new(0));
        let near = Metered {
            inner: Some(near),
            budget: self.budget.clone(),
            held: held.clone(),
        };
        let to = Delivery {
            pipe,
            held,
            network,
            destination: destination.clone(),
        };
        self.generations += 1;
        let generation = self.generations;
        let session_stop = self.cx.tasks.child_token();
        let (pump_stop, ended) = oneshot::channel();
        let session = Session {
            to: to.clone(),
            generation,
            _pump: pump_stop,
            _stop: session_stop.clone().drop_guard(),
        };
        let old = lock(&self.sessions).insert(id, session);
        drop(old);
        let pump = Pump {
            id,
            generation,
            far: far_read,
            writer: self.writer.clone(),
            sessions: Arc::downgrade(&self.sessions),
        };
        let inbound = self.inbound.clone();
        if network == NETWORK_TCP {
            let session_cx = with_tasks(&self.cx, self.cx.tasks.with_stop(session_stop));
            self.cx.tasks.spawn(pump.tcp(ended));
            flows::tcp(
                Box::new(near),
                destination.clone(),
                inbound,
                self.peer,
                &session_cx,
                &self.mux,
            );
        } else {
            self.cx.tasks.spawn(pump.udp(ended));
            let frames = AddrFrames(VMESS);
            let association = packets::serve(
                Box::new(near),
                frames,
                frames,
                destination.clone(),
                inbound,
                self.peer.src,
                self.cx.clone(),
            );
            // Outlives the session, to read what the client wrote before ending it.
            self.cx.tasks.spawn(association);
        }
        Ok(Some(to))
    }

    fn pipe_of(&self, id: u16) -> Option<Delivery> {
        lock(&self.sessions)
            .get(&id)
            .map(|session| session.to.clone())
    }
}

/// Waits for room in [`IN_FLIGHT`] before it writes, so a flow that does not read holds the
/// whole connection, as in sing-vmess.
async fn deliver(budget: &Semaphore, to: &Delivery, bytes: &[u8]) -> io::Result<()> {
    let n = u32::try_from(bytes.len()).map_err(|_| invalid_data("mux.cool frame too long"))?;
    budget
        .acquire_many(n)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
        .forget();
    to.held.fetch_add(bytes.len(), Ordering::AcqRel);
    let written = to.pipe.lock().await.write_all(bytes).await;
    if written.is_err() {
        budget.add_permits(to.held.swap(0, Ordering::AcqRel));
    }
    written
}

/// A session's end of its pipe, which gives the connection's budget back as the flow reads,
/// and what it left unread once it drops.
struct Metered<S = DuplexStream> {
    /// Taken on drop, so that the pipe is closed before what it holds is given back: a frame
    /// written in between would succeed and its budget would never return.
    inner: Option<S>,
    budget: Arc<Semaphore>,
    held: Arc<AtomicUsize>,
}

impl<S> Metered<S> {
    fn inner(&mut self) -> io::Result<Pin<&mut S>>
    where
        S: Unpin,
    {
        let inner = self.inner.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Pin::new(inner))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(this.inner()?.poll_read(cx, buf))?;
        let n = buf.filled().len() - before;
        if n > 0 {
            this.held.fetch_sub(n, Ordering::AcqRel);
            this.budget.add_permits(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().inner()?.poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner()?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner()?.poll_shutdown(cx)
    }
}

impl<S> Drop for Metered<S> {
    fn drop(&mut self) {
        drop(self.inner.take());
        self.budget.add_permits(self.held.swap(0, Ordering::AcqRel));
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static> Stream for Metered<S> {
    concord_common::stream_policy!(default: all);
}

/// What one session's flow writes, framed for the client.
struct Pump {
    id: u16,
    generation: u64,
    far: ReadHalf<DuplexStream>,
    writer: Writer,
    sessions: WeakSessions,
}

impl Pump {
    /// `writeFrame` (`mux.go:257-279`).
    async fn tcp(self, mut ended: Ended) {
        let Pump {
            id,
            generation,
            mut far,
            writer,
            sessions,
        } = self;
        let mut chunk = vec![0; CHUNK];
        let mut frame = Vec::with_capacity(8 + CHUNK);
        loop {
            let data = tokio::select! {
                read = far.read(&mut chunk) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => chunk.get(..n).unwrap_or_default(),
                },
                _ = &mut ended => return,
            };
            frame.clear();
            frame.extend_from_slice(&mux_min_frame_header(id, STATUS_KEEP, OPTION_DATA));
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(data);
            let Some(mut connection) = turn(&writer, &mut ended).await else {
                return;
            };
            if send(&mut connection, &frame).await.is_err() {
                break;
            }
        }
        finish(id, generation, &writer, &sessions, &mut ended).await;
    }

    /// `writePacketFrame` (`mux.go:298-330`), from the frames `AddrFrames` encodes.
    async fn udp(self, mut ended: Ended) {
        let Pump {
            id,
            generation,
            mut far,
            writer,
            sessions,
        } = self;
        let [hi, lo] = id.to_be_bytes();
        let mut payload = Vec::new();
        loop {
            let read_pkt = async {
                let to = VMESS.read(&mut far).await.ok()?;
                let len = far.read_u16().await.ok()?;
                payload.resize(usize::from(len), 0);
                far.read_exact(&mut payload).await.ok()?;
                Some((to, len))
            };
            let Some((to, len)) = (tokio::select! {
                pkt = read_pkt => pkt,
                _ = &mut ended => return,
            }) else {
                break;
            };
            let mut addr = vec![0; VMESS.len(&to)];
            if VMESS.write_into(&to, &mut addr).is_err() {
                break;
            }
            let Some(meta) = udp_meta_len(addr.len(), 0) else {
                break;
            };
            let mut frame = meta.to_be_bytes().to_vec();
            frame.extend_from_slice(&[hi, lo, STATUS_KEEP, OPTION_DATA, NETWORK_UDP]);
            frame.extend_from_slice(&addr);
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(&payload);
            let Some(mut connection) = turn(&writer, &mut ended).await else {
                return;
            };
            if send(&mut connection, &frame).await.is_err() {
                break;
            }
        }
        finish(id, generation, &writer, &sessions, &mut ended).await;
    }
}

/// The session ends with whichever comes first: the flow stops writing, which ends it for
/// the client too (`serverMuxConn.Close`), or the client or the connection ends it. Until
/// the close frame can be written, the session stays in the table for the client to end.
async fn finish(
    id: u16,
    generation: u64,
    writer: &Writer,
    sessions: &WeakSessions,
    ended: &mut Ended,
) {
    let Some(mut connection) = turn(writer, ended).await else {
        return;
    };
    let removed = sessions.upgrade().and_then(|sessions| {
        let mut sessions = lock(&sessions);
        let own = sessions
            .get(&id)
            .is_some_and(|session| session.generation == generation);
        own.then(|| sessions.remove(&id)).flatten()
    });
    if let Some(session) = removed {
        drop(session);
        let _ = send(&mut connection, &close_frame(id, CloseKind::Normal)).await;
    }
}

/// `None` once the session has ended, even with the connection free: a replaced session's data
/// would reach the one now under its id.
async fn turn<'a>(
    writer: &'a Writer,
    ended: &mut Ended,
) -> Option<AsyncMutexGuard<'a, WriteHalf<BoxStream>>> {
    tokio::select! {
        biased;
        _ = ended => None,
        connection = writer.lock() => Some(connection),
    }
}

async fn write(writer: &Writer, frame: &[u8]) -> std::io::Result<()> {
    send(&mut *writer.lock().await, frame).await
}

/// Not to be cancelled: part of a frame would corrupt every session's stream.
async fn send(writer: &mut WriteHalf<BoxStream>, frame: &[u8]) -> std::io::Result<()> {
    writer.write_all(frame).await?;
    writer.flush().await
}

#[derive(Clone, Copy)]
enum CloseKind {
    Normal,
    Error,
}

/// `writeCloseFrame` (`mux.go:368-387`).
fn close_frame(id: u16, kind: CloseKind) -> [u8; 2 + MUX_META_MIN_LEN] {
    let option = match kind {
        CloseKind::Normal => 0,
        CloseKind::Error => OPTION_ERROR,
    };
    mux_min_frame_header(id, STATUS_END, option)
}

#[cfg(test)]
mod tests {
    use std::future::{Future, poll_fn};
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use concord_common::packet::UdpPayload;
    use concord_common::{FlowHandler, FlowMeta, InboundKind, UdpFlow, UdpReply};
    use concord_test_support::notified_until;
    use tokio::io::DuplexStream;
    use tokio::sync::{Notify, oneshot};
    use tokio_util::sync::CancellationToken;

    use concord_transport::server::AuthHandle;

    use super::*;
    use crate::server::quic_testing::{inbound_cx, inbound_cx_on, smux_frame};
    use crate::testing::Tracked;

    const ECHO: u16 = 7;
    const WATCH: u16 = 8;
    const HOLD: u16 = 9;
    const CLOSE: u16 = 10;

    /// Echoes a TCP flow to port 7, counts the flows to port 8 that read to their end, keeps
    /// those to port 9 unread, closes those to port 10 at once, and sends any other `bye`
    /// before closing it; records each datagram and answers it with itself, from where it was
    /// sent.
    #[derive(Clone, Default)]
    struct Echo {
        watched: Arc<AtomicUsize>,
        held: Arc<Mutex<Vec<BoxStream>>>,
        datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl FlowHandler for Echo {
        fn handle_tcp(&self, meta: FlowMeta, mut stream: BoxStream) {
            let echo = self.clone();
            tokio::spawn(async move {
                match meta.dst.port() {
                    ECHO => {
                        let (mut read, mut write) = split(stream);
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    }
                    WATCH => {
                        let _ = stream.read_to_end(&mut Vec::new()).await;
                        echo.watched.fetch_add(1, Ordering::SeqCst);
                    }
                    HOLD => lock(&echo.held).push(stream),
                    CLOSE => drop(stream),
                    _ => {
                        let _ = stream.write_all(b"bye").await;
                    }
                }
            });
        }

        fn handle_udp(
            &self,
            flow: UdpFlow<'_>,
            payload: UdpPayload<'_>,
            reply: &Arc<dyn UdpReply>,
        ) {
            let (reply, data, from) = (reply.clone(), payload.as_slice().to_vec(), flow.dst);
            lock(&self.datagrams).push(data.clone());
            tokio::spawn(async move {
                let _ = poll_fn(|cx| reply.poll_write_back(cx, &data, &from)).await;
            });
        }
    }

    fn start() -> DuplexStream {
        start_with(&Echo::default())
    }

    fn start_with(echo: &Echo) -> DuplexStream {
        let cx = inbound_cx(Arc::new(echo.clone()));
        let (near, far) = tokio::io::duplex(1 << 16);
        tokio::spawn(serving(cx, Box::new(far)));
        near
    }

    /// The server's side of a Mux.Cool connection over `stream`.
    fn serving(cx: Arc<InboundCx>, stream: BoxStream) -> impl Future<Output = ()> + Send {
        let peer = Peer {
            src: "10.0.0.2:4000".parse().unwrap(),
            local: "10.0.0.1:443".parse().unwrap(),
        };
        let inbound = cx.inbound(InboundKind::Vmess, peer.local, None);
        let mux = Mux::sing_mux_uot(Arc::default()).mux_cool_child();
        serve(stream, inbound, peer, cx, mux)
    }

    fn frame(id: u16, status: u8, network: Option<(u8, &Address)>, data: Option<&[u8]>) -> Vec<u8> {
        let mut meta = id.to_be_bytes().to_vec();
        let option = if data.is_some() { OPTION_DATA } else { 0 };
        meta.extend_from_slice(&[status, option]);
        if let Some((network, to)) = network {
            meta.push(network);
            let mut addr = vec![0; VMESS.len(to)];
            VMESS.write_into(to, &mut addr).unwrap();
            meta.extend_from_slice(&addr);
        }
        let mut out = (meta.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&meta);
        if let Some(data) = data {
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[derive(Debug, PartialEq)]
    struct Frame {
        id: u16,
        status: u8,
        option: u8,
        to: Option<Address>,
        data: Vec<u8>,
    }

    async fn next(conn: &mut DuplexStream) -> Frame {
        let len = usize::from(conn.read_u16().await.unwrap());
        let mut meta = vec![0; len];
        conn.read_exact(&mut meta).await.unwrap();
        let to = meta.get(5..).filter(|addr| !addr.is_empty()).map(|addr| {
            assert_eq!(meta[4], NETWORK_UDP);
            VMESS.parse(addr).unwrap().unwrap().0
        });
        let mut data = Vec::new();
        if meta[3] & OPTION_DATA != 0 {
            data.resize(usize::from(conn.read_u16().await.unwrap()), 0);
            conn.read_exact(&mut data).await.unwrap();
        }
        Frame {
            id: u16::from_be_bytes([meta[0], meta[1]]),
            status: meta[2],
            option: meta[3],
            to,
            data,
        }
    }

    fn keep(id: u16, to: Option<Address>, data: &[u8]) -> Frame {
        Frame {
            id,
            status: STATUS_KEEP,
            option: OPTION_DATA,
            to,
            data: data.to_vec(),
        }
    }

    fn end(id: u16, option: u8) -> Frame {
        Frame {
            id,
            status: STATUS_END,
            option,
            to: None,
            data: Vec::new(),
        }
    }

    #[tokio::test]
    async fn tcp_sessions_of_one_connection_carry_their_own_bytes() {
        let mut conn = start();
        let echo = Address::new("example.com", ECHO);
        for (id, data) in [(1, &b"one"[..]), (2, b"two")] {
            let opening = frame(id, STATUS_NEW, Some((NETWORK_TCP, &echo)), Some(data));
            conn.write_all(&opening).await.unwrap();
            assert_eq!(next(&mut conn).await, keep(id, None, data));
        }
        conn.write_all(&frame(1, STATUS_END, None, None))
            .await
            .unwrap();
        conn.write_all(&frame(2, STATUS_KEEP, None, Some(b"again")))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, keep(2, None, b"again"));
    }

    #[tokio::test]
    async fn a_flow_that_stops_writing_ends_its_session_for_the_client() {
        let mut conn = start();
        let to = Address::new("example.com", 80);
        conn.write_all(&frame(5, STATUS_NEW, Some((NETWORK_TCP, &to)), None))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, keep(5, None, b"bye"));
        assert_eq!(next(&mut conn).await, end(5, 0));
    }

    #[tokio::test]
    async fn an_xudp_session_answers_from_each_datagrams_destination() {
        let mut conn = start();
        let (first, second) = (Address::new("8.8.8.8", 53), Address::new("1.1.1.1", 53));
        let mut opening = frame(0, STATUS_NEW, Some((NETWORK_UDP, &first)), Some(b"q1"));
        let global_id = [9u8; 8];
        let meta_end = 2 + usize::from(u16::from_be_bytes([opening[0], opening[1]]));
        opening.splice(meta_end..meta_end, global_id);
        let meta_len = (meta_end - 2 + global_id.len()) as u16;
        opening[..2].copy_from_slice(&meta_len.to_be_bytes());
        conn.write_all(&opening).await.unwrap();
        assert_eq!(next(&mut conn).await, keep(0, Some(first), b"q1"));

        let other = frame(0, STATUS_KEEP, Some((NETWORK_UDP, &second)), Some(b"q2"));
        conn.write_all(&other).await.unwrap();
        assert_eq!(next(&mut conn).await, keep(0, Some(second), b"q2"));
    }

    #[tokio::test]
    async fn a_udp_session_ended_as_it_opens_hands_on_its_datagram_and_exits() {
        let echo = Echo::default();
        let tracked = Tracked::new();
        let cx = inbound_cx_on(Arc::new(echo.clone()), tracked.tasks.clone());
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let serve_task = tokio::spawn(serving(cx, Box::new(server)));
        let dns = Address::new("1.1.1.1", 53);
        let sent = [
            frame(1, STATUS_NEW, Some((NETWORK_UDP, &dns)), Some(b"query")),
            frame(1, STATUS_END, None, None),
        ]
        .concat();
        client.write_all(&sent).await.unwrap();
        within(
            Duration::from_secs(2),
            || *lock(&echo.datagrams) == [b"query".to_vec()],
            "the datagram written before the end was not handed on",
        )
        .await;
        within(
            Duration::from_secs(2),
            || tracked.running() == 0,
            "the ended session's tasks outlived it",
        )
        .await;
        assert!(!serve_task.is_finished(), "the connection ended too");
    }

    #[tokio::test]
    async fn a_udp_session_reopened_at_once_hands_on_both_datagrams() {
        let echo = Echo::default();
        let mut conn = start_with(&echo);
        let dns = Address::new("1.1.1.1", 53);
        let sent = [b"first".as_slice(), b"second"]
            .map(|data| frame(1, STATUS_NEW, Some((NETWORK_UDP, &dns)), Some(data)))
            .concat();
        conn.write_all(&sent).await.unwrap();
        within(
            Duration::from_secs(2),
            || {
                let mut seen = lock(&echo.datagrams).clone();
                seen.sort();
                seen == [b"first".to_vec(), b"second".to_vec()]
            },
            "a replaced session's datagram was not handed on",
        )
        .await;
    }

    #[tokio::test]
    async fn data_for_a_session_never_opened_is_answered_with_an_error_end() {
        let mut conn = start();
        conn.write_all(&frame(9, STATUS_KEEP, None, Some(b"lost")))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, end(9, OPTION_ERROR));

        let echo = Address::new("example.com", ECHO);
        let opening = frame(3, STATUS_NEW, Some((NETWORK_TCP, &echo)), Some(b"still"));
        conn.write_all(&opening).await.unwrap();
        assert_eq!(next(&mut conn).await, keep(3, None, b"still"));
    }

    #[tokio::test]
    async fn a_session_that_does_not_read_holds_the_connection_at_one_frame() {
        let echo = Echo::default();
        let mut conn = start_with(&echo);
        let hold = Address::new("example.com", HOLD);
        let chunk = vec![1u8; 40_000];
        for id in [1, 2] {
            let opening = frame(id, STATUS_NEW, Some((NETWORK_TCP, &hold)), Some(&chunk));
            conn.write_all(&opening).await.unwrap();
        }
        let echoed = Address::new("example.com", ECHO);
        conn.write_all(&frame(
            3,
            STATUS_NEW,
            Some((NETWORK_TCP, &echoed)),
            Some(b"ping"),
        ))
        .await
        .unwrap();
        let early = tokio::time::timeout(std::time::Duration::from_millis(300), next(&mut conn));
        assert!(early.await.is_err(), "a second frame passed the unread one");
        lock(&echo.held).clear();
        let mut frames = Vec::new();
        while !frames.contains(&keep(3, None, b"ping")) {
            frames.push(next(&mut conn).await);
        }
    }

    #[tokio::test]
    async fn a_session_opened_again_under_its_id_replaces_the_old_one() {
        let mut conn = start();
        let echoed = Address::new("example.com", ECHO);
        for data in [&b"a"[..], b"b"] {
            let opening = frame(1, STATUS_NEW, Some((NETWORK_TCP, &echoed)), Some(data));
            conn.write_all(&opening).await.unwrap();
            assert_eq!(next(&mut conn).await, keep(1, None, data));
        }
        // Sibling round-trip acts as an event barrier for the old generation's stop without sleep.
        conn.write_all(&frame(
            2,
            STATUS_NEW,
            Some((NETWORK_TCP, &echoed)),
            Some(b"sync"),
        ))
        .await
        .unwrap();
        assert_eq!(next(&mut conn).await, keep(2, None, b"sync"));
        conn.write_all(&frame(1, STATUS_KEEP, None, Some(b"c")))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, keep(1, None, b"c"));
    }

    #[tokio::test]
    async fn the_end_of_the_connection_ends_every_session() {
        let echo = Echo::default();
        let mut conn = start_with(&echo);
        let watched = Address::new("example.com", WATCH);
        for id in [1, 2] {
            conn.write_all(&frame(id, STATUS_NEW, Some((NETWORK_TCP, &watched)), None))
                .await
                .unwrap();
        }
        conn.shutdown().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while echo.watched.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a session outlived its connection");
    }

    fn session(generation: u64) -> Session {
        let (_near, far) = tokio::io::duplex(16);
        let (_read, write) = split(far);
        Session {
            to: Delivery {
                pipe: Arc::new(AsyncMutex::new(write)),
                held: Arc::default(),
                network: NETWORK_TCP,
                destination: Address::new("example.com", ECHO),
            },
            generation,
            _pump: oneshot::channel().0,
            _stop: CancellationToken::new().drop_guard(),
        }
    }

    #[tokio::test]
    async fn a_pump_that_ends_leaves_a_newer_session_under_its_id() {
        let sessions: Sessions = Arc::default();
        lock(&sessions).insert(1, session(2));
        let (mut client, server) = tokio::io::duplex(64);
        let (read, write) = split(Box::new(server) as BoxStream);
        let writer: Writer = Arc::new(AsyncMutex::new(write));
        let (_live, mut ended) = oneshot::channel();
        finish(1, 1, &writer, &Arc::downgrade(&sessions), &mut ended).await;
        assert!(lock(&sessions).get(&1).is_some_and(|s| s.generation == 2));
        drop((read, writer));
        let mut sent = Vec::new();
        client.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty(), "{sent:?}");
    }

    /// Stands for a frame the receive loop writes while a session's pipe closes: what the
    /// session holds grows as the pipe drops.
    struct LateFrame {
        held: Arc<AtomicUsize>,
        len: usize,
    }

    impl Drop for LateFrame {
        fn drop(&mut self) {
            self.held.fetch_add(self.len, Ordering::AcqRel);
        }
    }

    #[test]
    fn a_frame_written_as_its_session_drops_gives_its_budget_back() {
        let budget = Arc::new(Semaphore::new(IN_FLIGHT));
        let held = Arc::new(AtomicUsize::new(0));
        let len = 1000;
        budget.try_acquire_many(1000).unwrap().forget();
        let late = LateFrame {
            held: held.clone(),
            len,
        };
        drop(Metered {
            inner: Some(late),
            budget: budget.clone(),
            held,
        });
        assert_eq!(budget.available_permits(), IN_FLIGHT);
    }

    #[tokio::test]
    async fn finish_drops_upgraded_sessions_arc_before_writing_close_frame() {
        let sessions: Sessions = Arc::default();
        lock(&sessions).insert(1, session(1));
        let weak = Arc::downgrade(&sessions);
        // Smaller than a close frame, so the write waits for the client.
        let (mut client, server) = tokio::io::duplex(1);
        let (_read, write) = split(Box::new(server) as BoxStream);
        let writer: Writer = Arc::new(AsyncMutex::new(write));
        let weak_for_task = weak.clone();
        let task = tokio::spawn(async move {
            let (_live, mut ended) = oneshot::channel();
            finish(1, 1, &writer, &weak_for_task, &mut ended).await;
        });
        within(
            Duration::from_secs(1),
            || !lock(&sessions).contains_key(&1),
            "finish did not remove session",
        )
        .await;
        drop(sessions);
        assert_eq!(
            weak.strong_count(),
            0,
            "finish held an upgraded strong Arc<Sessions> across close-frame write"
        );
        client.read_exact(&mut [0; 6]).await.unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn mux_cool_vmess_vless_nested_matrix_and_brutal_refusals() {
        use std::time::SystemTime;

        use concord_config::listener::{MuxBrutal, MuxServer, VlessUser, VmessUser};
        use concord_test_support::tcp_pair;
        use concord_transport::{MuxDialFn, MuxProtocol, SingMuxClient, SingMuxOptions};

        use crate::server::front::Conn as FrontConn;
        use crate::server::mux::MuxServe;
        use crate::server::vless::Vless;
        use crate::server::vmess::Vmess;
        use crate::v2ray::user_id;
        use crate::vless::CMD_MUX as VLESS_CMD_MUX;
        use crate::vmess::crypto::Security;
        use crate::vmess::header::{RequestOptions, RequestTarget, VmessCfg};
        use crate::vmess::stream::VmessStream;

        #[derive(Default)]
        struct SeenTcp {
            dsts: Mutex<Vec<Address>>,
        }

        impl FlowHandler for SeenTcp {
            fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
                lock(&self.dsts).push(meta.dst);
                tokio::spawn(async move {
                    let (mut r, mut w) = split(stream);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }

            fn handle_udp(
                &self,
                _flow: UdpFlow<'_>,
                _payload: UdpPayload<'_>,
                _reply: &Arc<dyn UdpReply>,
            ) {
            }
        }

        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let peer = Peer {
            src: "127.0.0.1:43000".parse().unwrap(),
            local: "127.0.0.1:8443".parse().unwrap(),
        };
        let brutal_cfg = MuxServer {
            padding: false,
            brutal: Some(MuxBrutal {
                up: "10 Mbps".into(),
                down: "10 Mbps".into(),
            }),
        };
        let plain_cfg = MuxServer::default();

        async fn read_mc(io: &mut BoxStream, head_done: &mut bool) -> Frame {
            if !*head_done {
                let mut h = [0u8; 2];
                io.read_exact(&mut h).await.unwrap();
                assert_eq!(h, [0, 0]);
                *head_done = true;
            }
            let len = usize::from(io.read_u16().await.unwrap());
            let mut meta = vec![0u8; len];
            io.read_exact(&mut meta).await.unwrap();
            let mut data = Vec::new();
            if meta[3] & OPTION_DATA != 0 {
                data.resize(usize::from(io.read_u16().await.unwrap()), 0);
                io.read_exact(&mut data).await.unwrap();
            }
            Frame {
                id: u16::from_be_bytes([meta[0], meta[1]]),
                status: meta[2],
                option: meta[3],
                to: None,
                data,
            }
        }

        // Test BOTH real VMess RequestTarget::Mux and real VLESS CMD_MUX on real TcpStream sockets.
        for use_vless in [false, true] {
            for brutal_enabled in [true, false] {
                let handler = Arc::new(SeenTcp::default());
                let cx = inbound_cx(handler.clone());
                let mux_serve = MuxServe::new(if brutal_enabled {
                    &brutal_cfg
                } else {
                    &plain_cfg
                });
                let (client_tcp, server_tcp) = tcp_pair().await;
                let mut parent: BoxStream = if use_vless {
                    let srv = Arc::new(
                        Vless::new(&[VlessUser {
                            username: "v".into(),
                            uuid: uuid.into(),
                            flow: String::new(),
                        }])
                        .with_mux(mux_serve),
                    );
                    let mux = srv.mux().with_socket(&server_tcp);
                    if brutal_enabled && cfg!(unix) {
                        assert!(
                            matches!(mux, Mux::Sing(_, Some(_)) | Mux::SingUot(_, Some(_))),
                            "parent must hold duplicable socket"
                        );
                    }
                    tokio::spawn(srv.handle(
                        Box::new(server_tcp),
                        AuthHandle::noop(),
                        peer,
                        cx.clone(),
                        mux,
                    ));
                    let mut c = client_tcp;
                    let mut hdr = vec![0u8];
                    hdr.extend_from_slice(&user_id(uuid));
                    hdr.push(0);
                    hdr.push(VLESS_CMD_MUX);
                    c.write_all(&hdr).await.unwrap();
                    Box::new(c)
                } else {
                    let srv = Arc::new(
                        Vmess::new(
                            &[VmessUser {
                                username: "m".into(),
                                uuid: uuid.into(),
                                alter_id: 0,
                            }],
                            Arc::default(),
                            Arc::default(),
                        )
                        .with_mux(mux_serve),
                    );
                    let mux = srv.mux().with_socket(&server_tcp);
                    if brutal_enabled && cfg!(unix) {
                        assert!(
                            matches!(mux, Mux::Sing(_, Some(_)) | Mux::SingUot(_, Some(_))),
                            "parent must hold duplicable socket"
                        );
                    }
                    tokio::spawn(srv.handle(
                        Box::new(server_tcp),
                        AuthHandle::noop(),
                        peer,
                        cx.clone(),
                        mux,
                    ));
                    let cfg = Arc::new(VmessCfg::new(
                        uuid,
                        0,
                        Security::Aes128Gcm,
                        RequestOptions::default(),
                        Arc::new(SystemTime::now),
                    ));
                    Box::new(VmessStream::new(client_tcp, cfg, RequestTarget::Mux).unwrap())
                };

                // Consume VLESS 2-byte response head on the first read.
                let mut vless_head_read = !use_vless;

                // 1. Child v1.mux.cool:0 must close on itself (STATUS_END) with 0 handle_tcp.
                let mc_dst = Address::new("v1.mux.cool", 0);
                parent
                    .write_all(&frame(1, STATUS_NEW, Some((NETWORK_TCP, &mc_dst)), None))
                    .await
                    .unwrap();
                parent.flush().await.unwrap();
                let f1 = tokio::time::timeout(
                    Duration::from_secs(2),
                    read_mc(&mut parent, &mut vless_head_read),
                )
                .await
                .expect("child v1.mux.cool did not close");
                assert_eq!(f1, end(1, 0));

                // 2. Sibling normal TCP flow succeeds.
                let sib_dst = Address::new("mc-sib.example", 443);
                parent
                    .write_all(&frame(
                        2,
                        STATUS_NEW,
                        Some((NETWORK_TCP, &sib_dst)),
                        Some(b"sib"),
                    ))
                    .await
                    .unwrap();
                parent.flush().await.unwrap();
                assert_eq!(
                    read_mc(&mut parent, &mut vless_head_read).await,
                    keep(2, None, b"sib")
                );

                // 3. Brutal sing-mux child over Mux.Cool returns the exact expected refusal:
                //    "brutal: nested multiplexing is not supported" when enabled, vs
                //    "brutal is not enabled by the server" when disabled.
                //    SingMuxClient retries once on dial error, so serve a fresh Mux.Cool session
                //    per dial attempt.
                let (mut parent_r, parent_w) = split(parent);
                let parent_w = Arc::new(AsyncMutex::new(parent_w));
                let smux_dst = Address::new("sp.mux.sing-box.arpa", 444);
                let bridges: Arc<Mutex<HashMap<u16, WriteHalf<DuplexStream>>>> = Arc::default();
                let down_bridges = bridges.clone();
                let down = tokio::spawn(async move {
                    while let Ok(len) = parent_r.read_u16().await {
                        let mut meta = vec![0u8; usize::from(len)];
                        if parent_r.read_exact(&mut meta).await.is_err() {
                            break;
                        }
                        let id = u16::from_be_bytes([meta[0], meta[1]]);
                        let status = meta[2];
                        let option = meta[3];
                        let mut data = Vec::new();
                        if option & OPTION_DATA != 0 {
                            let Ok(dlen) = parent_r.read_u16().await else {
                                break;
                            };
                            data.resize(usize::from(dlen), 0);
                            if parent_r.read_exact(&mut data).await.is_err() {
                                break;
                            }
                        }
                        if !data.is_empty() {
                            let writer = lock(&down_bridges).remove(&id);
                            if let Some(mut w) = writer {
                                let ok = w.write_all(&data).await.is_ok();
                                if ok && status != STATUS_END {
                                    lock(&down_bridges).insert(id, w);
                                }
                            }
                        } else if status == STATUS_END {
                            lock(&down_bridges).remove(&id);
                        }
                    }
                });
                let next_id = Arc::new(AtomicUsize::new(3));
                let make_dial = |pw: Arc<AsyncMutex<WriteHalf<BoxStream>>>,
                                 bridges: Arc<Mutex<HashMap<u16, WriteHalf<DuplexStream>>>>,
                                 next_id: Arc<AtomicUsize>,
                                 dst: Address|
                 -> MuxDialFn {
                    Arc::new(move |_| {
                        let (pw, bridges, dst) = (pw.clone(), bridges.clone(), dst.clone());
                        let sid = u16::try_from(next_id.fetch_add(1, Ordering::SeqCst)).unwrap();
                        Box::pin(async move {
                            let (bridge_c, bridge_s) = tokio::io::duplex(1 << 16);
                            let (mut bridge_r, bridge_w) = split(bridge_s);
                            lock(&bridges).insert(sid, bridge_w);
                            {
                                let mut w = pw.lock().await;
                                w.write_all(&frame(
                                    sid,
                                    STATUS_NEW,
                                    Some((NETWORK_TCP, &dst)),
                                    None,
                                ))
                                .await?;
                                w.flush().await?;
                            }
                            tokio::spawn(async move {
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = bridge_r.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    let mut w = pw.lock().await;
                                    if w.write_all(&frame(sid, STATUS_KEEP, None, Some(&buf[..n])))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                }
                            });
                            Ok(Box::new(bridge_c) as BoxStream)
                        })
                    })
                };

                let mut opts = SingMuxOptions {
                    protocol: MuxProtocol::Smux,
                    padding: false,
                    max_connections: 1,
                    ..SingMuxOptions::default()
                };
                opts.brutal = Some(concord_transport::Brutal {
                    send_bps: 1000,
                    receive_bps: 1000,
                });
                let brutal_client = SingMuxClient::with_windows(
                    opts,
                    make_dial(
                        parent_w.clone(),
                        bridges.clone(),
                        next_id.clone(),
                        smux_dst.clone(),
                    ),
                    crate::testing::test_tasks(),
                    None,
                );
                let err = brutal_client
                    .connect_tcp(&Address::new("never.example", 80), &Default::default())
                    .await
                    .err()
                    .expect("Brutal over Mux.Cool must fail")
                    .to_string();
                let expected = if brutal_enabled {
                    "brutal: nested multiplexing is not supported"
                } else {
                    "brutal is not enabled by the server"
                };
                assert!(
                    err.contains(expected),
                    "use_vless={use_vless} brutal_enabled={brutal_enabled}: got {err:?}"
                );

                // 4. Only once per protocol, test non-Brutal sing-mux child & its grandchildren.
                if brutal_enabled {
                    let smux_client = SingMuxClient::with_windows(
                        SingMuxOptions {
                            protocol: MuxProtocol::Smux,
                            padding: false,
                            max_connections: 1,
                            ..SingMuxOptions::default()
                        },
                        make_dial(parent_w.clone(), bridges.clone(), next_id.clone(), smux_dst),
                        crate::testing::test_tasks(),
                        None,
                    );

                    // Grandchild normal TCP succeeds
                    let mut gc = smux_client
                        .connect_tcp(&Address::new("gc.example", 443), &Default::default())
                        .await
                        .unwrap();
                    gc.write_all(b"gc").await.unwrap();
                    let mut got = [0u8; 2];
                    gc.read_exact(&mut got).await.unwrap();
                    assert_eq!(&got, b"gc");

                    // Grandchild sp.mux.sing-box.arpa:444 (valid nested handshake) & v1.mux.cool:0 close
                    let mut ggc_req = vec![0u8, 0];
                    crate::addr_codec::SOCKS
                        .write(&Address::new("ggc.example", 80), &mut ggc_req)
                        .unwrap();
                    ggc_req.extend_from_slice(b"gg");
                    let mut nested_wire = vec![0u8, 0, 1, 0, 0, 0, 3, 0, 0, 0];
                    nested_wire.extend_from_slice(&[
                        1,
                        2,
                        (ggc_req.len() as u16).to_le_bytes()[0],
                        (ggc_req.len() as u16).to_le_bytes()[1],
                        3,
                        0,
                        0,
                        0,
                    ]);
                    nested_wire.extend_from_slice(&ggc_req);

                    let mut gc_mux = smux_client
                        .connect_tcp(
                            &Address::new("sp.mux.sing-box.arpa", 444),
                            &Default::default(),
                        )
                        .await
                        .unwrap();
                    let _ = gc_mux.write_all(&nested_wire).await;
                    let mut out = Vec::new();
                    match gc_mux.read_to_end(&mut out).await {
                        Ok(0) => {}
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
                        other => panic!("nested sing-mux grandchild unexpected result: {other:?}"),
                    }
                    assert!(out.is_empty());

                    let mut gc_mc = smux_client
                        .connect_tcp(&Address::new("v1.mux.cool", 0), &Default::default())
                        .await
                        .unwrap();
                    let _ = gc_mc.write_all(b"no").await;
                    let mut out = Vec::new();
                    match gc_mc.read_to_end(&mut out).await {
                        Ok(0) => {}
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
                        other => {
                            panic!("nested v1.mux.cool grandchild unexpected result: {other:?}")
                        }
                    }
                    assert!(out.is_empty());

                    assert_eq!(
                        *lock(&handler.dsts),
                        [
                            Address::new("mc-sib.example", 443),
                            Address::new("gc.example", 443),
                        ]
                    );
                } else {
                    assert_eq!(*lock(&handler.dsts), [Address::new("mc-sib.example", 443)]);
                }
                down.abort();
            }
        }
    }

    /// A server side that counts what it read, and writes at most `write_budget` more bytes.
    struct MeteredServer {
        inner: DuplexStream,
        read_bytes: Arc<AtomicUsize>,
        read_notify: Arc<Notify>,
        write_budget: Arc<AtomicUsize>,
        write_blocked: Arc<AtomicBool>,
        write_blocked_notify: Arc<Notify>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
    }

    impl MeteredServer {
        fn new(inner: DuplexStream, write_budget: usize) -> MeteredServer {
            MeteredServer {
                inner,
                read_bytes: Arc::default(),
                read_notify: Arc::default(),
                write_budget: Arc::new(AtomicUsize::new(write_budget)),
                write_blocked: Arc::default(),
                write_blocked_notify: Arc::default(),
                write_waker: Arc::default(),
            }
        }
    }

    impl AsyncRead for MeteredServer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let res = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
            let added = buf.filled().len() - before;
            if added > 0 {
                self.read_bytes.fetch_add(added, Ordering::AcqRel);
                self.read_notify.notify_waiters();
            }
            Poll::Ready(res)
        }
    }
    impl AsyncWrite for MeteredServer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let allow = self.write_budget.load(Ordering::Acquire);
            if allow == 0 {
                *lock(&self.write_waker) = Some(cx.waker().clone());
                self.write_blocked.store(true, Ordering::Release);
                self.write_blocked_notify.notify_waiters();
                return Poll::Pending;
            }
            let take = buf.len().min(allow);
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[..take]))?;
            if allow != usize::MAX {
                self.write_budget.fetch_sub(n, Ordering::AcqRel);
            }
            Poll::Ready(Ok(n))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    impl Stream for MeteredServer {
        concord_common::stream_policy!(default: all);
    }

    /// Returns once every task is waiting, as a paused clock advances only then.
    async fn idle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    async fn stalled(write_budget: usize) -> Stalled {
        stalled_on(write_budget, &datagram(1)).await
    }

    async fn stalled_on(write_budget: usize, opening: &[u8]) -> Stalled {
        let echo = Echo::default();
        let tracked = Tracked::new();
        let cx = inbound_cx_on(Arc::new(echo.clone()), tracked.tasks.clone());
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let server = MeteredServer::new(server, write_budget);
        let write_budget = server.write_budget.clone();
        let write_blocked = server.write_blocked.clone();
        let write_waker = server.write_waker.clone();
        tokio::spawn(serving(cx, Box::new(server)));
        client.write_all(opening).await.unwrap();
        idle().await;
        assert!(
            write_blocked.load(Ordering::Acquire),
            "session 1 is not writing"
        );
        Stalled {
            client,
            echo,
            tracked,
            write_budget,
            write_waker,
        }
    }

    struct Stalled {
        client: DuplexStream,
        echo: Echo,
        tracked: Tracked,
        write_budget: Arc<AtomicUsize>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
    }

    fn dns() -> Address {
        Address::new("1.1.1.1", 53)
    }

    fn datagram(id: u16) -> Vec<u8> {
        frame(id, STATUS_NEW, Some((NETWORK_UDP, &dns())), Some(b"q"))
    }

    async fn reopen(conn: &mut Stalled, opening: &[u8], end_each: bool) -> usize {
        let before = conn.tracked.running();
        for _ in 0..8 {
            conn.client.write_all(opening).await.unwrap();
            idle().await;
            if end_each {
                let end = frame(2, STATUS_END, None, None);
                conn.client.write_all(&end).await.unwrap();
                idle().await;
            }
        }
        conn.tracked.running() - before
    }

    #[tokio::test(start_paused = true)]
    async fn udp_sessions_ended_while_the_client_reads_nothing_are_let_go() {
        for end_each in [true, false] {
            let mut conn = stalled(0).await;
            let per_session = conn.tracked.running();
            assert_eq!(per_session, 3, "the pump, the association and its writer");
            let left = reopen(&mut conn, &datagram(2), end_each).await;
            assert_eq!(
                left,
                if end_each { 0 } else { per_session },
                "end_each={end_each}: replaced or ended sessions outlived their end"
            );
            assert_eq!(lock(&conn.echo.datagrams).len(), 9);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_sessions_ended_while_the_client_reads_nothing_are_let_go() {
        for (waiting_to_send, port) in [("data", 80), ("the end", CLOSE)] {
            for end_each in [true, false] {
                let mut conn = stalled(0).await;
                let to = Address::new("example.com", port);
                let opening = frame(2, STATUS_NEW, Some((NETWORK_TCP, &to)), None);
                let left = reopen(&mut conn, &opening, end_each).await;
                assert_eq!(
                    left,
                    usize::from(!end_each),
                    "waiting to send {waiting_to_send}, end_each={end_each}: sessions outlived their end"
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_replaced_under_its_id_sends_nothing_more() {
        let tcp = Address::new("echo.example", ECHO);
        for (network, to, from) in [(NETWORK_UDP, dns(), Some(dns())), (NETWORK_TCP, tcp, None)] {
            let open = |data: &[u8]| frame(1, STATUS_NEW, Some((network, &to)), Some(data));
            // Repeated, as the old pump reads what it has left only half the time.
            for _ in 0..16 {
                let mut conn = stalled_on(0, &open(b"q")).await;
                for data in [b"old", b"too"] {
                    let more = frame(1, STATUS_KEEP, None, Some(data));
                    conn.client.write_all(&more).await.unwrap();
                }
                idle().await;
                // Opened without data, so that the connection is free when the old pump asks.
                let replacement = frame(1, STATUS_NEW, Some((network, &to)), None);
                conn.client.write_all(&replacement).await.unwrap();
                idle().await;
                conn.write_budget.store(usize::MAX, Ordering::Release);
                if let Some(waker) = lock(&conn.write_waker).take() {
                    waker.wake();
                }
                let begun = soon(&mut conn.client).await;
                assert_eq!(begun, Some(keep(1, from.clone(), b"q")));
                idle().await;
                let data = frame(1, STATUS_KEEP, None, Some(b"new"));
                conn.client.write_all(&data).await.unwrap();
                let answer = soon(&mut conn.client).await;
                assert_eq!(answer, Some(keep(1, from.clone(), b"new")));
                let more = soon(&mut conn.client).await;
                assert_eq!(more, None, "the replaced session sent more");
            }
        }
    }

    /// The next frame, or `None` if the server sends none before every task is waiting.
    async fn soon(conn: &mut DuplexStream) -> Option<Frame> {
        tokio::time::timeout(Duration::from_millis(1), next(conn))
            .await
            .ok()
    }

    /// A pump of session 1 with data to send, waiting for the connection the guard holds.
    async fn waiting_pump() -> (
        Sessions,
        tokio::sync::OwnedMutexGuard<WriteHalf<BoxStream>>,
        tokio::task::JoinHandle<()>,
        DuplexStream,
    ) {
        let (client, server) = tokio::io::duplex(64);
        let (_, write) = split(Box::new(server) as BoxStream);
        let writer: Writer = Arc::new(AsyncMutex::new(write));
        let held = writer.clone().lock_owned().await;
        let (stop, ended) = oneshot::channel();
        let sessions: Sessions = Arc::default();
        lock(&sessions).insert(
            1,
            Session {
                _pump: stop,
                ..session(1)
            },
        );
        let (mut near, far) = tokio::io::duplex(64);
        near.write_all(b"data").await.unwrap();
        let pump = Pump {
            id: 1,
            generation: 1,
            far: split(far).0,
            writer,
            sessions: Arc::downgrade(&sessions),
        };
        let task = tokio::spawn(pump.tcp(ended));
        idle().await;
        (sessions, held, task, client)
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_pump_ends_with_its_connections_session_table() {
        let (sessions, _held, pump, _client) = waiting_pump().await;
        assert!(!pump.is_finished());
        drop(sessions);
        idle().await;
        assert!(pump.is_finished());
    }

    #[tokio::test(start_paused = true)]
    async fn an_ended_pump_leaves_the_connection_freed_as_it_ends() {
        let (sessions, held, pump, mut client) = waiting_pump().await;
        drop(sessions);
        drop(held);
        pump.await.unwrap();
        let mut sent = Vec::new();
        client.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, b"", "an ended session sent data");
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_begun_before_its_session_ends_is_sent_whole() {
        let mut conn = stalled(2).await;
        let end = frame(1, STATUS_END, None, None);
        conn.client.write_all(&end).await.unwrap();
        idle().await;
        conn.write_budget.store(usize::MAX, Ordering::Release);
        if let Some(waker) = lock(&conn.write_waker).take() {
            waker.wake();
        }
        conn.client.write_all(&datagram(2)).await.unwrap();
        for id in [1, 2] {
            let got = tokio::time::timeout(Duration::from_secs(1), next(&mut conn.client))
                .await
                .expect("a frame was cut short");
            assert_eq!(got, keep(id, Some(dns()), b"q"));
        }
    }

    async fn within(limit: Duration, done: impl Fn() -> bool, what: &str) {
        tokio::time::timeout(limit, async {
            while !done() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect(what);
    }

    /// Opens session 1 as sing-mux over smux, whose stream 3 goes to a flow `echo` holds
    /// unread, and waits for the three tasks serving it: the Pump, `mux::serve`, and the inner
    /// smux session's task, which both reads and drives its writer. Returns the bytes written to
    /// the connection.
    async fn open_held_smux(client: &mut DuplexStream, echo: &Echo, tracked: &Tracked) -> usize {
        let mut req = vec![0u8, 0];
        crate::addr_codec::SOCKS
            .write(&Address::new("hold.example", HOLD), &mut req)
            .unwrap();
        let mut init = vec![0u8, 0]; // v0 smux
        init.extend_from_slice(&smux_frame(0, 3, &[]));
        init.extend_from_slice(&smux_frame(2, 3, &req));
        let to = Address::new("sp.mux.sing-box.arpa", 444);
        let opening = frame(1, STATUS_NEW, Some((NETWORK_TCP, &to)), Some(&init));
        client.write_all(&opening).await.unwrap();
        within(
            Duration::from_secs(2),
            || !lock(&echo.held).is_empty(),
            "grandchild hold flow did not arrive",
        )
        .await;
        within(
            Duration::from_secs(1),
            || tracked.running() == 3,
            "expected 3 nested session tasks (Pump + mux::serve + smux session)",
        )
        .await;
        opening.len()
    }

    /// A frame of session 1 carrying 32 KiB for the inner smux stream.
    fn held_chunk() -> Vec<u8> {
        let chunk = smux_frame(2, 3, &vec![0x5a; 32 * 1024]);
        frame(1, STATUS_KEEP, None, Some(&chunk))
    }

    async fn assert_broken(stream: &mut BoxStream, probe: &[u8]) {
        let err = match stream.write_all(probe).await {
            Err(err) => err,
            Ok(()) => stream.flush().await.unwrap_err(),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    /// Serves `stream` until the returned sender fires, which drops the serving future.
    fn spawn_cancellable(
        cx: Arc<InboundCx>,
        stream: MeteredServer,
    ) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
        let (cancel, cancelled) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            tokio::select! {
                () = serving(cx, Box::new(stream)) => {}
                _ = cancelled => {}
            }
        });
        (cancel, task)
    }

    #[tokio::test]
    async fn mux_cool_cancel_in_deliver_stops_bucket_parked_smux_driver_and_normal_eof_waits_scope()
    {
        let echo_dst = Address::new("echo.example", ECHO);

        // --- Part A: Parent normal EOF waits for child scope AND preserves an already-scoped parent Tasks ---
        {
            let echo = Echo::default();
            let root = Tracked::new();
            let (outer_tasks, outer_scope) = root.tasks.child_scope(root.tasks.child_token());
            let cx = inbound_cx_on(Arc::new(echo.clone()), outer_tasks);
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let scope = outer_scope.clone();
            let serve_task = tokio::spawn(async move {
                serving(cx, Box::new(server)).await;
                // Read before yielding, so no task still running at the return can exit first.
                scope.len()
            });

            open_held_smux(&mut client, &echo, &root).await;
            // Outer scope must NOT be clobbered by muxcool::serve's child_scope.
            assert_eq!(
                outer_scope.len(),
                3,
                "muxcool::serve clobbered outer scope registration"
            );

            client.shutdown().await.unwrap();
            let left = tokio::time::timeout(Duration::from_secs(2), serve_task)
                .await
                .expect("muxcool::serve did not return after EOF")
                .unwrap();
            assert!(
                left == 0 && root.running() == 0,
                "muxcool::serve returned before child/outer scope (including smux driver) exited"
            );
            let mut gc = lock(&echo.held).pop().unwrap();
            assert_broken(&mut gc, b"after-eof").await;
        }

        // --- Part B: Cancel muxcool::serve while blocked in `deliver` (observed via byte-read barrier),
        //     with inner SmuxSession read_loop parked at `core.bucket <= 0`. ---
        {
            let echo = Echo::default();
            let tracked = Tracked::new();
            let cx = inbound_cx_on(Arc::new(echo.clone()), tracked.tasks.clone());
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let metered = MeteredServer::new(server, usize::MAX);
            let read_bytes = metered.read_bytes.clone();
            let read_notify = metered.read_notify.clone();
            let (cancel_tx, serve_task) = spawn_cancellable(cx, metered);

            // Open Child 1 -> sing-mux smux -> Grandchild 1 (HOLD).
            let mut sent_total = open_held_smux(&mut client, &echo, &tracked).await;
            let keep_chunk = held_chunk();
            for _ in 0..129 {
                sent_total += keep_chunk.len();
                client.write_all(&keep_chunk).await.unwrap();
            }
            let sync_f = frame(3, STATUS_NEW, Some((NETWORK_TCP, &echo_dst)), Some(b"sync"));
            sent_total += sync_f.len();
            client.write_all(&sync_f).await.unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), next(&mut client))
                    .await
                    .expect("sync barrier timed out"),
                keep(3, None, b"sync")
            );

            // Child 2 HOLD sends 40_000 B (> remaining IN_FLIGHT budget after 32_776 B held in Child 1).
            // Wait until conn.receive() has consumed ALL bytes of Child 2's frame (event barrier -> parked in deliver!).
            let blocker = vec![1u8; 40_000];
            let f2 = frame(
                2,
                STATUS_NEW,
                Some((NETWORK_TCP, &Address::new("hold.example", HOLD))),
                Some(&blocker),
            );
            sent_total += f2.len();
            client.write_all(&f2).await.unwrap();
            assert!(
                notified_until(&read_notify, Duration::from_secs(2), || {
                    read_bytes.load(Ordering::Acquire) >= sent_total
                })
                .await,
                "conn.receive did not consume Child 2 frame before deliver"
            );
            assert!(!serve_task.is_finished());

            cancel_tx.send(()).unwrap();
            serve_task.await.unwrap();

            within(
                Duration::from_secs(2),
                || tracked.running() == 0,
                "Conn::drop did not stop the bucket-parked smux session task",
            )
            .await;

            let mut gc = lock(&echo.held).remove(0);
            assert_broken(&mut gc, b"after-cancel").await;
            drop(client);
        }

        // --- Part C: Both STATUS_END(1) AND same-ID STATUS_NEW(1) replacement stop a bucket-parked
        //     inner SmuxSession while the outer Mux.Cool connection stays open. ---
        for replace_with_new in [false, true] {
            let echo = Echo::default();
            let tracked = Tracked::new();
            let cx = inbound_cx_on(Arc::new(echo.clone()), tracked.tasks.clone());
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let serve_task = tokio::spawn(serving(cx, Box::new(server)));

            open_held_smux(&mut client, &echo, &tracked).await;
            let keep_chunk = held_chunk();
            for _ in 0..129 {
                client.write_all(&keep_chunk).await.unwrap();
            }
            if replace_with_new {
                client
                    .write_all(&frame(
                        1,
                        STATUS_NEW,
                        Some((NETWORK_TCP, &echo_dst)),
                        Some(b"replaced"),
                    ))
                    .await
                    .unwrap();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(5), next(&mut client))
                        .await
                        .expect("replacement session 1 timed out"),
                    keep(1, None, b"replaced")
                );
            } else {
                client
                    .write_all(&frame(1, STATUS_END, None, None))
                    .await
                    .unwrap();
                client
                    .write_all(&frame(
                        4,
                        STATUS_NEW,
                        Some((NETWORK_TCP, &echo_dst)),
                        Some(b"alive"),
                    ))
                    .await
                    .unwrap();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(5), next(&mut client))
                        .await
                        .expect("sibling after STATUS_END timed out"),
                    keep(4, None, b"alive")
                );
            }
            // Old bucket-parked SmuxSession's grandchild MUST have been closed by per-session _stop.
            let mut gc = lock(&echo.held).remove(0);
            assert_broken(&mut gc, b"after-stop").await;
            drop(gc);

            // Prove EVERY task of the old Session 1 (Pump + mux::serve + inner SmuxSession task)
            // has exited WHILE the outer Mux.Cool connection and sibling stay open!
            within(
                Duration::from_secs(2),
                || tracked.running() <= 1,
                "old nested SmuxSession tasks did not exit while outer Mux.Cool stayed open",
            )
            .await;
            assert_eq!(tracked.running(), 1);
            let live_id = if replace_with_new { 1 } else { 4 };
            client
                .write_all(&frame(live_id, STATUS_KEEP, None, Some(b"still-up")))
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), next(&mut client))
                    .await
                    .expect("live sibling did not echo after old nested driver exited"),
                keep(live_id, None, b"still-up")
            );

            client.shutdown().await.unwrap();
            serve_task.await.unwrap();
            assert_eq!(tracked.running(), 0);
        }

        // --- Part D (Blocker 6 & 8): Under production Tasks wrapper with a write-stalled parent writer:
        //     (1) Normal flow completion still delivers intact STATUS_END(1) followed by intact sibling frame
        //         (dropping Session._stop does NOT cancel the connection-scoped Pump's close-frame write);
        //     (2) Cancelling muxcool::serve while Pump is parked inside write(close_frame) AFTER Session
        //         was already removed relies on Conn::drop's `self.stop.cancel()` (sessions.clear() alone
        //         cannot stop it!). ---
        {
            let bye_dst = Address::new("bye.example", 99);
            // Subtest D1: intact STATUS_END(1) + intact sibling STATUS_KEEP(2) under stalled writer.
            let echo = Echo::default();
            let tracked = Tracked::new();
            let cx = inbound_cx_on(Arc::new(echo.clone()), tracked.tasks.clone());
            let (mut client, server) = tokio::io::duplex(1 << 16);
            // Allow Flow 1's "bye" frame (11 bytes = 2 len + 4 meta + 2 data len + 3 "bye") plus 2 bytes
            // of STATUS_END(1) (6 bytes total), stalling mid-close-frame!
            let metered = MeteredServer::new(server, 11 + 2);
            let write_budget = metered.write_budget.clone();
            let write_blocked = metered.write_blocked.clone();
            let write_blocked_notify = metered.write_blocked_notify.clone();
            let write_waker = metered.write_waker.clone();
            let serve_task = tokio::spawn(serving(cx, Box::new(metered)));

            // Flow 1 sends "bye" and exits normally -> Pump removes Session 1 and stalls mid-STATUS_END(1).
            client
                .write_all(&frame(1, STATUS_NEW, Some((NETWORK_TCP, &bye_dst)), None))
                .await
                .unwrap();
            // Wait until writer stalls mid-close-frame (proving Session 1 was already removed & dropped!).
            assert!(
                notified_until(&write_blocked_notify, Duration::from_secs(2), || {
                    write_blocked.load(Ordering::Acquire)
                })
                .await,
                "Pump did not stall inside close-frame write"
            );
            // Open sibling Flow 2 while Pump 1 is stalled mid-STATUS_END(1), then release write gate.
            client
                .write_all(&frame(
                    2,
                    STATUS_NEW,
                    Some((NETWORK_TCP, &echo_dst)),
                    Some(b"sib"),
                ))
                .await
                .unwrap();
            write_budget.store(usize::MAX, Ordering::Release);
            if let Some(w) = lock(&write_waker).take() {
                w.wake();
            }
            assert_eq!(next(&mut client).await, keep(1, None, b"bye"));
            assert_eq!(
                next(&mut client).await,
                end(1, 0),
                "normal STATUS_END was lost or torn under write Pending"
            );
            assert_eq!(
                next(&mut client).await,
                keep(2, None, b"sib"),
                "sibling frame was corrupted after congested STATUS_END"
            );
            client.shutdown().await.unwrap();
            serve_task.await.unwrap();
            assert_eq!(tracked.running(), 0);

            // Subtest D2: Conn::drop's `self.stop.cancel()` stops a Pump parked in write(close_frame)
            // AFTER its Session was already removed from `conn.sessions`.
            let tracked = Tracked::new();
            let cx = inbound_cx_on(Arc::new(Echo::default()), tracked.tasks.clone());
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let metered = MeteredServer::new(server, 11 + 2);
            let write_blocked = metered.write_blocked.clone();
            let write_blocked_notify = metered.write_blocked_notify.clone();
            let (cancel_tx, serve_task) = spawn_cancellable(cx, metered);
            client
                .write_all(&frame(1, STATUS_NEW, Some((NETWORK_TCP, &bye_dst)), None))
                .await
                .unwrap();
            assert!(
                notified_until(&write_blocked_notify, Duration::from_secs(2), || {
                    write_blocked.load(Ordering::Acquire)
                })
                .await,
                "Pump did not stall mid-close-frame after Session removal"
            );
            // Session 1 is ALREADY gone from `conn.sessions`; only Conn::drop -> `self.stop.cancel()`
            // can cancel the parked Pump!
            cancel_tx.send(()).unwrap();
            serve_task.await.unwrap();
            within(
                Duration::from_secs(2),
                || tracked.running() == 0,
                "Conn::drop self.stop.cancel() did not stop orphaned Pump in write(close_frame)",
            )
            .await;
            drop(client);
        }
    }
}
