use std::future::poll_fn;
use std::io;
use std::ops::Deref;
#[cfg(any(test, feature = "server"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use arc_swap::ArcSwap;
#[cfg(test)]
use concord_common::stream_buffer::ReadBufferOptions;
use concord_common::stream_buffer::StreamBuffer;
use concord_common::{BoxRead, BoxStream, Tasks};
use tokio::io::AsyncWrite;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use super::frame::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_SERVER_SETTINGS, CMD_SETTINGS,
    CMD_SYNACK, CMD_UPDATE_PADDING, Framer, frame,
};
#[cfg(feature = "server")]
use super::frame::{CMD_SYN, MAX_FRAME};
#[cfg(feature = "server")]
use super::owner::AcceptStream;
pub(super) use super::owner::{Chunk, Flow};
use super::owner::{
    ClosePlan, Entry, LentReader, OpenWatch, ReleaseAction, RemoteClose, SessionCloseGuard,
    StreamTable,
};
use super::padding::{Padding, parse_map};
use super::pool::Pool;
use super::reader::{DataTarget, Frame, FrameReader, OnHeader};
#[cfg(feature = "server")]
use super::stream::AnyTlsStream;
use super::writer::{ControlEnd, FrameWriter, OwnedWriteTry, run_fin_loop, run_write_loop};
pub(super) use super::writer::{Out, OwnedWrite, Payload};
use crate::util::lock;

const OUT_QUEUE: usize = 1;
const CHUNK_QUEUE: usize = 1;
const SYNACK_DEADLINE: Duration = Duration::from_secs(3);
pub(super) const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// `Session.die` is the sole session-close authority, cancelled exclusively inside `Session.streams`.
pub(super) struct Session {
    pub(super) out: mpsc::Sender<Out>,
    pub(super) writer: Mutex<Option<FrameWriter>>,
    reader: Mutex<LentReader>,
    returned: Notify,
    pub(super) streams: Mutex<StreamTable>,
    pub(super) die: CancellationToken,
    peer_version: AtomicU8,
    padding: Arc<ArcSwap<Padding>>,
    pub(super) role: Role,
}

pub(super) enum Role {
    Client(Arc<ClientSide>),
    #[cfg(feature = "server")]
    Server(ServerSide),
}

pub(super) struct ClientSide {
    pub(super) seq: u64,
    pool: Weak<Pool>,
    watch: OpenWatch,
    tasks: Tasks,
}

#[derive(Clone)]
pub(super) struct ClientSession {
    session: Arc<Session>,
    side: Arc<ClientSide>,
}

impl Deref for ClientSession {
    type Target = Arc<Session>;

    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

fn parse_peer_version(raw: Option<&String>) -> Option<u8> {
    raw.and_then(|v| v.parse::<i64>().ok())
        .and_then(|v| (v > 0).then(|| u8::try_from(v).unwrap_or(u8::MAX)))
}

enum Step {
    Next,
    Reply(Vec<u8>),
    End,
    /// Ends the session once this frame is written.
    #[cfg(feature = "server")]
    EndWith(Vec<u8>),
}

impl Session {
    fn client_framer(padding: &Arc<ArcSwap<Padding>>, client_metadata: &str) -> Framer {
        let settings = format!(
            "v=2\nclient={client_metadata}\npadding-md5={}",
            padding.load().md5
        );
        Framer {
            buffering: true,
            buffer: frame(CMD_SETTINGS, 0, settings.as_bytes()),
            padding_on: true,
            counter: 0,
            padding: padding.clone(),
        }
    }

    pub(super) fn start(
        conn: BoxStream,
        seq: u64,
        pool: &Arc<Pool>,
        padding: Arc<ArcSwap<Padding>>,
        client_metadata: &str,
    ) -> ClientSession {
        let framer = Self::client_framer(&padding, client_metadata);
        let side = Arc::new(ClientSide {
            seq,
            pool: Arc::downgrade(pool),
            watch: OpenWatch::default(),
            tasks: pool.tasks.clone(),
        });
        let session = Session::launch(
            conn,
            framer,
            Role::Client(side.clone()),
            padding,
            &pool.tasks,
        );
        ClientSession { session, side }
    }

    fn launch(
        conn: BoxStream,
        framer: Framer,
        role: Role,
        padding: Arc<ArcSwap<Padding>>,
        tasks: &Tasks,
    ) -> Arc<Session> {
        let (out, queue) = mpsc::channel(OUT_QUEUE);
        let (fin_tx, fin_rx) = mpsc::channel(concord_transport::MAX_INCOMING_STREAMS);
        let (source, sink) = conn.into_split();
        let session = Arc::new(Session {
            out,
            writer: Mutex::new(None),
            reader: Mutex::default(),
            returned: Notify::new(),
            streams: Mutex::new(StreamTable::new(fin_tx)),
            die: CancellationToken::new(),
            peer_version: AtomicU8::new(0),
            padding,
            role,
        });
        let write_guard = SessionCloseGuard::new(session.clone());
        let read_guard = SessionCloseGuard::new(session.clone());
        tasks.spawn(run_write_loop(
            session.clone(),
            queue,
            FrameWriter { sink, framer },
            write_guard,
        ));
        tasks.spawn(read_loop(session.clone(), source, read_guard));
        tasks.spawn(run_fin_loop(session.clone(), fin_rx));
        session
    }

    pub(super) fn is_closed(&self) -> bool {
        self.die.is_cancelled()
    }

    pub(super) fn close(self: &Arc<Self>) {
        // A parked writer stays for the write loop, which shuts the connection down.
        let (removed, lent) = {
            let mut table = lock(&self.streams);
            if self.die.is_cancelled() {
                return;
            }
            let lent = std::mem::take(&mut *lock(&self.reader));
            let removed = table.close_all();
            self.die.cancel();
            (removed, lent)
        };
        let client = match &self.role {
            Role::Client(side) => {
                side.watch.disarm();
                Some(side)
            }
            #[cfg(feature = "server")]
            Role::Server(_) => None,
        };
        drop(removed);
        drop(lent);
        if let Some(side) = client
            && let Some(pool) = side.pool.upgrade()
        {
            pool.gone(side.seq);
        }
    }

    /// Writes a continued frame from the stream's own task while the writer is parked. Once the
    /// sink has been offered the frame it is committed here, since a TLS sink can put records on
    /// the wire and still return `Pending`: what is left, or its flush, is queued
    /// with the writer before the table is unlocked, so no close of the stream can drop it and
    /// the parked slot only ever holds a writer that is between frames. The writer is taken only
    /// with every place in the queue held, so no queued frame can reach the write loop without it.
    pub(super) fn try_write_owned(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        sid: u32,
        flow: &Arc<Flow>,
        frame: &mut StreamBuffer,
    ) -> io::Result<OwnedWriteTry> {
        let table = lock(&self.streams);
        if self.die.is_cancelled() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if !table.holds(sid, flow) {
            return Ok(OwnedWriteTry::Stale);
        }
        let Ok(mut parked) = self.writer.try_lock() else {
            return Ok(OwnedWriteTry::Queue);
        };
        let Ok(_others) = self.out.try_reserve_many(self.out.max_capacity() - 1) else {
            return Ok(OwnedWriteTry::Queue);
        };
        let Some(mut writer) = parked.take() else {
            return Ok(OwnedWriteTry::Queue);
        };
        let mut sink = std::pin::Pin::new(&mut writer.sink);
        match sink.as_mut().poll_write(cx, frame.as_slice()) {
            Poll::Pending => {}
            Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
            Poll::Ready(Ok(n)) => {
                frame.consume(n)?;
                if frame.is_empty()
                    && let Poll::Ready(result) = sink.poll_flush(cx)
                {
                    result?;
                    *parked = Some(writer);
                    return Ok(OwnedWriteTry::Done);
                }
            }
            Poll::Ready(Err(err)) => return Err(err),
        }
        flow.send(|| {
            Out::Payload(Payload::OwnedFrame {
                frame: frame.take_owned(),
                kind: OwnedWrite::Continued,
                writer: Some(writer),
            })
        })?;
        drop(parked);
        Ok(OwnedWriteTry::Done)
    }

    /// Reads the stream's next frame with the reader the session lent it. Ready(None) when the
    /// reader is not lent, or this read gave it back because the frame is not the stream's or the
    /// stream wrote since its last frame.
    pub(super) fn poll_lent(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        sid: u32,
        flow: &Arc<Flow>,
    ) -> Poll<Option<StreamBuffer>> {
        if flow.is_closed() {
            return Poll::Ready(None);
        }
        let mut slot = lock(&self.reader);
        let LentReader::Lent {
            flow: lent_flow,
            reader,
        } = &mut *slot
        else {
            return Poll::Ready(None);
        };
        if !Arc::ptr_eq(lent_flow, flow) {
            return Poll::Ready(None);
        }
        // Never lock `self.streams` while holding `self.reader`; frames for other sids use
        // default copy buffers and are immediately held back for the session task.
        let target =
            |id| DataTarget::Read((id == sid).then(|| flow.reads.get().copied()).flatten());
        let read = ready!(reader.poll_frame(cx, |cmd| self.on_frame_header(cmd), target));
        let frame = match read {
            Ok(frame) => frame,
            Err(_) => {
                drop(slot);
                self.close();
                return Poll::Ready(None);
            }
        };
        let (payload, give_back) = match frame {
            Frame::Data { sid: id, payload } if id == sid => (Some(payload), !flow.took()),
            frame => {
                reader.hold(frame);
                (None, true)
            }
        };
        if give_back && slot.give_back(flow) {
            self.returned.notify_one();
        }
        Poll::Ready(payload)
    }

    /// Returns a lent reader to the session task iff it is currently lent to `flow`.
    pub(super) fn give_back(&self, flow: &Arc<Flow>) {
        if lock(&self.reader).give_back(flow) {
            self.returned.notify_one();
        }
    }

    pub(super) fn sender(&self) -> mpsc::Sender<Out> {
        self.out.clone()
    }

    pub(super) fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Acquire)
    }

    fn finish_plan(self: &Arc<Self>, plan: ClosePlan) {
        let flow = plan.entry.flow.clone();
        drop(plan.entry);
        self.give_back(&flow);
        match plan.release {
            ReleaseAction::None => {}
            ReleaseAction::Close => self.close(),
            ReleaseAction::Pool(pool, seq) => pool.return_idle(seq),
        }
    }

    /// Removes a stream under the table lock and carries out what that leaves to do.
    fn finish_stream(
        self: &Arc<Self>,
        remove: impl FnOnce(&mut StreamTable, Option<&Arc<Pool>>) -> Option<ClosePlan>,
    ) {
        // Upgraded outside the table lock: dropping the last `Pool` inside it would close its
        // sessions, which takes that lock.
        let pool = match &self.role {
            Role::Client(side) => side.pool.upgrade(),
            #[cfg(feature = "server")]
            Role::Server(_) => None,
        };
        let plan = remove(&mut lock(&self.streams), pool.as_ref());
        if let Some(plan) = plan {
            self.finish_plan(plan);
        }
    }

    pub(super) fn finish_local(self: &Arc<Self>, sid: u32, flow: &Arc<Flow>) {
        self.finish_stream(|table, pool| table.finish_local(sid, flow, &self.role, pool));
    }

    fn finish_remote(self: &Arc<Self>, sid: u32, close: RemoteClose) {
        self.finish_stream(|table, pool| table.finish_remote(sid, close, &self.role, pool));
    }

    fn read_target(&self, sid: u32) -> DataTarget {
        lock(&self.streams)
            .open_entry(sid)
            .map_or(DataTarget::Discard, |entry| {
                DataTarget::Read(entry.flow.reads.get().copied())
            })
    }

    /// Lends the reader, holding the stream's next frame, to the session's only live stream.
    fn lend(
        &self,
        mut reader: Box<FrameReader>,
        sid: u32,
        payload: StreamBuffer,
        tx: &mpsc::Sender<Chunk>,
        flow: &Arc<Flow>,
    ) -> Result<(), (Box<FrameReader>, StreamBuffer)> {
        let table = lock(&self.streams);
        if table.map.len() != 1 || flow.is_closed() || tx.is_closed() {
            return Err((reader, payload));
        }
        let mut slot = lock(&self.reader);
        reader.hold(Frame::Data { sid, payload });
        *slot = LentReader::Lent {
            flow: flow.clone(),
            reader,
        };
        Ok(())
    }

    async fn reclaim(&self) -> Box<FrameReader> {
        loop {
            if let Some(reader) = lock(&self.reader).take_returned() {
                return reader;
            }
            self.returned.notified().await;
        }
    }

    async fn reserve_rx(
        &self,
        tx: &mpsc::Sender<Chunk>,
        flow: &Flow,
    ) -> Option<mpsc::OwnedPermit<Chunk>> {
        match tx.clone().try_reserve_owned() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Closed(_)) => None,
            Err(mpsc::error::TrySendError::Full(_)) => {
                tokio::select! {
                    biased;
                    () = self.die.cancelled() => None,
                    () = flow.cancelled() => None,
                    res = tx.clone().reserve_owned() => res.ok(),
                }
            }
        }
    }

    fn on_frame_header(&self, cmd: u8) -> OnHeader {
        match (&self.role, cmd) {
            (Role::Client(side), _) => {
                side.watch.disarm();
                match cmd {
                    CMD_SETTINGS => OnHeader::Skip,
                    _ => OnHeader::Take,
                }
            }
            #[cfg(feature = "server")]
            (Role::Server(_), CMD_SYNACK | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING) => {
                OnHeader::Skip
            }
            #[cfg(feature = "server")]
            (Role::Server(server), CMD_SYN) if !server.settled.load(Ordering::Acquire) => {
                OnHeader::Refuse
            }
            #[cfg(feature = "server")]
            (Role::Server(_), _) => OnHeader::Take,
        }
    }

    /// Reads frames until the session ends; `Some` names a frame to write before it does.
    async fn receive(self: &Arc<Self>, mut r: Box<FrameReader>) -> io::Result<Option<Vec<u8>>> {
        loop {
            let frame = poll_fn(|cx| {
                r.poll_frame(
                    cx,
                    |cmd| self.on_frame_header(cmd),
                    |id| self.read_target(id),
                )
            })
            .await?;
            let (cmd, sid, payload) = match frame {
                Frame::Data { sid, payload } => {
                    let target = lock(&self.streams)
                        .open_entry(sid)
                        .map(|entry| (entry.tx.clone(), entry.flow.clone()));
                    let Some((tx, flow)) = target else {
                        continue;
                    };
                    let payload = if flow.draining.load(Ordering::Relaxed) {
                        match self.lend(r, sid, payload, &tx, &flow) {
                            Ok(()) => {
                                let sent = self
                                    .reserve_rx(&tx, &flow)
                                    .await
                                    .is_some_and(|p| flow.commit_chunk(p, Chunk::Lent));
                                if !sent {
                                    self.give_back(&flow);
                                }
                                drop(tx);
                                r = self.reclaim().await;
                                continue;
                            }
                            Err((back, payload)) => {
                                r = back;
                                payload
                            }
                        }
                    } else {
                        payload
                    };
                    if let Some(permit) = self.reserve_rx(&tx, &flow).await {
                        let _ = flow.commit_chunk(permit, Chunk::Data(payload));
                    }
                    continue;
                }
                Frame::Control { cmd, sid, payload } => (cmd, sid, payload),
            };
            match self.control(cmd, sid, payload) {
                Step::Next => {}
                Step::Reply(reply) => {
                    let deadline = tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT;
                    if !self
                        .send_control(reply, ControlEnd::KeepOpen, deadline)
                        .await
                    {
                        return Ok(None);
                    }
                }
                Step::End => return Ok(None),
                #[cfg(feature = "server")]
                Step::EndWith(last) => return Ok(Some(last)),
            }
        }
    }

    fn control(self: &Arc<Self>, cmd: u8, sid: u32, payload: Vec<u8>) -> Step {
        match &self.role {
            Role::Client(_) => self.client_control(cmd, sid, &payload),
            #[cfg(feature = "server")]
            Role::Server(server) => self.serve_control(server, cmd, sid, &payload),
        }
    }

    fn client_control(self: &Arc<Self>, cmd: u8, sid: u32, payload: &[u8]) -> Step {
        match cmd {
            CMD_SYNACK if !payload.is_empty() => {
                let msg = String::from_utf8_lossy(payload);
                self.finish_remote(sid, RemoteClose::Refused(format!("remote: {msg}")));
            }
            CMD_UPDATE_PADDING if !payload.is_empty() => {
                if let Some(scheme) = Padding::parse(payload) {
                    self.padding.store(Arc::new(scheme));
                }
            }
            CMD_SERVER_SETTINGS if !payload.is_empty() => {
                let settings = parse_map(&String::from_utf8_lossy(payload));
                if let Some(version) = parse_peer_version(settings.get("v")) {
                    self.peer_version.store(version, Ordering::Release);
                }
            }
            _ => return self.common_control(cmd, sid, payload),
        }
        Step::Next
    }

    fn common_control(self: &Arc<Self>, cmd: u8, sid: u32, payload: &[u8]) -> Step {
        match cmd {
            CMD_FIN => self.finish_remote(sid, RemoteClose::Fin),
            CMD_ALERT if !payload.is_empty() => {
                if matches!(&self.role, Role::Client(_)) {
                    tracing::debug!(
                        alert = %String::from_utf8_lossy(payload),
                        "anytls: alert from server"
                    );
                }
                return Step::End;
            }
            CMD_HEART_REQUEST => return Step::Reply(frame(CMD_HEART_RESPONSE, sid, &[])),
            _ => {}
        }
        Step::Next
    }
}

impl ClientSession {
    pub(super) fn arm_synack_watch(&self, sid: u32) {
        if sid < 2 || self.peer_version() < 2 {
            return;
        }
        let deadline = tokio::time::Instant::now() + SYNACK_DEADLINE;
        let session = self.session.clone();
        let watch = self.side.tasks.spawn(async move {
            tokio::time::sleep_until(deadline).await;
            session.close();
        });
        self.side.watch.replace(Some(watch));
    }

    pub(super) fn client_seq(&self) -> u64 {
        self.side.seq
    }

    pub(super) fn open_stream(&self, head: Vec<u8>) -> io::Result<super::stream::AnyTlsStream> {
        let (tx, rx) = mpsc::channel(CHUNK_QUEUE);
        let (sid, flow) = {
            let mut table = lock(&self.streams);
            if self.die.is_cancelled() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let sid = table.alloc_sid();
            let wrote = !head.is_empty();
            // Queued by the stream's first read or write (sing-anytls `session.go:151-162`).
            let flow = Arc::new(Flow::opening(Payload::Open {
                sid,
                head,
                client: self.clone(),
            }));
            if wrote {
                flow.wrote();
            }
            table.map.insert(sid, Entry::new(tx, flow.clone()));
            (sid, flow)
        };
        let stream = super::stream::AnyTlsStream::new(sid, self.session.clone(), rx, flow);
        Ok(stream.opening())
    }
}

#[cfg(feature = "server")]
pub(super) struct ServerSide {
    accept: Box<dyn Fn(AnyTlsStream) + Send + Sync>,
    settled: AtomicBool,
}

/// mihomo uses no server padding or idle timer and accepts streams after SETTINGS
/// (`transport/anytls/session/session.go:69-78,206-225`).
#[cfg(feature = "server")]
impl Session {
    pub(super) fn start_server(
        conn: BoxStream,
        padding: Arc<ArcSwap<Padding>>,
        tasks: &Tasks,
        accept: Box<dyn Fn(AnyTlsStream) + Send + Sync>,
    ) {
        let framer = Framer {
            buffering: false,
            buffer: Vec::new(),
            padding_on: false,
            counter: 0,
            padding: padding.clone(),
        };
        let server = ServerSide {
            accept,
            settled: AtomicBool::new(false),
        };
        Self::launch(conn, framer, Role::Server(server), padding, tasks);
    }

    /// `recvLoop` for a server (`session.go:206-226`, `:261-301`).
    fn serve_control(
        self: &Arc<Self>,
        server: &ServerSide,
        cmd: u8,
        sid: u32,
        payload: &[u8],
    ) -> Step {
        match cmd {
            CMD_SYN if !server.settled.load(Ordering::Acquire) => {
                return Step::EndWith(frame(CMD_ALERT, 0, b"client did not send its settings"));
            }
            CMD_SYN => {
                let mut table = lock(&self.streams);
                if self.die.is_cancelled() {
                    return Step::Next;
                }
                let accepted = table.accept_server_stream(sid, || {
                    let (tx, rx) = mpsc::channel(CHUNK_QUEUE);
                    let flow = Arc::new(Flow::default());
                    (Entry::new(tx, flow.clone()), (rx, flow))
                });
                drop(table);
                match accepted {
                    AcceptStream::Accepted((rx, flow)) => {
                        (server.accept)(AnyTlsStream::new(sid, self.clone(), rx, flow));
                    }
                    AcceptStream::Ignored => {}
                    AcceptStream::Rejected => {
                        return Step::Reply(frame(CMD_FIN, sid, &[]));
                    }
                }
            }
            CMD_SETTINGS if !payload.is_empty() => {
                server.settled.store(true, Ordering::Release);
                let settings = parse_map(&String::from_utf8_lossy(payload));
                let padding = self.padding.load();
                let mut answer = Vec::new();
                if settings.get("padding-md5") != Some(&padding.md5) {
                    if padding.raw.len() <= MAX_FRAME {
                        answer.extend_from_slice(&frame(CMD_UPDATE_PADDING, 0, &padding.raw));
                    } else {
                        tracing::warn!(
                            len = padding.raw.len(),
                            max = MAX_FRAME,
                            "anytls: skipping update padding frame exceeding u16 limit"
                        );
                    }
                }
                if let Some(version) = parse_peer_version(settings.get("v")).filter(|v| *v >= 2) {
                    self.peer_version.store(version, Ordering::Release);
                    answer.extend_from_slice(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"));
                }
                if !answer.is_empty() {
                    return Step::Reply(answer);
                }
            }
            _ => return self.common_control(cmd, sid, payload),
        }
        Step::Next
    }
}

async fn read_loop(session: Arc<Session>, source: BoxRead, guard: SessionCloseGuard) {
    let last = tokio::select! {
        _ = session.die.cancelled() => None,
        ended = session.receive(Box::new(FrameReader::new(source))) => ended.ok().flatten(),
    };
    if let Some(last) = last
        && session
            .send_control(
                last,
                ControlEnd::CloseSession,
                tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT,
            )
            .await
    {
        guard.disarm();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Weak;

    use super::*;
    use crate::anytls::frame::{CMD_PSH, CMD_SYN, CMD_WASTE, HEADER, MAX_FRAME};
    use crate::anytls::owner::FlowClose;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    impl Session {
        pub(crate) fn table_len(&self) -> usize {
            lock(&self.streams).map.len()
        }

        pub(crate) fn set_next_sid(&self, next: u32) {
            lock(&self.streams).last_sid = next - 1;
        }
    }

    fn queued_stream() -> (
        super::super::stream::AnyTlsStream,
        mpsc::Receiver<Out>,
        mpsc::Sender<Out>,
    ) {
        let (out, queue) = mpsc::channel(OUT_QUEUE);
        let sender = out.clone();
        let die = CancellationToken::new();
        let (tx, chunks) = mpsc::channel(1);
        let flow = Arc::new(Flow::default());
        let (fin_tx, _fin_rx) = mpsc::channel(1);
        let mut table = StreamTable::new(fin_tx);
        table.map.insert(1, Entry::new(tx, flow.clone()));
        let session = Arc::new(Session {
            out,
            writer: Mutex::new(None),
            reader: Mutex::default(),
            returned: Notify::new(),
            streams: Mutex::new(table),
            die,
            peer_version: AtomicU8::new(0),
            padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
            role: Role::Client(Arc::new(ClientSide {
                seq: 1,
                pool: Weak::new(),
                watch: OpenWatch::default(),
                tasks: crate::testing::test_tasks(),
            })),
        });
        (
            super::super::stream::AnyTlsStream::new(1, session, chunks, flow),
            queue,
            sender,
        )
    }

    fn relay_buffer(front: usize, payload: &[u8]) -> StreamBuffer {
        use concord_common::stream_buffer::{BufferRequirements, ReadBufferOptions};

        let writer = BufferRequirements {
            front,
            ..Default::default()
        };
        let mut buffer = ReadBufferOptions::for_copy(Default::default(), writer)
            .unwrap()
            .take_for_read(payload.len(), 0)
            .unwrap();
        buffer.spare_mut()[..payload.len()].copy_from_slice(payload);
        buffer.advance(payload.len()).unwrap();
        buffer
    }

    async fn write_buffer(
        stream: &mut super::super::stream::AnyTlsStream,
        buffer: &mut StreamBuffer,
    ) -> io::Result<usize> {
        use concord_common::Stream;

        std::future::poll_fn(|cx| stream.poll_write_buffer(cx, buffer)).await
    }

    #[test]
    fn a_closed_flow_refuses_a_chunk_reserved_before_it_closed() {
        let (tx, mut rx) = mpsc::channel(1);
        let flow = Flow::default();
        let permit = tx.try_reserve_owned().unwrap();
        flow.close(FlowClose::Local);
        assert!(!flow.commit_chunk(permit, Chunk::Lent));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn an_owned_write_frames_the_relay_buffer_in_place() {
        use concord_common::Stream;

        let (mut stream, mut queue, _) = queued_stream();
        let requirements = stream.write_requirements();
        assert_eq!((requirements.mtu, requirements.front), (MAX_FRAME, HEADER));
        let payload = vec![0x5a; 100];
        let mut buffer = relay_buffer(requirements.front, &payload);
        let start = buffer.as_slice().as_ptr();
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 100);
        assert!(buffer.is_empty());
        let Some(Out::Payload(Payload::OwnedFrame {
            frame: owned,
            kind: OwnedWrite::First,
            ..
        })) = queue.recv().await
        else {
            panic!("expected the relay's buffer");
        };
        assert_eq!(owned.as_slice(), frame(CMD_PSH, 1, &payload));
        assert_eq!(owned.as_slice().as_ptr(), start.wrapping_sub(HEADER));
    }

    #[tokio::test]
    async fn a_buffer_without_header_room_or_over_a_frame_is_copied() {
        let (mut stream, mut queue, _) = queued_stream();
        let payload = vec![0x5a; 100];
        let mut buffer = relay_buffer(0, &payload);
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 100);
        let Some(Out::Payload(Payload::Data(bytes))) = queue.recv().await else {
            panic!("expected a copied frame");
        };
        assert_eq!(bytes, frame(CMD_PSH, 1, &payload));

        let payload = vec![0x5b; MAX_FRAME + 1];
        let mut buffer = relay_buffer(HEADER, &payload);
        assert_eq!(
            write_buffer(&mut stream, &mut buffer).await.unwrap(),
            MAX_FRAME
        );
        let Some(Out::Payload(Payload::Data(bytes))) = queue.recv().await else {
            panic!("expected copied first frame");
        };
        assert_eq!(bytes, frame(CMD_PSH, 1, &payload[..MAX_FRAME]));
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 1);
        let Some(Out::Payload(Payload::OwnedFrame { frame: tail, .. })) = queue.recv().await else {
            panic!("expected owned tail frame once remainder fits in one frame");
        };
        assert_eq!(tail.as_slice(), frame(CMD_PSH, 1, &payload[MAX_FRAME..]));
    }

    #[tokio::test]
    async fn a_full_queue_keeps_the_owned_buffer_until_a_slot_frees() {
        use std::task::{Context, Waker};

        use concord_common::Stream;

        let (mut stream, mut queue, sender) = queued_stream();
        for _ in 0..OUT_QUEUE {
            stream.write_all(b"fill").await.unwrap();
        }
        let payload = vec![0x5a; 100];
        let mut buffer = relay_buffer(HEADER, &payload);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.poll_write_buffer(&mut cx, &mut buffer).is_pending());
        assert_eq!(
            (buffer.as_slice(), buffer.headroom()),
            (&payload[..], HEADER)
        );
        assert!(matches!(
            queue.recv().await,
            Some(Out::Payload(Payload::Data(_)))
        ));
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 100);
        assert_eq!(sender.capacity(), 0);
    }

    #[tokio::test]
    async fn an_idle_owned_write_uses_the_slot_and_queues_only_its_unwritten_tail() {
        use concord_common::Stream;
        use std::task::Waker;

        let (near, mut far) = tokio::io::duplex(16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = opened(&session, Vec::new()).await;
        stream.write_all(b"start").await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await.0, CMD_SYN);
        assert_eq!(read_frame(&mut far).await.2, b"start");

        for (payload, shared) in [(b"start".as_slice(), false), (b"next", true)] {
            let mut frame = relay_buffer(HEADER, payload);
            assert_eq!(
                write_buffer(&mut stream, &mut frame).await.unwrap(),
                payload.len()
            );
            assert_eq!(session.out.capacity(), 0);
            assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, payload.to_vec()));
            assert_eq!(lock(&session.writer).is_some(), shared);
        }
        let mut input = [0; 1];
        let mut read = tokio::io::ReadBuf::new(&mut input);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut stream), &mut cx, &mut read)
                .is_pending()
        );

        let mut short = relay_buffer(HEADER, b"a");
        assert_eq!(write_buffer(&mut stream, &mut short).await.unwrap(), 1);
        assert_eq!(session.out.capacity(), OUT_QUEUE);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"a".to_vec()));

        let payload = [0x3c; 42];
        let mut long = relay_buffer(HEADER, &payload);
        assert_eq!(
            write_buffer(&mut stream, &mut long).await.unwrap(),
            payload.len()
        );
        assert_eq!(session.out.capacity(), 0);
        let mut next = relay_buffer(HEADER, b"next");
        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.poll_write_buffer(&mut cx, &mut next).is_pending());
        assert_eq!(next.as_slice(), b"next");

        let (sent, (first, second)) = tokio::join!(write_buffer(&mut stream, &mut next), async {
            (read_frame(&mut far).await, read_frame(&mut far).await)
        });
        assert_eq!(sent.unwrap(), 4);
        assert_eq!(first, (CMD_PSH, 1, payload.to_vec()));
        assert_eq!(second, (CMD_PSH, 1, b"next".to_vec()));

        far.write_all(&frame(CMD_PSH, 1, b"r")).await.unwrap();
        stream.read_exact(&mut input).await.unwrap();
        assert_eq!(input, *b"r");
        let mut reply = relay_buffer(HEADER, b"reply");
        assert_eq!(write_buffer(&mut stream, &mut reply).await.unwrap(), 5);
        assert_eq!(session.out.capacity(), 0);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"reply".to_vec()));
        assert!(lock(&session.writer).is_none());
        let mut resume = relay_buffer(HEADER, b"resume");
        assert_eq!(write_buffer(&mut stream, &mut resume).await.unwrap(), 6);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"resume".to_vec()));
        assert!(lock(&session.writer).is_some());

        let mut final_frame = relay_buffer(HEADER, &payload);
        assert_eq!(
            write_buffer(&mut stream, &mut final_frame).await.unwrap(),
            payload.len()
        );
        drop(stream);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, payload.to_vec()));
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 1, Vec::new()));
        session.close();
    }

    #[tokio::test]
    async fn a_frame_queued_ahead_of_a_continued_write_keeps_the_session() {
        use std::task::Waker;

        let (near, mut far) = tokio::io::duplex(16);
        let (_, sink) = (Box::new(near) as BoxStream).into_split();
        let (out, queue) = mpsc::channel(2);
        let (tx, _chunks) = mpsc::channel(1);
        let flow = Arc::new(Flow::default());
        let (fin_tx, _fin_rx) = mpsc::channel(1);
        let mut table = StreamTable::new(fin_tx);
        table.map.insert(1, Entry::new(tx, flow.clone()));
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Arc::new(Session {
            out: out.clone(),
            writer: Mutex::new(None),
            reader: Mutex::default(),
            returned: Notify::new(),
            streams: Mutex::new(table),
            die: CancellationToken::new(),
            peer_version: AtomicU8::new(0),
            padding: padding.clone(),
            role: Role::Client(Arc::new(ClientSide {
                seq: 1,
                pool: Weak::new(),
                watch: OpenWatch::default(),
                tasks: crate::testing::test_tasks(),
            })),
        });
        let framer = Framer {
            buffering: false,
            buffer: Vec::new(),
            padding_on: false,
            counter: 0,
            padding,
        };
        tokio::spawn(run_write_loop(
            session.clone(),
            queue,
            FrameWriter { sink, framer },
            SessionCloseGuard::new(session.clone()),
        ));
        let continued = |frame| {
            Out::Payload(Payload::OwnedFrame {
                frame,
                kind: OwnedWrite::Continued,
                writer: None,
            })
        };
        let mut parks = relay_buffer(HEADER, b"parks");
        parks
            .prepend(HEADER)
            .unwrap()
            .copy_from_slice(&super::super::frame::header(CMD_PSH, 1, 5));
        out.send(continued(parks)).await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"parks".to_vec()));
        assert!(
            concord_test_support::eventually(|| lock(&session.writer).is_some()).await,
            "the writer never parked"
        );

        // Nothing is awaited until both frames are queued, so the write loop sees them together.
        out.try_send(Out::Payload(Payload::Data(frame(CMD_PSH, 9, b"ahead"))))
            .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(flow.poll_place(&mut cx, || out.clone()).is_ready());
        let payload = [0x3c; 42];
        let mut behind = relay_buffer(HEADER, &payload);
        behind
            .prepend(HEADER)
            .unwrap()
            .copy_from_slice(&super::super::frame::header(CMD_PSH, 1, payload.len()));
        match session
            .try_write_owned(&mut cx, 1, &flow, &mut behind)
            .unwrap()
        {
            OwnedWriteTry::Done => flow.give_up_place(),
            OwnedWriteTry::Queue => flow.send(|| continued(behind.take_owned())).unwrap(),
            OwnedWriteTry::Stale => panic!("the stream is in the table"),
        }

        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut wire = vec![0; 2 * HEADER + 5 + payload.len()];
            far.read_exact(&mut wire).await.map(|_| wire)
        })
        .await
        .expect("the queued frames were not written");
        let mut expected = frame(CMD_PSH, 9, b"ahead");
        expected.extend_from_slice(&frame(CMD_PSH, 1, &payload));
        assert_eq!(frames.expect("the session closed"), expected);
        assert!(!session.is_closed());
        session.close();
    }

    mod shutdown_probe {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use tokio::io::{AsyncRead, AsyncWrite};

        use super::*;

        /// A connection that reports the start of its shutdown and can leave it unfinished.
        struct ShutdownProbe {
            io: tokio::io::DuplexStream,
            asked: mpsc::UnboundedSender<()>,
            stall: bool,
            dropped: CancellationToken,
            sink: Arc<SinkGate>,
        }

        /// How much the connection still accepts, and whether a flush of it finishes.
        struct SinkGate {
            room: std::sync::atomic::AtomicUsize,
            flush_stalls: AtomicBool,
        }

        impl Drop for ShutdownProbe {
            fn drop(&mut self) {
                self.dropped.cancel();
            }
        }

        impl AsyncRead for ShutdownProbe {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.io).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for ShutdownProbe {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let room = self.sink.room.load(Ordering::Acquire);
                let Some(part) = buf.get(..room.min(buf.len())).filter(|it| !it.is_empty()) else {
                    return Poll::Pending;
                };
                let written = ready!(Pin::new(&mut self.io).poll_write(cx, part))?;
                self.sink.room.fetch_sub(written, Ordering::AcqRel);
                Poll::Ready(Ok(written))
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if self.sink.flush_stalls.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.io).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let _ = self.asked.send(());
                match self.stall {
                    true => Poll::Pending,
                    false => Poll::Ready(Ok(())),
                }
            }
        }

        impl concord_common::Stream for ShutdownProbe {}

        struct Idle {
            session: ClientSession,
            stream: super::super::super::stream::AnyTlsStream,
            _far: tokio::io::DuplexStream,
            shutdowns: mpsc::UnboundedReceiver<()>,
            dropped: CancellationToken,
            sink: Arc<SinkGate>,
        }

        impl Idle {
            /// Closes the session and waits until nothing holds the connection, then tells
            /// whether it was asked to shut down first.
            async fn close_asks_for_a_shutdown(self) -> bool {
                let Idle {
                    session,
                    stream,
                    _far,
                    mut shutdowns,
                    dropped,
                    ..
                } = self;
                session.close();
                drop((session, stream));
                tokio::time::timeout(Duration::from_secs(10), dropped.cancelled())
                    .await
                    .expect("the connection was kept after its session closed");
                shutdowns.try_recv().is_ok()
            }
        }

        async fn idle_probe(stall: bool) -> Idle {
            let (near, mut far) = tokio::io::duplex(4096);
            let (asked, shutdowns) = mpsc::unbounded_channel();
            let dropped = CancellationToken::new();
            let sink = Arc::new(SinkGate {
                room: usize::MAX.into(),
                flush_stalls: false.into(),
            });
            let probe = ShutdownProbe {
                io: near,
                asked,
                stall,
                dropped: dropped.clone(),
                sink: sink.clone(),
            };
            let pool = Pool::new(false, 0, crate::testing::test_tasks());
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let session = Session::start(Box::new(probe), 1, &pool, padding, "");
            let mut stream = opened(&session, Vec::new()).await;
            stream.write_all(b"start").await.unwrap();
            for _ in 0..3 {
                read_frame(&mut far).await;
            }
            let mut frame = relay_buffer(HEADER, b"parks");
            write_buffer(&mut stream, &mut frame).await.unwrap();
            assert_eq!(read_frame(&mut far).await.2, b"parks");
            let mut frame = relay_buffer(HEADER, b"parked");
            write_buffer(&mut stream, &mut frame).await.unwrap();
            assert_eq!(read_frame(&mut far).await.2, b"parked");
            assert!(
                concord_test_support::eventually(|| lock(&session.writer).is_some()).await,
                "the writer never parked"
            );
            Idle {
                session,
                stream,
                _far: far,
                shutdowns,
                dropped,
                sink,
            }
        }

        #[tokio::test]
        async fn a_session_closed_while_its_writer_is_parked_shuts_the_connection_down() {
            assert!(idle_probe(false).await.close_asks_for_a_shutdown().await);
        }

        #[tokio::test]
        async fn a_session_closed_behind_a_short_inline_write_is_not_shut_down() {
            let mut idle = idle_probe(false).await;
            idle.sink.room.store(16, Ordering::Release);
            let mut frame = relay_buffer(HEADER, &[7; 256]);
            write_buffer(&mut idle.stream, &mut frame).await.unwrap();
            assert_eq!(idle.sink.room.load(Ordering::Acquire), 0);
            assert!(!idle.close_asks_for_a_shutdown().await);
        }

        #[tokio::test]
        async fn a_session_closed_behind_an_unflushed_inline_write_is_not_shut_down() {
            let mut idle = idle_probe(false).await;
            idle.sink.flush_stalls.store(true, Ordering::Release);
            let mut frame = relay_buffer(HEADER, &[7; 256]);
            write_buffer(&mut idle.stream, &mut frame).await.unwrap();
            assert!(!idle.close_asks_for_a_shutdown().await);
        }

        #[tokio::test]
        async fn a_session_closed_behind_a_pending_inline_write_is_not_shut_down() {
            let mut idle = idle_probe(false).await;
            idle.sink.room.store(0, Ordering::Release);
            let mut frame = relay_buffer(HEADER, &[7; 256]);
            write_buffer(&mut idle.stream, &mut frame).await.unwrap();
            assert!(!idle.close_asks_for_a_shutdown().await);
        }

        #[tokio::test]
        async fn a_session_closed_while_the_write_loop_sends_is_not_shut_down() {
            let mut idle = idle_probe(false).await;
            idle.sink.room.store(0, Ordering::Release);
            let mut frame = relay_buffer(HEADER, &[7; 256]);
            write_buffer(&mut idle.stream, &mut frame).await.unwrap();
            let session = idle.session.clone();
            assert!(
                concord_test_support::eventually(|| {
                    lock(&session.writer).is_none()
                        && session.out.capacity() == session.out.max_capacity()
                })
                .await,
                "the write loop never took the frame"
            );
            drop(session);
            assert!(!idle.close_asks_for_a_shutdown().await);
        }

        #[tokio::test]
        async fn a_shutdown_that_never_finishes_holds_the_connection_for_its_deadline() {
            let mut idle = idle_probe(true).await;
            tokio::time::pause();
            idle.session.close();
            idle.shutdowns
                .recv()
                .await
                .expect("no shutdown was asked for");
            let asked = tokio::time::Instant::now();
            idle.dropped.cancelled().await;
            let held = asked.elapsed();
            assert!(
                held >= CONTROL_WRITE_TIMEOUT
                    && held < CONTROL_WRITE_TIMEOUT + Duration::from_secs(1),
                "{held:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_writer_finishes_an_accepted_frame_whose_flush_was_pending() {
        let (gate, _peer, ctrl) = make_gate_stream();
        let gate = GateStream {
            read: gate.read,
            write: tokio::io::BufWriter::with_capacity(64, gate.write),
        };
        let (_pool, session) = start_pooled(Box::new(gate), 1, &crate::testing::test_tasks());
        let mut stream = opened(&session, b"dst".to_vec()).await;
        let mut cursor = 0;
        wait_for_syn(&ctrl, &mut cursor, 1).await;
        let _ = collect_until_frame(&ctrl, &mut cursor, CMD_PSH, 1).await;
        for data in [b"first".as_slice(), b"continued"] {
            let mut buffer = relay_buffer(HEADER, data);
            assert_eq!(
                write_buffer(&mut stream, &mut buffer).await.unwrap(),
                data.len()
            );
            let _ = collect_until_frame(&ctrl, &mut cursor, CMD_PSH, 1).await;
        }
        assert!(
            lock(&session.writer).is_some(),
            "continued writes lend the writer"
        );
        ctrl.block_write.store(true, Ordering::Release);
        let mut final_buffer = relay_buffer(HEADER, b"complete");
        assert_eq!(
            write_buffer(&mut stream, &mut final_buffer).await.unwrap(),
            8
        );
        ctrl.unblock_write();
        let start = cursor;
        let _ = collect_until_frame(&ctrl, &mut cursor, CMD_PSH, 1).await;
        let frames = parse_wire_frames(&lock(&ctrl.written)[start..cursor]);
        assert_eq!(frames, vec![(CMD_PSH, 1, b"complete".to_vec())]);
    }

    async fn wire_frames(scheme: &str, writes: &[(bool, Vec<u8>)]) -> Vec<(u8, u32, Vec<u8>)> {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(
            Padding::parse(scheme.as_bytes()).unwrap(),
        ));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = opened(&session, Vec::new()).await;
        for (owned, payload) in writes {
            if *owned {
                let mut buffer = relay_buffer(HEADER, payload);
                write_buffer(&mut stream, &mut buffer).await.unwrap();
            } else {
                stream.write_all(payload).await.unwrap();
            }
        }
        let total: usize = writes.iter().map(|(_, payload)| payload.len()).sum();
        let mut frames = Vec::new();
        let mut data = 0;
        while data < total {
            let frame = read_frame(&mut far).await;
            if frame.0 == CMD_PSH {
                data += frame.2.len();
            }
            frames.push(frame);
        }
        session.close();
        frames
    }

    #[tokio::test]
    async fn owned_and_copied_writes_put_the_same_frames_on_the_wire() {
        let payloads: Vec<Vec<u8>> = [10, 300, 32761, 5, 32761, 64]
            .iter()
            .enumerate()
            .map(|(index, &len)| vec![index as u8 + 1; len])
            .collect();
        for scheme in ["stop=0", "stop=4\n1=40-40\n2=100-100,c,200-200\n3=500-500"] {
            let copied: Vec<_> = payloads.iter().map(|p| (false, p.clone())).collect();
            let mixed: Vec<_> = payloads
                .iter()
                .enumerate()
                .map(|(index, p)| (index % 2 == 0, p.clone()))
                .collect();
            let owned: Vec<_> = payloads.iter().map(|p| (true, p.clone())).collect();
            let expected = wire_frames(scheme, &copied).await;
            assert_eq!(wire_frames(scheme, &mixed).await, expected, "{scheme}");
            assert_eq!(wire_frames(scheme, &owned).await, expected, "{scheme}");
        }
    }

    async fn read_frame(far: &mut tokio::io::DuplexStream) -> (u8, u32, Vec<u8>) {
        let mut header = [0u8; HEADER];
        far.read_exact(&mut header).await.unwrap();
        let [cmd, a, b, c, d, hi, lo] = header;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([hi, lo]))];
        far.read_exact(&mut body).await.unwrap();
        (cmd, u32::from_be_bytes([a, b, c, d]), body)
    }

    #[tokio::test]
    async fn a_stream_sends_nothing_until_it_is_first_written() {
        let (near, mut far) = tokio::io::duplex(4096);
        let (_pool, session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
        let mut stream = session.open_stream(b"dst".to_vec()).unwrap();
        let early = tokio::time::timeout(Duration::from_millis(200), far.read_u8()).await;
        assert!(
            early.is_err(),
            "a frame went out before the stream was used"
        );
        stream.write_all(b"data").await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"dst".to_vec()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"data".to_vec()));
    }

    #[tokio::test]
    async fn a_stream_read_before_it_is_written_is_opened() {
        let (near, mut far) = tokio::io::duplex(4096);
        let (_pool, session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
        let mut stream = session.open_stream(b"dst".to_vec()).unwrap();
        let reading = tokio::spawn(async move {
            let mut greeting = [0; 5];
            stream.read_exact(&mut greeting).await.map(|_| greeting)
        });
        let opened = tokio::time::timeout(Duration::from_secs(2), async {
            assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
            assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
            assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"dst".to_vec()));
        });
        opened.await.expect("reading did not open the stream");
        far.write_all(&frame(CMD_PSH, 1, b"hello")).await.unwrap();
        assert_eq!(&reading.await.unwrap().unwrap(), b"hello");
    }

    #[tokio::test]
    async fn a_stream_dropped_before_it_is_used_sends_nothing_and_frees_its_session() {
        let (near, mut far) = tokio::io::duplex(4096);
        let (pool, session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
        drop(session.open_stream(b"dst".to_vec()).unwrap());
        let early = tokio::time::timeout(Duration::from_millis(200), far.read_u8()).await;
        assert!(early.is_err(), "a stream nobody used sent a frame");
        let idle = pool
            .take_idle()
            .expect("the session did not go back to the pool");
        let mut stream = idle.open_stream(b"dst".to_vec()).unwrap();
        stream.write_all(b"data").await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 2, Vec::new()));
    }

    #[tokio::test]
    async fn split_halves_first_used_together_open_the_stream_once_and_both_go_on() {
        use concord_common::Stream as _;

        let (mut waiting, stream) = stream_behind_a_full_queue().await;
        let far = &mut waiting.far;
        let (mut read_half, mut write_half) = Box::new(stream).into_split();
        let writing = tokio::spawn(async move {
            write_half.write_all(b"data").await.unwrap();
            write_half
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let reading = tokio::spawn(async move {
            let mut greeting = [0; 5];
            read_half.read_exact(&mut greeting).await.map(|_| greeting)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut frames = Vec::new();
            while frames.last() != Some(&(CMD_PSH, 2, b"data".to_vec())) {
                frames.push(read_frame(far).await);
            }
            frames
        });
        let frames = frames
            .await
            .expect("a half stayed asleep behind the stream's open");
        let syns = frames.iter().filter(|(cmd, ..)| *cmd == CMD_SYN).count();
        assert_eq!(syns, 1);
        let _write_half = writing.await.unwrap();
        far.write_all(&frame(CMD_PSH, 2, b"hello")).await.unwrap();
        assert_eq!(&reading.await.unwrap().unwrap(), b"hello");
    }

    /// A client stream whose `SYN` has to wait: the writer is stuck on one frame and another
    /// holds the queue's only place.
    struct Waiting {
        _session: (ClientSession, Arc<Pool>, super::super::stream::AnyTlsStream),
        far: tokio::io::DuplexStream,
    }

    async fn stream_behind_a_full_queue() -> (Waiting, super::super::stream::AnyTlsStream) {
        let (near, mut far) = tokio::io::duplex(16);
        let (pool, session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
        // The session's first frames are held back until a stream has opened.
        let mut first = session.open_stream(b"first".to_vec()).unwrap();
        first.write_all(b"x").await.unwrap();
        while read_frame(&mut far).await != (CMD_PSH, 1, b"x".to_vec()) {}
        for _ in 0..2 {
            let filler = Out::Payload(Payload::Data(frame(CMD_PSH, 9, &[0; 64])));
            session.out.send(filler).await.unwrap();
        }
        assert_eq!(session.out.capacity(), 0);
        let stream = session.open_stream(b"dst".to_vec()).unwrap();
        let waiting = Waiting {
            _session: (session, pool, first),
            far,
        };
        (waiting, stream)
    }

    async fn frames_through_the_open(far: &mut tokio::io::DuplexStream, sid: u32, waiting: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while read_frame(far).await != (CMD_PSH, sid, b"dst".to_vec()) {}
        })
        .await
        .expect(waiting);
    }

    #[tokio::test]
    async fn a_split_reader_opens_the_stream_after_the_write_half_is_dropped() {
        use concord_common::Stream as _;

        let (mut waiting, stream) = stream_behind_a_full_queue().await;
        let (mut read_half, write_half) = Box::new(stream).into_split();
        let reading = tokio::spawn(async move {
            let mut greeting = [0; 5];
            read_half.read_exact(&mut greeting).await.map(|_| greeting)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(write_half);
        let far = &mut waiting.far;
        frames_through_the_open(far, 2, "the reader stopped waiting for its open").await;
        far.write_all(&frame(CMD_PSH, 2, b"hello")).await.unwrap();
        assert_eq!(&reading.await.unwrap().unwrap(), b"hello");
    }

    #[tokio::test]
    async fn a_split_writer_opens_the_stream_after_the_read_half_is_dropped() {
        use concord_common::Stream as _;

        let (mut waiting, stream) = stream_behind_a_full_queue().await;
        let (read_half, mut write_half) = Box::new(stream).into_split();
        let writing = tokio::spawn(async move {
            write_half.write_all(b"data").await.unwrap();
            write_half
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(read_half);
        let far = &mut waiting.far;
        frames_through_the_open(far, 2, "the writer stopped waiting for its open").await;
        assert_eq!(read_frame(far).await, (CMD_PSH, 2, b"data".to_vec()));
        drop(writing.await.unwrap());
    }

    #[tokio::test]
    async fn a_stream_first_read_into_a_buffer_is_opened() {
        let (near, mut far) = tokio::io::duplex(4096);
        let (_pool, session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
        let mut stream = session.open_stream(b"dst".to_vec()).unwrap();
        let options = ReadBufferOptions::for_copy(Default::default(), Default::default()).unwrap();
        let reading = tokio::spawn(async move { read_buffer(&mut stream, options).await });
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        frames_through_the_open(&mut far, 1, "a buffer read did not open the stream").await;
        far.write_all(&frame(CMD_PSH, 1, b"hello")).await.unwrap();
        assert_eq!(reading.await.unwrap().as_slice(), b"hello");
    }

    #[tokio::test]
    async fn a_stream_first_written_from_a_buffer_is_opened() {
        let (near, mut far) = tokio::io::duplex(4096);
        let (_pool, session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
        let mut stream = session.open_stream(b"dst".to_vec()).unwrap();
        let mut buffer = relay_buffer(HEADER, b"data");
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 4);
        frames_through_the_open(&mut far, 1, "a buffer write did not open the stream").await;
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"data".to_vec()));
    }

    #[tokio::test]
    async fn an_empty_first_write_opens_the_stream() {
        use concord_common::Stream as _;

        for how in ["whole", "split", "buffer"] {
            let (near, mut far) = tokio::io::duplex(4096);
            let (_pool, session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
            let mut stream = session.open_stream(b"dst".to_vec()).unwrap();
            let held: Box<dyn std::any::Any> = match how {
                "split" => {
                    let (read_half, mut write_half) = Box::new(stream).into_split();
                    assert_eq!(write_half.write(&[]).await.unwrap(), 0);
                    Box::new((read_half, write_half))
                }
                "buffer" => {
                    let mut empty = StreamBuffer::default();
                    assert_eq!(write_buffer(&mut stream, &mut empty).await.unwrap(), 0);
                    Box::new(stream)
                }
                _ => {
                    assert_eq!(stream.write(&[]).await.unwrap(), 0);
                    Box::new(stream)
                }
            };
            frames_through_the_open(&mut far, 1, how).await;
            drop(held);
        }
    }

    #[tokio::test]
    async fn a_stream_opens_with_settings_syn_and_data_then_reuses_the_session() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "meta");
        assert!(pool.register(session.clone(), pool.ticket()));
        let mut stream = session.open_stream(Vec::new()).unwrap();
        stream.write_all(b"hello").await.unwrap();

        let (cmd, sid, body) = read_frame(&mut far).await;
        assert_eq!((cmd, sid), (CMD_SETTINGS, 0));
        let settings = String::from_utf8(body).unwrap();
        assert!(settings.starts_with("v=2\nclient=meta\npadding-md5="));
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"hello".to_vec()));

        far.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        far.write_all(&frame(CMD_PSH, 1, b"world")).await.unwrap();
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"world");

        far.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
        drop(stream);
        assert_eq!(pool.take_idle().map(|idle| idle.client_seq()), Some(1));
    }

    #[cfg(feature = "server")]
    fn served() -> (
        tokio::io::DuplexStream,
        mpsc::UnboundedReceiver<AnyTlsStream>,
    ) {
        let (near, far) = tokio::io::duplex(1 << 16);
        let (accepted, streams) = mpsc::unbounded_channel();
        super::super::ServerPadding::new("stop=1").unwrap().serve(
            Box::new(near),
            &crate::testing::test_tasks(),
            move |stream| {
                let _ = accepted.send(stream);
            },
        );
        (far, streams)
    }

    async fn check_received_alerts(mut peer: tokio::io::DuplexStream) {
        tokio::time::timeout(Duration::from_secs(1), async {
            peer.write_all(&frame(CMD_ALERT, 0, &[])).await.unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 42, &[]))
                .await
                .unwrap();
            let mut reply = read_frame(&mut peer).await;
            if reply.0 == CMD_SETTINGS {
                reply = read_frame(&mut peer).await;
            }
            assert_eq!(reply, (CMD_HEART_RESPONSE, 42, Vec::new()));
            peer.write_all(&frame(CMD_ALERT, 0, b"stop")).await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .expect("empty ALERT must allow heartbeats and nonempty ALERT must close the connection");
    }

    #[tokio::test]
    async fn client_receiving_a_nonempty_alert_closes_the_connection() {
        let (near, far) = tokio::io::duplex(4096);
        let (_pool, _session) = start_pooled(Box::new(near), 1, &crate::testing::test_tasks());
        check_received_alerts(far).await;
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn server_receiving_a_nonempty_alert_closes_the_connection() {
        let (far, _streams) = served();
        check_received_alerts(far).await;
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_server_alerts_and_ends_on_a_syn_before_the_settings() {
        let (mut far, mut streams) = served();
        far.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let (cmd, sid, body) = read_frame(&mut far).await;
        assert_eq!((cmd, sid), (CMD_ALERT, 0));
        assert_eq!(body, b"client did not send its settings");
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        assert!(streams.recv().await.is_none());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_server_alerts_on_the_header_of_a_syn_before_the_settings() {
        let (mut far, _streams) = served();
        let declared = super::super::frame::header(CMD_SYN, 1, 13);
        far.write_all(&declared).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far));
        let (cmd, sid, body) = answer
            .await
            .expect("the alert waited for the declared body");
        assert_eq!((cmd, sid), (CMD_ALERT, 0));
        assert_eq!(body, b"client did not send its settings");
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_server_sends_its_scheme_and_version_then_acks_each_stream() {
        let (mut far, mut streams) = served();
        far.write_all(&frame(CMD_SETTINGS, 0, b"v=2\nclient=t\npadding-md5=other"))
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut far).await,
            (CMD_UPDATE_PADDING, 0, b"stop=1".to_vec())
        );
        assert_eq!(
            read_frame(&mut far).await,
            (CMD_SERVER_SETTINGS, 0, b"v=2".to_vec())
        );

        far.write_all(&frame(CMD_SYN, 7, &[])).await.unwrap();
        far.write_all(&frame(CMD_PSH, 7, b"hello")).await.unwrap();
        let mut stream = streams.recv().await.unwrap();
        stream.handshake_success().await.unwrap();
        stream.write_all(b"back").await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_SYNACK, 7, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 7, b"back".to_vec()));
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");

        far.write_all(&frame(CMD_SYN, 7, &[])).await.unwrap();
        far.write_all(&frame(CMD_FIN, 7, &[])).await.unwrap();
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
        assert!(streams.try_recv().is_err());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_server_skips_the_ack_for_a_version_1_client_with_its_scheme() {
        let (mut far, mut streams) = served();
        let md5 = Padding::parse(b"stop=1").unwrap().md5;
        let settings = format!("v=1\npadding-md5={md5}");
        far.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        far.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut stream = streams.recv().await.unwrap();
        stream.handshake_success().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"x".to_vec()));
    }

    async fn read_buffer(
        stream: &mut super::super::stream::AnyTlsStream,
        options: ReadBufferOptions,
    ) -> StreamBuffer {
        use concord_common::Stream;

        poll_fn(|cx| stream.poll_read_buffer(cx, options))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_data_frame_reaches_the_relay_in_the_buffer_it_was_read_into() {
        use concord_common::Stream;
        use concord_common::stream_buffer::BufferRequirements;
        use std::task::Waker;

        let (near, mut far) = tokio::io::duplex(1 << 17);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = opened(&session, Vec::new()).await;
        let early: Vec<u8> = (0..MAX_FRAME).map(|i| i.to_le_bytes()[1]).collect();
        far.write_all(&frame(CMD_PSH, 1, &early)).await.unwrap();
        let writer = BufferRequirements {
            front: 16,
            rear: 4,
            ..Default::default()
        };
        let options = ReadBufferOptions::for_copy(stream.read_requirements(), writer).unwrap();

        let mut copied = vec![0];
        stream.read_exact(&mut copied).await.unwrap();
        while copied.len() < early.len() {
            let buffer = read_buffer(&mut stream, options).await;
            assert!(buffer.len() < MAX_FRAME);
            assert!(options.fits(&buffer));
            copied.extend_from_slice(buffer.as_slice());
        }
        assert_eq!(copied, early);

        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.poll_read_buffer(&mut cx, options).is_pending());
        let late: Vec<u8> = early.iter().rev().copied().collect();
        far.write_all(&frame(CMD_PSH, 1, &late)).await.unwrap();
        let handed = read_buffer(&mut stream, options).await;
        assert_eq!(handed.as_slice(), late);
        assert_eq!((handed.headroom(), handed.tailroom()), (16, 4));
        session.close();
    }

    async fn lent_stream() -> (
        Arc<Pool>,
        ClientSession,
        super::super::stream::AnyTlsStream,
        tokio::io::DuplexStream,
    ) {
        let (near, mut far) = tokio::io::duplex(1 << 17);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        assert!(pool.register(session.clone(), pool.ticket()));
        let mut stream = opened(&session, Vec::new()).await;
        for byte in *b"ab" {
            far.write_all(&frame(CMD_PSH, 1, &[byte])).await.unwrap();
            let mut got = [0];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
        }
        assert!(matches!(*lock(&session.reader), LentReader::Lent { .. }));
        (pool, session, stream, far)
    }

    #[tokio::test]
    async fn a_draining_stream_reads_with_the_lent_reader_until_it_writes() {
        let (_pool, session, mut stream, mut far) = lent_stream().await;
        let mut got = [0];
        far.write_all(&frame(CMD_HEART_REQUEST, 0, &[]))
            .await
            .unwrap();
        far.write_all(&frame(CMD_PSH, 1, b"c")).await.unwrap();
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, *b"c");
        assert!(matches!(*lock(&session.reader), LentReader::Lent { .. }));
        for expected in [CMD_SETTINGS, CMD_SYN, CMD_HEART_RESPONSE] {
            assert_eq!(read_frame(&mut far).await.0, expected);
        }

        stream.write_all(b"w").await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"w".to_vec()));
        for byte in *b"de" {
            far.write_all(&frame(CMD_PSH, 1, &[byte])).await.unwrap();
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
            assert!(!matches!(*lock(&session.reader), LentReader::Lent { .. }));
        }
        far.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_session_with_two_streams_keeps_its_reader() {
        let (mut peer, mut streams) = served();
        let md5 = Padding::parse(b"stop=1").unwrap().md5;
        let settings = format!("v=1\npadding-md5={md5}");
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        peer.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        let mut first = streams.recv().await.unwrap();
        let mut second = streams.recv().await.unwrap();
        let session = first.test_session();
        let mut got = [0];
        for byte in *b"abc" {
            peer.write_all(&frame(CMD_PSH, 1, &[byte])).await.unwrap();
            first.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
            assert!(!matches!(*lock(&session.reader), LentReader::Lent { .. }));
        }
        peer.write_all(&frame(CMD_PSH, 2, b"d")).await.unwrap();
        second.read_exact(&mut got).await.unwrap();
        assert_eq!(got, *b"d");
        session.close();
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_lent_reader_hands_a_frame_for_another_stream_back_intact() {
        let (mut peer, mut streams) = served();
        let md5 = Padding::parse(b"stop=1").unwrap().md5;
        let settings = format!("v=1\npadding-md5={md5}");
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut first = streams.recv().await.unwrap();
        let session = first.test_session();
        for letter in *b"ab" {
            peer.write_all(&frame(CMD_PSH, 1, &[letter])).await.unwrap();
            let mut body = [0; 1];
            first.read_exact(&mut body).await.unwrap();
            assert_eq!(body, [letter]);
        }
        assert!(matches!(*lock(&session.reader), LentReader::Lent { .. }));

        peer.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        peer.write_all(&frame(CMD_PSH, 2, b"second")).await.unwrap();
        peer.write_all(&frame(CMD_PSH, 1, b"first")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            let mut first_body = [0; 5];
            first.read_exact(&mut first_body).await.unwrap();
            let mut second = streams.recv().await.unwrap();
            let mut second_body = [0; 6];
            second.read_exact(&mut second_body).await.unwrap();
            assert_eq!(&first_body, b"first");
            assert_eq!(&second_body, b"second");
            assert!(matches!(*lock(&session.reader), LentReader::Home));
        })
        .await
        .expect("the lent reader must return the other stream's frame before reading on");
    }

    #[tokio::test]
    async fn a_frame_read_partly_by_a_dropped_stream_is_finished_by_the_session() {
        use std::pin::Pin;
        use std::task::Waker;
        use tokio::io::AsyncRead;

        let (pool, session, mut stream, mut far) = lent_stream().await;
        let late = frame(CMD_PSH, 1, &[0x5a; 100]);
        far.write_all(&late[..50]).await.unwrap();
        let mut input = [0; 1];
        let mut read = tokio::io::ReadBuf::new(&mut input);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut read)
                .is_pending()
        );
        drop(stream);
        far.write_all(&late[50..]).await.unwrap();
        let next = pool.take_idle().unwrap();
        assert_eq!(next.client_seq(), session.client_seq());
        let mut stream = opened(&next, Vec::new()).await;
        far.write_all(&frame(CMD_PSH, 2, b"next")).await.unwrap();
        let mut got = [0; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"next");
    }

    #[tokio::test]
    async fn a_lost_connection_ends_a_stream_reading_with_the_lent_reader() {
        let (_pool, session, mut stream, far) = lent_stream().await;
        let reading = tokio::spawn(async move { stream.read(&mut [0; 4]).await });
        tokio::task::yield_now().await;
        drop(far);
        let err = reading.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn large_stream_writes_preserve_payload_across_frame_boundaries() {
        for size in [
            65529,
            65530,
            65535,
            65536,
            131072,
            (OUT_QUEUE + 1) * MAX_FRAME + 37,
        ] {
            let (near, mut far) = tokio::io::duplex(1024);
            let pool = Pool::new(false, 0, crate::testing::test_tasks());
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let session = Session::start(Box::new(near), 1, &pool, padding, "");
            assert!(pool.register(session.clone(), pool.ticket()));
            let mut stream = opened(&session, Vec::new()).await;
            let data: Vec<u8> = (0..size).map(|i| i.to_le_bytes()[0]).collect();
            tokio::join!(
                async {
                    stream.write_all(&data).await.unwrap();
                },
                async {
                    let (cmd, sid, _) = read_frame(&mut far).await;
                    assert_eq!((cmd, sid), (CMD_SETTINGS, 0));
                    assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
                    let mut got = Vec::new();
                    while got.len() < data.len() {
                        let (cmd, sid, body) = read_frame(&mut far).await;
                        assert_eq!((cmd, sid), (CMD_PSH, 1));
                        assert_eq!(body.len(), (data.len() - got.len()).min(MAX_FRAME));
                        got.extend_from_slice(&body);
                    }
                    assert_eq!(got, data);
                }
            );
            session.close();
        }
    }

    #[tokio::test]
    async fn the_halves_work_at_once_and_the_stream_ends_with_the_last_one() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "meta");
        assert!(pool.register(session.clone(), pool.ticket()));
        let stream: BoxStream = Box::new(opened(&session, Vec::new()).await);
        let (mut read, mut write) = stream.into_split();
        let reader = tokio::spawn(async move {
            let mut got = [0u8; 5];
            read.read_exact(&mut got).await.unwrap();
            (got, read)
        });
        write.write_all(b"hello").await.unwrap();
        for expected in [CMD_SETTINGS, CMD_SYN] {
            assert_eq!(read_frame(&mut far).await.0, expected);
        }
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"hello".to_vec()));
        far.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        far.write_all(&frame(CMD_PSH, 1, b"world")).await.unwrap();
        let (got, read) = reader.await.unwrap();
        assert_eq!(&got, b"world");
        drop(write);
        assert!(pool.take_idle().is_none());
        drop(read);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 1, Vec::new()));
        assert_eq!(pool.take_idle().map(|idle| idle.client_seq()), Some(1));
    }

    #[tokio::test]
    async fn a_refused_stream_reports_the_servers_message() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = opened(&session, Vec::new()).await;
        far.write_all(&frame(CMD_SYNACK, 1, b"dial failed"))
            .await
            .unwrap();
        let err = stream.read(&mut [0u8; 4]).await.unwrap_err();
        assert_eq!(err.to_string(), "remote: dial failed");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(matches!(
            concord_common::CoreError::of(&err),
            Some(concord_common::CoreError::TargetRefused(_))
        ));
    }

    #[tokio::test]
    async fn a_closed_connection_ends_the_session_and_its_streams() {
        let (near, far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = opened(&session, Vec::new()).await;
        drop(far);
        assert!(stream.read(&mut [0u8; 4]).await.is_err());
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn a_stream_open_with_destination_preserves_padding_then_combines_syn_and_head() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(
            Padding::parse(b"stop=4\n1=120-120\n2=20-20\n3=30-30").unwrap(),
        ));
        let session = Session::start(Box::new(near), 1, &pool, padding, "m");
        assert!(pool.register(session.clone(), pool.ticket()));

        let first = opened(&session, b"dest1".to_vec()).await;
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"dest1".to_vec()));
        assert_eq!(read_frame(&mut far).await.0, CMD_WASTE);
        drop(first);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await.0, CMD_WASTE);

        let second = opened(&session, b"dest2".to_vec()).await;
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 2, Vec::new()));
        assert_eq!(read_frame(&mut far).await.0, CMD_WASTE);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 2, b"dest2".to_vec()));
        drop(second);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 2, Vec::new()));

        let third = opened(&session, b"dest3".to_vec()).await;
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 3, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 3, b"dest3".to_vec()));
        drop(third);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 3, Vec::new()));
        session.close();
    }

    #[tokio::test]
    async fn a_remote_fin_does_not_block_the_session_reader_behind_a_queued_frame() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        assert!(pool.register(session.clone(), pool.ticket()));

        let mut first = opened(&session, b"d1".to_vec()).await;
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"d1".to_vec()));

        far.write_all(&frame(CMD_PSH, 1, b"first")).await.unwrap();
        far.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();

        let reused = loop {
            if let Some(idle) = pool.take_idle() {
                break idle;
            }
            tokio::task::yield_now().await;
        };
        let mut second = opened(&reused, b"d2".to_vec()).await;
        far.write_all(&frame(CMD_PSH, 2, b"second")).await.unwrap();
        let mut got_second = [0u8; 6];
        second.read_exact(&mut got_second).await.unwrap();
        assert_eq!(&got_second, b"second");

        let mut got_first = [0u8; 5];
        first.read_exact(&mut got_first).await.unwrap();
        assert_eq!(&got_first, b"first");
        assert_eq!(first.read(&mut got_first).await.unwrap(), 0);
        session.close();
    }

    #[tokio::test]
    async fn a_vectored_open_handles_short_writes() {
        use std::io::IoSlice;
        use std::pin::Pin;
        use tokio::io::AsyncWrite;

        struct ShortVectored {
            written: Arc<Mutex<Vec<u8>>>,
            limit: usize,
        }

        impl AsyncWrite for ShortVectored {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let take = buf.len().min(self.limit);
                lock(&self.written).extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }

            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let mut left = self.limit;
                let mut total = 0;
                let mut out = lock(&self.written);
                for slice in bufs {
                    if left == 0 {
                        break;
                    }
                    let take = slice.len().min(left);
                    out.extend_from_slice(&slice[..take]);
                    left -= take;
                    total += take;
                }
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let written = Arc::new(Mutex::new(Vec::new()));
        let mut writer = FrameWriter {
            sink: Box::new(ShortVectored {
                written: written.clone(),
                limit: 3,
            }),
            framer: Framer {
                buffering: false,
                buffer: Vec::new(),
                padding_on: false,
                counter: 0,
                padding: Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap())),
            },
        };
        let (gate, _peer, _ctrl) = make_gate_stream();
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let session = Session::start(
            Box::new(gate),
            1,
            &pool,
            Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap())),
            "test",
        );
        writer
            .send_payload(Payload::Open {
                sid: 7,
                head: b"dest-addr".to_vec(),
                client: session,
            })
            .await
            .unwrap();
        let mut expected = frame(CMD_SYN, 7, &[]);
        expected.extend_from_slice(&frame(CMD_PSH, 7, b"dest-addr"));
        assert_eq!(*lock(&written), expected);
    }

    struct GateWrite {
        written: Arc<Mutex<Vec<u8>>>,
        written_notify: Arc<Notify>,
        block_write: Arc<AtomicBool>,
        partial_then_block: Arc<std::sync::atomic::AtomicUsize>,
        fail_shutdown: Arc<AtomicBool>,
        write_entered: Arc<Notify>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
    }

    impl tokio::io::AsyncWrite for GateWrite {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.block_write.load(Ordering::Acquire) {
                *lock(&self.write_waker) = Some(cx.waker().clone());
                self.write_entered.notify_one();
                return Poll::Pending;
            }
            let limit = self.partial_then_block.swap(0, Ordering::AcqRel);
            let take = if limit > 0 && buf.len() > limit {
                self.block_write.store(true, Ordering::Release);
                limit
            } else {
                buf.len()
            };
            lock(&self.written).extend_from_slice(&buf[..take]);
            self.written_notify.notify_waiters();
            Poll::Ready(Ok(take))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if self.fail_shutdown.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "shutdown failed",
                )));
            }
            Poll::Ready(Ok(()))
        }
    }

    struct GateRead {
        inner: tokio::io::DuplexStream,
        read_bytes: Arc<std::sync::atomic::AtomicUsize>,
        #[cfg(feature = "server")]
        max_read_buf: Arc<std::sync::atomic::AtomicUsize>,
        read_notify: Arc<Notify>,
    }

    impl tokio::io::AsyncRead for GateRead {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            #[cfg(feature = "server")]
            self.max_read_buf
                .fetch_max(buf.remaining(), Ordering::AcqRel);
            let before = buf.filled().len();
            let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            let got = buf.filled().len() - before;
            if got > 0 {
                self.read_bytes.fetch_add(got, Ordering::AcqRel);
                self.read_notify.notify_waiters();
            }
            res
        }
    }

    struct GateStream<W = GateWrite> {
        read: GateRead,
        write: W,
    }

    impl<W: Unpin> tokio::io::AsyncRead for GateStream<W> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
        }
    }

    impl<W: AsyncWrite + Unpin> tokio::io::AsyncWrite for GateStream<W> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.write).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
        }
    }

    impl<W: AsyncWrite + Send + Unpin + 'static> concord_common::Stream for GateStream<W> {
        fn into_split(self: Box<Self>) -> (BoxRead, concord_common::BoxWrite) {
            (Box::new(self.read), Box::new(self.write))
        }
    }

    struct GateControl {
        written: Arc<Mutex<Vec<u8>>>,
        written_notify: Arc<Notify>,
        read_bytes: Arc<std::sync::atomic::AtomicUsize>,
        #[cfg(feature = "server")]
        max_read_buf: Arc<std::sync::atomic::AtomicUsize>,
        read_notify: Arc<Notify>,
        block_write: Arc<AtomicBool>,
        partial_then_block: Arc<std::sync::atomic::AtomicUsize>,
        fail_shutdown: Arc<AtomicBool>,
        write_entered: Arc<Notify>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
    }

    impl GateControl {
        fn unblock_write(&self) {
            self.block_write.store(false, Ordering::Release);
            if let Some(waker) = lock(&self.write_waker).take() {
                waker.wake();
            }
        }

        async fn wait_read_bytes(&self, target: usize) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let notified = self.read_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.read_bytes.load(Ordering::Acquire) >= target {
                        return;
                    }
                    notified.await;
                }
            })
            .await
            .expect("reader did not consume expected byte count");
        }
    }

    fn make_gate_stream() -> (GateStream, tokio::io::DuplexStream, GateControl) {
        let (client_read, peer_write) = tokio::io::duplex(4096);
        let written = Arc::new(Mutex::new(Vec::new()));
        let written_notify = Arc::new(Notify::new());
        let read_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        #[cfg(feature = "server")]
        let max_read_buf = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let read_notify = Arc::new(Notify::new());
        let block_write = Arc::new(AtomicBool::new(false));
        let partial_then_block = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail_shutdown = Arc::new(AtomicBool::new(false));
        let write_entered = Arc::new(Notify::new());
        let write_waker = Arc::new(Mutex::new(None));
        let stream = GateStream {
            read: GateRead {
                inner: client_read,
                read_bytes: read_bytes.clone(),
                #[cfg(feature = "server")]
                max_read_buf: max_read_buf.clone(),
                read_notify: read_notify.clone(),
            },
            write: GateWrite {
                written: written.clone(),
                written_notify: written_notify.clone(),
                block_write: block_write.clone(),
                partial_then_block: partial_then_block.clone(),
                fail_shutdown: fail_shutdown.clone(),
                write_entered: write_entered.clone(),
                write_waker: write_waker.clone(),
            },
        };
        let ctrl = GateControl {
            written,
            written_notify,
            read_bytes,
            #[cfg(feature = "server")]
            max_read_buf,
            read_notify,
            block_write,
            partial_then_block,
            fail_shutdown,
            write_entered,
            write_waker,
        };
        (stream, peer_write, ctrl)
    }

    /// A stream with its `SYN` queued, for a test of what follows that.
    async fn opened(session: &ClientSession, head: Vec<u8>) -> super::super::stream::AnyTlsStream {
        let mut stream = session.open_stream(head).unwrap();
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        stream
    }

    fn start_pooled(conn: BoxStream, seq: u64, tasks: &Tasks) -> (Arc<Pool>, ClientSession) {
        let pool = Pool::new(false, 0, tasks.clone());
        let ticket = pool.ticket();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(conn, seq, &pool, padding, "test");
        assert!(pool.register(session.clone(), ticket));
        (pool, session)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_shutdown_returns_clean_eof_to_parked_split_reader_and_drops_in_flight_frame() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (gate, mut peer, _ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(gate), 1, &tasks);
        let stream = opened(&session, b"hdr".to_vec()).await;
        let (mut read_half, mut write_half) = Box::new(stream).into_split();

        let mut buf = [0u8; 32];
        let mut read_fut = Box::pin(read_half.read(&mut buf));
        poll_fn(|cx| {
            assert!(
                read_fut.as_mut().poll(cx).is_pending(),
                "split reader must park on empty RX queue before local shutdown"
            );
            Poll::Ready(())
        })
        .await;

        write_half.shutdown().await.unwrap();
        peer.write_all(&frame(CMD_PSH, 1, b"post-close"))
            .await
            .unwrap();
        peer.flush().await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), read_fut)
            .await
            .expect("parked split reader hung after local shutdown")
            .expect("parked split reader must see clean Ok(0) EOF, never ConnectionReset");
        assert_eq!(n, 0);
        session.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session tasks did not exit");
    }

    #[tokio::test]
    async fn parent_tasks_cancel_closes_session_unblocks_live_read_half_and_drops_io() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 7, &tasks);
        let stream = opened(&session, b"hdr".to_vec()).await;
        let (mut read_half, mut write_half) = Box::new(stream).into_split();

        write_half.write_all(b"ping").await.unwrap();
        let mut init_buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut init_buf))
            .await
            .expect("peer did not receive initial traffic")
            .unwrap();
        assert!(n > 0);

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("parent cancel did not exit session tasks");

        assert!(
            session.is_closed(),
            "SessionCloseGuard must close session on parent cancel"
        );
        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(2), read_half.read(&mut buf))
            .await
            .expect("surviving read_half hung after parent cancel")
            .expect_err("surviving read_half must see ConnectionReset after parent cancel");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if peer.read(&mut buf).await.unwrap() == 0 {
                    break;
                }
            }
        })
        .await
        .expect("peer did not see EOF after parent cancel (writer leaked in Session)");
        assert!(
            peer.write_all(b"x").await.is_err(),
            "peer write must fail after parent cancel (reader leaked in Session)"
        );
    }

    #[tokio::test]
    async fn a_stream_dropped_while_its_syn_waits_for_the_queue_sends_nothing() {
        let (gate, _peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let (_pool, session) = start_pooled(Box::new(gate), 11, &crate::testing::test_tasks());

        // The first stream's SYN holds the writer in the sink and its data the queue's place.
        let mut first = session.open_stream(b"first".to_vec()).unwrap();
        first.write_all(b"fill-queue").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while session.out.capacity() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the queue never filled");

        let mut second = session.open_stream(b"dst".to_vec()).unwrap();
        let mut writing = Box::pin(second.write_all(b"data"));
        poll_fn(|cx| {
            assert!(writing.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(writing);
        drop(second);

        assert!(!session.is_closed());
        assert!(!lock(&session.streams).map.contains_key(&2));
        ctrl.unblock_write();
        first.write_all(b"after").await.unwrap();
        let mut cursor = 0;
        loop {
            let frames = collect_through_frame(&ctrl, &mut cursor, CMD_PSH, 1).await;
            if frames.last().is_some_and(|(.., body)| body == b"after") {
                break;
            }
        }
        let frames = parse_wire_frames(&lock(&ctrl.written));
        assert!(frames.iter().all(|(_, sid, _)| *sid != 2), "{frames:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn closing_a_session_reclaims_the_armed_watchdog_and_transport() {
        let (_pool, session, mut peer, ctrl, mut cursor, tracker) = settle_pooled_v2(12).await;
        let _stream = opened(&session, b"dst2".to_vec()).await;
        wait_for_syn(&ctrl, &mut cursor, 2).await;
        assert_eq!(
            tracker.len(),
            4,
            "the production writer must have armed the watchdog"
        );
        session.close();
        assert!(session.open_stream(b"after-close".to_vec()).is_err());
        tracker.close();
        tokio::time::timeout(Duration::from_secs(1), tracker.wait())
            .await
            .expect("session and watchdog must exit before the watchdog deadline");
        assert_eq!(Arc::strong_count(&ctrl.written), 1);
        assert!(peer.write_all(b"after-close").await.is_err());
    }

    #[tokio::test]
    async fn late_refusal_after_close_sends_no_duplicate_fin() {
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 13, &tasks);
        let stream = opened(&session, b"hdr".to_vec()).await;
        drop(stream);
        peer.write_all(&frame(CMD_SYNACK, 1, b"late-err"))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_HEART_REQUEST, 0, &[]))
            .await
            .unwrap();
        peer.flush().await.unwrap();

        let mut received = Vec::new();
        let mut fin_count = 0usize;
        let mut saw_heart_resp = false;
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut tmp = [0u8; 256];
            while !saw_heart_resp {
                let n = peer.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&tmp[..n]);
                let mut pos = 0;
                fin_count = 0;
                while pos + HEADER <= received.len() {
                    let cmd = received[pos];
                    let len =
                        usize::from(u16::from_be_bytes([received[pos + 5], received[pos + 6]]));
                    let body_len = match cmd {
                        CMD_PSH | CMD_SYNACK | CMD_WASTE | CMD_SETTINGS | CMD_ALERT
                        | CMD_UPDATE_PADDING | CMD_SERVER_SETTINGS => len,
                        _ => 0,
                    };
                    if pos + HEADER + body_len > received.len() {
                        break;
                    }
                    if cmd == CMD_FIN {
                        fin_count += 1;
                    } else if cmd == CMD_HEART_RESPONSE {
                        saw_heart_resp = true;
                    }
                    pos += HEADER + body_len;
                }
            }
        })
        .await
        .expect("did not receive heartbeat response after late SYNACK refusal");
        assert_eq!(
            fin_count, 1,
            "late CMD_SYNACK refusal after local close must not emit a duplicate CMD_FIN"
        );
        session.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pooled session tasks did not exit");
    }

    #[tokio::test]
    async fn pre_poll_parent_cancel_closes_session_before_first_poll() {
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        token.cancel();
        let tasks = Tasks::current(tracker.clone(), token);
        let pool = Pool::new(false, 0, tasks);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(client), 14, &pool, padding, "test");
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pre-cancelled session tasks did not finish");
        assert!(
            session.is_closed(),
            "SessionCloseGuard moved into future before spawn must close session on pre-poll cancel"
        );
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buf))
            .await
            .expect("peer read hung")
            .unwrap();
        assert_eq!(
            n, 0,
            "peer must see EOF when write_loop is dropped pre-poll"
        );
        assert!(
            peer.write_all(b"x").await.is_err(),
            "peer write must fail when read_loop is dropped pre-poll"
        );
    }

    #[tokio::test]
    async fn parent_tasks_cancel_with_lent_reader_closes_session_and_drops_reader() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 15, &tasks);
        let stream = opened(&session, Vec::new()).await;
        let (mut read_half, _write_half) = Box::new(stream).into_split();

        peer.write_all(&frame(CMD_PSH, 1, b"a")).await.unwrap();
        peer.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let n1 = read_half.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"a");
        peer.write_all(&frame(CMD_PSH, 1, b"b")).await.unwrap();
        peer.flush().await.unwrap();
        let n2 = read_half.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"b");
        assert!(
            matches!(*lock(&session.reader), LentReader::Lent { .. }),
            "reader must be lent before parent cancel"
        );

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("lent-reader session tasks did not exit on parent cancel");
        assert!(session.is_closed());
        assert!(matches!(*lock(&session.reader), LentReader::Home));
        let err = read_half.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(peer.write_all(b"x").await.is_err());
    }

    #[tokio::test]
    async fn parent_tasks_cancel_with_shared_writer_closes_session_and_drops_writer() {
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 16, &tasks);
        let mut stream = opened(&session, b"hdr".to_vec()).await;

        let reader_task = tokio::spawn(async move {
            let mut discard = [0u8; 256];
            while let Ok(n) = peer.read(&mut discard).await {
                if n == 0 {
                    return peer;
                }
            }
            peer
        });

        for payload in [b"first-owned".as_slice(), b"second-owned".as_slice()] {
            let mut sb = relay_buffer(HEADER, payload);
            write_buffer(&mut stream, &mut sb).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.writer).is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("FrameWriter never moved into shared session.writer slot");

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("shared-writer session tasks did not exit on parent cancel");
        assert!(session.is_closed());
        assert!(
            lock(&session.writer).is_none(),
            "shared writer must be dropped on parent cancel"
        );
        let mut peer = tokio::time::timeout(Duration::from_secs(2), reader_task)
            .await
            .expect("peer never saw EOF after parent cancel with shared writer")
            .unwrap();
        assert!(peer.write_all(b"x").await.is_err());
        let write_err = stream.write_all(b"after-cancel").await.unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);
    }

    fn parse_wire_frames(raw: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
        let mut parsed = Vec::new();
        let mut pos = 0;
        while pos + HEADER <= raw.len() {
            let cmd = raw[pos];
            let sid = u32::from_be_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]);
            let len = usize::from(u16::from_be_bytes([raw[pos + 5], raw[pos + 6]]));
            if pos + HEADER + len > raw.len() {
                break;
            }
            parsed.push((cmd, sid, raw[pos + HEADER..pos + HEADER + len].to_vec()));
            pos += HEADER + len;
        }
        parsed
    }

    async fn collect_until_frame(
        ctrl: &GateControl,
        cursor: &mut usize,
        target_cmd: u8,
        target_sid: u32,
    ) -> Vec<(u8, u32, Vec<u8>)> {
        let mut frames = collect_through_frame(ctrl, cursor, target_cmd, target_sid).await;
        frames.pop();
        frames
    }

    async fn collect_through_frame(
        ctrl: &GateControl,
        cursor: &mut usize,
        target_cmd: u8,
        target_sid: u32,
    ) -> Vec<(u8, u32, Vec<u8>)> {
        let mut parsed = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let notified = ctrl.written_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let frames = parse_wire_frames(&lock(&ctrl.written)[*cursor..]);
                for (cmd, sid, body) in frames {
                    *cursor += HEADER + body.len();
                    parsed.push((cmd, sid, body));
                    if cmd == target_cmd && sid == target_sid {
                        return;
                    }
                }
                notified.await;
            }
        })
        .await
        .expect("did not observe target frame on wire");
        parsed
    }

    async fn collect_until_heart(
        ctrl: &GateControl,
        cursor: &mut usize,
        heart_sid: u32,
    ) -> Vec<(u8, u32, Vec<u8>)> {
        collect_until_frame(ctrl, cursor, CMD_HEART_RESPONSE, heart_sid).await
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn server_refuses_a_sid_not_above_the_highest_it_has_taken() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        Session::start_server(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 200, &[]))
            .await
            .unwrap();
        let mut s2 = acc_rx.recv().await.unwrap();
        let session = s2.test_session();
        let mut cursor = 0;
        let opened = collect_until_heart(&ctrl, &mut cursor, 200).await;
        assert!(
            opened.iter().all(|(cmd, _, _)| *cmd != CMD_FIN),
            "a repeated SYN of an open stream is ignored: {opened:?}"
        );

        // Stream 2's data is still queued when the peer closes it and names the id again.
        ctrl.block_write.store(true, Ordering::Release);
        let entered = ctrl.write_entered.notified();
        tokio::pin!(entered);
        entered.as_mut().enable();
        s2.write_all(b"old-data").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered)
            .await
            .expect("old data did not reach the writer");
        client.write_all(&frame(CMD_FIN, 2, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 2, b"refused"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 3, b"live-3"))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.streams).open_entry(2).is_some() || session.out.capacity() > 0 {
                assert!(acc_rx.try_recv().is_err(), "SYN(2) must not open again");
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("FIN(2)+SYN(2) was not processed");
        ctrl.unblock_write();
        let mut s3 = acc_rx.recv().await.unwrap();
        let mut buf = [0u8; 16];
        let n = s3.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"live-3");
        s3.write_all(b"reply-3").await.unwrap();

        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 201, &[]))
            .await
            .unwrap();
        let mut frames = collect_until_heart(&ctrl, &mut cursor, 201).await;
        frames.retain(|(cmd, _, _)| *cmd == CMD_PSH || *cmd == CMD_FIN);
        assert_eq!(
            frames,
            vec![
                (CMD_PSH, 2, b"old-data".to_vec()),
                (CMD_FIN, 2, Vec::new()),
                (CMD_PSH, 3, b"reply-3".to_vec()),
                (CMD_FIN, 1, Vec::new()),
            ]
        );
        assert!(acc_rx.try_recv().is_err());
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_finished_stream_answers_only_its_synack_and_leaves_the_lent_reader_to_its_owner() {
        use tokio_util::task::TaskTracker;

        let (gate, mut client, ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        Session::start_server(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |stream| {
                let _ = acc_tx.send(stream);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        for sid in 1..=3 {
            client.write_all(&frame(CMD_SYN, sid, &[])).await.unwrap();
        }
        client
            .write_all(&frame(CMD_HEART_REQUEST, 100, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let mut s2 = acc_rx.recv().await.unwrap();
        let mut s3 = acc_rx.recv().await.unwrap();
        let session = s1.test_session();
        let mut wire_cursor = 0usize;
        let _handshake = collect_until_heart(&ctrl, &mut wire_cursor, 100).await;
        let mut buf = [0u8; 32];

        // The peer sends stream 1 its request and closes it before the server answers: the
        // request is still read, the SYNACK still sent as sing-anytls sends it, and the drop
        // sends nothing more.
        client
            .write_all(&frame(CMD_PSH, 1, b"early"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 101, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();
        let after_fin = collect_until_heart(&ctrl, &mut wire_cursor, 101).await;
        assert!(after_fin.is_empty(), "{after_fin:?}");
        let mut early = Vec::new();
        s1.read_to_end(&mut early).await.unwrap();
        assert_eq!(early, b"early");
        s1.handshake_success()
            .await
            .expect("a stream its peer finished still answers its SYNACK");
        drop(s1);

        // Warm stream 3 into continued owned direct-write mode.
        let mut warm1 = relay_buffer(HEADER, b"w1");
        assert_eq!(write_buffer(&mut s3, &mut warm1).await.unwrap(), 2);
        let mut warm2 = relay_buffer(HEADER, b"w2");
        assert_eq!(write_buffer(&mut s3, &mut warm2).await.unwrap(), 2);
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.writer).is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("server session did not publish shared writer for continued owned write");
        let mut post_close_cursor = lock(&ctrl.written).len();
        let between_frames =
            parse_wire_frames(&lock(&ctrl.written)[wire_cursor..post_close_cursor]);
        let stream_1: Vec<_> = between_frames
            .iter()
            .filter(|(_, sid, _)| *sid == 1)
            .collect();
        assert_eq!(
            stream_1,
            [&(CMD_SYNACK, 1, Vec::new())],
            "closed stream 1 must emit its SYNACK only: {between_frames:?}"
        );

        client.write_all(&frame(CMD_FIN, 3, &[])).await.unwrap();
        client.write_all(&frame(CMD_FIN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 102, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();
        let _ = collect_until_heart(&ctrl, &mut post_close_cursor, 102).await;

        let mut owned = relay_buffer(HEADER, b"old-owned");
        let o_res = write_buffer(&mut s3, &mut owned).await;
        assert_eq!(
            o_res
                .expect_err("closed old owned write must fail with BrokenPipe")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            owned.as_slice(),
            b"old-owned",
            "stale owned write must keep caller payload without prepended AnyTLS header"
        );
        assert!(owned.headroom() >= HEADER);
        drop(s3);

        let q_res = s2.write_all(b"old-queued").await;
        assert_eq!(
            q_res
                .expect_err("closed old queued write must fail consistently with owned write")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(!session.is_closed());
        drop(s2);

        client
            .write_all(&frame(CMD_HEART_REQUEST, 103, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();
        let frames = collect_until_heart(&ctrl, &mut post_close_cursor, 103).await;
        assert!(
            frames.is_empty(),
            "closed streams must emit nothing: {frames:?}"
        );

        // A foreign open Flow cannot steal or return the reader lent to stream 4.
        client.write_all(&frame(CMD_SYN, 4, &[])).await.unwrap();
        client.flush().await.unwrap();
        let mut s4 = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server did not accept stream 4")
            .unwrap();
        let s4_flow = lock(&session.streams)
            .open_entry(4)
            .expect("stream 4 missing")
            .flow
            .clone();
        for msg in [b"warm-lent-1".as_slice(), b"warm-lent-2", b"lent-3"] {
            client.write_all(&frame(CMD_PSH, 4, msg)).await.unwrap();
            client.flush().await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(2), s4.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], msg);
        }
        assert!(matches!(
            &*lock(&session.reader),
            LentReader::Lent { flow, .. } if Arc::ptr_eq(flow, &s4_flow)
        ));
        let foreign = Arc::new(Flow::default());
        session.give_back(&foreign);
        let stolen = poll_fn(|cx| Poll::Ready(session.poll_lent(cx, 4, &foreign))).await;
        assert!(matches!(stolen, Poll::Ready(None)));
        assert!(matches!(
            &*lock(&session.reader),
            LentReader::Lent { flow, .. } if Arc::ptr_eq(flow, &s4_flow)
        ));

        drop(s4);
        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server session tasks did not exit");
    }

    #[tokio::test]
    async fn last_stream_close_under_sustained_write_backpressure_reclaims_session() {
        use tokio_util::task::TaskTracker;

        let (gate, _far, ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let pool = Pool::new(false, 0, tasks.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let ticket = pool.ticket();
        let session = Session::start(Box::new(gate), 1, &pool, padding, "");
        assert!(pool.register(session.clone(), ticket));

        let mut stream = opened(&session, b"hello".to_vec()).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while session.out.capacity() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("initial open did not drain");

        // Create sustained write backpressure: block GateWrite and saturate OUT_QUEUE.
        ctrl.block_write.store(true, Ordering::Release);
        stream.write_all(b"block-writer").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), ctrl.write_entered.notified())
            .await
            .expect("write_loop did not block in GateWrite");
        stream.write_all(b"fill-queue").await.unwrap();
        assert_eq!(session.out.capacity(), 0);

        pool.start_cleaner(Duration::from_millis(15), Duration::from_millis(25));

        // Close and drop the last user stream while write backpressure persists indefinitely.
        stream.shutdown().await.unwrap();
        drop(stream);

        assert!(
            !session.is_closed(),
            "reusable session should enter idle before cleaner timeout"
        );
        assert_eq!(
            pool.idle_count(),
            1,
            "reusable session must enter pool.idle immediately despite write backpressure"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !session.is_closed() || pool.session_count() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("idle cleaner did not reap reusable session under sustained write backpressure");

        ctrl.unblock_write();
        token.cancel();
        drop(pool);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session tasks did not exit");
    }

    const SLACK: Duration = Duration::from_millis(100);

    /// The write half, beside the read half that keeps a split stream's other side alive.
    fn writing_end(
        stream: super::super::stream::AnyTlsStream,
        split: bool,
    ) -> (Option<concord_common::BoxRead>, concord_common::BoxWrite) {
        use concord_common::Stream as _;

        if split {
            let (reader, writer) = Box::new(stream).into_split();
            (Some(reader), writer)
        } else {
            (None, Box::new(stream))
        }
    }

    /// One frame on the stalled wire and one filling the queue.
    async fn fill_the_queue(writer: &mut concord_common::BoxWrite, ctrl: &GateControl) {
        ctrl.block_write.store(true, Ordering::Release);
        writer.write_all(b"tail-1").await.unwrap();
        ctrl.write_entered.notified().await;
        writer.write_all(b"tail-2").await.unwrap();
    }

    /// A full queue, and a given-up write in line behind it.
    async fn leave_a_cancelled_write(writer: &mut concord_common::BoxWrite, ctrl: &GateControl) {
        fill_the_queue(writer, ctrl).await;
        tokio::select! {
            biased;
            _ = writer.write_all(b"never") => panic!("the queue has no room"),
            () = std::future::ready(()) => {}
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_retired_client_session_sends_its_last_frames_before_closing() {
        for (writable_again, split) in [(true, false), (true, true), (false, false)] {
            let (gate, _far, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let pool = Pool::new(true, 0, tasks);
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let ticket = pool.ticket();
            let session = Session::start(Box::new(gate), 1, &pool, padding, "");
            assert!(pool.register(session.clone(), ticket));
            let stream = opened(&session, b"dst".to_vec()).await;
            while session.out.capacity() == 0 || lock(&ctrl.written).is_empty() {
                tokio::task::yield_now().await;
            }
            let cursor = lock(&ctrl.written).len();
            let (_reader, mut writer) = writing_end(stream, split);

            ctrl.block_write.store(true, Ordering::Release);
            leave_a_cancelled_write(&mut writer, &ctrl).await;
            let limit = tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT + SLACK;
            writer.shutdown().await.unwrap();
            assert!(!session.is_closed(), "the tail is still queued");
            assert!(pool.take_idle().is_none());

            if writable_again {
                ctrl.unblock_write();
                tokio::time::timeout_at(limit, session.die.cancelled())
                    .await
                    .unwrap();
                let frames = parse_wire_frames(&lock(&ctrl.written)[cursor..]);
                assert_eq!(
                    frames,
                    vec![
                        (CMD_PSH, 1, b"tail-1".to_vec()),
                        (CMD_PSH, 1, b"tail-2".to_vec()),
                        (CMD_FIN, 1, Vec::new()),
                    ]
                );
            } else {
                tokio::time::timeout_at(limit, session.die.cancelled())
                    .await
                    .expect("a stuck retiring session outlived the control write limit");
            }
            assert_eq!(pool.session_count(), 0);
            tracker.close();
            tracker.wait().await;
        }
    }

    #[cfg(feature = "server")]
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ending {
        Shutdown,
        PeerFin,
        PeerFinWhileWaiting,
        WriterDropped,
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn a_stream_that_stops_writing_leaves_the_queue_to_the_others() {
        use Ending::*;

        for ending in [Shutdown, PeerFin, PeerFinWhileWaiting, WriterDropped] {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tasks = Tasks::current(Default::default(), CancellationToken::new());
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
            Session::start_server(
                Box::new(gate),
                padding.clone(),
                &tasks,
                Box::new(move |s| {
                    let _ = acc_tx.send(s);
                }),
            );
            let settings = format!("v=2\npadding-md5={}", padding.load().md5);
            peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
            peer.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
            let first = acc_rx.recv().await.unwrap();
            let mut second = acc_rx.recv().await.unwrap();
            let session = first.test_session();
            while lock(&ctrl.written).is_empty() {
                tokio::task::yield_now().await;
            }
            let cursor = lock(&ctrl.written).len();
            let (_reader, mut writer) = writing_end(first, true);

            if ending == PeerFinWhileWaiting {
                fill_the_queue(&mut writer, &ctrl).await;
                let waiting = tokio::spawn(async move {
                    let result = writer.write_all(b"never").await;
                    (writer, result)
                });
                tokio::time::sleep(SLACK).await;
                peer.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
                let (kept, result) = tokio::time::timeout(SLACK, waiting)
                    .await
                    .expect("the waiting write was not woken")
                    .unwrap();
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
                writer = kept;
            } else {
                leave_a_cancelled_write(&mut writer, &ctrl).await;
            }
            let _kept = match ending {
                Shutdown => {
                    writer.shutdown().await.unwrap();
                    Some(writer)
                }
                PeerFin => {
                    peer.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
                    tokio::time::sleep(SLACK).await;
                    Some(writer)
                }
                PeerFinWhileWaiting => Some(writer),
                WriterDropped => {
                    drop(writer);
                    None
                }
            };
            ctrl.unblock_write();
            tokio::time::sleep(CONTROL_WRITE_TIMEOUT + SLACK).await;

            assert!(!session.is_closed(), "{ending:?}");
            tokio::time::timeout(SLACK, second.write_all(b"alive"))
                .await
                .unwrap_or_else(|_| panic!("{ending:?}: the other stream cannot write"))
                .unwrap();
            tokio::time::sleep(SLACK).await;
            let mut want = vec![
                (CMD_PSH, 1, b"tail-1".to_vec()),
                (CMD_PSH, 1, b"tail-2".to_vec()),
            ];
            if ending == Shutdown {
                want.push((CMD_FIN, 1, Vec::new()));
            }
            want.push((CMD_PSH, 2, b"alive".to_vec()));
            let frames = parse_wire_frames(&lock(&ctrl.written)[cursor..]);
            assert_eq!(frames, want, "{ending:?}");
            session.close();
        }
    }

    #[derive(Default)]
    struct Noted(AtomicBool);

    impl std::task::Wake for Noted {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn a_dropped_write_half_leaves_no_waiter_behind() {
        let (stream, _queue, _) = queued_stream();
        let (_reader, mut writer) = writing_end(stream, true);
        writer.write_all(b"full").await.unwrap();
        let noted = Arc::new(Noted::default());
        {
            let waker = std::task::Waker::from(noted.clone());
            let mut cx = Context::from_waker(&waker);
            let write = std::pin::Pin::new(&mut writer).poll_write(&mut cx, b"never");
            assert!(write.is_pending());
        }

        drop(writer);

        assert_eq!(Arc::strong_count(&noted), 1);
        assert!(
            !noted.0.load(Ordering::Acquire),
            "a writer that left was woken"
        );
    }

    /// Takes up to `takes` bytes of each write, none meaning `Pending`, and never flushes.
    #[cfg(feature = "server")]
    struct Short {
        takes: usize,
        got: Arc<Mutex<Vec<u8>>>,
    }

    #[cfg(feature = "server")]
    impl tokio::io::AsyncWrite for Short {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.takes == 0 {
                return Poll::Pending;
            }
            let take = self.takes.min(buf.len());
            lock(&self.got).extend_from_slice(&buf[..take]);
            Poll::Ready(Ok(take))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_frame_begun_inline_is_queued_before_the_stream_can_end() {
        let payload = [0x4d; 42];
        for (takes, refused) in [(16, false), (16, true), (42, false), (0, false)] {
            let (stream, mut queue, _) = queued_stream();
            let session = stream.test_session();
            let flow = lock(&session.streams).open_entry(1).unwrap().flow.clone();
            let got = Arc::new(Mutex::new(Vec::new()));
            let sink = Short {
                takes,
                got: got.clone(),
            };
            let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
            *lock(&session.writer) = Some(FrameWriter {
                sink: Box::new(sink),
                framer: Session::client_framer(&padding, ""),
            });
            std::future::poll_fn(|cx| flow.poll_place(cx, || session.sender()))
                .await
                .unwrap();
            let mut buffer = relay_buffer(HEADER, &payload);
            let mut cx = Context::from_waker(std::task::Waker::noop());

            let wrote = session
                .try_write_owned(&mut cx, 1, &flow, &mut buffer)
                .unwrap();
            let end = if refused {
                RemoteClose::Refused("no".into())
            } else {
                RemoteClose::Fin
            };
            session.finish_remote(1, end);

            assert!(matches!(wrote, OwnedWriteTry::Done), "{takes}");
            let Ok(Out::Payload(Payload::OwnedFrame {
                frame,
                writer: Some(_),
                ..
            })) = queue.try_recv()
            else {
                panic!("the rest of the frame was not queued: {takes}, {refused}");
            };
            assert_eq!([lock(&got).as_slice(), frame.as_slice()].concat(), payload);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_returned_by_the_peer_can_open_its_next_stream() {
        for refused in [false, true] {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let pool = Pool::new(false, 0, tasks);
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let ticket = pool.ticket();
            let session = Session::start(Box::new(gate), 1, &pool, padding, "");
            assert!(pool.register(session.clone(), ticket));
            let stream = opened(&session, b"dst".to_vec()).await;
            while session.out.capacity() == 0 || lock(&ctrl.written).is_empty() {
                tokio::task::yield_now().await;
            }
            let (_reader, mut writer) = writing_end(stream, false);
            leave_a_cancelled_write(&mut writer, &ctrl).await;

            let end = if refused {
                frame(CMD_SYNACK, 1, b"refused")
            } else {
                frame(CMD_FIN, 1, &[])
            };
            peer.write_all(&end).await.unwrap();
            tokio::time::sleep(SLACK).await;
            let next = pool.take_idle().expect("the session is reusable");
            ctrl.unblock_write();
            let mut second = next.open_stream(b"next".to_vec()).unwrap();
            tokio::time::timeout(SLACK, second.write_all(b"x"))
                .await
                .expect("the ended stream still held the queue")
                .unwrap();
            tokio::time::sleep(SLACK).await;
            let frames = parse_wire_frames(&lock(&ctrl.written));
            assert!(
                frames
                    .iter()
                    .any(|(cmd, sid, _)| (*cmd, *sid) == (CMD_SYN, 2))
            );
            session.close();
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_half_drop_seals_inbox_before_give_back_so_late_lend_rolls_back_and_heartbeat_works()
     {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (server_io, mut client) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        Session::start_server(
            Box::new(server_io),
            padding,
            &tasks,
            Box::new(move |stream| {
                let _ = acc_tx.send(stream);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.flush().await.unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server did not accept stream 1")
            .unwrap();
        let session = stream.test_session();
        let flow = lock(&session.streams)
            .open_entry(1)
            .expect("stream 1 missing")
            .flow
            .clone();

        // Keep WriteHalf alive while ReadHalf drops; warm one frame so `flow.draining == true`
        // while the reader is still `Home` in the session receive loop.
        let (mut read_half, _write_half) = Box::new(stream).into_split();
        client.write_all(&frame(CMD_PSH, 1, b"warm")).await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), read_half.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"warm");
        assert!(flow.draining.load(Ordering::Acquire));

        // Drop ReadHalf while WriteHalf stays alive; subsequent PSH + heartbeat must keep the
        // receive loop live without stranding LentReader.
        drop(read_half);
        client
            .write_all(&frame(CMD_PSH, 1, b"late-lend"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 77, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut reader = FrameReader::new(Box::new(client));
        async fn read_heart(reader: &mut FrameReader, expected: u32) {
            loop {
                let frame = poll_fn(|cx| {
                    reader.poll_frame(cx, |_| OnHeader::Take, |_| DataTarget::Read(None))
                })
                .await
                .expect("client frame read failed");
                if let Frame::Control {
                    cmd: CMD_HEART_RESPONSE,
                    sid,
                    ..
                } = frame
                    && sid == expected
                {
                    return;
                }
            }
        }
        tokio::time::timeout(Duration::from_secs(2), read_heart(&mut reader, 77))
            .await
            .expect("session receive loop stuck in reclaim after ReadHalf::drop");
        assert!(
            matches!(&*lock(&session.reader), LentReader::Home),
            "session reader must remain Home after ReadHalf::drop completes"
        );

        drop(_write_half);
        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server session tasks did not exit");
    }

    #[tokio::test]
    async fn non_payload_and_unknown_frames_discard_body_and_keep_sync() {
        let (mut writer, reader_side) = tokio::io::duplex(64 * 1024);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame(CMD_WASTE, 0, &[0xaa; 120]));
        wire.extend_from_slice(&frame(CMD_SYN, 1, &[0xbb; 13]));
        wire.extend_from_slice(&frame(CMD_HEART_REQUEST, 2, &[0xcc; 5000]));
        wire.extend_from_slice(&frame(99, 0, &[0xdd; 7000]));
        wire.extend_from_slice(&frame(CMD_FIN, 1, &[0xee; 9]));
        wire.extend_from_slice(&frame(CMD_PSH, 1, b"ok"));
        writer.write_all(&wire).await.unwrap();
        drop(writer);

        let mut reader = FrameReader::new(Box::new(reader_side));
        let f1 =
            poll_fn(|cx| reader.poll_frame(cx, |_| OnHeader::Take, |_| DataTarget::Read(None)))
                .await
                .unwrap();
        assert!(matches!(
            f1,
            Frame::Control {
                cmd: CMD_SYN,
                sid: 1,
                ref payload
            } if payload.is_empty()
        ));
        let f2 =
            poll_fn(|cx| reader.poll_frame(cx, |_| OnHeader::Take, |_| DataTarget::Read(None)))
                .await
                .unwrap();
        assert!(matches!(
            f2,
            Frame::Control {
                cmd: CMD_HEART_REQUEST,
                sid: 2,
                ref payload
            } if payload.is_empty()
        ));
        let f3 =
            poll_fn(|cx| reader.poll_frame(cx, |_| OnHeader::Take, |_| DataTarget::Read(None)))
                .await
                .unwrap();
        assert!(matches!(
            f3,
            Frame::Control {
                cmd: CMD_FIN,
                sid: 1,
                ref payload
            } if payload.is_empty()
        ));
        let f4 =
            poll_fn(|cx| reader.poll_frame(cx, |_| OnHeader::Take, |_| DataTarget::Read(None)))
                .await
                .unwrap();
        match f4 {
            Frame::Data { sid, payload } => {
                assert_eq!(sid, 1);
                assert_eq!(payload.as_slice(), b"ok");
            }
            Frame::Control { .. } => panic!("expected data frame after discarded frames"),
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn oversized_padding_scheme_loads_and_skips_update_padding_frame() {
        let mut scheme = String::from("stop=8000\n");
        for i in 0..7500 {
            scheme.push_str(&format!("{i}=10-20\n"));
        }
        assert!(scheme.len() > MAX_FRAME);
        let parsed = Padding::parse(scheme.as_bytes()).expect("oversized scheme should load");
        let padding = Arc::new(ArcSwap::from_pointee(parsed));

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let tasks = Tasks::current(Default::default(), Default::default());
        Session::start_server(Box::new(server), padding, &tasks, Box::new(|_| {}));
        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=other"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 7, &[]))
            .await
            .unwrap();

        let (cmd1, _, body1) = read_frame(&mut client).await;
        assert_eq!(cmd1, CMD_SERVER_SETTINGS);
        assert_eq!(body1, b"v=2");
        let (cmd2, sid2, body2) = read_frame(&mut client).await;
        assert_eq!(cmd2, CMD_HEART_RESPONSE);
        assert_eq!(sid2, 7);
        assert!(body2.is_empty());
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn blocked_write_control_flood_bounds_tasks_and_closes_after_control_timeout() {
        use tokio_util::task::TaskTracker;

        let (gate, mut peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        Session::start_server(Box::new(gate), padding, &tasks, Box::new(|_| {}));
        let baseline = tracker.len();

        let mut flood = frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=mismatch");
        for i in 1..=64u32 {
            flood.extend_from_slice(&frame(CMD_HEART_REQUEST, i, &[]));
        }
        peer.write_all(&flood).await.unwrap();
        ctrl.write_entered.notified().await;
        tokio::task::yield_now().await;

        assert_eq!(
            tracker.len(),
            baseline,
            "control replies must not spawn detached tasks under write backpressure"
        );
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), baseline);

        tokio::time::advance(Duration::from_millis(200)).await;
        tracker.close();
        tokio::time::timeout(Duration::from_millis(50), tracker.wait())
            .await
            .expect("control timeout must end the tracked session while writes are blocked");
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn stalled_data_write_closes_session_within_control_timeout_when_fin_waits() {
        use tokio_util::task::TaskTracker;

        let (gate, mut peer, ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        Session::start_server(
            Box::new(gate),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut stream = acc_rx.recv().await.unwrap();
        let session = stream.test_session();
        while lock(&ctrl.written).is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            lock(&ctrl.written).first().copied(),
            Some(CMD_SERVER_SETTINGS)
        );

        ctrl.block_write.store(true, Ordering::Release);
        stream.write_all(b"stalled-data").await.unwrap();
        ctrl.write_entered.notified().await;

        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
        assert!(
            !session.is_closed(),
            "stalled data without waiting control frames must not trip control timeout"
        );

        drop(stream);
        tokio::task::yield_now().await;
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(session.is_closed());
        ctrl.unblock_write();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(tracker.is_empty());
    }

    #[cfg(feature = "server")]
    #[test]
    fn server_stream_slots_follow_fin_channel_capacity() {
        let (fin_tx, _fin_rx) = mpsc::channel(1);
        let mut table = StreamTable::new(fin_tx);
        let make = || {
            (
                Entry::new(mpsc::channel(1).0, Arc::new(Flow::default())),
                (),
            )
        };
        assert!(matches!(
            table.accept_server_stream(1, make),
            AcceptStream::Accepted(())
        ));
        assert!(matches!(
            table.accept_server_stream(2, make),
            AcceptStream::Rejected
        ));
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn server_caps_concurrent_streams_and_rejects_excess_with_fin() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let tasks = Tasks::current(Default::default(), Default::default());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        Session::start_server(
            Box::new(server),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        client
            .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        let (cmd, _, _) = read_frame(&mut client).await;
        assert_eq!(cmd, CMD_SERVER_SETTINGS);

        let limit = concord_transport::MAX_INCOMING_STREAMS as u32;
        let mut syns = Vec::with_capacity(HEADER * limit as usize);
        for sid in 1..=limit {
            syns.extend_from_slice(&frame(CMD_SYN, sid, &[]));
        }
        client.write_all(&syns).await.unwrap();

        let mut held = Vec::with_capacity(limit as usize);
        for _ in 0..limit {
            held.push(acc_rx.recv().await.unwrap());
        }
        let session = held[0].test_session();
        assert_eq!(session.table_len(), limit as usize);

        client
            .write_all(&frame(CMD_SYN, limit + 1, &[]))
            .await
            .unwrap();
        let (cmd, sid, body) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut client))
                .await
                .expect("a SYN past the cap must get a FIN");
        assert_eq!(cmd, CMD_FIN);
        assert_eq!(sid, limit + 1);
        assert!(body.is_empty());
        assert!(acc_rx.try_recv().is_err());
        assert_eq!(session.table_len(), limit as usize);

        held.pop();
        let (fin_cmd, fin_sid, _) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut client))
                .await
                .expect("expected FIN for dropped stream");
        assert_eq!(fin_cmd, CMD_FIN);
        assert_eq!(fin_sid, limit);

        client
            .write_all(&frame(CMD_SYN, limit + 2, &[]))
            .await
            .unwrap();
        let admitted = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("a freed slot admits the next stream")
            .unwrap();
        assert_eq!(session.table_len(), limit as usize);
        assert!(lock(&session.streams).map.contains_key(&(limit + 2)));
        drop(admitted);
        drop(held);
    }

    #[tokio::test]
    async fn initial_client_settings_survives_immediate_inbound_heartbeat() {
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        // Construction boundary: initial CMD_SETTINGS is preloaded in Framer::buffer with
        // buffering enabled so normal open_stream coalesces SETTINGS+SYN without touching OUT_QUEUE.
        let framer = Session::client_framer(&padding, "test");
        assert!(framer.buffering);
        assert_eq!(framer.buffer.first().copied(), Some(CMD_SETTINGS));

        let (near, mut far) = tokio::io::duplex(4096);
        // Send a heartbeat BEFORE Session::start so read_loop queues a control reply immediately.
        far.write_all(&frame(CMD_HEART_REQUEST, 9, &[]))
            .await
            .unwrap();

        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );
        let session = Session::start(Box::new(near), 1, &pool, padding, "test");
        // Single-threaded runtime has not polled write_loop yet: OUT_QUEUE must still be empty
        // (reverting to launch() + try_send(CMD_SETTINGS) immediately fails with capacity == 0).
        assert_eq!(
            session.out.capacity(),
            OUT_QUEUE,
            "Session::start must preload CMD_SETTINGS in Framer, not try_send into OUT_QUEUE"
        );
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let _stream = opened(&session, b"dst".to_vec()).await;

        let (cmd1, _, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
            .await
            .expect("missing initial client settings");
        assert_eq!(
            cmd1, CMD_SETTINGS,
            "client's first frame on the wire must always be CMD_SETTINGS"
        );
        let (cmd2, sid2, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
            .await
            .expect("missing heartbeat response");
        assert_eq!((cmd2, sid2), (CMD_HEART_RESPONSE, 9));
    }

    #[tokio::test(start_paused = true)]
    async fn client_inbound_heartbeat_before_first_open_flushes_settings_and_reply_or_times_out() {
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));

        // Writable peer, client NEVER opens a stream: inbound heartbeat must flush SETTINGS +
        // HEART_RESPONSE onto the wire instead of sitting in Framer::buffer.
        let (near, mut far) = tokio::io::duplex(4096);
        far.write_all(&frame(CMD_HEART_REQUEST, 11, &[]))
            .await
            .unwrap();
        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );
        let session = Session::start(Box::new(near), 1, &pool, padding.clone(), "test");
        let (cmd1, sid1, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
            .await
            .expect("heartbeat before first open must flush initial CMD_SETTINGS onto wire");
        assert_eq!((cmd1, sid1), (CMD_SETTINGS, 0));
        let (cmd2, sid2, body2) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
                .await
                .expect("heartbeat before first open must flush CMD_HEART_RESPONSE onto wire");
        assert_eq!((cmd2, sid2, body2), (CMD_HEART_RESPONSE, 11, Vec::new()));
        assert!(!session.is_closed());
        session.close();

        // Stalled writer, client NEVER opens a stream: control write must actually hit the wire
        // and close the session at CONTROL_WRITE_TIMEOUT instead of confirming in Framer::buffer.
        let (gate, mut peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let stalled = Session::start(Box::new(gate), 2, &pool, padding, "test");
        peer.write_all(&frame(CMD_HEART_REQUEST, 12, &[]))
            .await
            .unwrap();
        ctrl.write_entered.notified().await;
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(
            !stalled.is_closed(),
            "client pre-open heartbeat closed too early"
        );
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            stalled.is_closed(),
            "client pre-open heartbeat on stalled writer did not time out at 5s"
        );
        ctrl.unblock_write();
    }

    #[tokio::test]
    async fn close_session_control_does_not_confirm_when_shutdown_fails() {
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );

        // Immediate shutdown I/O error: CloseSession control must report false (not confirmed).
        let (gate, _peer, ctrl) = make_gate_stream();
        ctrl.fail_shutdown.store(true, Ordering::Release);
        let session = Session::start(Box::new(gate), 1, &pool, padding.clone(), "test");
        let confirmed = session
            .send_control(
                frame(CMD_ALERT, 0, b"shutdown-err"),
                ControlEnd::CloseSession,
                tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT,
            )
            .await;
        assert!(
            !confirmed,
            "CloseSession control must not confirm when sink.shutdown() returns an I/O error"
        );
        assert!(
            !lock(&ctrl.written).is_empty(),
            "alert bytes should have been written before shutdown failed"
        );
        assert!(session.is_closed());

        // Positive control: when sink.shutdown() succeeds, CloseSession confirms true.
        let (ok_gate, _ok_peer, ok_ctrl) = make_gate_stream();
        let ok_session = Session::start(Box::new(ok_gate), 2, &pool, padding, "test");
        let confirmed = ok_session
            .send_control(
                frame(CMD_ALERT, 0, b"shutdown-ok"),
                ControlEnd::CloseSession,
                tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT,
            )
            .await;
        assert!(
            confirmed,
            "CloseSession control should confirm when write and shutdown succeed"
        );
        assert!(!lock(&ok_ctrl.written).is_empty());
    }

    #[tokio::test]
    async fn fin_does_not_interleave_mid_partial_owned_write() {
        let (gate, mut peer, ctrl) = make_gate_stream();
        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(gate), 1, &pool, padding, "");

        let mut s1 = opened(&session, Vec::new()).await;
        s1.write_all(b"prime").await.unwrap();
        let s2 = opened(&session, Vec::new()).await;
        for _ in 0..2 {
            let mut buf = relay_buffer(HEADER, b"ok");
            assert_eq!(write_buffer(&mut s1, &mut buf).await.unwrap(), 2);
        }
        peer.write_all(&frame(CMD_HEART_REQUEST, 400, &[]))
            .await
            .unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 400).await;
        let mut warm = relay_buffer(HEADER, b"w");
        assert_eq!(write_buffer(&mut s1, &mut warm).await.unwrap(), 1);
        while lock(&session.writer).is_none() {
            tokio::task::yield_now().await;
        }
        cursor = lock(&ctrl.written).len();

        // With the queue's only slot taken, s1 waits for it first and s2's FIN second, so the FIN
        // gets the slot the moment s1 lets go of it. s1 then writes 16 of its 49 bytes inline.
        let hold = session.out.reserve().await.unwrap();
        ctrl.partial_then_block.store(16, Ordering::Release);
        let payload = vec![0x3c; 42];
        let sent = payload.clone();
        let w1 = tokio::spawn(async move {
            let mut big = relay_buffer(HEADER, &sent);
            assert_eq!(write_buffer(&mut s1, &mut big).await.unwrap(), 42);
            s1
        });
        tokio::task::yield_now().await;
        drop(s2);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        drop(hold);
        let _s1 = w1.await.unwrap();
        assert_eq!(lock(&ctrl.written).len() - cursor, 16);

        ctrl.unblock_write();
        peer.write_all(&frame(CMD_HEART_REQUEST, 401, &[]))
            .await
            .unwrap();
        let frames = collect_until_heart(&ctrl, &mut cursor, 401).await;
        assert_eq!(
            frames,
            vec![(CMD_PSH, 1, payload), (CMD_FIN, 2, Vec::new())],
            "a partly written frame must finish before the FIN waiting for the slot"
        );
    }

    #[tokio::test]
    async fn client_fin_queue_overflow_closes_the_session() {
        let (conn, _peer) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(conn), 1, &pool, padding, "");
        let limit = concord_transport::MAX_INCOMING_STREAMS;
        let mut streams = Vec::with_capacity(limit + 1);
        for _ in 0..=limit {
            streams.push(opened(&session, Vec::new()).await);
        }
        let last = streams.pop().unwrap();
        drop(streams);
        assert!(
            !session.is_closed(),
            "a full FIN queue is still within bounds"
        );
        drop(last);
        assert!(
            session.is_closed(),
            "a FIN past the queue bound closes the session"
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn single_control_reply_shares_one_5s_deadline_across_queue_wait_and_write() {
        use std::sync::atomic::AtomicUsize;

        // Part A: single control reply (no flood) times out at exactly CONTROL_WRITE_TIMEOUT.
        let (gate, mut peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), Default::default());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        Session::start_server(Box::new(gate), padding.clone(), &tasks, Box::new(|_| {}));

        peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
            .await
            .unwrap();
        ctrl.write_entered.notified().await;
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), 3, "single control reply closed too early");
        tokio::time::advance(Duration::from_millis(200)).await;
        tracker.close();
        tokio::time::timeout(Duration::from_millis(50), tracker.wait())
            .await
            .expect("single control reply did not time out at 5s");
        ctrl.unblock_write();

        // Part B: 3s waiting behind stalled Out::Data + 2s stalled writing Out::Control = 5s total.
        struct StepWrite {
            budget: Arc<AtomicUsize>,
            entered: Arc<Notify>,
            waker: Arc<Mutex<Option<std::task::Waker>>>,
        }
        impl tokio::io::AsyncWrite for StepWrite {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.budget.load(Ordering::Acquire) == 0 {
                    *lock(&self.waker) = Some(cx.waker().clone());
                    self.entered.notify_one();
                    return Poll::Pending;
                }
                self.budget.fetch_sub(1, Ordering::AcqRel);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        struct StepStream {
            read: tokio::io::DuplexStream,
            write: StepWrite,
        }
        impl tokio::io::AsyncRead for StepStream {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
            }
        }
        impl tokio::io::AsyncWrite for StepStream {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.write).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
            }
        }
        impl concord_common::Stream for StepStream {
            concord_common::stream_policy!(default: all);
        }

        let (read, mut peer) = tokio::io::duplex(4096);
        let budget = Arc::new(AtomicUsize::new(1)); // Allow initial CMD_SERVER_SETTINGS
        let entered = Arc::new(Notify::new());
        let waker: Arc<Mutex<Option<std::task::Waker>>> = Arc::new(Mutex::new(None));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        Session::start_server(
            Box::new(StepStream {
                read,
                write: StepWrite {
                    budget: budget.clone(),
                    entered: entered.clone(),
                    waker: waker.clone(),
                },
            }),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut stream = acc_rx.recv().await.unwrap();
        let session = stream.test_session();
        while budget.load(Ordering::Acquire) != 0 {
            tokio::task::yield_now().await;
        }

        // Stall Out::Data write.
        stream.write_all(b"stalled").await.unwrap();
        entered.notified().await;

        // Enqueue 1 heartbeat reply at t=0; spend 3s waiting behind Out::Data.
        peer.write_all(&frame(CMD_HEART_REQUEST, 2, &[]))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(!session.is_closed());

        // Let Out::Data finish (1 write), then immediately stall again on CMD_HEART_RESPONSE.
        budget.store(1, Ordering::Release);
        if let Some(w) = lock(&waker).take() {
            w.wake();
        }
        entered.notified().await;

        // Only 2s remain of the original 5s deadline (not a fresh 5s!).
        tokio::time::advance(Duration::from_millis(1900)).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            session.is_closed(),
            "control reply must share one 5s deadline across queue wait and write"
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn fin_is_served_under_continuous_data_writes_and_queued_fins_refuse_new_streams() {
        // Part A: FIN is delivered fairly alongside continuous data writes from another stream.
        let (mut client, server) = tokio::io::duplex(4096);
        let tasks = Tasks::current(Default::default(), Default::default());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        Session::start_server(
            Box::new(server),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        client
            .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        assert_eq!(read_frame(&mut client).await.0, CMD_SERVER_SETTINGS);

        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let s2 = acc_rx.recv().await.unwrap();

        let writer = tokio::spawn(async move {
            for _ in 0..32 {
                if s1.write_all(&[0x41; 512]).await.is_err() {
                    break;
                }
            }
            s1
        });
        drop(s2);
        let mut saw_fin2 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_fin2 {
            let (cmd, sid, _) = tokio::time::timeout_at(deadline, read_frame(&mut client))
                .await
                .expect("FIN for dropped stream 2 was starved by continuous data writes");
            if cmd == CMD_FIN && sid == 2 {
                saw_fin2 = true;
            }
        }
        writer.abort();
        drop(client);

        // Part B: under a blocked writer closed streams' FINs queue up, new streams are refused
        // once no room is left for theirs, and the session lives on.
        let (gate, mut peer, ctrl) = make_gate_stream();
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        Session::start_server(
            Box::new(gate),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        while lock(&ctrl.written).is_empty() {
            tokio::task::yield_now().await;
        }
        let cursor = lock(&ctrl.written).len();
        ctrl.block_write.store(true, Ordering::Release);

        let limit = concord_transport::MAX_INCOMING_STREAMS as u32;
        let mut session = None;
        let mut opened = 0;
        loop {
            let sid = opened + 1;
            let read = ctrl.read_bytes.load(Ordering::Acquire);
            peer.write_all(&frame(CMD_SYN, sid, &[])).await.unwrap();
            ctrl.wait_read_bytes(read + HEADER).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            let Ok(s) = acc_rx.try_recv() else {
                break;
            };
            session.get_or_insert_with(|| s.test_session());
            drop(s);
            opened = sid;
            assert!(opened <= limit + 1, "the FIN queue must stay bounded");
        }
        let session = session.unwrap();
        assert!(opened >= limit, "refused too early at {opened}");
        assert!(
            !session.is_closed(),
            "closing must not overflow the FIN queue"
        );

        ctrl.unblock_write();
        let fins = opened as usize + 1;
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let frames = parse_wire_frames(&lock(&ctrl.written)[cursor..]);
                if frames.iter().filter(|(cmd, _, _)| *cmd == CMD_FIN).count() >= fins {
                    break frames;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("every FIN and the refusal drain");
        assert!(frames.contains(&(CMD_FIN, opened + 1, Vec::new())));
        assert!(!session.is_closed());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn partial_owned_write_finishes_tail_contiguously_even_if_its_sid_is_named_again() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        Session::start_server(
            Box::new(gate),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        client
            .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 215, &[]))
            .await
            .unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let session = s1.test_session();
        let s3 = acc_rx.recv().await.unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 215).await;

        // Warm s1 into continued owned write mode (`session.writer == Some`).
        for msg in [b"w1".as_slice(), b"w2"] {
            let mut b = relay_buffer(HEADER, msg);
            assert_eq!(write_buffer(&mut s1, &mut b).await.unwrap(), msg.len());
        }
        while lock(&session.writer).is_none() {
            tokio::task::yield_now().await;
        }
        cursor = lock(&ctrl.written).len();

        // s1 waits for the queue's only slot ahead of s3's FIN, then writes 16 of its 49 bytes
        // inline.
        let hold = session.out.reserve().await.unwrap();
        ctrl.partial_then_block.store(16, Ordering::Release);
        let payload = [0x4d; 42];
        let w1 = tokio::spawn(async move {
            let mut big = relay_buffer(HEADER, &payload);
            assert_eq!(write_buffer(&mut s1, &mut big).await.unwrap(), 42);
            s1
        });
        tokio::task::yield_now().await;
        drop(s3);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        drop(hold);
        let s1 = w1.await.unwrap();

        let prefix = lock(&ctrl.written)[cursor..].to_vec();
        assert_eq!(prefix.len(), 16);
        assert_eq!(
            &prefix[..HEADER],
            &super::super::frame::header(CMD_PSH, 1, 42)
        );
        assert_eq!(&prefix[HEADER..], &payload[..16 - HEADER]);

        client.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.streams).open_entry(1).is_some() || session.out.capacity() > 0 {
                if acc_rx.try_recv().is_ok() {
                    panic!(
                        "duplicate SYN(1) while partial tail was in flight must not open a stream"
                    );
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("FIN(1)+SYN(1) was not processed");

        // Unblock GateWrite: tail must finish contiguously, followed by rejection FIN(1).
        ctrl.unblock_write();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 216, &[]))
            .await
            .unwrap();
        let frames = collect_until_heart(&ctrl, &mut cursor, 216).await;
        assert_eq!(
            frames,
            vec![
                (CMD_PSH, 1, payload.to_vec()),
                (CMD_FIN, 3, Vec::new()),
                (CMD_FIN, 1, Vec::new()),
            ],
            "partial tail must finish before the waiting FIN, and duplicate SYN gets FIN(1)"
        );
        assert!(acc_rx.try_recv().is_err());
        assert!(lock(&session.streams).map.is_empty());
        drop(s1);
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn write_then_immediate_shutdown_delivers_last_frame_before_fin() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        Session::start_server(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 220, &[]))
            .await
            .unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let session = s1.test_session();
        let mut s2 = acc_rx.recv().await.unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 220).await;

        // Copied write + immediate shutdown.
        ctrl.block_write.store(true, Ordering::Release);
        let entered1 = ctrl.write_entered.notified();
        tokio::pin!(entered1);
        entered1.as_mut().enable();
        s1.write_all(b"last-copied").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered1)
            .await
            .expect("s1 last frame did not park at GateWrite");
        s1.shutdown().await.unwrap();
        drop(s1);
        ctrl.unblock_write();
        // `shutdown` only hands the FIN to the session's FIN task, which races the reader's
        // heart reply for the writer, so the wait is for the FIN itself.
        assert_eq!(
            collect_through_frame(&ctrl, &mut cursor, CMD_FIN, 1).await,
            vec![
                (CMD_PSH, 1, b"last-copied".to_vec()),
                (CMD_FIN, 1, Vec::new()),
            ],
            "copied write + immediate shutdown must deliver PSH before FIN"
        );
        client
            .write_all(&frame(CMD_HEART_REQUEST, 221, &[]))
            .await
            .unwrap();
        let after_fin = collect_until_heart(&ctrl, &mut cursor, 221).await;
        assert!(after_fin.is_empty(), "{after_fin:?}");

        // Owned write + immediate shutdown.
        ctrl.block_write.store(true, Ordering::Release);
        let entered2 = ctrl.write_entered.notified();
        tokio::pin!(entered2);
        entered2.as_mut().enable();
        let mut owned = relay_buffer(HEADER, b"last-owned");
        assert_eq!(write_buffer(&mut s2, &mut owned).await.unwrap(), 10);
        tokio::time::timeout(Duration::from_secs(2), entered2)
            .await
            .expect("s2 last owned frame did not park at GateWrite");
        s2.shutdown().await.unwrap();
        drop(s2);
        ctrl.unblock_write();
        assert_eq!(
            collect_through_frame(&ctrl, &mut cursor, CMD_FIN, 2).await,
            vec![
                (CMD_PSH, 2, b"last-owned".to_vec()),
                (CMD_FIN, 2, Vec::new()),
            ],
            "owned write + immediate shutdown must deliver PSH before FIN"
        );
        client
            .write_all(&frame(CMD_HEART_REQUEST, 222, &[]))
            .await
            .unwrap();
        let after_fin = collect_until_heart(&ctrl, &mut cursor, 222).await;
        assert!(after_fin.is_empty(), "{after_fin:?}");
        assert!(lock(&session.streams).map.is_empty());
    }

    const WATCH_EXPECTED: Duration = Duration::from_secs(3);

    async fn wait_die(session: &Session) {
        tokio::time::timeout(Duration::from_millis(50), session.die.cancelled())
            .await
            .expect("expected watchdog to close silent session");
    }

    async fn wait_for_syn(ctrl: &GateControl, cursor: &mut usize, target_sid: u32) {
        let _ = collect_until_frame(ctrl, cursor, CMD_SYN, target_sid).await;
    }

    async fn settle_pooled_v2(
        seq: u64,
    ) -> (
        Arc<Pool>,
        ClientSession,
        tokio::io::DuplexStream,
        GateControl,
        usize,
        tokio_util::task::TaskTracker,
    ) {
        let (gate, mut peer, ctrl) = make_gate_stream();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let (pool, session) = start_pooled(Box::new(gate), seq, &tasks);
        let s1 = opened(&session, b"dst1".to_vec()).await;
        peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
            .await
            .unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 1).await;
        assert_eq!(session.peer_version(), 2);
        drop(s1);
        let _ = collect_until_frame(&ctrl, &mut cursor, CMD_FIN, 1).await;
        let reused = pool.take_idle().expect("session must return to idle pool");
        assert!(Arc::ptr_eq(&reused, &session));
        (pool, session, peer, ctrl, cursor, tracker)
    }

    #[tokio::test(start_paused = true)]
    async fn second_stream_watchdog_arms_only_after_writer_ownership_and_fires_on_silence() {
        // Part A1: sid == 1 never arms watchdog even when peer_version == 2 is already settled.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (_pool, session) = start_pooled(Box::new(gate), 1, &tasks);
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 10, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 10).await;
            assert_eq!(session.peer_version(), 2);
            let _s1 = opened(&session, b"dst1".to_vec()).await;
            wait_for_syn(&ctrl, &mut cursor, 1).await;
            assert_eq!(tracker.len(), 3, "sid 1 must not spawn watchdog task");
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(!session.is_closed(), "sid 1 must never arm open watchdog");
        }

        // Part A2: v1 never arms the watchdog. Concord saturates v=256 to 255 (F526).
        // sing-anytls@580984e4 session.go:399-403 also ignores subsequent v=0.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (pool, session) = start_pooled(Box::new(gate), 2, &tasks);
            let s1 = opened(&session, b"dst1".to_vec()).await;
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=1"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 1).await;
            assert_eq!(session.peer_version(), 1);
            drop(s1);
            let _ = collect_until_frame(&ctrl, &mut cursor, CMD_FIN, 1).await;
            let session = pool.take_idle().unwrap();

            let s2 = opened(&session, b"dst2".to_vec()).await;
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 3, "v1 peer must not spawn watchdog task");
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "v1 peer must never arm open watchdog for sid >= 2"
            );

            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=256"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=0"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 11, &[]))
                .await
                .unwrap();
            let _ = collect_until_heart(&ctrl, &mut cursor, 11).await;
            assert_eq!(
                session.peer_version(),
                u8::MAX,
                "v=256 must saturate to 255 and v=0 must be ignored"
            );
            drop(s2);
            let _ = collect_until_frame(&ctrl, &mut cursor, CMD_FIN, 2).await;
            let session = pool.take_idle().unwrap();
            let _s3 = opened(&session, b"dst3".to_vec()).await;
            wait_for_syn(&ctrl, &mut cursor, 3).await;
            assert_eq!(tracker.len(), 4, "saturated v=255 must arm watchdog");
        }

        // Part B1: sid >= 2 queued behind full OUT_QUEUE must NOT arm until writer owns FrameWriter.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (_pool, session) = start_pooled(Box::new(gate), 3, &tasks);
            let mut s1 = opened(&session, b"dst1".to_vec()).await;
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 2, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 2).await;

            ctrl.block_write.store(true, Ordering::Release);
            let entered = ctrl.write_entered.notified();
            tokio::pin!(entered);
            entered.as_mut().enable();
            s1.write_all(b"hold").await.unwrap();
            entered.await;
            s1.write_all(b"fill").await.unwrap();
            assert_eq!(session.out.capacity(), 0);

            let mut s2 = session.open_stream(b"dst2".to_vec()).unwrap();
            let mut open2 = Box::pin(s2.write_all(b"x"));
            poll_fn(|cx| {
                assert!(open2.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(lock(&session.streams).map.contains_key(&2));
            assert_eq!(tracker.len(), 3);

            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "watchdog must not arm while stream 2 waits on OUT_QUEUE"
            );
            assert_eq!(tracker.len(), 3);
            ctrl.unblock_write();
            open2.await.unwrap();
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 4);
        }

        // Part B2: Pool-reused stream 2 arms BEFORE send_open writes its first byte (blocked sink)
        // and closes the silent session at the 3s watchdog deadline.
        {
            let (_pool, session, _peer, ctrl, cursor, tracker) = settle_pooled_v2(4).await;
            ctrl.block_write.store(true, Ordering::Release);
            let write_wait = ctrl.write_entered.notified();
            tokio::pin!(write_wait);
            write_wait.as_mut().enable();

            let _s2 = opened(&session, b"dst2".to_vec()).await;
            tokio::time::timeout(Duration::from_millis(50), write_wait)
                .await
                .expect("send_open(2) did not enter GateWrite");
            assert_eq!(
                tracker.len(),
                4,
                "watchdog must arm before send_open writes its first byte"
            );
            assert!(
                parse_wire_frames(&lock(&ctrl.written)[cursor..])
                    .iter()
                    .all(|(cmd, sid, _)| !(*cmd == CMD_SYN && *sid == 2)),
                "send_open(2) must still be blocked before first wire byte when watchdog arms"
            );

            tokio::time::advance(WATCH_EXPECTED - Duration::from_millis(100)).await;
            assert!(!session.is_closed(), "watchdog fired before 3s deadline");
            tokio::time::advance(Duration::from_millis(200)).await;
            wait_die(&session).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn any_peer_frame_header_disarms_watchdog_across_receive_and_lent_reader() {
        async fn open_reused_v2_stream2(
            seq: u64,
        ) -> (
            Arc<Pool>,
            ClientSession,
            tokio::io::DuplexStream,
            GateControl,
            usize,
            super::super::stream::AnyTlsStream,
        ) {
            let (pool, session, peer, ctrl, mut cursor, tracker) = settle_pooled_v2(seq).await;
            let s2 = opened(&session, b"dst2".to_vec()).await;
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 4);
            (pool, session, peer, ctrl, cursor, s2)
        }

        // Case A: CMD_PSH (without CMD_SYNACK) disarms watchdog on pool-reused stream 2
        // per sing-anytls@580984e4 session.go:234-243 (note at :238-239).
        {
            let (_pool, session, mut peer, _ctrl, _c, mut s2) = open_reused_v2_stream2(11).await;
            peer.write_all(&frame(CMD_PSH, 2, b"peer-data"))
                .await
                .unwrap();
            let mut buf = [0u8; 16];
            let n = s2.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"peer-data");
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(!session.is_closed());
        }

        // Case B1: CMD_WASTE (internally discarded by FrameReader) disarms watchdog once read.
        {
            let (_pool, session, mut peer, ctrl, _c, _s2) = open_reused_v2_stream2(12).await;
            let base = ctrl.read_bytes.load(Ordering::Acquire);
            let waste = frame(CMD_WASTE, 0, &[0xaa; 8]);
            peer.write_all(&waste).await.unwrap();
            ctrl.wait_read_bytes(base + waste.len()).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "CMD_WASTE header must disarm watchdog"
            );
        }

        // Case B2: 7-byte header alone (body Pending) disarms; 6-byte header does NOT;
        // 6 bytes before stream 3 + 7th byte after stream 3 opens disarms stream 3's watchdog,
        // while a header completed during stream 2 cannot disarm stream 3's later watchdog.
        {
            let (_pool, session, mut peer, ctrl, _c, _s2) = open_reused_v2_stream2(13).await;
            let base = ctrl.read_bytes.load(Ordering::Acquire);
            peer.write_all(&super::super::frame::header(CMD_PSH, 2, 100))
                .await
                .unwrap();
            ctrl.wait_read_bytes(base + HEADER).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "complete 7-byte header must disarm watchdog even while body is Pending"
            );

            // Negative check: 6 bytes consumed by reader must leave watchdog armed and time out.
            let (_p2, partial, mut partial_peer, ctrl2, _c2, _ps2) =
                open_reused_v2_stream2(14).await;
            let base2 = ctrl2.read_bytes.load(Ordering::Acquire);
            partial_peer
                .write_all(&super::super::frame::header(CMD_PSH, 2, 8)[..6])
                .await
                .unwrap();
            ctrl2.wait_read_bytes(base2 + 6).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_millis(100)).await;
            wait_die(&partial).await;

            // Split header across opens: 6 bytes during stream 2 + 7th byte after stream 3 arms
            // must disarm stream 3's watchdog.
            let (pool3, s3_sess, mut peer3, ctrl3, mut cur3, s2_3) =
                open_reused_v2_stream2(15).await;
            let base3 = ctrl3.read_bytes.load(Ordering::Acquire);
            let hdr = super::super::frame::header(CMD_WASTE, 0, 0);
            peer3.write_all(&hdr[..6]).await.unwrap();
            ctrl3.wait_read_bytes(base3 + 6).await;
            drop(s2_3);
            let _ = collect_until_frame(&ctrl3, &mut cur3, CMD_FIN, 2).await;
            let reused3 = pool3.take_idle().unwrap();
            let _s3 = opened(&reused3, b"dst3".to_vec()).await;
            wait_for_syn(&ctrl3, &mut cur3, 3).await;
            peer3.write_all(&hdr[6..]).await.unwrap();
            ctrl3.wait_read_bytes(base3 + HEADER).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !s3_sess.is_closed(),
                "7th header byte arriving after stream 3 opens must disarm its watchdog"
            );

            // Header completed during stream 2 disarms stream 2 only and cannot disarm stream 3.
            let (pool4, s4_sess, mut peer4, ctrl4, mut cur4, s2_4) =
                open_reused_v2_stream2(16).await;
            let base4 = ctrl4.read_bytes.load(Ordering::Acquire);
            peer4
                .write_all(&super::super::frame::header(CMD_WASTE, 0, 0))
                .await
                .unwrap();
            ctrl4.wait_read_bytes(base4 + HEADER).await;
            drop(s2_4);
            let _ = collect_until_frame(&ctrl4, &mut cur4, CMD_FIN, 2).await;
            let reused4 = pool4.take_idle().unwrap();
            let _s3 = opened(&reused4, b"dst3".to_vec()).await;
            wait_for_syn(&ctrl4, &mut cur4, 3).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_millis(100)).await;
            wait_die(&s4_sess).await;
        }

        // Case C (local borrow-path invariant stress test — normal pool reuse returns reader
        // before pooling): LentReader::Lent in poll_lent disarms on 7-byte header mid-body Pending.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (_pool, session) = start_pooled(Box::new(gate), 17, &tasks);
            let mut s1 = opened(&session, b"dst1".to_vec()).await;
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 1).await;

            let mut buf = [0u8; 32];
            for msg in [b"a".as_slice(), b"b", b"c"] {
                peer.write_all(&frame(CMD_PSH, 1, msg)).await.unwrap();
                let n = s1.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], msg);
            }
            assert!(matches!(*lock(&session.reader), LentReader::Lent { .. }));

            let _s2 = opened(&session, b"dst2".to_vec()).await;
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 4);

            let base = ctrl.read_bytes.load(Ordering::Acquire);
            peer.write_all(&super::super::frame::header(CMD_PSH, 1, 8))
                .await
                .unwrap();
            let mut body_buf = [0u8; 8];
            let mut read_fut = Box::pin(s1.read_exact(&mut body_buf));
            poll_fn(|cx| {
                assert!(read_fut.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(ctrl.read_bytes.load(Ordering::Acquire), base + HEADER);
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "poll_lent must disarm watchdog on 7-byte header even while body is Pending"
            );
            peer.write_all(b"lentbody").await.unwrap();
            read_fut.await.unwrap();
            assert_eq!(&body_buf, b"lentbody");
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn server_discards_wrong_direction_and_closed_stream_frames_in_bounded_chunks() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        Session::start_server(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 10, &[]))
            .await
            .unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let session = s1.test_session();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 10).await;

        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        let _closed = acc_rx.recv().await.unwrap();
        client.write_all(&frame(CMD_FIN, 2, &[])).await.unwrap();
        let body = vec![0xab; 10_000];
        for (cmd, sid, mark) in [
            (CMD_UPDATE_PADDING, 0, 20),
            (CMD_SERVER_SETTINGS, 0, 21),
            (CMD_PSH, 2, 22),
        ] {
            ctrl.max_read_buf.store(0, Ordering::Release);
            client.write_all(&frame(cmd, sid, &body)).await.unwrap();
            client
                .write_all(&frame(CMD_HEART_REQUEST, mark, &[]))
                .await
                .unwrap();
            let _ = collect_until_heart(&ctrl, &mut cursor, mark).await;
            assert!(
                ctrl.max_read_buf.load(Ordering::Acquire) <= 4096,
                "cmd {cmd} on sid {sid} must use the bounded discard buffer"
            );
        }

        // Per sing-anytls@580984e4 session.go:328-331,213-218, server discards the exact inbound
        // CMD_SYNACK length without closing the stream or emitting CMD_FIN; Concord drains via
        // reader.rs:125-130 (<=4096B stack buffer). Each discard boundary is followed immediately
        // by a unique PSH so +1B over-discard or -1B under-discard fails the very next read.
        ctrl.max_read_buf.store(0, Ordering::Release);
        let base = ctrl.read_bytes.load(Ordering::Acquire);
        client
            .write_all(&super::super::frame::header(CMD_SYNACK, 1, 10_000))
            .await
            .unwrap();
        client.write_all(&[0xab; 2000]).await.unwrap();
        ctrl.wait_read_bytes(base + HEADER + 2000).await;
        for chunk_len in [3000usize, 3000, 2000] {
            client.write_all(&vec![0xab; chunk_len]).await.unwrap();
        }
        client
            .write_all(&frame(CMD_PSH, 1, b"after-10k"))
            .await
            .unwrap();

        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .expect("server stream hung after 10KB CMD_SYNACK")
            .expect("server must ignore 10KB CMD_SYNACK");
        assert_eq!(&buf[..n], b"after-10k");
        assert!(
            ctrl.max_read_buf.load(Ordering::Acquire) <= 4096,
            "server must discard 10KB CMD_SYNACK in <=4096B chunks, saw {}",
            ctrl.max_read_buf.load(Ordering::Acquire)
        );
        s1.write_all(b"reply-10k").await.unwrap();

        // Separately verify a short refusal-shaped CMD_SYNACK keeps stream 1 open with exact boundary.
        client
            .write_all(&frame(CMD_SYNACK, 1, b"spoofed-refuse"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_PSH, 1, b"still-alive"))
            .await
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .expect("server stream hung after short CMD_SYNACK")
            .expect("server must ignore short CMD_SYNACK with payload");
        assert_eq!(&buf[..n], b"still-alive");

        s1.write_all(b"server-reply").await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 11, &[]))
            .await
            .unwrap();
        let frames = collect_until_heart(&ctrl, &mut cursor, 11).await;
        assert_eq!(
            frames,
            vec![
                (CMD_PSH, 1, b"reply-10k".to_vec()),
                (CMD_PSH, 1, b"server-reply".to_vec()),
            ],
            "server must not emit CMD_FIN on inbound CMD_SYNACK: {frames:?}"
        );
        assert!(lock(&session.streams).map.contains_key(&1));
        assert!(!session.is_closed());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn client_discards_inbound_settings_in_bounded_chunks() {
        let (gate, mut peer, ctrl) = make_gate_stream();
        let (_pool, session) = start_pooled(Box::new(gate), 1, &crate::testing::test_tasks());
        peer.write_all(&frame(CMD_SETTINGS, 0, &vec![0xab; 10_000]))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
            .await
            .unwrap();
        let _ = collect_until_heart(&ctrl, &mut 0, 1).await;
        assert_eq!(session.peer_version(), 2);
        assert!(ctrl.max_read_buf.load(Ordering::Acquire) <= 4096);
    }
}
