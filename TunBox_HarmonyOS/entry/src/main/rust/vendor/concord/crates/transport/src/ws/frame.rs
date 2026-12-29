use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};

use concord_common::sync::lock;
use concord_common::{BoxRead, BoxWrite, Stream};
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::http1::invalid;
use crate::outgoing::Outgoing;

const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;
const MAX_CONTROL: usize = 125;

pub(super) fn apply_mask(key: [u8; 4], phase: u8, data: &mut [u8]) {
    let mut rotated = key;
    rotated.rotate_left((phase & 3) as usize);
    let wide = u64::from_ne_bytes([
        rotated[0], rotated[1], rotated[2], rotated[3], rotated[0], rotated[1], rotated[2],
        rotated[3],
    ]);
    let (chunks, rest) = data.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ wide).to_ne_bytes();
    }
    for (byte, k) in rest.iter_mut().zip(rotated.iter().cycle()) {
        *byte ^= k;
    }
}

pub(super) fn encode_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8], client: bool) {
    out.push(0x80 | opcode);
    let mask_bit = if client { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len < 65536 {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if client {
        let key: [u8; 4] = rand::random();
        out.extend_from_slice(&key);
        let start = out.len();
        out.extend_from_slice(payload);
        if let Some(body) = out.get_mut(start..) {
            apply_mask(key, 0, body);
        }
    } else {
        out.extend_from_slice(payload);
    }
}

enum Read {
    Head {
        buf: [u8; 14],
        have: usize,
    },
    Data {
        left: u64,
        mask: Option<[u8; 4]>,
        mask_phase: u8,
    },
    Control {
        op: u8,
        left: usize,
        mask: Option<[u8; 4]>,
        payload: Vec<u8>,
    },
    Skip {
        left: u64,
    },
    Eof,
}

impl Read {
    fn head() -> Read {
        Read::Head {
            buf: [0; 14],
            have: 0,
        }
    }
}

enum Reply {
    Ping(Vec<u8>),
    Close(Vec<u8>),
}

enum Step {
    Filled,
    Reply(Reply),
}

/// Reads until data fills `out`, the stream ends, or a control frame that needs an answer
/// completes.
fn poll_step<R: AsyncRead + Unpin + ?Sized>(
    state: &mut Read,
    io: &mut R,
    cx: &mut Context<'_>,
    out: &mut ReadBuf<'_>,
) -> Poll<io::Result<Step>> {
    loop {
        match state {
            Read::Eof => return Poll::Ready(Ok(Step::Filled)),
            Read::Head { buf, have } => {
                let need = if *have < 2 { 2 } else { header_len(buf) };
                if *have >= need {
                    let (op, left, mask) = parse_head(buf, need)?;
                    *state = match op {
                        0x0..=0x2 => Read::Data {
                            left,
                            mask,
                            mask_phase: 0,
                        },
                        OP_CLOSE | OP_PING | OP_PONG => {
                            if left > MAX_CONTROL as u64 {
                                return Poll::Ready(Err(invalid("oversized control frame")));
                            }
                            Read::Control {
                                op,
                                left: left as usize,
                                mask,
                                payload: Vec::new(),
                            }
                        }
                        _ => Read::Skip { left },
                    };
                    continue;
                }
                let Some(window) = buf.get_mut(*have..need) else {
                    return Poll::Ready(Err(invalid("frame header overflow")));
                };
                let mut window = ReadBuf::new(window);
                ready!(Pin::new(&mut *io).poll_read(cx, &mut window))?;
                let got = window.filled().len();
                if got == 0 {
                    if *have == 0 {
                        *state = Read::Eof;
                        return Poll::Ready(Ok(Step::Filled));
                    }
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                *have += got;
            }
            Read::Data {
                left,
                mask,
                mask_phase,
            } => {
                if *left == 0 {
                    *state = Read::head();
                    continue;
                }
                ready!(poll_data(left, *mask, mask_phase, io, cx, out))?;
                return Poll::Ready(Ok(Step::Filled));
            }
            Read::Skip { left } => {
                if *left == 0 {
                    *state = Read::head();
                    continue;
                }
                let mut sink = [0u8; 1024];
                let take = usize::try_from(*left).unwrap_or(usize::MAX).min(sink.len());
                let Some(window) = sink.get_mut(..take) else {
                    return Poll::Ready(Err(invalid("skip window")));
                };
                let mut window = ReadBuf::new(window);
                ready!(Pin::new(&mut *io).poll_read(cx, &mut window))?;
                let got = window.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                *left -= got as u64;
            }
            Read::Control {
                op,
                left,
                mask,
                payload,
            } => {
                if *left > 0 {
                    let mut tmp = [0u8; MAX_CONTROL];
                    let Some(window) = tmp.get_mut(..*left) else {
                        return Poll::Ready(Err(invalid("control window")));
                    };
                    let mut window = ReadBuf::new(window);
                    ready!(Pin::new(&mut *io).poll_read(cx, &mut window))?;
                    let got = window.filled().len();
                    if got == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    if let Some(key) = mask {
                        apply_mask(*key, (payload.len() & 3) as u8, window.filled_mut());
                    }
                    payload.extend_from_slice(window.filled());
                    *left -= got;
                    continue;
                }
                let op = *op;
                let payload = std::mem::take(payload);
                *state = Read::head();
                match op {
                    OP_PING => return Poll::Ready(Ok(Step::Reply(Reply::Ping(payload)))),
                    OP_CLOSE => {
                        *state = Read::Eof;
                        return Poll::Ready(Ok(Step::Reply(Reply::Close(payload))));
                    }
                    _ => {}
                }
            }
        }
    }
}

fn poll_data<R: AsyncRead + Unpin + ?Sized>(
    left: &mut u64,
    mask: Option<[u8; 4]>,
    mask_phase: &mut u8,
    io: &mut R,
    cx: &mut Context<'_>,
    out: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    let take = usize::try_from(*left)
        .unwrap_or(usize::MAX)
        .min(out.remaining());
    if take == 0 {
        return Poll::Ready(Ok(()));
    }
    let target = out.initialize_unfilled_to(take);
    let mut window = ReadBuf::new(target);
    ready!(Pin::new(&mut *io).poll_read(cx, &mut window))?;
    let got = window.filled().len();
    if got == 0 {
        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
    }
    if let Some(key) = mask {
        apply_mask(key, *mask_phase, window.filled_mut());
        *mask_phase = (*mask_phase + (got & 3) as u8) & 3;
    }
    out.advance(got);
    *left -= got as u64;
    Poll::Ready(Ok(()))
}

fn header_len(first_two: &[u8]) -> usize {
    let second = first_two.get(1).copied().unwrap_or(0);
    let extra = match second & 0x7F {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mask = if second & 0x80 != 0 { 4 } else { 0 };
    2 + extra + mask
}

/// What the control buffer holds. A failed send stays in its phase, with `ctrl` closed.
#[derive(Clone, Copy)]
enum CtrlPhase {
    Idle,
    Pong,
    /// A close frame; `echo` answers the peer's.
    Close {
        echo: bool,
    },
    Closed,
}

fn is_peer_gone(err: &io::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected};
    matches!(
        err.kind(),
        BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected
    )
}

/// Everything the write direction owns. Replies queued while reading (pong, close) go out
/// only between data frames; the read side backpressures until its reply drains.
struct WriteSide {
    out: Outgoing,
    ctrl: Outgoing,
    ctrl_phase: CtrlPhase,
    client: bool,
}

impl WriteSide {
    fn is_closed(&self) -> bool {
        matches!(self.ctrl_phase, CtrlPhase::Close { .. } | CtrlPhase::Closed)
            || !self.ctrl.is_active()
    }

    fn has_read_reply(&self) -> bool {
        matches!(
            self.ctrl_phase,
            CtrlPhase::Pong | CtrlPhase::Close { echo: true }
        )
    }

    fn queue_ctrl(&mut self, opcode: u8, payload: &[u8], phase: CtrlPhase) {
        self.ctrl
            .queue_with(|out| encode_frame(out, opcode, payload, self.client));
        self.ctrl_phase = phase;
    }

    fn queue_close(&mut self, echo: bool, payload: &[u8]) {
        if matches!(self.ctrl_phase, CtrlPhase::Idle) && self.ctrl.is_active() {
            self.queue_ctrl(OP_CLOSE, payload, CtrlPhase::Close { echo });
        }
    }

    fn queue_reply(&mut self, reply: Reply) {
        match reply {
            Reply::Ping(payload) => {
                if matches!(self.ctrl_phase, CtrlPhase::Idle) {
                    self.queue_ctrl(OP_PONG, &payload, CtrlPhase::Pong);
                }
            }
            Reply::Close(payload) => self.queue_close(true, &payload),
        }
    }

    /// Drains any in-flight data frame and then the control frames, flushing them on `io`.
    /// The read half calls it only while [`Self::has_read_reply`], leaving a close this end
    /// started to the writer.
    fn poll_ctrl<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let (done, echo) = match self.ctrl_phase {
            CtrlPhase::Idle | CtrlPhase::Closed => return Poll::Ready(Ok(())),
            CtrlPhase::Pong => (CtrlPhase::Idle, false),
            CtrlPhase::Close { echo } => (CtrlPhase::Closed, echo),
        };
        self.ctrl.check_state()?;
        if let Err(err) = ready!(self.out.poll_drain(io, cx)) {
            return Poll::Ready(Err(self.ctrl.fail(err)));
        }
        let sent = match ready!(self.ctrl.poll_drain(io, cx)) {
            Ok(()) => ready!(Pin::new(io).poll_flush(cx)),
            failed => failed,
        };
        match sent {
            Ok(()) => self.ctrl_phase = done,
            Err(err) if echo && is_peer_gone(&err) => {
                self.ctrl.clear();
                self.ctrl_phase = CtrlPhase::Closed;
            }
            Err(err) => return Poll::Ready(Err(self.ctrl.fail(err))),
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            self.out.check_state()?;
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_ctrl(io, cx))?;
        let client = self.client;
        self.out
            .poll_write_record(io, cx, data, usize::MAX, |out, chunk| {
                encode_frame(out, OP_BINARY, chunk, client);
            })
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_ctrl(io, cx))?;
        ready!(self.out.poll_drain(io, cx))?;
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.out.poll_drain(io, cx))?;
        // An owed pong stays the read half's to finish should this call be abandoned.
        ready!(self.poll_ctrl(io, cx))?;
        self.queue_close(false, &1000u16.to_be_bytes());
        ready!(self.poll_ctrl(io, cx))?;
        Pin::new(io).poll_shutdown(cx)
    }
}

pub(crate) struct WsStream<S> {
    inner: S,
    read: Read,
    write: WriteSide,
}

impl<S> WsStream<S> {
    pub fn new(inner: S, client: bool) -> Self {
        WsStream {
            inner,
            read: Read::head(),
            write: WriteSide {
                out: Outgoing::new(),
                ctrl: Outgoing::new(),
                ctrl_phase: CtrlPhase::Idle,
                client,
            },
        }
    }
}

fn parse_head(buf: &[u8; 14], need: usize) -> io::Result<(u8, u64, Option<[u8; 4]>)> {
    let op = buf[0] & 0x0F;
    let second = buf[1];
    let len7 = u64::from(second & 0x7F);
    let (len, mut cursor) = match len7 {
        126 => (u64::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
        127 => {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(buf.get(2..10).ok_or_else(|| invalid("frame header"))?);
            let len = u64::from_be_bytes(raw);
            if len >> 63 != 0 {
                return Err(invalid("frame length has the high bit set"));
            }
            (len, 10)
        }
        n => (n, 2),
    };
    let mask = if second & 0x80 != 0 {
        let mut key = [0u8; 4];
        key.copy_from_slice(
            buf.get(cursor..cursor + 4)
                .ok_or_else(|| invalid("frame mask"))?,
        );
        cursor += 4;
        Some(key)
    } else {
        None
    };
    debug_assert_eq!(cursor, need);
    Ok((op, len, mask))
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.write.has_read_reply() {
                ready!(this.write.poll_ctrl(&mut this.inner, cx))?;
            }
            match ready!(poll_step(&mut this.read, &mut this.inner, cx, buf))? {
                Step::Filled => return Poll::Ready(Ok(())),
                Step::Reply(reply) => {
                    this.write.queue_reply(reply);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write.poll_write(&mut this.inner, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_shutdown(&mut this.inner, cx)
    }
}

struct Locked {
    io: BoxWrite,
    side: WriteSide,
}

/// The write side is behind a mutex because the read half must be able to send a pong or a
/// close echo itself when the writer is idle. The write half takes it per poll, the read
/// half only when a control frame arrives or while a read reply is pending.
struct Shared {
    locked: Mutex<Locked>,
    read_reply_pending: AtomicBool,
    read: AtomicWaker,
    write: AtomicWaker,
}

impl Shared {
    fn sync_read_reply(&self, side: &WriteSide) {
        self.read_reply_pending
            .store(side.has_read_reply(), Ordering::Release);
    }
}

/// Wakes both halves, for a send the reader started on a socket the writer may also wait on.
impl Wake for Shared {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.read.wake();
        self.write.wake();
    }
}

struct WsRead {
    io: BoxRead,
    state: Read,
    shared: Arc<Shared>,
}

impl WsRead {
    fn poll_send_replies(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.read.register(cx.waker());
        let waker = Waker::from(self.shared.clone());
        let mut both = Context::from_waker(&waker);
        let mut locked = lock(&self.shared.locked);
        let Locked { io, side } = &mut *locked;
        let had_out = !side.out.is_empty();
        // The writer may have sent the reply and queued its own close since the flag was read.
        let res = if side.has_read_reply() {
            side.poll_ctrl(io, &mut both)
        } else {
            Poll::Ready(Ok(()))
        };
        self.shared.sync_read_reply(side);
        let wake_writer = had_out && (side.out.is_empty() || res.is_ready());
        drop(locked);
        if wake_writer {
            self.shared.write.wake();
        }
        res
    }
}

impl AsyncRead for WsRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.shared.read_reply_pending.load(Ordering::Acquire) {
                ready!(this.poll_send_replies(cx))?;
            }
            match ready!(poll_step(&mut this.state, &mut this.io, cx, buf))? {
                Step::Filled => return Poll::Ready(Ok(())),
                Step::Reply(reply) => {
                    let mut locked = lock(&this.shared.locked);
                    locked.side.queue_reply(reply);
                    this.shared.sync_read_reply(&locked.side);
                }
            }
        }
    }
}

struct WsWrite {
    shared: Arc<Shared>,
}

impl WsWrite {
    fn with<T>(
        &self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut BoxWrite, &mut WriteSide, &mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        let mut locked = lock(&self.shared.locked);
        let Locked { io, side } = &mut *locked;
        if !side.has_read_reply() {
            let polled = f(io, side, cx);
            if polled.is_pending() {
                self.shared.write.register(cx.waker());
            }
            self.shared.sync_read_reply(side);
            return polled;
        }
        // The socket keeps one waker, so while a reply the read half queued is waiting, both
        // halves must hear the socket, and the read half must hear once it can proceed.
        self.shared.write.register(cx.waker());
        let waker = Waker::from(self.shared.clone());
        let polled = f(io, side, &mut Context::from_waker(&waker));
        self.shared.sync_read_reply(side);
        let wake_reader = !side.has_read_reply() || polled.is_ready();
        drop(locked);
        if wake_reader {
            self.shared.read.wake();
        }
        polled
    }
}

impl AsyncWrite for WsWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with(cx, |io, side, cx| side.poll_write(io, cx, data))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(cx, |io, side, cx| side.poll_flush(io, cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.with(cx, |io, side, cx| side.poll_shutdown(io, cx))
    }
}

impl<S: Stream> Stream for WsStream<S> {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let WsStream { inner, read, write } = *self;
        let read_reply_pending = AtomicBool::new(write.has_read_reply());
        let (io_read, io_write) = Box::new(inner).into_split();
        let shared = Arc::new(Shared {
            locked: Mutex::new(Locked {
                io: io_write,
                side: write,
            }),
            read_reply_pending,
            read: AtomicWaker::new(),
            write: AtomicWaker::new(),
        });
        (
            Box::new(WsRead {
                io: io_read,
                state: read,
                shared: shared.clone(),
            }),
            Box::new(WsWrite { shared }),
        )
    }
}

#[cfg(test)]
mod tests {
    use concord_common::BoxStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    #[test]
    fn mask_is_an_involution_for_every_offset() {
        let key = [0x11, 0x22, 0x33, 0x44];
        let original: Vec<u8> = (0..37u8).collect();
        for phase in 0..8u8 {
            let mut data = original.clone();
            apply_mask(key, phase, &mut data);
            assert_ne!(data, original);
            apply_mask(key, phase, &mut data);
            assert_eq!(data, original);
        }
    }

    #[test]
    fn mask_matches_the_rfc_definition() {
        let key = [1, 2, 3, 4];
        for len in 0..32 {
            for offset in 0..4usize {
                let mut data = vec![0u8; len];
                apply_mask(key, offset as u8, &mut data);
                let expect: Vec<u8> = (0..len).map(|i| key[(i + offset) % 4]).collect();
                assert_eq!(data, expect, "len {len} offset {offset}");
            }
        }
    }

    #[tokio::test]
    async fn payloads_round_trip_across_frame_sizes() {
        let (a, b) = duplex(1 << 16);
        let mut client = WsStream::new(a, true);
        let mut server = WsStream::new(b, false);
        let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let sent = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&sent).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got, payload);
    }

    async fn read_one_masked_frame(raw: &mut DuplexStream, payload: &[u8]) {
        let mut head = [0u8; 14];
        raw.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x80 | OP_BINARY);
        assert_eq!(head[1], 0x80 | 127);
        let len = u64::from_be_bytes(head[2..10].try_into().unwrap());
        assert_eq!(len, payload.len() as u64);
        let mut body = vec![0u8; payload.len()];
        raw.read_exact(&mut body).await.unwrap();
        apply_mask([head[10], head[11], head[12], head[13]], 0, &mut body);
        assert_eq!(body, payload);
    }

    #[tokio::test]
    async fn a_write_larger_than_a_relay_buffer_is_one_message() {
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let (a, mut raw) = duplex(1 << 18);
        let mut whole = WsStream::new(a, true);
        assert_eq!(whole.write(&payload).await.unwrap(), payload.len());
        read_one_masked_frame(&mut raw, &payload).await;

        let (a, mut raw) = duplex(1 << 18);
        let (_read, mut write) = (Box::new(WsStream::new(a, true)) as BoxStream).into_split();
        assert_eq!(write.write(&payload).await.unwrap(), payload.len());
        read_one_masked_frame(&mut raw, &payload).await;
    }

    #[tokio::test]
    async fn ping_is_answered_with_a_pong_and_data_continues() {
        let (a, mut raw) = duplex(4096);
        let mut client = WsStream::new(a, true);
        let mut ping = Vec::new();
        encode_frame(&mut ping, OP_PING, b"hi", false);
        encode_frame(&mut ping, OP_BINARY, b"data", false);
        raw.write_all(&ping).await.unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"data");
        client.flush().await.unwrap();
        let mut reply = [0u8; 8];
        raw.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x80 | OP_PONG);
        assert_eq!(reply[1], 0x80 | 2);
        let key = [reply[2], reply[3], reply[4], reply[5]];
        let mut body = [reply[6], reply[7]];
        apply_mask(key, 0, &mut body);
        assert_eq!(&body, b"hi");
    }

    #[tokio::test]
    async fn close_frame_ends_the_stream_and_is_answered() {
        let (a, mut raw) = duplex(4096);
        let mut client = WsStream::new(a, true);
        let mut close = Vec::new();
        encode_frame(&mut close, OP_CLOSE, &1000u16.to_be_bytes(), false);
        raw.write_all(&close).await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty());
        client.flush().await.unwrap();
        let mut reply = [0u8; 8];
        raw.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x80 | OP_CLOSE);
    }

    #[tokio::test]
    async fn split_halves_answer_a_ping_while_the_writer_is_idle() {
        let (a, mut raw) = duplex(4096);
        let (mut read, _write) = (Box::new(WsStream::new(a, true)) as BoxStream).into_split();
        let mut ping = Vec::new();
        encode_frame(&mut ping, OP_PING, b"hi", false);
        encode_frame(&mut ping, OP_BINARY, b"data", false);
        raw.write_all(&ping).await.unwrap();
        let mut buf = [0u8; 4];
        read.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"data");
        let mut reply = [0u8; 8];
        raw.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0], 0x80 | OP_PONG);
        let key = [reply[2], reply[3], reply[4], reply[5]];
        let mut body = [reply[6], reply[7]];
        apply_mask(key, 0, &mut body);
        assert_eq!(&body, b"hi");
    }

    #[tokio::test]
    async fn a_pong_queued_mid_frame_leaves_once_the_writer_ends_that_frame() {
        let (a, mut raw) = duplex(64);
        let (mut read, mut write) = (Box::new(WsStream::new(a, true)) as BoxStream).into_split();
        let writer = tokio::spawn(async move {
            write.write_all(&[7; 1000]).await.unwrap();
            write
        });
        tokio::task::yield_now().await;
        let mut ping = Vec::new();
        encode_frame(&mut ping, OP_PING, b"hi", false);
        raw.write_all(&ping).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 1];
            let _ = read.read(&mut buf).await;
        });
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let mut frame = vec![0u8; 8 + 1000];
        raw.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame[0], 0x80 | OP_BINARY);
        let _write = writer.await.unwrap();
        let mut reply = [0u8; 8];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            raw.read_exact(&mut reply),
        )
        .await
        .expect("the pong waited for the next inbound frame")
        .unwrap();
        assert_eq!(reply[0], 0x80 | OP_PONG);
        reader.abort();
    }

    #[tokio::test]
    async fn split_halves_move_data_both_ways_and_shutdown_keeps_reading() {
        let (a, b) = duplex(1 << 10);
        let (mut cr, mut cw) = (Box::new(WsStream::new(a, true)) as BoxStream).into_split();
        let (mut sr, mut sw) = (Box::new(WsStream::new(b, false)) as BoxStream).into_split();
        let up: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let down: Vec<u8> = (0..90_000u32).map(|i| (i % 241) as u8).collect();
        let (up_c, down_s) = (up.clone(), down.clone());
        let (sent_tx, sent_rx) = tokio::sync::oneshot::channel();
        let (read_tx, read_rx) = tokio::sync::oneshot::channel();
        let c_write = tokio::spawn(async move {
            cw.write_all(&up_c).await.unwrap();
            cw.flush().await.unwrap();
            sent_tx.send(()).unwrap();
            read_rx.await.unwrap();
            cw.shutdown().await.unwrap();
        });
        let s_write = tokio::spawn(async move {
            sw.write_all(&down_s).await.unwrap();
            sent_rx.await.unwrap();
            sw.shutdown().await.unwrap();
        });
        let c_read = tokio::spawn(async move {
            let mut got = Vec::new();
            cr.read_to_end(&mut got).await.unwrap();
            read_tx.send(()).unwrap();
            got
        });
        let mut got_up = Vec::new();
        sr.read_to_end(&mut got_up).await.unwrap();
        assert_eq!(got_up, up);
        assert_eq!(c_read.await.unwrap(), down);
        c_write.await.unwrap();
        s_write.await.unwrap();
    }

    #[tokio::test]
    async fn malformed_frames_error_without_panicking() {
        let (a, mut raw) = duplex(4096);
        let mut client = WsStream::new(a, true);
        let mut bad = vec![0x80 | OP_PING, 126, 0x01, 0x00];
        bad.extend_from_slice(&[0u8; 256]);
        raw.write_all(&bad).await.unwrap();
        let mut buf = [0u8; 8];
        assert!(client.read(&mut buf).await.is_err());

        let (a, mut raw) = duplex(4096);
        let mut client = WsStream::new(a, true);
        raw.write_all(&[0x82, 127, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
            .await
            .unwrap();
        assert!(client.read(&mut buf).await.is_err());

        let (a, mut raw) = duplex(4096);
        let mut client = WsStream::new(a, true);
        raw.write_all(&[0x82, 10, b'a', b'b']).await.unwrap();
        drop(raw);
        let mut got = Vec::new();
        assert!(client.read_to_end(&mut got).await.is_err());
    }

    #[tokio::test]
    async fn masked_server_frames_are_unmasked() {
        let (a, mut raw) = duplex(4096);
        let mut client = WsStream::new(a, true);
        let mut frame = Vec::new();
        encode_frame(&mut frame, OP_BINARY, b"hello masked", true);
        raw.write_all(&frame).await.unwrap();
        let mut buf = [0u8; 12];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello masked");
    }

    struct ControlledIo {
        read_buf: Vec<u8>,
        read_off: usize,
        write_budget: usize,
        write_err: Option<io::ErrorKind>,
        flush_pending: bool,
        flush_err: Option<io::ErrorKind>,
        flushes: usize,
        written: Vec<u8>,
    }

    impl ControlledIo {
        fn new(read_buf: Vec<u8>, write_budget: usize) -> Self {
            Self {
                read_buf,
                read_off: 0,
                write_budget,
                write_err: None,
                flush_pending: false,
                flush_err: None,
                flushes: 0,
                written: Vec::new(),
            }
        }
    }

    impl AsyncRead for ControlledIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let rem = &self.read_buf[self.read_off..];
            if rem.is_empty() {
                return Poll::Pending;
            }
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.read_off += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ControlledIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if let Some(kind) = self.write_err {
                return Poll::Ready(Err(kind.into()));
            }
            if self.write_budget == 0 {
                return Poll::Pending;
            }
            let take = buf.len().min(self.write_budget);
            self.written.extend_from_slice(&buf[..take]);
            self.write_budget -= take;
            Poll::Ready(Ok(take))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if let Some(kind) = self.flush_err {
                return Poll::Ready(Err(kind.into()));
            }
            if self.flush_pending {
                return Poll::Pending;
            }
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn decode_ws_frames(mut raw: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut frames = Vec::new();
        while !raw.is_empty() {
            let need = header_len(raw);
            let mut head = [0u8; 14];
            head[..need].copy_from_slice(&raw[..need]);
            let (op, len, mask) = parse_head(&head, need).unwrap();
            let len = len as usize;
            let mut body = raw[need..need + len].to_vec();
            if let Some(key) = mask {
                apply_mask(key, 0, &mut body);
            }
            frames.push((op, body));
            raw = &raw[need + len..];
        }
        frames
    }

    #[test]
    fn ws_cancelled_write_with_replacement_preserves_both_frames() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut ws = WsStream::new(ControlledIo::new(Vec::new(), 6), true);

        let first = Pin::new(&mut ws).poll_write(&mut cx, b"FIRST-LONG");
        if matches!(first, Poll::Ready(Ok(10))) {
            let cancelled = Pin::new(&mut ws).poll_write(&mut cx, b"CANCELLED!");
            assert!(cancelled.is_pending());
        } else {
            assert!(first.is_pending());
        }

        ws.inner.write_budget = usize::MAX;
        let second = Pin::new(&mut ws).poll_write(&mut cx, b"HI");
        assert!(matches!(second, Poll::Ready(Ok(2))), "got {second:?}");
        assert!(matches!(
            Pin::new(&mut ws).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decode_ws_frames(&ws.inner.written),
            vec![
                (OP_BINARY, b"FIRST-LONG".to_vec()),
                (OP_BINARY, b"HI".to_vec()),
            ]
        );
    }

    #[test]
    fn ws_pong_backpressure_bounds_ctrl_queue_when_write_is_blocked() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pings = Vec::new();
        for i in 0..64u8 {
            let payload = vec![i; 100];
            encode_frame(&mut pings, OP_PING, &payload, false);
        }
        encode_frame(&mut pings, OP_BINARY, b"after", false);

        let mut ws = WsStream::new(ControlledIo::new(pings, 0), true);
        let mut dst = [0u8; 8];
        let mut rb = ReadBuf::new(&mut dst);
        let polled = Pin::new(&mut ws).poll_read(&mut cx, &mut rb);
        assert!(polled.is_pending(), "expected Pending, got {polled:?}");
        assert!(
            ws.write.ctrl.buffered_len() <= 2 + 4 + MAX_CONTROL,
            "unbounded pong backlog: {} bytes",
            ws.write.ctrl.buffered_len()
        );
        // Once write backpressure clears, all 64 pongs drain and trailing data arrives.
        ws.inner.write_budget = usize::MAX;
        let mut out = [0u8; 5];
        let mut rb2 = ReadBuf::new(&mut out);
        assert!(matches!(
            Pin::new(&mut ws).poll_read(&mut cx, &mut rb2),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb2.filled(), b"after");
        let frames = decode_ws_frames(&ws.inner.written);
        assert_eq!(frames.len(), 64);
        assert!(frames.iter().all(|(op, _)| *op == OP_PONG));
    }

    #[test]
    fn ws_pong_write_error_propagates_and_does_not_mark_drained() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut wire = Vec::new();
        encode_frame(&mut wire, OP_PING, b"hi", false);
        encode_frame(&mut wire, OP_BINARY, b"data", false);

        let mut io = ControlledIo::new(wire, 0);
        io.write_err = Some(io::ErrorKind::BrokenPipe);
        let mut ws = WsStream::new(io, true);

        let mut dst = [0u8; 8];
        let mut rb = ReadBuf::new(&mut dst);
        let polled = Pin::new(&mut ws).poll_read(&mut cx, &mut rb);
        match polled {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("expected BrokenPipe error, got {other:?}"),
        }
        assert!(
            ws.write.has_read_reply(),
            "failed pong must not be marked drained"
        );
        // A retry must stay failed rather than continuing to read data.
        ws.inner.write_err = None;
        ws.inner.write_budget = usize::MAX;
        let mut rb2 = ReadBuf::new(&mut dst);
        assert!(matches!(
            Pin::new(&mut ws).poll_read(&mut cx, &mut rb2),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
    }

    struct CountingWake(std::sync::atomic::AtomicUsize);

    impl CountingWake {
        fn new() -> Arc<Self> {
            Arc::new(Self(std::sync::atomic::AtomicUsize::new(0)))
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct SharedGate {
        state: Arc<Mutex<ControlledIo>>,
    }

    impl AsyncRead for SharedGate {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut *lock(&self.state)).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SharedGate {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut *lock(&self.state)).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut *lock(&self.state)).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut *lock(&self.state)).poll_shutdown(cx)
        }
    }

    impl Stream for SharedGate {
        concord_common::stream_policy!(own: into_split;
            default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

        fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
            let state = self.state;
            (
                Box::new(SharedGate {
                    state: state.clone(),
                }),
                Box::new(SharedGate { state }),
            )
        }
    }

    #[test]
    fn ws_split_cancelled_write_with_replacement_preserves_both_frames() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let state = Arc::new(Mutex::new(ControlledIo::new(Vec::new(), 6)));
        let (_read, mut write) = (Box::new(WsStream::new(
            SharedGate {
                state: state.clone(),
            },
            true,
        )) as BoxStream)
            .into_split();

        let first = Pin::new(&mut write).poll_write(&mut cx, b"FIRST-LONG");
        if matches!(first, Poll::Ready(Ok(10))) {
            let cancelled = Pin::new(&mut write).poll_write(&mut cx, b"CANCELLED!");
            assert!(cancelled.is_pending());
        } else {
            assert!(first.is_pending());
        }

        lock(&state).write_budget = usize::MAX;
        let second = Pin::new(&mut write).poll_write(&mut cx, b"HI");
        assert!(matches!(second, Poll::Ready(Ok(2))), "got {second:?}");
        assert!(matches!(
            Pin::new(&mut write).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decode_ws_frames(&lock(&state).written),
            vec![
                (OP_BINARY, b"FIRST-LONG".to_vec()),
                (OP_BINARY, b"HI".to_vec()),
            ]
        );
    }

    #[test]
    fn ws_split_pong_backpressure_and_write_error_propagate() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pings = Vec::new();
        for i in 0..32u8 {
            encode_frame(&mut pings, OP_PING, &[i; 100], false);
        }
        encode_frame(&mut pings, OP_BINARY, b"after", false);

        let state = Arc::new(Mutex::new(ControlledIo::new(pings, 0)));
        let (mut read, _write) = (Box::new(WsStream::new(
            SharedGate {
                state: state.clone(),
            },
            true,
        )) as BoxStream)
            .into_split();

        let mut dst = [0u8; 8];
        let mut rb = ReadBuf::new(&mut dst);
        let polled = Pin::new(&mut read).poll_read(&mut cx, &mut rb);
        assert!(polled.is_pending(), "expected Pending, got {polled:?}");
        // Only the first Ping (2 + 100 = 102 bytes) should have been consumed from read_buf.
        assert!(
            lock(&state).read_off <= 102,
            "split reader consumed {} bytes of Pings while write side was blocked",
            lock(&state).read_off
        );

        // Now fail the write side: read must surface the write error instead of marking drained.
        lock(&state).write_err = Some(io::ErrorKind::BrokenPipe);
        let mut rb2 = ReadBuf::new(&mut dst);
        let err_poll = Pin::new(&mut read).poll_read(&mut cx, &mut rb2);
        match err_poll {
            Poll::Ready(Err(err)) => assert_eq!(err.kind(), io::ErrorKind::BrokenPipe),
            other => panic!("expected BrokenPipe error, got {other:?}"),
        }
    }

    #[test]
    fn ws_data_mask_offset_crosses_u32_max_on_all_targets() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let key = [0x11, 0x22, 0x33, 0x44];
        let plain = b"0123456789ab";
        let start = u64::from(u32::MAX) - 3;
        let phase = (start & 3) as u8;
        let mut masked = *plain;
        apply_mask(key, phase, &mut masked);
        let mut io = ControlledIo::new(masked.to_vec(), 0);
        let mut state = Read::Data {
            left: plain.len() as u64,
            mask: Some(key),
            mask_phase: phase,
        };
        let mut out = Vec::new();
        for chunk in [6usize, 6] {
            let mut dst = vec![0u8; chunk];
            let mut rb = ReadBuf::new(&mut dst);
            assert!(matches!(
                poll_step(&mut state, &mut io, &mut cx, &mut rb),
                Poll::Ready(Ok(Step::Filled))
            ));
            out.extend_from_slice(rb.filled());
        }
        assert_eq!(out, plain);
        assert!(matches!(
            state,
            Read::Data {
                left: 0,
                mask_phase,
                ..
            } if mask_phase == ((start + 12) & 3) as u8
        ));
    }

    #[test]
    fn ws_split_writer_draining_ctrl_deterministically_wakes_blocked_reader() {
        let mut wire = Vec::new();
        encode_frame(&mut wire, OP_PING, b"p", false);
        encode_frame(&mut wire, OP_BINARY, b"done", false);
        let state = Arc::new(Mutex::new(ControlledIo::new(wire, 4)));
        let (mut read, mut write) = (Box::new(WsStream::new(
            SharedGate {
                state: state.clone(),
            },
            true,
        )) as BoxStream)
            .into_split();

        let w_wake = CountingWake::new();
        let w_waker = Waker::from(w_wake.clone());
        let mut w_cx = Context::from_waker(&w_waker);
        assert!(matches!(
            Pin::new(&mut write).poll_write(&mut w_cx, b"DATA"),
            Poll::Ready(Ok(4))
        ));

        // Reader receives Ping, hits write backpressure, and registers its waker.
        let r_wake = CountingWake::new();
        let r_waker = Waker::from(r_wake.clone());
        let mut r_cx = Context::from_waker(&r_waker);
        let mut dst = [0u8; 4];
        let mut rb = ReadBuf::new(&mut dst);
        assert!(
            Pin::new(&mut read)
                .poll_read(&mut r_cx, &mut rb)
                .is_pending()
        );
        assert_eq!(r_wake.count(), 0);

        // Writer unblocks and flushes out + ctrl; reader's waker must be notified.
        lock(&state).write_budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut write).poll_flush(&mut w_cx),
            Poll::Ready(Ok(()))
        ));
        assert!(
            r_wake.count() >= 1,
            "expected reader waker count >= 1, got {}",
            r_wake.count()
        );

        let mut rb2 = ReadBuf::new(&mut dst);
        assert!(matches!(
            Pin::new(&mut read).poll_read(&mut r_cx, &mut rb2),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb2.filled(), b"done");
        assert_eq!(
            decode_ws_frames(&lock(&state).written),
            vec![(OP_BINARY, b"DATA".to_vec()), (OP_PONG, b"p".to_vec())]
        );
    }

    #[test]
    fn ws_local_close_peer_gone_propagates_while_peer_close_echo_returns_eof() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Local shutdown hitting BrokenPipe must propagate the error.
        let mut io = ControlledIo::new(Vec::new(), 0);
        io.write_err = Some(io::ErrorKind::BrokenPipe);
        let mut ws = WsStream::new(io, true);
        let res = Pin::new(&mut ws).poll_shutdown(&mut cx);
        assert!(
            matches!(res, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "expected BrokenPipe from local shutdown, got {res:?}"
        );

        // Peer-initiated Close echo hitting BrokenPipe completes cleanly on read-driven drain.
        let mut close = Vec::new();
        encode_frame(&mut close, OP_CLOSE, &1000u16.to_be_bytes(), false);
        let mut io = ControlledIo::new(close.clone(), 0);
        io.write_err = Some(io::ErrorKind::BrokenPipe);
        let mut ws = WsStream::new(io, true);
        let mut dst = [0u8; 4];
        let mut rb = ReadBuf::new(&mut dst);
        assert!(matches!(
            Pin::new(&mut ws).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert!(rb.filled().is_empty());

        // Peer-initiated Close echo hitting BrokenPipe also completes cleanly on write-driven drain.
        let mut ws = WsStream::new(ControlledIo::new(close.clone(), 0), true);
        let mut rb = ReadBuf::new(&mut dst);
        assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut rb).is_pending());
        ws.inner.write_err = Some(io::ErrorKind::ConnectionReset);
        assert!(matches!(
            Pin::new(&mut ws).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));

        // Non-peer-gone errors on PeerCloseEcho still propagate.
        let mut io = ControlledIo::new(close, 0);
        io.write_err = Some(io::ErrorKind::TimedOut);
        let mut ws = WsStream::new(io, true);
        let mut rb = ReadBuf::new(&mut dst);
        let res = Pin::new(&mut ws).poll_read(&mut cx, &mut rb);
        assert!(
            matches!(res, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::TimedOut),
            "expected TimedOut from PeerCloseEcho, got {res:?}"
        );
        let res = Pin::new(&mut ws).poll_read(&mut cx, &mut rb);
        assert!(
            matches!(res, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "a failed echo stays failed, got {res:?}"
        );
    }

    #[test]
    fn ws_split_after_blocked_local_shutdown_keeps_close_error_on_writer() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut wire = Vec::new();
        encode_frame(&mut wire, OP_BINARY, b"peer", false);
        let state = Arc::new(Mutex::new(ControlledIo::new(wire, 0)));
        let mut ws = WsStream::new(
            SharedGate {
                state: state.clone(),
            },
            true,
        );

        // Start a local shutdown that blocks before the Close frame can drain, then split.
        assert!(Pin::new(&mut ws).poll_shutdown(&mut cx).is_pending());
        let (mut read, mut write) = (Box::new(ws) as BoxStream).into_split();

        // Peer resets the write path: reader must not swallow LocalClose's error, and still reads.
        lock(&state).write_err = Some(io::ErrorKind::BrokenPipe);
        let mut dst = [0u8; 4];
        let mut rb = ReadBuf::new(&mut dst);
        assert!(matches!(
            Pin::new(&mut read).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"peer");

        // Writer observes the BrokenPipe error on poll_shutdown.
        let res = Pin::new(&mut write).poll_shutdown(&mut cx);
        assert!(
            matches!(res, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "expected BrokenPipe on split writer shutdown, got {res:?}"
        );
    }

    #[test]
    fn nothing_follows_a_queued_local_close() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut wire = Vec::new();
        encode_frame(&mut wire, OP_PING, b"hi", false);
        encode_frame(&mut wire, OP_BINARY, b"peer", false);
        let mut ws = WsStream::new(ControlledIo::new(wire, 0), true);
        assert!(Pin::new(&mut ws).poll_shutdown(&mut cx).is_pending());

        let mut dst = [0u8; 4];
        let mut rb = ReadBuf::new(&mut dst);
        assert!(matches!(
            Pin::new(&mut ws).poll_read(&mut cx, &mut rb),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(rb.filled(), b"peer");
        let write = Pin::new(&mut ws).poll_write(&mut cx, b"late");
        assert!(
            matches!(write, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe),
            "got {write:?}"
        );

        ws.inner.write_budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut ws).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decode_ws_frames(&ws.inner.written),
            vec![(OP_CLOSE, 1000u16.to_be_bytes().to_vec())]
        );
    }

    #[test]
    fn ws_pong_and_local_shutdown_flush_inner_and_send_both_frames_in_order() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut wire = Vec::new();
        encode_frame(&mut wire, OP_PING, b"hi", false);
        let mut io = ControlledIo::new(wire, 0);
        io.flush_pending = true;
        let mut ws = WsStream::new(io, true);

        let mut dst = [0u8; 4];
        let mut rb = ReadBuf::new(&mut dst);
        assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut rb).is_pending());

        assert!(Pin::new(&mut ws).poll_shutdown(&mut cx).is_pending());

        ws.inner.write_budget = usize::MAX;
        assert!(Pin::new(&mut ws).poll_shutdown(&mut cx).is_pending());
        assert_eq!(
            decode_ws_frames(&ws.inner.written),
            vec![(OP_PONG, b"hi".to_vec())],
            "no close is committed before the pong is flushed"
        );

        ws.inner.flush_pending = false;
        assert!(matches!(
            Pin::new(&mut ws).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            decode_ws_frames(&ws.inner.written),
            vec![
                (OP_PONG, b"hi".to_vec()),
                (OP_CLOSE, 1000u16.to_be_bytes().to_vec()),
            ]
        );
        assert_eq!(ws.inner.flushes, 2);
    }

    #[test]
    fn the_read_half_finishes_its_pong_after_a_shutdown_is_abandoned() {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        for flush_only in [false, true] {
            let mut wire = Vec::new();
            encode_frame(&mut wire, OP_PING, b"hi", false);
            encode_frame(&mut wire, OP_BINARY, b"data", false);
            let mut io = ControlledIo::new(wire, if flush_only { usize::MAX } else { 0 });
            io.flush_pending = true;
            let mut ws = WsStream::new(io, true);

            let mut dst = [0u8; 4];
            let mut rb = ReadBuf::new(&mut dst);
            assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut rb).is_pending());
            assert!(Pin::new(&mut ws).poll_shutdown(&mut cx).is_pending());

            ws.inner.write_budget = usize::MAX;
            assert!(
                Pin::new(&mut ws).poll_read(&mut cx, &mut rb).is_pending(),
                "the read waits for the pong's flush"
            );
            ws.inner.flush_pending = false;
            assert!(matches!(
                Pin::new(&mut ws).poll_read(&mut cx, &mut rb),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(rb.filled(), b"data");
            assert_eq!(
                decode_ws_frames(&ws.inner.written),
                vec![(OP_PONG, b"hi".to_vec())]
            );
            assert_eq!(ws.inner.flushes, 1);
        }
    }
}
