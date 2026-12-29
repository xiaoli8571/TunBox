use bytes::{Buf, Bytes};
use concord_common::H2WindowLimit;
use concord_common::stream_buffer::StreamBuffer;
use concord_common::{BoxRead, BoxStream, BoxWrite, Stream};
use h2::client::ResponseFuture;
use h2::{RecvStream, ResetHandle, SendStream};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep, sleep, sleep_until};

use crate::ended::Ended;

mod checked;
mod drive;
mod opening;
mod slot;
pub use checked::checked_handshake;
pub(crate) use drive::spawn_checked_connection;
pub use drive::{Activity, spawn_handshake};
pub(crate) use slot::{ClientSlot, SafeSender, StreamGuard, reserve_stream};
#[cfg(test)]
use slot::{Live, sender_max_streams};

/// Least and most padding of the empty END_STREAM DATA frame ahead of the reset, as Chromium's
/// `SpdySession::EnqueueResetStreamFrame` picks it.
const END_PADDING_LEAST: u8 = 26;
const END_PADDING_MOST: u8 = 50;

fn end_padding() -> u8 {
    rand::random_range(END_PADDING_LEAST..=END_PADDING_MOST)
}
pub(crate) const STREAM_WINDOW: u32 = 4 * 1024 * 1024;
pub(crate) const CONN_WINDOW: u32 = 65_535 + (1 << 30);
pub(crate) const MAX_FRAME_SIZE: u32 = 1 << 20;
pub(crate) const MAX_HEADER_LIST_SIZE: u32 = 10 << 20;
pub(crate) const INITIAL_MAX_SEND_STREAMS: usize = 100;
pub(crate) const DEFAULT_MAX_SEND_STREAMS: usize = 1000;

pub fn h2_io_error(err: h2::Error) -> io::Error {
    if err.is_io() {
        return err.into_io().unwrap_or_else(|| io::ErrorKind::Other.into());
    }
    let kind = if err.is_go_away() {
        io::ErrorKind::BrokenPipe
    } else if err.is_reset() {
        io::ErrorKind::ConnectionReset
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, err)
}

/// The stream and connection windows a client advertises under `limit`.
pub(crate) fn windows_within(
    stream: u32,
    connection: u32,
    limit: Option<H2WindowLimit>,
) -> (u32, u32) {
    match limit {
        Some(limit) => (
            stream.min(limit.stream()),
            connection.min(limit.connection()),
        ),
        None => (stream, connection),
    }
}

pub fn client_builder_within(limit: Option<H2WindowLimit>) -> h2::client::Builder {
    let (stream, connection) = windows_within(STREAM_WINDOW, CONN_WINDOW, limit);
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(stream)
        .initial_connection_window_size(connection)
        .max_frame_size(MAX_FRAME_SIZE)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .initial_max_send_streams(INITIAL_MAX_SEND_STREAMS)
        .enable_push(false);
    builder
}

/// Splits `io` into directional halves and runs a split-I/O HTTP/2 client handshake so
/// inbound frame reads stay on the connection task while `H2Writer` writes DATA frames
/// directly to the outbound write half under peer flow control.
async fn handshake_split(
    builder: &h2::client::Builder,
    io: BoxStream,
) -> io::Result<(
    h2::client::SendRequest<Bytes>,
    h2::client::SplitConnection<BoxRead, Bytes>,
)> {
    let (read, write) = io.into_split();
    builder
        .handshake_split(read, write)
        .await
        .map_err(h2_io_error)
}

pub enum Incoming {
    Response(ResponseFuture),
    /// A CONNECT's body, from the task that owns its open.
    Opening(Opening),
    Body(RecvStream),
    Done,
}

/// A CONNECT's body as the task that owns its open hands it over, or why the open failed.
pub struct Opening(oneshot::Receiver<io::Result<RecvStream>>);

impl Opening {
    fn poll_body(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<RecvStream>> {
        Poll::Ready(ready!(Pin::new(&mut self.0).poll(cx)).unwrap_or_else(|_| Err(stopped())))
    }
}

/// A CONNECT's open. Leaving `Waiting` decides it.
enum Open {
    Waiting(Waiting),
    Opened,
    Failed(io::ErrorKind, String),
}

struct Waiting {
    writer: Option<Waker>,
    reset: ResetHandle<Bytes>,
    opened: oneshot::Sender<io::Result<RecvStream>>,
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the stream's open was stopped")
}

/// `future`'s output unless the deadline's timer has fired; the timer wins when both are ready.
pub(crate) async fn by_deadline<F: Future>(deadline: Instant, future: F) -> Option<F::Output> {
    tokio::select! {
        biased;
        () = sleep_until(deadline) => None,
        output = future => Some(output),
    }
}

pub(crate) fn open_timed_out(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("no {what} before the open timeout"),
    )
}

/// Judges a response's head in place of the default non-2xx rejection.
pub type ResponseCheck = Box<dyn FnOnce(&http::response::Parts) -> io::Result<()> + Send>;

/// The response side of a request stream: waits for the headers, rejects a non-2xx
/// status, then yields the body.
pub(crate) struct H2Reader {
    incoming: Incoming,
    pending: Bytes,
    pending_err: Option<io::Error>,
    check: Option<ResponseCheck>,
    ended: Option<Arc<Ended>>,
}

impl H2Reader {
    pub fn new(incoming: Incoming) -> Self {
        H2Reader {
            incoming,
            pending: Bytes::new(),
            pending_err: None,
            check: None,
            ended: None,
        }
    }

    /// None once the tunnel has ended: the error is the stream's own reset.
    fn read_error(&self, cx: &Context<'_>, err: h2::Error) -> Option<io::Error> {
        match &self.ended {
            Some(ended) if ended.poll_ended(cx) => None,
            _ => Some(h2_io_error(err)),
        }
    }

    fn release_pending(&mut self) {
        let unread = self.pending.len();
        self.pending = Bytes::new();
        if unread > 0
            && let Incoming::Body(recv) = &mut self.incoming
        {
            let _ = recv.flow_control().release_capacity(unread);
        }
    }

    /// The response's body once its head has passed the check; none once the tunnel has ended.
    fn take_response(
        &mut self,
        cx: &Context<'_>,
        response: Result<http::Response<RecvStream>, h2::Error>,
    ) -> io::Result<Option<RecvStream>> {
        let response = match response {
            Ok(response) => response,
            Err(err) => return self.read_error(cx, err).map_or(Ok(None), Err),
        };
        let (head, body) = response.into_parts();
        match self.check.take() {
            Some(check) => check(&head)?,
            None if head.status.is_success() => {}
            None => {
                return Err(io::Error::other(format!(
                    "unexpected HTTP status {}",
                    head.status
                )));
            }
        }
        Ok(Some(body))
    }

    fn finish_read(&mut self, released: usize) {
        if released > 0
            && let Incoming::Body(recv) = &mut self.incoming
        {
            let _ = recv.flow_control().release_capacity(released);
        }
    }
}

impl Drop for H2Reader {
    fn drop(&mut self) {
        self.release_pending();
    }
}

impl AsyncRead for H2Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(ended) = &this.ended
            && ended.poll_ended(cx)
        {
            this.release_pending();
            this.incoming = Incoming::Done;
            this.pending_err = None;
            return Poll::Ready(Ok(()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut copied = 0usize;
        let mut released = 0usize;
        if !this.pending.is_empty() {
            let take = this.pending.len().min(buf.remaining());
            let chunk = this.pending.get(..take).ok_or(io::ErrorKind::InvalidData)?;
            buf.put_slice(chunk);
            copied += take;
            released += take;
            if take == this.pending.len() {
                this.pending = Bytes::new();
            } else {
                this.pending.advance(take);
                this.finish_read(released);
                return Poll::Ready(Ok(()));
            }
        }

        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }

        while buf.remaining() > 0 {
            match &mut this.incoming {
                Incoming::Done => break,
                Incoming::Response(future) => {
                    let response = ready!(Pin::new(future).poll(cx));
                    this.incoming = Incoming::Done;
                    let Some(body) = this.take_response(cx, response)? else {
                        return Poll::Ready(Ok(()));
                    };
                    this.incoming = Incoming::Body(body);
                }
                Incoming::Opening(opening) => match ready!(opening.poll_body(cx)) {
                    Ok(body) => this.incoming = Incoming::Body(body),
                    Err(err) => {
                        this.incoming = Incoming::Done;
                        return Poll::Ready(Err(err));
                    }
                },
                Incoming::Body(recv) => match recv.poll_data(cx) {
                    Poll::Pending => {
                        if copied > 0 {
                            break;
                        }
                        this.finish_read(released);
                        return Poll::Pending;
                    }
                    Poll::Ready(None) => {
                        this.finish_read(released);
                        this.incoming = Incoming::Done;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(Err(err))) => {
                        this.finish_read(released);
                        this.incoming = Incoming::Done;
                        let Some(err) = this.read_error(cx, err) else {
                            return Poll::Ready(Ok(()));
                        };
                        if copied > 0 {
                            this.pending_err = Some(err);
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Some(Ok(mut data))) => {
                        if data.is_empty() {
                            continue;
                        }
                        let take = data.len().min(buf.remaining());
                        let chunk = data.get(..take).ok_or(io::ErrorKind::InvalidData)?;
                        buf.put_slice(chunk);
                        copied += take;
                        released += take;
                        if take < data.len() {
                            data.advance(take);
                            this.pending = data;
                            break;
                        }
                    }
                },
            }
        }

        this.finish_read(released);
        Poll::Ready(Ok(()))
    }
}

/// The request side: writes become DATA frames, shutdown ends the stream with END_STREAM, or
/// with RST_STREAM once its DATA is out when `end` takes the reader down with it.
pub(crate) struct H2Writer {
    send: SendStream<Bytes>,
    half: WriteHalf,
    /// A CONNECT's open while it may still fail, which the writer reports in place of writing.
    opening: Option<Arc<Mutex<Open>>>,
}

/// How far the write half has got towards its end.
enum WriteHalf {
    Open(Shutdown),
    /// A direct END_STREAM is accepted and not yet flushed.
    EosPending,
    Ended,
}

/// What a shutdown of an open write half does.
enum Shutdown {
    /// Ends this side with END_STREAM.
    HalfClose,
    /// Resets the whole stream once its DATA has drained or `drain` fires, ending `reader` too.
    Tunnel {
        reader: Arc<Ended>,
        drain: Option<Pin<Box<Sleep>>>,
    },
}

struct OwnedData(StreamBuffer);

impl AsRef<[u8]> for OwnedData {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl H2Writer {
    pub fn new(send: SendStream<Bytes>) -> Self {
        H2Writer {
            send,
            half: WriteHalf::Open(Shutdown::HalfClose),
            opening: None,
        }
    }

    fn poll_opened(&mut self, cx: &Context<'_>) -> io::Result<()> {
        let Some(open) = &self.opening else {
            return Ok(());
        };
        match &mut *concord_common::sync::lock(open) {
            Open::Waiting(waiting) => {
                waiting.writer = Some(cx.waker().clone());
                return Ok(());
            }
            Open::Failed(kind, text) => return Err(io::Error::new(*kind, text.clone())),
            Open::Opened => {}
        }
        self.opening = None;
        Ok(())
    }

    pub(crate) fn poll_reset(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<h2::Reason, h2::Error>> {
        self.send.poll_reset(cx)
    }

    pub(crate) fn send_reset(&mut self, reason: h2::Reason) {
        if !matches!(self.half, WriteHalf::Ended) {
            self.half = WriteHalf::Ended;
            self.send.send_reset(reason);
        }
    }

    fn poll_owned_data(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        let length = buffer.len();
        self.poll_send(cx, length, |take| {
            if take == length {
                Bytes::from_owner(OwnedData(buffer.take_owned()))
            } else {
                let bytes = Bytes::copy_from_slice(buffer.as_slice().get(..take).unwrap_or(&[]));
                // `take` is within the buffer, so this cannot fail.
                let _ = buffer.consume(take);
                bytes
            }
        })
    }

    /// Sends up to `length` bytes as DATA, calling `take_bytes` once for as many as go out.
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        length: usize,
        take_bytes: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<usize>> {
        self.poll_opened(cx)?;
        if !matches!(self.half, WriteHalf::Open(_)) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if length == 0 {
            return Poll::Ready(Ok(0));
        }
        if self.send.has_direct_writer() {
            let written = ready!(self.send.poll_write_direct(cx, length, false, take_bytes))
                .map_err(h2_io_error)?;
            return Poll::Ready(Ok(written));
        }
        self.send.reserve_capacity(length);
        match ready!(self.send.poll_capacity(cx)) {
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Some(Err(error)) => Poll::Ready(Err(h2_io_error(error))),
            Some(Ok(capacity)) => {
                let take = capacity.min(length);
                self.send
                    .send_data(take_bytes(take), false)
                    .map_err(h2_io_error)?;
                Poll::Ready(Ok(take))
            }
        }
    }
}

/// Ends a tunnel as Chromium cancels a stream, and its reader, which may sit in the other half
/// of a split, without an error.
fn end_tunnel(send: &mut SendStream<Bytes>, reader: &Ended) {
    // Ended before the reset, so a reader that sees the reset as an error also sees it ended.
    reader.end();
    send.send_reset_padded(h2::Reason::CANCEL, end_padding());
}

/// A tunnel dropped before its shutdown still ends; the connection finishes any in-flight frame
/// in `sink` before sending the queued padded reset.
impl Drop for H2Writer {
    fn drop(&mut self) {
        if let WriteHalf::Open(Shutdown::Tunnel { reader, .. }) = &self.half {
            end_tunnel(&mut self.send, reader);
        }
    }
}

impl AsyncWrite for H2Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_send(cx, data.len(), |take| {
            Bytes::copy_from_slice(data.get(..take).unwrap_or(&[]))
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.poll_opened(cx)?;
        if this.send.has_direct_writer() {
            ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.poll_opened(cx)?;
        let direct = this.send.has_direct_writer();
        match &mut this.half {
            WriteHalf::Ended => return Poll::Ready(Ok(())),
            WriteHalf::Open(Shutdown::Tunnel { reader, drain }) => {
                if direct {
                    ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
                }
                if this.send.poll_drained(cx).is_pending() {
                    let deadline = drain.get_or_insert_with(|| Box::pin(sleep(crate::RESET_DRAIN)));
                    if deadline.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
                end_tunnel(&mut this.send, reader);
            }
            WriteHalf::Open(Shutdown::HalfClose) if direct => {
                ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
                ready!(this.send.poll_write_direct(cx, 0, true, |_| Bytes::new()))
                    .map_err(h2_io_error)?;
                this.half = WriteHalf::EosPending;
                ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
            }
            WriteHalf::Open(Shutdown::HalfClose) => this
                .send
                .send_data(Bytes::new(), true)
                .map_err(h2_io_error)?,
            WriteHalf::EosPending => {
                ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
            }
        }
        this.half = WriteHalf::Ended;
        Poll::Ready(Ok(()))
    }
}

/// A request stream as a byte stream in both directions.
pub struct H2Body {
    reader: H2Reader,
    writer: H2Writer,
    held: Vec<Box<dyn Send>>,
}

impl H2Body {
    pub fn new(send: SendStream<Bytes>, incoming: Incoming) -> Self {
        H2Body {
            reader: H2Reader::new(incoming),
            writer: H2Writer::new(send),
            held: Vec::new(),
        }
    }

    pub fn with_response_check(mut self, check: ResponseCheck) -> Self {
        self.reader.check = Some(check);
        self
    }

    /// Shutdown ends the whole stream rather than half of it, as a Chromium tunnel does: it waits
    /// up to `RESET_DRAIN` for the queued DATA, sends an empty padded END_STREAM DATA frame when
    /// the windows allow, resets the stream, and reads end.
    pub fn without_half_close(mut self) -> Self {
        let ended = Arc::new(Ended::default());
        self.reader.ended = Some(ended.clone());
        self.writer.half = WriteHalf::Open(Shutdown::Tunnel {
            reader: ended,
            drain: None,
        });
        self
    }

    /// Keeps `value` until both halves are gone.
    pub fn holding(mut self, value: impl Send + 'static) -> Self {
        self.held.push(Box::new(value));
        self
    }
}

impl AsyncRead for H2Body {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Body {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl Stream for H2Body {
    concord_common::stream_policy!(own: into_split, poll_write_buffer;
        default: read_requirements, write_requirements, poll_read_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        self.writer.poll_owned_data(cx, buffer)
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let H2Body {
            reader,
            writer,
            held,
        } = *self;
        let held = Arc::new(Mutex::new(held));
        (
            Box::new(Held {
                io: reader,
                _held: Arc::clone(&held),
            }),
            Box::new(Held {
                io: writer,
                _held: held,
            }),
        )
    }
}

/// A half that keeps the held values alive until both halves are gone.
struct Held<T> {
    io: T,
    _held: Arc<Mutex<Vec<Box<dyn Send>>>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Held<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Held<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub(crate) mod tests;
