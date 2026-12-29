use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use concord_common::stream_buffer::{self, BufferRequirements, ReadBufferOptions, StreamBuffer};
use concord_common::{BoxRead, BoxWrite, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::frame::{CMD_PSH, HEADER, MAX_FRAME, frame, header};
use super::owner::Half;
use super::session::{Chunk, Flow, Out, OwnedWrite, Payload, Session};
#[cfg(feature = "server")]
use super::writer::ControlEnd;
use super::writer::OwnedWriteTry;

struct Closer {
    sid: u32,
    session: Arc<Session>,
    flow: Arc<Flow>,
}

impl Closer {
    fn close(&self) {
        self.session.finish_local(self.sid, &self.flow);
    }

    /// Ready once the stream's `SYN` is queued, which its first read or write does. `opened`
    /// is the half's own note of that, so later calls take no lock.
    fn poll_opened(
        &self,
        cx: &mut Context<'_>,
        half: Half,
        opened: &mut bool,
    ) -> Poll<io::Result<()>> {
        if !*opened {
            let queue = || self.session.sender();
            ready!(self.flow.poll_open(cx, half, queue))?;
            *opened = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for Closer {
    fn drop(&mut self) {
        self.close();
    }
}

struct Inbox {
    chunks: mpsc::Receiver<Chunk>,
    pending: StreamBuffer,
    ended: bool,
    opened: bool,
}

impl Inbox {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        closer: &Closer,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if ready!(self.poll_pending(cx, closer))? {
            let take = self.pending.len().min(out.remaining());
            out.put_slice(self.pending.as_slice().get(..take).unwrap_or_default());
            self.pending.consume(take)?;
        }
        Poll::Ready(Ok(()))
    }

    /// Hands over the received frame itself when it has the writer's room.
    fn poll_read_buffer(
        &mut self,
        cx: &mut Context<'_>,
        closer: &Closer,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        if closer.flow.reads.get().is_none() {
            let _ = closer.flow.reads.set(options);
        }
        if !ready!(self.poll_pending(cx, closer))? {
            return Poll::Ready(Ok(StreamBuffer::default()));
        }
        if options.fits(&self.pending) {
            return Poll::Ready(Ok(self.pending.take_owned()));
        }
        let mut buffer = options.take();
        let filled = {
            let mut read = ReadBuf::new(buffer.spare_mut());
            ready!(self.poll_read(cx, closer, &mut read))?;
            read.filled().len()
        };
        buffer.advance(filled)?;
        Poll::Ready(Ok(buffer))
    }

    /// Ready(true) when bytes are pending, Ready(false) at the end of the stream.
    fn poll_pending(&mut self, cx: &mut Context<'_>, closer: &Closer) -> Poll<io::Result<bool>> {
        // A stream that ended instead of opening reports how it ended below.
        if closer
            .poll_opened(cx, Half::Read, &mut self.opened)
            .is_pending()
        {
            return Poll::Pending;
        }
        loop {
            if !self.pending.is_empty() {
                return Poll::Ready(Ok(true));
            }
            if self.ended {
                return Poll::Ready(Ok(false));
            }
            let Poll::Ready(chunk) = self.chunks.poll_recv(cx) else {
                let lent = closer.session.poll_lent(cx, closer.sid, &closer.flow);
                match ready!(lent) {
                    Some(buffer) => self.pending = buffer,
                    None => return Poll::Pending,
                }
                continue;
            };
            match chunk {
                Some(Chunk::Data(buffer)) => {
                    closer.flow.took();
                    self.pending = buffer;
                }
                Some(Chunk::Lent) => {}
                None => {
                    self.ended = true;
                    closer.flow.read_eof()?;
                }
            }
        }
    }
}

struct Outbox {
    wrote_since_read: bool,
    opened: bool,
}

impl Outbox {
    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        closer: &Closer,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(closer.poll_opened(cx, Half::Write, &mut self.opened))?;
        if data.is_empty() {
            return Poll::Ready(if closer.flow.is_closed() {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(0)
            });
        }
        ready!(closer.flow.poll_place(cx, || closer.session.sender()))?;
        closer.flow.wrote();
        self.wrote_since_read = false;
        let take = data.len().min(MAX_FRAME);
        let body = data.get(..take).unwrap_or_default();
        let framed = Out::Payload(Payload::Data(frame(CMD_PSH, closer.sid, body)));
        closer.flow.send(|| framed)?;
        Poll::Ready(Ok(take))
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        closer: &Closer,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        ready!(closer.poll_opened(cx, Half::Write, &mut self.opened))?;
        ready!(closer.flow.poll_place(cx, || closer.session.sender()))?;
        let length = buffer.len();
        buffer
            .prepend(HEADER)?
            .copy_from_slice(&header(CMD_PSH, closer.sid, length));
        let kind = if self.wrote_since_read {
            OwnedWrite::Continued
        } else {
            OwnedWrite::First
        };
        let inline = match kind {
            OwnedWrite::First => Ok(OwnedWriteTry::Queue),
            OwnedWrite::Continued => {
                closer
                    .session
                    .try_write_owned(cx, closer.sid, &closer.flow, buffer)
            }
        };
        match inline {
            Ok(OwnedWriteTry::Done) => closer.flow.give_up_place(),
            Ok(OwnedWriteTry::Stale) => {
                let _ = buffer.consume(HEADER);
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Ok(OwnedWriteTry::Queue) => {
                let sent = closer.flow.send(|| {
                    Out::Payload(Payload::OwnedFrame {
                        frame: buffer.take_owned(),
                        kind,
                        writer: None,
                    })
                });
                if let Err(err) = sent {
                    let _ = buffer.consume(HEADER);
                    return Poll::Ready(Err(err));
                }
            }
            Err(err) => {
                closer.session.close();
                return Poll::Ready(Err(err));
            }
        }
        closer.flow.wrote();
        self.wrote_since_read = true;
        Poll::Ready(Ok(length))
    }
}

pub(crate) struct AnyTlsStream {
    inbox: Inbox,
    outbox: Outbox,
    closer: Arc<Closer>,
}

#[cfg(feature = "server")]
impl AnyTlsStream {
    /// Confirms a v2 stream before server data (mihomo `transport/anytls/session/stream.go:154-164`).
    /// The client can start reading without waiting for a successful SYNACK
    /// (sing-anytls `session.go:332-346`, `stream.go:224-229`).
    pub(crate) async fn handshake_success(&self) -> io::Result<()> {
        let session = &self.closer.session;
        if session.peer_version() < 2 {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + super::session::CONTROL_WRITE_TIMEOUT;
        if session
            .send_control(
                frame(super::frame::CMD_SYNACK, self.closer.sid, &[]),
                ControlEnd::KeepOpen,
                deadline,
            )
            .await
        {
            Ok(())
        } else {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
}

impl AnyTlsStream {
    #[cfg(all(test, feature = "server"))]
    pub(super) fn test_session(&self) -> Arc<Session> {
        self.closer.session.clone()
    }

    pub(super) fn new(
        sid: u32,
        session: Arc<Session>,
        chunks: mpsc::Receiver<Chunk>,
        flow: Arc<Flow>,
    ) -> Self {
        AnyTlsStream {
            inbox: Inbox {
                chunks,
                pending: StreamBuffer::default(),
                ended: false,
                opened: true,
            },
            outbox: Outbox {
                wrote_since_read: false,
                opened: true,
            },
            closer: Arc::new(Closer { sid, session, flow }),
        }
    }

    /// A client stream, over a flow whose `SYN` is still to be queued.
    pub(super) fn opening(mut self) -> Self {
        self.inbox.opened = false;
        self.outbox.opened = false;
        self
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = out.filled().len();
        let result = this.inbox.poll_read(cx, &this.closer, out);
        if out.filled().len() != before {
            this.outbox.wrote_since_read = false;
        }
        result
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.outbox.poll_write(cx, &this.closer, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closer.close();
        Poll::Ready(Ok(()))
    }
}

struct ReadHalf {
    inbox: Inbox,
    closer: Arc<Closer>,
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.inbox.poll_read(cx, &this.closer, out)
    }
}

impl Drop for ReadHalf {
    fn drop(&mut self) {
        self.inbox.chunks.close();
        self.closer.session.give_back(&self.closer.flow);
    }
}

struct WriteHalf {
    outbox: Outbox,
    closer: Arc<Closer>,
}

impl Drop for WriteHalf {
    fn drop(&mut self) {
        self.closer.flow.drop_write_side();
    }
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.outbox.poll_write(cx, &this.closer, data)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closer.close();
        Poll::Ready(Ok(()))
    }
}

impl Stream for AnyTlsStream {
    concord_common::stream_policy!(own: into_split, poll_read_buffer, write_requirements, poll_write_buffer;
        default: read_requirements, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn poll_read_buffer(
        &mut self,
        cx: &mut Context<'_>,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        let buffer = ready!(self.inbox.poll_read_buffer(cx, &self.closer, options))?;
        if !buffer.is_empty() {
            self.outbox.wrote_since_read = false;
        }
        Poll::Ready(Ok(buffer))
    }

    fn write_requirements(&self) -> BufferRequirements {
        BufferRequirements {
            mtu: MAX_FRAME,
            front: HEADER,
            rear: 0,
        }
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() || buffer.len() > MAX_FRAME || buffer.headroom() < HEADER {
            return stream_buffer::poll_write_buffer(self, cx, buffer);
        }
        self.outbox.poll_write_owned(cx, &self.closer, buffer)
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let AnyTlsStream {
            inbox,
            outbox,
            closer,
        } = *self;
        (
            Box::new(ReadHalf {
                inbox,
                closer: closer.clone(),
            }),
            Box::new(WriteHalf { outbox, closer }),
        )
    }
}
