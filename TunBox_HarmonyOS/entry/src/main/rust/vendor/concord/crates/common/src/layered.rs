use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::stream_buffer::{self, BufferRequirements, StreamBuffer};
use crate::{BoxRead, BoxWrite, Stream};

/// What a layer keeps for reading from the stream under it.
pub trait ReadLayer: Send + Unpin + 'static {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;
}

/// What a layer keeps for writing to the stream under it.
pub trait WriteLayer: Send + Unpin + 'static {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>;

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>>;

    /// True while a write would reach the stream under it unchanged, so an owned buffer may
    /// go straight down instead of being copied through `poll_write`.
    fn passes_owned(&self) -> bool {
        false
    }
}

/// A layer whose two directions share nothing but the stream under it, so a split hands
/// each half its own state over the inner stream's own halves.
pub struct Layered<S, R, W> {
    io: S,
    read: R,
    write: W,
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> Layered<S, R, W> {
    pub fn new(io: S, read: R, write: W) -> Self {
        Layered { io, read, write }
    }
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> AsyncRead for Layered<S, R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(&mut this.io, cx, buf)
    }
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> AsyncWrite for Layered<S, R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.write.poll_write(&mut this.io, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_flush(&mut this.io, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_shutdown(&mut this.io, cx)
    }
}

impl<S: Stream, R: ReadLayer, W: WriteLayer> Stream for Layered<S, R, W> {
    crate::stream_policy!(own: into_split, write_requirements, poll_write_buffer;
        default: read_requirements, poll_read_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn write_requirements(&self) -> BufferRequirements {
        if self.write.passes_owned() {
            self.io.write_requirements()
        } else {
            BufferRequirements::default()
        }
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        if self.write.passes_owned() {
            self.io.poll_write_buffer(cx, buffer)
        } else {
            stream_buffer::poll_write_buffer(self, cx, buffer)
        }
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let Layered { io, read, write } = *self;
        let (io_read, io_write) = Box::new(io).into_split();
        (
            Box::new(ReadPart {
                io: io_read,
                layer: read,
            }),
            Box::new(WritePart {
                io: io_write,
                layer: write,
            }),
        )
    }
}

struct ReadPart<R> {
    io: BoxRead,
    layer: R,
}

impl<R: ReadLayer> AsyncRead for ReadPart<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.layer.poll_read(&mut this.io, cx, buf)
    }
}

struct WritePart<W> {
    io: BoxWrite,
    layer: W,
}

impl<W: WriteLayer> AsyncWrite for WritePart<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.layer.poll_write(&mut this.io, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.layer.poll_flush(&mut this.io, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.layer.poll_shutdown(&mut this.io, cx)
    }
}

/// A stream whose layer only reads, such as a response head ahead of the payload: writes and
/// the owned-write path reach the stream under it unchanged.
pub struct HeadRead<S, R> {
    io: S,
    read: R,
}

impl<S, R> HeadRead<S, R> {
    pub fn new(io: S, read: R) -> Self {
        HeadRead { io, read }
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
}

impl<S: AsyncRead + Unpin, R: ReadLayer> AsyncRead for HeadRead<S, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(&mut this.io, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, R: Unpin> AsyncWrite for HeadRead<S, R> {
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

impl<S: Stream, R: ReadLayer> Stream for HeadRead<S, R> {
    crate::stream_policy!(io;
        forward: write_requirements, poll_write_buffer, peer_addr;
        default: read_requirements, poll_read_buffer, tcp, needs_handshake, direct, into_tcp;
        own: into_split);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let HeadRead { io, read } = *self;
        let (io_read, io_write) = Box::new(io).into_split();
        (
            Box::new(ReadPart {
                io: io_read,
                layer: read,
            }),
            io_write,
        )
    }
}

/// Writes `out[*off..]` to `io`; clears both once all of it went out.
pub fn poll_drain<W: AsyncWrite + Unpin + ?Sized>(
    io: &mut W,
    cx: &mut Context<'_>,
    out: &mut Vec<u8>,
    off: &mut usize,
) -> Poll<io::Result<()>> {
    while let Some(pending) = out.get(*off..).filter(|pending| !pending.is_empty()) {
        let n = std::task::ready!(Pin::new(&mut *io).poll_write(cx, pending))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        *off += n;
    }
    out.clear();
    *off = 0;
    Poll::Ready(Ok(()))
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct Upper;

    impl ReadLayer for Upper {
        fn poll_read<R: AsyncRead + Unpin + ?Sized>(
            &mut self,
            io: &mut R,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let start = buf.filled().len();
            std::task::ready!(Pin::new(io).poll_read(cx, buf))?;
            buf.filled_mut()
                .get_mut(start..)
                .unwrap_or_default()
                .make_ascii_uppercase();
            Poll::Ready(Ok(()))
        }
    }

    #[derive(Default)]
    struct Framed {
        out: Vec<u8>,
        off: usize,
    }

    impl WriteLayer for Framed {
        fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            std::task::ready!(poll_drain(io, cx, &mut self.out, &mut self.off))?;
            self.out.push(u8::try_from(data.len()).unwrap_or(u8::MAX));
            self.out.extend_from_slice(data);
            let _ = poll_drain(io, cx, &mut self.out, &mut self.off)?;
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::task::ready!(poll_drain(io, cx, &mut self.out, &mut self.off))?;
            Pin::new(io).poll_flush(cx)
        }

        fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::task::ready!(poll_drain(io, cx, &mut self.out, &mut self.off))?;
            Pin::new(io).poll_shutdown(cx)
        }
    }

    /// Counts how writes arrive: as owned buffers or as copied slices.
    #[derive(Default)]
    struct Probe {
        front: usize,
        pending: bool,
        owned: Vec<Vec<u8>>,
        sliced: Vec<u8>,
    }

    impl AsyncRead for Probe {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Probe {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().sliced.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for Probe {
        fn write_requirements(&self) -> BufferRequirements {
            BufferRequirements {
                front: self.front,
                ..BufferRequirements::default()
            }
        }

        fn poll_write_buffer(
            &mut self,
            _: &mut Context<'_>,
            buffer: &mut StreamBuffer,
        ) -> Poll<io::Result<usize>> {
            if self.pending {
                return Poll::Pending;
            }
            let n = buffer.len();
            self.owned.push(buffer.take_owned().as_slice().to_vec());
            Poll::Ready(Ok(n))
        }
    }

    struct Gate {
        open: bool,
    }

    impl WriteLayer for Gate {
        fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(io).poll_write(cx, data)
        }

        fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(io).poll_flush(cx)
        }

        fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
            &mut self,
            io: &mut W,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(io).poll_shutdown(cx)
        }

        fn passes_owned(&self) -> bool {
            self.open
        }
    }

    fn filled(front: usize, data: &[u8]) -> StreamBuffer {
        let writer = BufferRequirements {
            front,
            ..BufferRequirements::default()
        };
        let mut buffer = stream_buffer::ReadBufferOptions::for_copy(Default::default(), writer)
            .unwrap()
            .take();
        buffer.spare_mut()[..data.len()].copy_from_slice(data);
        buffer.advance(data.len()).unwrap();
        buffer
    }

    fn write_owned<S: Stream>(
        stream: &mut S,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        stream.poll_write_buffer(&mut cx, buffer)
    }

    #[test]
    fn a_head_reader_hands_owned_writes_and_their_room_to_the_stream_under_it() {
        let mut stream = HeadRead::new(
            Probe {
                front: 5,
                ..Probe::default()
            },
            Upper,
        );
        assert_eq!(stream.write_requirements().front, 5);
        let mut buffer = filled(5, b"abc");
        assert!(matches!(
            write_owned(&mut stream, &mut buffer),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(stream.get_mut().owned, [b"abc".to_vec()]);
        assert!(stream.get_mut().sliced.is_empty());
    }

    #[test]
    fn a_pending_owned_write_keeps_the_buffer() {
        let mut stream = HeadRead::new(
            Probe {
                pending: true,
                ..Probe::default()
            },
            Upper,
        );
        let mut buffer = filled(0, b"abc");
        assert!(write_owned(&mut stream, &mut buffer).is_pending());
        assert_eq!(buffer.as_slice(), b"abc");
        let mut layered = Layered::new(
            Probe {
                pending: true,
                ..Probe::default()
            },
            Upper,
            Gate { open: true },
        );
        assert!(write_owned(&mut layered, &mut buffer).is_pending());
        assert_eq!(buffer.as_slice(), b"abc");
    }

    #[test]
    fn a_layer_passes_owned_writes_only_while_it_says_so() {
        let mut layered = Layered::new(
            Probe {
                front: 5,
                ..Probe::default()
            },
            Upper,
            Gate { open: false },
        );
        assert_eq!(layered.write_requirements().front, 0);
        let mut buffer = filled(5, b"abc");
        assert!(matches!(
            write_owned(&mut layered, &mut buffer),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(layered.io.sliced, b"abc");
        assert!(layered.io.owned.is_empty());

        layered.write.open = true;
        assert_eq!(layered.write_requirements().front, 5);
        let mut buffer = filled(5, b"def");
        assert!(matches!(
            write_owned(&mut layered, &mut buffer),
            Poll::Ready(Ok(3))
        ));
        assert_eq!(layered.io.owned, [b"def".to_vec()]);
    }

    #[tokio::test]
    async fn the_halves_keep_their_own_layer_state() {
        let (near, far) = tokio::io::duplex(64);
        let layered: crate::BoxStream = Box::new(Layered::new(near, Upper, Framed::default()));
        let (mut read, mut write) = layered.into_split();
        let (mut far_read, mut far_write) = tokio::io::split(far);
        write.write_all(b"ab").await.unwrap();
        write.shutdown().await.unwrap();
        let mut sent = Vec::new();
        far_read.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent, [2, b'a', b'b']);
        far_write.write_all(b"xy").await.unwrap();
        far_write.shutdown().await.unwrap();
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"XY");
    }
}
