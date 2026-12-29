use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use concord_common::addr_codec::SOCKS;
use concord_common::layered::{Layered, ReadLayer, WriteLayer};
use concord_common::{Address, BoxStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::padding::Passthrough;
use crate::http1::invalid;
use crate::outgoing::Outgoing;
use crate::read_byte::poll_byte;

const FLAG_UDP: u16 = 1;
const FLAG_ADDR: u16 = 2;
const STATUS_SUCCESS: u8 = 0;
const STATUS_ERROR: u8 = 1;

pub const SING_MUX_HOST: &str = "sp.mux.sing-box.arpa";
pub const SING_MUX_PORT: u16 = 444;

pub(super) fn mux_destination() -> Address {
    Address::Domain(SING_MUX_HOST.into(), SING_MUX_PORT)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxStreamKind {
    Tcp,
    Udp,
    UdpAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxStreamRequest {
    pub kind: MuxStreamKind,
    pub destination: Address,
}

pub(super) fn encode_stream_request(
    kind: MuxStreamKind,
    destination: &Address,
) -> io::Result<Vec<u8>> {
    let flags = match kind {
        MuxStreamKind::Tcp => 0,
        MuxStreamKind::Udp => FLAG_UDP,
        MuxStreamKind::UdpAddr => FLAG_UDP | FLAG_ADDR,
    };
    let mut out = flags.to_be_bytes().to_vec();
    SOCKS.write(destination, &mut out)?;
    Ok(out)
}

/// `ReadStreamRequest` (`sing-mux` `protocol.go:116-141`): 2-byte big-endian flags followed
/// by a SOCKS5 destination address.
pub(super) async fn read_stream_request<R: AsyncRead + Unpin>(
    io: &mut R,
) -> io::Result<MuxStreamRequest> {
    let flags = io.read_u16().await?;
    let destination = SOCKS.read(io).await?;
    let kind = if flags & FLAG_UDP == 0 {
        MuxStreamKind::Tcp
    } else if flags & FLAG_ADDR == 0 {
        MuxStreamKind::Udp
    } else {
        MuxStreamKind::UdpAddr
    };
    Ok(MuxStreamRequest { kind, destination })
}

enum Response {
    Status,
    Error(ErrorMessage),
    Done,
}

/// The most of an error message kept for its text; the rest is read and dropped.
const MAX_ERROR_TEXT: usize = super::SING_BUFFER as usize;

/// An error message as sing's `varbin.ReadSlice` reads one (`common/varbin/slices.go:13-33`):
/// a length as `binary.ReadUvarint` takes it (`common/binary/varint.go:132-153`), then that
/// many bytes, all of them.
pub(super) enum ErrorMessage {
    Length {
        value: u64,
        bytes: u32,
    },
    Body {
        left: u64,
        text: Vec<u8>,
    },
    /// Read, or failed to be: polled again, it gives the same error without reading.
    Read(io::ErrorKind, String),
}

impl Default for ErrorMessage {
    fn default() -> Self {
        ErrorMessage::Length { value: 0, bytes: 0 }
    }
}

impl ErrorMessage {
    /// The remote error the message carries, or why it could not be read.
    pub fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Error> {
        loop {
            let read = match self {
                ErrorMessage::Read(kind, text) => {
                    return Poll::Ready(io::Error::new(*kind, text.clone()));
                }
                ErrorMessage::Length { value, bytes } => {
                    match ready!(poll_byte(io, cx)).and_then(|byte| push_length(value, bytes, byte))
                    {
                        Ok(None) => continue,
                        Ok(Some(left)) => {
                            *self = ErrorMessage::Body {
                                left,
                                text: Vec::new(),
                            };
                            continue;
                        }
                        Err(err) => Err(err),
                    }
                }
                ErrorMessage::Body { left: 0, text } => Ok(error_text(text)),
                ErrorMessage::Body { left, text } => match ready!(poll_body(io, cx, left, text)) {
                    Ok(()) => continue,
                    Err(err) => Err(err),
                },
            };
            let err = read.map_or_else(
                |err| err,
                |text| io::Error::other(format!("remote error: {text}")),
            );
            *self = ErrorMessage::Read(err.kind(), err.to_string());
            return Poll::Ready(err);
        }
    }
}

/// Reads more of the body, keeping what fits in [`MAX_ERROR_TEXT`].
fn poll_body<R: AsyncRead + Unpin + ?Sized>(
    io: &mut R,
    cx: &mut Context<'_>,
    left: &mut u64,
    text: &mut Vec<u8>,
) -> Poll<io::Result<()>> {
    let mut chunk = [0u8; 4096];
    let want = usize::try_from(*left)
        .unwrap_or(usize::MAX)
        .min(chunk.len());
    let mut window = ReadBuf::new(chunk.get_mut(..want).unwrap_or_default());
    ready!(Pin::new(io).poll_read(cx, &mut window))?;
    let got = window.filled();
    if got.is_empty() {
        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
    }
    let room = MAX_ERROR_TEXT.saturating_sub(text.len());
    text.extend_from_slice(got.get(..room.min(got.len())).unwrap_or_default());
    *left -= got.len() as u64;
    Poll::Ready(Ok(()))
}

/// One more byte of the length; the length once it is whole.
fn push_length(value: &mut u64, bytes: &mut u32, byte: u8) -> io::Result<Option<u64>> {
    let shift = 7 * *bytes;
    *bytes += 1;
    if byte < 0x80 {
        if *bytes == 10 && byte > 1 {
            return Err(invalid("error message length overflow"));
        }
        return Ok(Some(*value | u64::from(byte) << shift));
    }
    if *bytes == 10 {
        return Err(invalid("error message length overflow"));
    }
    *value |= u64::from(byte & 0x7F) << shift;
    Ok(None)
}

/// At most [`MAX_ERROR_TEXT`] bytes of text, cut at a character.
fn error_text(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let end = text.floor_char_boundary(MAX_ERROR_TEXT);
    text.get(..end).unwrap_or_default().to_owned()
}

/// A mux stream that sends the destination with its first write (alone, for a
/// zero-length write) and reads the server's status byte before the first payload byte.
pub(super) type ClientStream = Layered<BoxStream, ServerStatus, HeadFirst>;

/// A stream a client opened, which answers with the success status before its first byte,
/// as sing-mux's `serverConn` does (`server_conn.go:36-50`). It never sends the error
/// status mihomo writes when the destination cannot be reached (`HandshakeFailure`,
/// `:25-34`): such a stream closes without one, and the client reads an early end.
pub(super) fn server_stream(inner: BoxStream) -> BoxStream {
    Box::new(Layered::new(
        inner,
        Passthrough,
        HeadFirst {
            request: Some(vec![STATUS_SUCCESS]),
            out: Outgoing::new(),
            _keep: None,
        },
    ))
}

pub(super) fn client_stream(
    inner: BoxStream,
    kind: MuxStreamKind,
    destination: &Address,
) -> io::Result<ClientStream> {
    client_stream_with_guard(inner, kind, destination, None)
}

pub(super) fn client_stream_with_guard(
    inner: BoxStream,
    kind: MuxStreamKind,
    destination: &Address,
    keep: Option<Arc<dyn Send + Sync>>,
) -> io::Result<ClientStream> {
    Ok(Layered::new(
        inner,
        ServerStatus {
            response: Response::Status,
            _keep: keep.clone(),
        },
        HeadFirst {
            request: Some(encode_stream_request(kind, destination)?),
            out: Outgoing::new(),
            _keep: keep,
        },
    ))
}

pub(super) struct ServerStatus {
    response: Response,
    _keep: Option<Arc<dyn Send + Sync>>,
}

/// Sends `request` with the first write, or alone for a zero-length write or a shutdown.
pub(super) struct HeadFirst {
    request: Option<Vec<u8>>,
    out: Outgoing,
    _keep: Option<Arc<dyn Send + Sync>>,
}

impl ReadLayer for ServerStatus {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        loop {
            match &mut this.response {
                Response::Done => return Pin::new(&mut *io).poll_read(cx, buf),
                Response::Status => {
                    let status = ready!(poll_byte(io, cx))?;
                    this.response = if status == STATUS_ERROR {
                        Response::Error(ErrorMessage::default())
                    } else {
                        Response::Done
                    };
                }
                Response::Error(message) => {
                    return Poll::Ready(Err(ready!(message.poll_read(io, cx))));
                }
            }
        }
    }
}

impl WriteLayer for HeadFirst {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self;
        if data.is_empty() {
            this.out.check_state()?;
            if let Some(request) = this.request.take() {
                this.out.queue_vec(request);
            }
            ready!(this.out.poll_drain(io, cx))?;
            return Poll::Ready(Ok(0));
        }
        this.out
            .poll_write_prefixed(io, cx, &mut this.request, data)
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        ready!(this.out.poll_drain(io, cx))?;
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        this.out.check_state()?;
        if let Some(request) = this.request.take() {
            this.out.queue_vec(request);
        }
        ready!(this.out.poll_drain(io, cx))?;
        Pin::new(io).poll_shutdown(cx)
    }

    fn passes_owned(&self) -> bool {
        self.request.is_none() && self.out.is_empty() && self.out.is_active()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_first_cancelled_write_with_replacement_preserves_both_writes() {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut io = crate::outgoing::GateWriter::new(6);
        let mut write = HeadFirst {
            request: Some(b"HDR:".to_vec()),
            out: Outgoing::new(),
            _keep: None,
        };

        let first = write.poll_write(&mut io, &mut cx, b"FIRST-LONG");
        assert!(matches!(first, Poll::Ready(Ok(10))), "got {first:?}");
        let cancelled = write.poll_write(&mut io, &mut cx, b"CANCELLED!");
        assert!(cancelled.is_pending());

        io.budget = usize::MAX;
        let second = write.poll_write(&mut io, &mut cx, b"HI");
        assert!(matches!(second, Poll::Ready(Ok(2))), "got {second:?}");
        assert!(matches!(
            write.poll_flush(&mut io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(io.written, b"HDR:FIRST-LONGHI");
    }
}
