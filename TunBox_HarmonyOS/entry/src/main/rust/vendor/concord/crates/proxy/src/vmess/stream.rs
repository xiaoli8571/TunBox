use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use concord_common::stream_buffer::{self, BufferRequirements, OwnedDrain, StreamBuffer};
use concord_common::{BoxRead, BoxStream, BoxWrite, Stream};
use concord_transport::Outgoing;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::cfb::CfbDecryptor;
use super::crypto::{
    BodyDecoder, BodyEncoder, CHUNK, Chunk, Frame, OVERHEAD, Security, legacy_response_decryptor,
};
use super::header::{
    HandshakeAuth, HeaderAead, OutboundRequest, Request, RequestTarget, SEALED_LENGTH, VmessCfg,
};
use crate::util::invalid_data;

const MIN_BUFFER: usize = 16 * 1024;

fn eof() -> io::Error {
    io::ErrorKind::UnexpectedEof.into()
}

type ResponseKeys = ([u8; 16], [u8; 16]);

#[derive(Clone, Copy)]
enum EofPolicy {
    Error,
    Clean,
}

struct AeadHeaderBody {
    key: [u8; 16],
    nonce: [u8; 16],
    total: usize,
}

enum HeaderStage {
    Initial(Arc<VmessCfg>),
    AeadBody(AeadHeaderBody),
}

impl HeaderStage {
    fn poll_keys<S: AsyncRead + Unpin>(
        &mut self,
        buf: &mut ReadBufState,
        cx: &mut Context<'_>,
        io: &mut S,
        request: &Request,
    ) -> Poll<io::Result<ResponseKeys>> {
        loop {
            match self {
                Self::Initial(cfg) => match cfg.auth {
                    HandshakeAuth::Legacy(_) => return buf.poll_legacy_header(cx, io, request),
                    HandshakeAuth::Aead => {
                        let body = ready!(buf.poll_aead_length(cx, io, request))?;
                        *self = Self::AeadBody(body);
                    }
                },
                Self::AeadBody(body) => {
                    ready!(buf.poll_aead_body(cx, io, request, body))?;
                    return Poll::Ready(Ok((body.key, body.nonce)));
                }
            }
        }
    }
}

enum ChunkStep {
    Len,
    Body(Frame),
}

#[allow(
    clippy::large_enum_variant,
    reason = "one per connection; Chunked is the steady state and boxing would add an allocation"
)]
enum ReadStage {
    Header(HeaderStage),
    Chunked {
        decoder: BodyDecoder,
        step: ChunkStep,
    },
    Raw,
    Done,
}

fn body_stage(decoder: BodyDecoder) -> ReadStage {
    if decoder.chunked() {
        ReadStage::Chunked {
            decoder,
            step: ChunkStep::Len,
        }
    } else {
        ReadStage::Raw
    }
}

#[derive(Default)]
struct ReadBufState {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    deciphered: usize,
    cfb: Option<CfbDecryptor>,
    pending: usize,
    serve: Option<Range<usize>>,
}

impl ReadBufState {
    fn slice_mut(&mut self, range: Range<usize>) -> io::Result<&mut [u8]> {
        self.buf.get_mut(range).ok_or_else(eof)
    }

    fn release(&mut self) {
        self.start += std::mem::take(&mut self.pending);
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.deciphered = 0;
        }
    }

    /// Waits until `need` bytes are buffered; any EOF before `need` is `UnexpectedEof`.
    fn poll_fill_exact<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        need: usize,
    ) -> Poll<io::Result<()>> {
        let _ = ready!(self.poll_fill_with(cx, io, need, EofPolicy::Error))?;
        Poll::Ready(Ok(()))
    }

    /// Waits until `need` bytes are buffered, returning `Ok(false)` on clean EOF at zero buffered bytes.
    fn poll_fill_or_eof<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        need: usize,
    ) -> Poll<io::Result<bool>> {
        self.poll_fill_with(cx, io, need, EofPolicy::Clean)
    }

    fn poll_fill_with<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        need: usize,
        eof_policy: EofPolicy,
    ) -> Poll<io::Result<bool>> {
        while self.end - self.start < need {
            if self.buf.len() - self.end < need - (self.end - self.start) {
                if self.start > 0 {
                    self.buf.copy_within(self.start..self.end, 0);
                    self.end -= self.start;
                    self.deciphered = self.deciphered.saturating_sub(self.start);
                    self.start = 0;
                }
                let wanted = (self.start + need).max(MIN_BUFFER);
                if self.buf.len() < wanted {
                    self.buf.resize(wanted, 0);
                }
            }
            let tail = self.buf.get_mut(self.end..).unwrap_or_default();
            let mut read = ReadBuf::new(tail);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
            let n = read.filled().len();
            if n == 0 {
                if matches!(eof_policy, EofPolicy::Clean) && self.end == self.start {
                    return Poll::Ready(Ok(false));
                }
                return Poll::Ready(Err(eof()));
            }
            self.end += n;
        }
        let upto = self.start + need;
        if let Some(cfb) = self.cfb.as_mut()
            && self.deciphered < upto
            && let Some(region) = self.buf.get_mut(self.deciphered..upto)
        {
            cfb.decrypt(region)?;
            self.deciphered = upto;
        }
        Poll::Ready(Ok(true))
    }

    fn poll_legacy_header<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        request: &Request,
    ) -> Poll<io::Result<ResponseKeys>> {
        let (key, nonce) = request.response_legacy_keys();
        if self.cfb.is_none() {
            self.cfb = Some(legacy_response_decryptor(&key, &nonce)?);
        }
        ready!(self.poll_fill_exact(cx, io, 4))?;
        let command_len = self
            .buf
            .get(self.start..self.start + 4)
            .and_then(|head| head.first_chunk::<4>().copied())
            .ok_or_else(eof)?;
        if command_len.first() != Some(&request.response_header) {
            return Poll::Ready(Err(invalid_data("bad response header")));
        }
        let total = 4 + usize::from(command_len[3]);
        ready!(self.poll_fill_exact(cx, io, total))?;
        self.pending = total;
        self.release();
        if request.security != Security::Legacy {
            self.cfb = None;
        }
        Poll::Ready(Ok((key, nonce)))
    }

    fn poll_aead_length<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        request: &Request,
    ) -> Poll<io::Result<AeadHeaderBody>> {
        ready!(self.poll_fill_exact(cx, io, SEALED_LENGTH))?;
        let (key, nonce) = request.response_aead_keys();
        let opener = HeaderAead::response(&key, &nonce);
        let region = self.slice_mut(self.start..self.start + SEALED_LENGTH)?;
        let total = opener.open_length(region)? + OVERHEAD;
        self.pending = SEALED_LENGTH;
        self.release();
        Poll::Ready(Ok(AeadHeaderBody { key, nonce, total }))
    }

    fn poll_aead_body<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        request: &Request,
        body: &AeadHeaderBody,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_fill_exact(cx, io, body.total))?;
        let opener = HeaderAead::response(&body.key, &body.nonce);
        let region = self.slice_mut(self.start..self.start + body.total)?;
        opener.open_header(region)?;
        self.pending = body.total;
        self.release();
        if request.security == Security::Legacy {
            self.cfb = Some(legacy_response_decryptor(&body.key, &body.nonce)?);
            self.deciphered = self.start;
        }
        Poll::Ready(Ok(()))
    }
}

struct Reader {
    stage: ReadStage,
    io_buf: ReadBufState,
}

impl Reader {
    fn new(stage: ReadStage, cfb: Option<CfbDecryptor>) -> Self {
        Reader {
            stage,
            io_buf: ReadBufState {
                cfb,
                ..ReadBufState::default()
            },
        }
    }

    /// The next chunk's plaintext as a range of `self.io_buf.buf`, or `None` at the end.
    fn poll_chunk<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        request: &Request,
    ) -> Poll<io::Result<Option<Range<usize>>>> {
        self.io_buf.release();
        loop {
            match &mut self.stage {
                ReadStage::Header(header) => {
                    let (key, nonce) = ready!(header.poll_keys(&mut self.io_buf, cx, io, request))?;
                    self.stage = body_stage(BodyDecoder::new(request, &key, &nonce)?);
                }
                ReadStage::Chunked { decoder, step } => match step {
                    ChunkStep::Len => {
                        let head = decoder.length_bytes();
                        if !ready!(self.io_buf.poll_fill_or_eof(cx, io, head))? {
                            self.stage = ReadStage::Done;
                            return Poll::Ready(Ok(None));
                        }
                        let field = self
                            .io_buf
                            .slice_mut(self.io_buf.start..self.io_buf.start + head)?;
                        *step = ChunkStep::Body(decoder.parse_length(field)?);
                    }
                    ChunkStep::Body(frame) => {
                        let head = decoder.length_bytes();
                        let total = head + frame.sealed + frame.padding;
                        let sealed = frame.sealed;
                        ready!(self.io_buf.poll_fill_exact(cx, io, total))?;
                        let begin = self.io_buf.start + head;
                        let region = self.io_buf.slice_mut(begin..begin + sealed)?;
                        let chunk = decoder.open(region)?;
                        self.io_buf.pending = total;
                        match chunk {
                            Chunk::Data(range) => {
                                *step = ChunkStep::Len;
                                return Poll::Ready(Ok(Some(
                                    begin + range.start..begin + range.end,
                                )));
                            }
                            Chunk::End => {
                                self.stage = ReadStage::Done;
                                return Poll::Ready(Ok(None));
                            }
                        }
                    }
                },
                ReadStage::Raw | ReadStage::Done => return Poll::Ready(Ok(None)),
            }
        }
    }

    fn poll_data<S: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
        request: &Request,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(range) = self.io_buf.serve.clone() {
                let data = self.io_buf.buf.get(range.clone()).unwrap_or_default();
                let take = copy_out(data, out);
                self.io_buf.serve = (take < data.len()).then(|| range.start + take..range.end);
                return Poll::Ready(Ok(()));
            }
            if matches!(self.stage, ReadStage::Raw) {
                if self.io_buf.end > self.io_buf.start {
                    let data = self
                        .io_buf
                        .buf
                        .get(self.io_buf.start..self.io_buf.end)
                        .unwrap_or_default();
                    self.io_buf.pending = copy_out(data, out);
                    self.io_buf.release();
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(io).poll_read(cx, out);
            }
            match ready!(self.poll_chunk(cx, io, request))? {
                Some(range) => self.io_buf.serve = Some(range),
                None if matches!(self.stage, ReadStage::Raw) => continue,
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn copy_out(data: &[u8], out: &mut ReadBuf<'_>) -> usize {
    let take = data.len().min(out.remaining());
    out.put_slice(data.get(..take).unwrap_or_default());
    take
}

/// Lifecycle of the outbound VMess request/response header on `Writer`.
enum OutboundHandshake {
    Pending {
        cfg: Arc<VmessCfg>,
        outbound: OutboundRequest,
    },
    #[cfg(feature = "server")]
    Response(Vec<u8>),
    Staged,
}

impl OutboundHandshake {
    fn is_staged(&self) -> bool {
        matches!(self, Self::Staged)
    }

    fn stage_into(&mut self, dst: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Pending { cfg, outbound } => {
                let head = cfg.handshake(outbound)?;
                debug_assert!(dst.is_empty());
                *dst = head;
                *self = Self::Staged;
            }
            #[cfg(feature = "server")]
            Self::Response(head) => {
                debug_assert!(dst.is_empty());
                *dst = std::mem::take(head);
                *self = Self::Staged;
            }
            Self::Staged => {}
        }
        Ok(())
    }
}

pub(crate) struct Writer {
    handshake: OutboundHandshake,
    encoder: BodyEncoder,
    out: Outgoing,
    ended: bool,
    owned: OwnedDrain,
}

impl Writer {
    fn new(handshake: OutboundHandshake, encoder: BodyEncoder) -> Self {
        Writer {
            handshake,
            encoder,
            out: Outgoing::new(),
            ended: false,
            owned: OwnedDrain::default(),
        }
    }

    /// True for unchunked `Security::None` TCP/MUX bodies, matching sing-vmess
    /// `CreateWriter` (`protocol.go:254-283`) returning `upstream` directly.
    fn is_raw(&self, request: &Request) -> bool {
        !self.encoder.chunked() && request.security == Security::None
    }

    fn poll_owned_plain<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut W,
    ) -> Poll<io::Result<()>> {
        self.owned
            .poll_drain(|buffer| stream_buffer::poll_write_buffer(&mut *io, cx, buffer))
    }

    fn poll_drain_handshake<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut W,
    ) -> Poll<io::Result<()>> {
        ready!(self.out.poll_drain(io, cx))?;
        let mut head = Vec::new();
        self.handshake.stage_into(&mut head)?;
        if !head.is_empty() {
            self.out.queue_vec(head);
            ready!(self.out.poll_drain(io, cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn seal_payload(enc: &mut BodyEncoder, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if enc.chunked() {
            return enc.seal(data, out);
        }
        out.extend_from_slice(data);
        Ok(())
    }

    /// Seals one UDP datagram (plus any unstaged handshake/response header) into `out`.
    pub(crate) fn seal_datagram(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.handshake.stage_into(out)?;
        Self::seal_payload(&mut self.encoder, payload, out)
    }

    fn poll_send<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut W,
        request: &Request,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            ready!(self.poll_drain_handshake(cx, io))?;
            return Poll::Ready(Ok(0));
        }
        let raw = self.is_raw(request);
        if raw && self.handshake.is_staged() {
            return self.out.poll_write_passthrough(io, cx, data);
        }
        let max = if raw { usize::MAX } else { CHUNK };
        let (handshake, encoder) = (&mut self.handshake, &mut self.encoder);
        self.out
            .poll_write_record_try(io, cx, data, max, |buf, chunk| {
                handshake.stage_into(buf)?;
                Self::seal_payload(encoder, chunk, buf)
            })
    }

    fn poll_flush<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut W,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_handshake(cx, io))?;
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut W,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_handshake(cx, io))?;
        if !self.ended {
            if self.encoder.chunked() {
                let mut end = Vec::new();
                self.encoder.seal(&[], &mut end)?;
                self.out.queue_vec(end);
            }
            self.ended = true;
        }
        ready!(self.out.poll_drain(io, cx))?;
        Pin::new(io).poll_shutdown(cx)
    }
}

pub(crate) struct VmessStream<S> {
    io: S,
    request: Arc<Request>,
    reader: Reader,
    writer: Writer,
}

impl<S> VmessStream<S> {
    pub(crate) fn new(io: S, cfg: Arc<VmessCfg>, target: RequestTarget) -> io::Result<Self> {
        let outbound = cfg.prepare_with_rng(target, &mut rand::rng());
        let request = outbound.request().clone();
        let encoder = BodyEncoder::new(&request, &request.key, &request.nonce)?;
        Ok(VmessStream {
            io,
            request,
            reader: Reader::new(ReadStage::Header(HeaderStage::Initial(cfg.clone())), None),
            writer: Writer::new(OutboundHandshake::Pending { cfg, outbound }, encoder),
        })
    }

    /// The server end of a request already read: the reader starts at the body, and the
    /// sealed response header goes out ahead of the first reply.
    #[cfg(feature = "server")]
    pub(crate) fn server(
        io: S,
        request: Request,
        response_head: Vec<u8>,
        key: &[u8; 16],
        iv: &[u8; 16],
    ) -> io::Result<Self> {
        let decoder = BodyDecoder::new(&request, &request.key, &request.nonce)?;
        let cfb = (request.security == Security::Legacy)
            .then(|| legacy_response_decryptor(&request.key, &request.nonce))
            .transpose()?;
        let handshake = (!response_head.is_empty())
            .then_some(response_head)
            .map_or(OutboundHandshake::Staged, OutboundHandshake::Response);
        Ok(VmessStream {
            io,
            writer: Writer::new(handshake, BodyEncoder::new(&request, key, iv)?),
            request: Arc::new(request),
            reader: Reader::new(body_stage(decoder), cfb),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VmessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.reader.poll_data(cx, &mut this.io, &this.request, out)
    }
}

impl<S: Stream> VmessStream<S> {
    fn poll_owned(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer
            .owned
            .poll_drain(|buffer| self.io.poll_write_buffer(cx, buffer))
    }

    pub(crate) fn into_packet_parts(self) -> (ReadHalf, BoxWrite, Writer) {
        let (io, io_write) = Box::new(self.io).into_split();
        let read = ReadHalf {
            io,
            request: self.request,
            reader: self.reader,
        };
        (read, io_write, self.writer)
    }
}

impl<S: Stream> AsyncWrite for VmessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.writer.poll_send(cx, &mut this.io, &this.request, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.writer.poll_flush(cx, &mut this.io)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_owned(cx))?;
        this.writer.poll_shutdown(cx, &mut this.io)
    }
}

pub(crate) struct ReadHalf {
    io: BoxRead,
    request: Arc<Request>,
    reader: Reader,
}

impl ReadHalf {
    pub(crate) fn poll_chunk(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<&[u8]>>> {
        let range = ready!(self.reader.poll_chunk(cx, &mut self.io, &self.request))?;
        let slice = range.map(|r| self.reader.io_buf.buf.get(r).unwrap_or_default());
        Poll::Ready(Ok(slice))
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.reader.poll_data(cx, &mut this.io, &this.request, out)
    }
}

struct WriteHalf {
    io: BoxWrite,
    request: Arc<Request>,
    writer: Writer,
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.writer.poll_owned_plain(cx, &mut this.io))?;
        this.writer.poll_send(cx, &mut this.io, &this.request, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.writer.poll_owned_plain(cx, &mut this.io))?;
        this.writer.poll_flush(cx, &mut this.io)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.writer.poll_owned_plain(cx, &mut this.io))?;
        this.writer.poll_shutdown(cx, &mut this.io)
    }
}

impl<S: Stream> Stream for VmessStream<S> {
    concord_common::stream_policy!(io;
        forward: peer_addr;
        own: into_split, write_requirements, poll_write_buffer;
        default: read_requirements, poll_read_buffer, tcp, needs_handshake, direct,
            into_tcp);

    fn write_requirements(&self) -> BufferRequirements {
        if self.writer.is_raw(&self.request) {
            return self.io.write_requirements();
        }
        self.writer
            .encoder
            .owned_requirements()
            .map(|requirements| requirements.compose_writer(self.io.write_requirements()))
            .unwrap_or_default()
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_owned(cx))?;
        ready!(self.writer.out.poll_drain(&mut self.io, cx))?;
        let raw = self.writer.is_raw(&self.request);
        if raw && self.writer.handshake.is_staged() && !buffer.is_empty() {
            return self.io.poll_write_buffer(cx, buffer);
        }
        let length = buffer.len();
        let requirements = self.write_requirements();
        if !self.writer.handshake.is_staged()
            || self.writer.encoder.owned_requirements().is_none()
            || length == 0
            || length > CHUNK
            || buffer.headroom() < requirements.front
            || buffer.tailroom() < requirements.rear
        {
            return stream_buffer::poll_write_buffer(self, cx, buffer);
        }
        self.writer.encoder.seal_owned(buffer)?;
        self.writer.owned.start(buffer);
        if let Poll::Ready(Err(error)) = self.poll_owned(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(length))
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let (read, io, writer) = (*self).into_packet_parts();
        let request = read.request.clone();
        (
            Box::new(read),
            Box::new(WriteHalf {
                io,
                request,
                writer,
            }),
        )
    }
}

pub(crate) type BoxedVmess = VmessStream<BoxStream>;

#[cfg(test)]
pub(super) mod tests {
    use std::time::SystemTime;

    use concord_common::Address;
    use concord_common::stream_buffer::ReadBufferOptions;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::vmess::crypto::{kdf, one_shot_seal};
    use crate::vmess::header::RequestOptions;

    impl<S> VmessStream<S> {
        pub(in crate::vmess) fn test_request(&self) -> Arc<Request> {
            self.request.clone()
        }
    }

    pub(in crate::vmess) fn strip_aead_handshake<'a>(
        cmd_key: &[u8; 16],
        wire: &'a [u8],
    ) -> &'a [u8] {
        use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

        let auth_id = &wire[..16];
        let conn_nonce = &wire[34..42];
        let len_key = kdf(
            cmd_key,
            "VMess Header AEAD Key_Length",
            &[auth_id, conn_nonce],
        );
        let len_nonce = kdf(
            cmd_key,
            "VMess Header AEAD Nonce_Length",
            &[auth_id, conn_nonce],
        );
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &len_key[..16]).unwrap());
        let nonce = Nonce::try_assume_unique_for_key(&len_nonce[..12]).unwrap();
        let mut sealed_len = wire[16..34].to_vec();
        let plain = key
            .open_in_place(nonce, Aad::from(auth_id), &mut sealed_len)
            .unwrap();
        let header_len = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
        &wire[42 + header_len + OVERHEAD..]
    }

    async fn body_writer(
        security: Security,
        authenticated_length: bool,
        near: tokio::io::DuplexStream,
    ) -> (VmessStream<tokio::io::DuplexStream>, BodyEncoder, [u8; 16]) {
        let target = RequestTarget::Tcp(Address::new("example.com", 443));
        let options = RequestOptions {
            global_padding: false,
            authenticated_length,
        };
        let cfg = Arc::new(VmessCfg::new(
            "00000000-0000-0000-0000-000000000001",
            0,
            security,
            options,
            Arc::new(SystemTime::now),
        ));
        let cmd_key = cfg.user;
        let mut writer = VmessStream::new(near, cfg, target).unwrap();
        let expected =
            BodyEncoder::new(&writer.request, &writer.request.key, &writer.request.nonce).unwrap();
        writer.flush().await.unwrap();
        assert!(writer.writer.handshake.is_staged());
        (writer, expected, cmd_key)
    }

    fn filled(requirements: BufferRequirements, payload: &[u8]) -> StreamBuffer {
        let mut buffer = ReadBufferOptions::for_copy(Default::default(), requirements)
            .unwrap()
            .take();
        buffer.spare_mut()[..payload.len()].copy_from_slice(payload);
        buffer.advance(payload.len()).unwrap();
        buffer
    }

    #[tokio::test]
    async fn owned_and_scalar_writes_keep_order_through_partial_pending_sinks() {
        for security in [Security::Aes128Gcm, Security::Chacha20Poly1305] {
            for authenticated in [false, true] {
                let (near, mut far) = tokio::io::duplex(7);
                let received = tokio::spawn(async move {
                    let mut wire = Vec::new();
                    far.read_to_end(&mut wire).await.unwrap();
                    wire
                });
                let (mut writer, mut expected_encoder, cmd_key) =
                    body_writer(security, authenticated, near).await;
                let requirements = writer.write_requirements();
                assert_eq!(requirements.mtu, CHUNK);
                let mut expected = Vec::new();
                for (index, length) in [1, CHUNK, 128].into_iter().enumerate() {
                    let payload: Vec<_> = (0..length).map(|n| (n % 251) as u8).collect();
                    expected_encoder.seal(&payload, &mut expected).unwrap();
                    let room = if index == 1 {
                        Default::default()
                    } else {
                        requirements
                    };
                    let mut buffer = filled(room, &payload);
                    assert_eq!(
                        std::future::poll_fn(|cx| writer.poll_write_buffer(cx, &mut buffer))
                            .await
                            .unwrap(),
                        length
                    );
                    assert!(buffer.is_empty());
                    if index == 0 {
                        assert!(writer.writer.owned.is_pending());
                    }
                    writer.write_all(b"tail").await.unwrap();
                    expected_encoder.seal(b"tail", &mut expected).unwrap();
                }
                writer.shutdown().await.unwrap();
                expected_encoder.seal(&[], &mut expected).unwrap();
                let wire = received.await.unwrap();
                assert_eq!(strip_aead_handshake(&cmd_key, &wire), expected);
            }
        }
    }

    #[tokio::test]
    async fn the_write_half_finishes_an_owned_chunk_accepted_before_the_split() {
        let (near, mut far) = tokio::io::duplex(7);
        let received = tokio::spawn(async move {
            let mut wire = Vec::new();
            far.read_to_end(&mut wire).await.unwrap();
            wire
        });
        let (mut writer, mut expected_encoder, cmd_key) =
            body_writer(Security::Aes128Gcm, true, near).await;
        let payload: Vec<_> = (0..300).map(|n| (n % 251) as u8).collect();
        let mut buffer = filled(writer.write_requirements(), &payload);
        let accepted = std::future::poll_fn(|cx| writer.poll_write_buffer(cx, &mut buffer))
            .await
            .unwrap();
        assert_eq!(accepted, payload.len());
        assert!(writer.writer.owned.is_pending());
        let (_read, mut write) = Box::new(writer).into_split();
        write.write_all(b"tail").await.unwrap();
        write.shutdown().await.unwrap();
        let mut expected = Vec::new();
        expected_encoder.seal(&payload, &mut expected).unwrap();
        expected_encoder.seal(b"tail", &mut expected).unwrap();
        expected_encoder.seal(&[], &mut expected).unwrap();
        let wire = received.await.unwrap();
        assert_eq!(strip_aead_handshake(&cmd_key, &wire), expected);
    }

    fn response_head(request: &Request) -> Vec<u8> {
        let (key, nonce) = request.response_aead_keys();
        let len_key = kdf(&key, "AEAD Resp Header Len Key", &[]);
        let len_nonce = kdf(&nonce, "AEAD Resp Header Len IV", &[]);
        let head_key = kdf(&key, "AEAD Resp Header Key", &[]);
        let head_nonce = kdf(&nonce, "AEAD Resp Header IV", &[]);
        let mut wire =
            one_shot_seal(&len_key[..16], &len_nonce[..12], &[], &4u16.to_be_bytes()).unwrap();
        let head = [request.response_header, 0, 0, 0];
        wire.extend(one_shot_seal(&head_key[..16], &head_nonce[..12], &[], &head).unwrap());
        wire
    }

    impl<S> VmessStream<S> {
        pub(crate) fn test_response_head(&self) -> Vec<u8> {
            response_head(&self.request)
        }
    }

    #[tokio::test]
    async fn a_response_header_body_survives_pending_after_its_length() {
        let targets = [
            RequestTarget::Tcp(Address::new("example.com", 443)),
            RequestTarget::Udp(Address::new("example.com", 443)),
        ];
        for target in &targets {
            for security in [
                Security::None,
                Security::Aes128Gcm,
                Security::Chacha20Poly1305,
            ] {
                let request = Request::new(security, target, RequestOptions::default());
                let head = response_head(&request);
                let (key, nonce) = request.response_aead_keys();
                let response = Request {
                    key,
                    nonce,
                    response_header: request.response_header,
                    security,
                    option: request.option,
                };
                let mut body = Vec::new();
                if security == Security::None && matches!(target, RequestTarget::Tcp(_)) {
                    body.extend_from_slice(b"hello");
                } else {
                    let mut encoder =
                        BodyEncoder::new(&response, &response.key, &response.nonce).unwrap();
                    encoder.seal(b"hello", &mut body).unwrap();
                    encoder.seal(&[], &mut body).unwrap();
                }
                let cfg = Arc::new(VmessCfg::new(
                    "00000000-0000-0000-0000-000000000001",
                    0,
                    security,
                    RequestOptions::default(),
                    Arc::new(SystemTime::now),
                ));
                let (mut near, mut far) = tokio::io::duplex(head.len() + body.len());
                let mut reader = Reader::new(ReadStage::Header(HeaderStage::Initial(cfg)), None);
                let mut cx = Context::from_waker(std::task::Waker::noop());
                for part in [&head[..17], &head[17..18], &head[18..19]] {
                    far.write_all(part).await.unwrap();
                    assert!(reader.poll_chunk(&mut cx, &mut near, &request).is_pending());
                }
                far.write_all(&head[19..]).await.unwrap();
                far.write_all(&body).await.unwrap();
                match reader.poll_chunk(&mut cx, &mut near, &request) {
                    Poll::Ready(Ok(Some(range))) => assert_eq!(&reader.io_buf.buf[range], b"hello"),
                    Poll::Ready(Ok(None)) if matches!(reader.stage, ReadStage::Raw) => {
                        assert_eq!(
                            &reader.io_buf.buf[reader.io_buf.start..reader.io_buf.end],
                            b"hello"
                        );
                        continue;
                    }
                    other => panic!("response body lost its saved header state: {other:?}"),
                }
                assert!(matches!(
                    reader.poll_chunk(&mut cx, &mut near, &request),
                    Poll::Ready(Ok(None))
                ));
            }
        }
    }

    #[tokio::test]
    async fn the_halves_move_data_both_ways_and_shutdown_keeps_reading() {
        let cfg = Arc::new(VmessCfg::new(
            "b831381d-6324-4d53-ad4f-8cda48b30811",
            0,
            Security::None,
            RequestOptions::default(),
            Arc::new(SystemTime::now),
        ));
        let target = RequestTarget::Tcp(Address::new("1.2.3.4", 80));
        let (near, mut far) = tokio::io::duplex(4096);
        let vmess = VmessStream::new(near, cfg, target).unwrap();
        let head = response_head(&vmess.request);
        let stream: concord_common::BoxStream = Box::new(vmess);
        let (mut read, mut write) = stream.into_split();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            read.read_to_end(&mut got).await.unwrap();
            got
        });
        far.write_all(&head).await.unwrap();
        far.write_all(b"down").await.unwrap();
        write.write_all(b"up").await.unwrap();
        write.shutdown().await.unwrap();
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let mut sent = Vec::new();
        far_read.read_to_end(&mut sent).await.unwrap();
        assert!(sent.ends_with(b"up"));
        far_write.write_all(b"more").await.unwrap();
        far_write.shutdown().await.unwrap();
        assert_eq!(reader.await.unwrap(), b"downmore");
    }

    #[tokio::test]
    async fn a_kicked_read_after_an_early_shutdown_still_gets_the_response() {
        for security in [Security::None, Security::Aes128Gcm] {
            let cfg = Arc::new(VmessCfg::new(
                "00000000-0000-0000-0000-000000000001",
                0,
                security,
                RequestOptions::default(),
                Arc::new(SystemTime::now),
            ));
            let target = RequestTarget::Tcp(Address::new("example.com", 443));
            let (near, mut far) = tokio::io::duplex(4096);
            let vmess = VmessStream::new(near, cfg, target).unwrap();
            let request = vmess.test_request();
            let mut wire = response_head(&request);
            if security == Security::None {
                wire.extend_from_slice(b"banner");
            } else {
                let (key, nonce) = request.response_aead_keys();
                let mut encoder = BodyEncoder::new(&request, &key, &nonce).unwrap();
                encoder.seal(b"banner", &mut wire).unwrap();
                encoder.seal(&[], &mut wire).unwrap();
            }
            let mut kicked = crate::lazy::Kick::new(vmess);
            kicked.shutdown().await.unwrap();
            far.write_all(&wire).await.unwrap();
            far.shutdown().await.unwrap();
            let mut got = Vec::new();
            kicked.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"banner", "{security:?}");
        }
    }

    struct RecordingStream {
        requirements: BufferRequirements,
        pending_once: bool,
        scalar_writes: Vec<usize>,
        owned_writes: Vec<(usize, usize)>,
        wire: Vec<u8>,
    }

    impl RecordingStream {
        fn new(requirements: BufferRequirements) -> Self {
            Self {
                requirements,
                pending_once: false,
                scalar_writes: Vec::new(),
                owned_writes: Vec::new(),
                wire: Vec::new(),
            }
        }
    }

    impl AsyncRead for RecordingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.pending_once {
                this.pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            this.scalar_writes.push(buf.len());
            this.wire.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for RecordingStream {
        concord_common::stream_policy!(
            own: write_requirements, poll_write_buffer;
            default: into_split, read_requirements, poll_read_buffer, tcp, peer_addr,
                needs_handshake, direct, into_tcp);

        fn write_requirements(&self) -> BufferRequirements {
            self.requirements
        }

        fn poll_write_buffer(
            &mut self,
            _cx: &mut Context<'_>,
            buffer: &mut StreamBuffer,
        ) -> Poll<io::Result<usize>> {
            let len = buffer.len();
            let ptr = buffer.as_slice().as_ptr() as usize;
            self.owned_writes.push((len, ptr));
            self.wire.extend_from_slice(buffer.as_slice());
            buffer.consume(len)?;
            Poll::Ready(Ok(len))
        }
    }

    #[tokio::test]
    async fn none_tcp_passes_writes_through_without_chunking_and_keeps_handshake_coalescing() {
        let inner_req = BufferRequirements {
            mtu: 0,
            front: 16,
            rear: 8,
        };
        let mut inner = RecordingStream::new(inner_req);
        inner.pending_once = true;
        let cfg = Arc::new(VmessCfg::new(
            "00000000-0000-0000-0000-000000000001",
            0,
            Security::None,
            RequestOptions::default(),
            Arc::new(SystemTime::now),
        ));
        let target = RequestTarget::Tcp(Address::new("example.com", 443));
        let mut stream = VmessStream::new(inner, cfg, target).unwrap();
        assert_eq!(stream.write_requirements(), inner_req);

        let first: Vec<u8> = (0..20_000usize).map(|n| (n % 251) as u8).collect();
        let mut first_buf = filled(inner_req, &first);
        let n = std::future::poll_fn(|cx| stream.poll_write_buffer(cx, &mut first_buf))
            .await
            .unwrap();
        assert_eq!(n, first.len());
        assert!(first_buf.is_empty());
        stream.flush().await.unwrap();
        assert_eq!(stream.io.scalar_writes.len(), 1);
        assert!(stream.io.scalar_writes[0] > first.len());
        assert!(stream.io.wire.ends_with(&first));

        let big: Vec<u8> = (0..32_700usize).map(|n| ((n * 7) % 251) as u8).collect();
        let mut big_buf = filled(inner_req, &big);
        let expected_ptr = big_buf.as_slice().as_ptr() as usize;
        let n = std::future::poll_fn(|cx| stream.poll_write_buffer(cx, &mut big_buf))
            .await
            .unwrap();
        assert_eq!(n, big.len());
        assert!(big_buf.is_empty());
        assert_eq!(stream.io.owned_writes, vec![(big.len(), expected_ptr)]);
        assert!(stream.io.wire.ends_with(&big));

        let scalar: Vec<u8> = (0..24_000usize).map(|n| ((n * 13) % 251) as u8).collect();
        let written = stream.write(&scalar).await.unwrap();
        assert_eq!(written, scalar.len());
        assert_eq!(stream.io.scalar_writes.last().copied(), Some(scalar.len()));
        assert!(stream.io.wire.ends_with(&scalar));
    }

    #[tokio::test]
    async fn non_none_and_udp_writes_keep_chunk_framing() {
        let tcp = RequestTarget::Tcp(Address::new("example.com", 443));
        let udp = RequestTarget::Udp(Address::new("example.com", 443));
        let payload: Vec<u8> = (0..CHUNK + 100).map(|n| ((n * 31) % 251) as u8).collect();
        for (security, target, expected_mtu) in [
            (Security::Aes128Gcm, &tcp, CHUNK),
            (Security::Chacha20Poly1305, &tcp, CHUNK),
            (Security::Legacy, &tcp, 0),
            (Security::None, &udp, 0),
        ] {
            let cfg = Arc::new(VmessCfg::new(
                "00000000-0000-0000-0000-000000000001",
                0,
                security,
                RequestOptions::default(),
                Arc::new(SystemTime::now),
            ));
            let cmd_key = cfg.user;
            let mut stream = VmessStream::new(
                RecordingStream::new(BufferRequirements::default()),
                cfg,
                target.clone(),
            )
            .unwrap();
            stream.flush().await.unwrap();
            assert!(stream.writer.handshake.is_staged());
            assert!(strip_aead_handshake(&cmd_key, &stream.io.wire).is_empty());
            assert!(!stream.writer.is_raw(&stream.request));
            assert_eq!(stream.write_requirements().mtu, expected_mtu);

            let written = stream.write(&payload).await.unwrap();
            assert_eq!(written, CHUNK);

            let mut body = strip_aead_handshake(&cmd_key, &stream.io.wire).to_vec();
            if security == Security::Legacy {
                legacy_response_decryptor(&stream.request.key, &stream.request.nonce)
                    .unwrap()
                    .decrypt(&mut body)
                    .unwrap();
                assert_eq!(&body[..2], &((CHUNK + 4) as u16).to_be_bytes());
            } else if security == Security::None {
                assert_eq!(&body[..2], &(CHUNK as u16).to_be_bytes());
                assert_eq!(&body[2..], &payload[..CHUNK]);
            }

            let mut decoder =
                BodyDecoder::new(&stream.request, &stream.request.key, &stream.request.nonce)
                    .unwrap();
            let head = decoder.length_bytes();
            let frame = decoder.parse_length(&mut body[..head]).unwrap();
            assert_eq!(body.len(), head + frame.sealed + frame.padding);
            let chunk = decoder.open(&mut body[head..head + frame.sealed]).unwrap();
            match chunk {
                Chunk::Data(range) => {
                    assert_eq!(
                        &body[head + range.start..head + range.end],
                        &payload[..CHUNK]
                    );
                }
                Chunk::End => panic!("expected data chunk for {security:?}"),
            }
        }
    }

    #[tokio::test]
    async fn failed_handshake_blocks_subsequent_writes_flush_and_shutdown() {
        for flush_first in [false, true] {
            let cfg = Arc::new(VmessCfg::new(
                "00000000-0000-0000-0000-000000000001",
                0,
                Security::None,
                RequestOptions::default(),
                Arc::new(SystemTime::now),
            ));
            let oversized = Address::new(&"a".repeat(256), 443);
            let (near, mut far) = tokio::io::duplex(4096);
            let received = tokio::spawn(async move {
                let mut wire = Vec::new();
                far.read_to_end(&mut wire).await.unwrap();
                wire
            });
            let mut stream = VmessStream::new(near, cfg, RequestTarget::Tcp(oversized)).unwrap();
            if flush_first {
                assert!(stream.flush().await.is_err());
            }
            assert!(stream.write(b"first-plaintext").await.is_err());
            assert!(stream.write(b"second-raw-leak").await.is_err());
            assert!(stream.flush().await.is_err());
            assert!(stream.shutdown().await.is_err());
            assert!(stream.shutdown().await.is_err());
            drop(stream);
            assert!(
                received.await.unwrap().is_empty(),
                "peer must receive zero bytes after a failed handshake, flush_first={flush_first}"
            );
        }
    }

    struct FaultOnceReader {
        wire: Vec<u8>,
        pos: usize,
        fault_at: usize,
        faulted: bool,
    }

    impl FaultOnceReader {
        fn new(wire: Vec<u8>, fault_at: usize) -> Self {
            Self {
                wire,
                pos: 0,
                fault_at,
                faulted: false,
            }
        }
    }

    impl AsyncRead for FaultOnceReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !this.faulted && this.pos == this.fault_at {
                this.faulted = true;
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            let limit = if !this.faulted && this.pos < this.fault_at {
                this.fault_at.min(this.wire.len())
            } else {
                this.wire.len()
            };
            let take = (limit - this.pos).min(buf.remaining());
            buf.put_slice(&this.wire[this.pos..this.pos + take]);
            this.pos += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for FaultOnceReader {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn retryable_read_error_preserves_header_len_and_body_stages() {
        let cfg = Arc::new(VmessCfg::new(
            "00000000-0000-0000-0000-000000000001",
            0,
            Security::Aes128Gcm,
            RequestOptions::default(),
            Arc::new(SystemTime::now),
        ));
        let target = RequestTarget::Tcp(Address::new("example.com", 443));
        let expected = b"hello-after-interrupted";

        // Test Interrupted at: AEAD header length, AEAD header body, chunk length, chunk body.
        for label in ["aead-len", "aead-body", "chunk-len", "chunk-body"] {
            let mut stream = VmessStream::new(
                FaultOnceReader::new(Vec::new(), 0),
                cfg.clone(),
                target.clone(),
            )
            .unwrap();
            let head = response_head(&stream.request);
            let (key, nonce) = stream.request.response_aead_keys();
            let response = Request {
                key,
                nonce,
                response_header: stream.request.response_header,
                security: stream.request.security,
                option: stream.request.option,
            };
            let mut body = Vec::new();
            let mut encoder = BodyEncoder::new(&response, &response.key, &response.nonce).unwrap();
            encoder.seal(expected, &mut body).unwrap();
            encoder.seal(&[], &mut body).unwrap();

            let mut wire = head.clone();
            wire.extend_from_slice(&body);
            let fault_at = match label {
                "aead-len" => 0,
                "aead-body" => SEALED_LENGTH,
                "chunk-len" => head.len(),
                "chunk-body" => head.len() + 2,
                _ => unreachable!(),
            };
            stream.io = FaultOnceReader::new(wire, fault_at);

            let mut scratch = [0u8; 64];
            let err = stream.read(&mut scratch).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted, "{label}");
            assert!(stream.io.faulted, "{label}");

            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, expected, "{label}");
        }
    }

    struct SharedGate {
        budget: usize,
        written: Vec<u8>,
    }

    struct SharedGateIo(Arc<std::sync::Mutex<SharedGate>>);

    impl AsyncRead for SharedGateIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for SharedGateIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut g = concord_common::sync::lock(&self.0);
            if g.budget == 0 {
                return Poll::Pending;
            }
            let take = buf.len().min(g.budget);
            g.written.extend_from_slice(&buf[..take]);
            g.budget -= take;
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for SharedGateIo {
        concord_common::stream_policy!(default: all);
    }

    fn decode_aead_body(cmd_key: &[u8; 16], req: &Request, wire: &[u8]) -> (Vec<u8>, usize) {
        let body = strip_aead_handshake(cmd_key, wire);
        let mut decoder = BodyDecoder::new(req, &req.key, &req.nonce).unwrap();
        let (mut cursor, mut got) = (0, Vec::new());
        while cursor < body.len() {
            let len_bytes = decoder.length_bytes();
            let mut len_field = body[cursor..cursor + len_bytes].to_vec();
            cursor += len_bytes;
            let frame = decoder.parse_length(&mut len_field).unwrap();
            let mut sealed = body[cursor..cursor + frame.sealed].to_vec();
            cursor += frame.sealed + frame.padding;
            match decoder.open(&mut sealed).unwrap() {
                Chunk::End => break,
                Chunk::Data(range) => got.extend_from_slice(&sealed[range]),
            }
        }
        (got, body.len() - cursor)
    }

    fn new_gated_vmess(
        budget: usize,
    ) -> (
        Arc<std::sync::Mutex<SharedGate>>,
        [u8; 16],
        VmessStream<SharedGateIo>,
    ) {
        let cfg = Arc::new(VmessCfg::new(
            "00000000-0000-0000-0000-000000000001",
            0,
            Security::Aes128Gcm,
            RequestOptions::default(),
            Arc::new(SystemTime::now),
        ));
        let cmd_key = cfg.user;
        let state = Arc::new(std::sync::Mutex::new(SharedGate {
            budget,
            written: Vec::new(),
        }));
        let stream = VmessStream::new(
            SharedGateIo(state.clone()),
            cfg,
            RequestTarget::Tcp(Address::new("example.com", 443)),
        )
        .unwrap();
        (state, cmd_key, stream)
    }

    #[test]
    fn vmess_cancelled_write_with_same_length_replacement_delivers_both_chunks() {
        let (state, cmd_key, mut stream) = new_gated_vmess(8);
        let req = stream.test_request();
        let mut cx = Context::from_waker(std::task::Waker::noop());

        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"AAAA"),
            Poll::Ready(Ok(4))
        ));
        assert!(
            Pin::new(&mut stream)
                .poll_write(&mut cx, b"BBBB")
                .is_pending()
        );
        concord_common::sync::lock(&state).budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"BBBB"),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));

        let (got, trailing) =
            decode_aead_body(&cmd_key, &req, &concord_common::sync::lock(&state).written);
        assert_eq!(got, b"AAAABBBB");
        assert_eq!(trailing, 0);
    }
}
