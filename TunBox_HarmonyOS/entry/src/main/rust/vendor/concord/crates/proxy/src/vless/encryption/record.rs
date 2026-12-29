use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use concord_common::{BoxRead, BoxStream, BoxWrite, Stream};
use concord_transport::Outgoing;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::crypto::Aead;
use super::mask::{HeaderMask, MaskedRead, MaskedWrite};
use super::{Client, invalid};

const MAX_PLAINTEXT: usize = 8192;

pub(super) struct Session {
    pub(super) united: Arc<[u8]>,
    pub(super) send: Aead,
    pub(super) recv: Option<Aead>,
    pub(super) aes: bool,
    pub(super) iv: [u8; 16],
    pub(super) recv_iv: Option<[u8; 16]>,
    pub(super) padding: Option<usize>,
    pub(super) prewrite: Vec<u8>,
    pub(super) resume: Option<(Arc<Client>, [u8; 64])>,
    pub(super) random: bool,
}

pub(crate) struct Encrypted {
    reader: EncryptedRead,
    writer: EncryptedWrite,
}

pub(crate) struct EncryptedRead {
    io: MaskedRead,
    aead: Option<Aead>,
    united: Arc<[u8]>,
    aes: bool,
    random: bool,
    resume: Option<(Arc<Client>, [u8; 64])>,
    state: ReadState,
    wire: Vec<u8>,
    needed: usize,
    plain_len: usize,
    have: usize,
    header: [u8; 5],
    position: usize,
    failed: bool,
}

enum ReadState {
    Random,
    Padding,
    Header,
    Body,
    Plain,
}

pub(crate) struct EncryptedWrite {
    io: MaskedWrite,
    aead: Aead,
    united: Arc<[u8]>,
    prewrite: Vec<u8>,
    out: Outgoing,
}

impl Encrypted {
    pub(super) fn new(io: BoxStream, session: Session) -> Self {
        let (read, write) = io.into_split();
        let mask_out = session
            .random
            .then(|| HeaderMask::new(&session.united, session.iv, session.prewrite.len()));
        let mask_in = session
            .recv_iv
            .filter(|_| session.random)
            .map(|iv| HeaderMask::new(&session.united, iv, session.padding.unwrap_or(0)));
        let (state, needed) = if session.recv.is_none() {
            (ReadState::Random, 16)
        } else if let Some(padding) = session.padding {
            (ReadState::Padding, padding)
        } else {
            (ReadState::Header, 5)
        };
        Self {
            reader: EncryptedRead {
                io: MaskedRead {
                    inner: read,
                    mask: mask_in,
                },
                aead: session.recv,
                united: session.united.clone(),
                aes: session.aes,
                random: session.random,
                resume: session.resume,
                state,
                wire: vec![0; needed],
                needed,
                plain_len: 0,
                have: 0,
                header: [0; 5],
                position: 0,
                failed: false,
            },
            writer: EncryptedWrite {
                io: MaskedWrite::new(write, mask_out),
                aead: session.send,
                united: session.united,
                prewrite: session.prewrite,
                out: Outgoing::new(),
            },
        }
    }

    pub(crate) fn into_halves(self) -> (EncryptedRead, EncryptedWrite) {
        (self.reader, self.writer)
    }
}

impl EncryptedRead {
    pub(crate) fn raw_mut(&mut self) -> &mut (dyn AsyncRead + Send + Unpin + 'static) {
        &mut self.io
    }
    pub(crate) fn has_pending_plaintext(&self) -> bool {
        matches!(self.state, ReadState::Plain) && self.position < self.plain_len
    }
    pub(crate) fn drain_plaintext(&mut self, out: &mut Vec<u8>) {
        if matches!(self.state, ReadState::Plain) {
            let (plain, _) = self.wire.split_at(self.plain_len);
            let (_, remaining) = plain.split_at(self.position);
            out.extend_from_slice(remaining);
            self.next_state(ReadState::Header, 5);
            self.position = 0;
        }
    }
    pub(crate) fn at_record_boundary(&self) -> bool {
        matches!(self.state, ReadState::Plain)
            || (matches!(self.state, ReadState::Header) && self.have == 0)
    }

    fn next_state(&mut self, state: ReadState, len: usize) {
        self.state = state;
        if len > self.wire.len() {
            self.wire.resize(len, 0);
        }
        self.needed = len;
        self.have = 0;
    }

    fn finish_block(&mut self) -> io::Result<()> {
        let wire = self
            .wire
            .get_mut(..self.needed)
            .ok_or_else(|| invalid("invalid record length"))?;
        if matches!(self.state, ReadState::Random) {
            let iv: [u8; 16] = (&*wire).try_into().map_err(invalid)?;
            self.aead = Some(Aead::new(&iv, &self.united, self.aes)?);
            if self.random {
                self.io.mask = Some(HeaderMask::new(&self.united, iv, 0));
            }
            self.next_state(ReadState::Header, 5);
            return Ok(());
        }
        if matches!(self.state, ReadState::Header) {
            self.header = (&*wire).try_into().map_err(invalid)?;
            let length = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            if self.header[..3] != [23, 3, 3] || !(17..=17000).contains(&length) {
                self.invalidate();
                return Err(invalid("invalid record header; new handshake needed"));
            }
            self.next_state(ReadState::Body, length);
            return Ok(());
        }
        let aead = self
            .aead
            .as_mut()
            .ok_or_else(|| invalid("missing read key"))?;
        if matches!(self.state, ReadState::Padding) {
            aead.open_slice(wire, &[])?;
        } else {
            let rekey = if aead.needs_rekey() {
                let mut record = self.header.to_vec();
                record.extend_from_slice(wire);
                Some(Aead::new(&record, &self.united, self.aes)?)
            } else {
                None
            };
            self.plain_len = aead.open_slice(wire, &self.header)?;
            if let Some(key) = rekey {
                *aead = key;
            }
            self.resume = None;
            self.state = ReadState::Plain;
            self.position = 0;
            return Ok(());
        }
        self.next_state(ReadState::Header, 5);
        Ok(())
    }

    fn invalidate(&mut self) {
        if let Some((client, pfs)) = self.resume.take() {
            client.invalidate(&pfs);
        }
    }
}

impl AsyncRead for EncryptedRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.failed {
            return Poll::Ready(Err(invalid("read after authentication failure")));
        }
        loop {
            if matches!(this.state, ReadState::Plain) {
                if this.position < this.plain_len {
                    let plain = this
                        .wire
                        .get(this.position..this.plain_len)
                        .ok_or_else(|| invalid("invalid plaintext cursor"))?;
                    let take = out.remaining().min(plain.len());
                    out.put_slice(plain.split_at(take).0);
                    this.position += take;
                    return Poll::Ready(Ok(()));
                }
                this.next_state(ReadState::Header, 5);
            }
            while this.have < this.needed {
                let tail = this
                    .wire
                    .get_mut(this.have..this.needed)
                    .ok_or_else(|| invalid("invalid record cursor"))?;
                let mut read = ReadBuf::new(tail);
                ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
                let n = read.filled().len();
                if n == 0 {
                    if matches!(this.state, ReadState::Header) && this.have == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.have += n;
            }
            if let Err(error) = this.finish_block() {
                this.failed = true;
                return Poll::Ready(Err(error));
            }
        }
    }
}

impl EncryptedWrite {
    pub(crate) fn raw_mut(&mut self) -> &mut (dyn AsyncWrite + Send + Unpin + 'static) {
        &mut self.io
    }
}

fn seal_record(
    aead: &mut Aead,
    united: &[u8],
    prewrite: &mut Vec<u8>,
    out: &mut Vec<u8>,
    chunk: &[u8],
) -> io::Result<()> {
    let length = u16::try_from(chunk.len() + 16)
        .map_err(invalid)?
        .to_be_bytes();
    let header = [23, 3, 3, length[0], length[1]];
    out.append(prewrite);
    let record_start = out.len();
    out.extend_from_slice(&header);
    let body_start = out.len();
    out.extend_from_slice(chunk);
    let tag = aead.seal_slice(out.split_at_mut(body_start).1, &header)?;
    out.extend_from_slice(tag.as_ref());
    if aead.nonce_wrapped() {
        *aead = Aead::new(out.split_at(record_start).1, united, aead.uses_aes())?;
    }
    Ok(())
}

impl AsyncWrite for EncryptedWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let aead = &mut this.aead;
        let united = &this.united;
        let prewrite = &mut this.prewrite;
        this.out
            .poll_write_record_try(&mut this.io, cx, data, MAX_PLAINTEXT, |out, chunk| {
                seal_record(aead, united, prewrite, out, chunk)
            })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.out.poll_drain(&mut this.io, cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.out.poll_drain(&mut this.io, cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl AsyncRead for Encrypted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, out)
    }
}

impl AsyncWrite for Encrypted {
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

impl Stream for Encrypted {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        (Box::new(self.reader), Box::new(self.writer))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use concord_common::sync::lock;

    use super::*;

    #[test]
    fn encrypted_write_cancelled_with_same_length_replacement_delivers_both_records() {
        struct GateState {
            budget: usize,
            written: Vec<u8>,
        }
        struct GateWrite(Arc<Mutex<GateState>>);
        impl AsyncWrite for GateWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut g = lock(&self.0);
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

        let united: Arc<[u8]> = Arc::from(&[0x33u8; 32][..]);
        let iv = [0x44u8; 16];
        let state = Arc::new(Mutex::new(GateState {
            budget: 8,
            written: Vec::new(),
        }));
        let mut writer = EncryptedWrite {
            io: MaskedWrite::new(Box::new(GateWrite(state.clone())), None),
            aead: Aead::new(&iv, &united, true).unwrap(),
            united: united.clone(),
            prewrite: Vec::new(),
            out: Outgoing::new(),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());

        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"AAAA"),
            Poll::Ready(Ok(4))
        ));
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut cx, b"BBBB")
                .is_pending()
        );
        lock(&state).budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"BBBB"),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));

        let wire = lock(&state).written.clone();
        let mut opener = Aead::new(&iv, &united, true).unwrap();
        let mut cursor = 0;
        let mut plain = Vec::new();
        while cursor < wire.len() {
            let header = &wire[cursor..cursor + 5];
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            cursor += 5;
            let mut body = wire[cursor..cursor + len].to_vec();
            cursor += len;
            let n = opener.open_slice(&mut body, header).unwrap();
            plain.extend_from_slice(&body[..n]);
        }
        assert_eq!(plain, b"AAAABBBB");
    }
}
