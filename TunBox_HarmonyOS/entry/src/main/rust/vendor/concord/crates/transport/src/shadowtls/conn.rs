use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use aws_lc_rs::hmac;
use concord_common::BoxStream;
use concord_common::layered::{Layered, ReadLayer, WriteLayer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::frames::{ALERT, APPLICATION_DATA, FrameReader, HEADER, MAX_PLAINTEXT};
use crate::http1::invalid;
use crate::outgoing::Outgoing;

pub(super) const HMAC_SIZE: usize = 4;
pub(super) const HMAC_HEADER: usize = HEADER + HMAC_SIZE;
const ALERT_RECORD: usize = 31;
const SHA1_LEN: usize = 20;

/// A running HMAC-SHA1 whose digest can be read without ending it, as Go's `hash.Sum` is.
#[derive(Clone)]
pub(super) struct HmacSha1(hmac::Context);

impl HmacSha1 {
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn sum(&self) -> [u8; SHA1_LEN] {
        let mut out = [0u8; SHA1_LEN];
        let tag = self.0.clone().sign();
        for (out, byte) in out.iter_mut().zip(tag.as_ref()) {
            *out = *byte;
        }
        out
    }

    fn tag(&self) -> [u8; HMAC_SIZE] {
        let mut out = [0u8; HMAC_SIZE];
        for (out, byte) in out.iter_mut().zip(self.sum()) {
            *out = byte;
        }
        out
    }
}

pub(super) fn new_hmac(key: &[u8]) -> HmacSha1 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    HmacSha1(hmac::Context::with_key(&key))
}

fn record_header(len: usize) -> [u8; HEADER] {
    let [hi, lo] = u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes();
    [APPLICATION_DATA, 3, 3, hi, lo]
}

struct V2Read {
    head: [u8; HEADER],
    head_have: usize,
    remaining: usize,
}

struct V2Write {
    prefix: Option<[u8; 8]>,
    out: Outgoing,
}

/// `prefix` is the client's hash before its first record; the server writes none.
pub(super) fn v2_conn(inner: BoxStream, prefix: Option<[u8; 8]>) -> BoxStream {
    let read = V2Read {
        head: [0; HEADER],
        head_have: 0,
        remaining: 0,
    };
    let write = V2Write {
        prefix,
        out: Outgoing::new(),
    };
    Box::new(Layered::new(inner, read, write))
}

impl ReadLayer for V2Read {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.remaining > 0 {
                let take = self.remaining.min(buf.remaining());
                if take == 0 {
                    return Poll::Ready(Ok(()));
                }
                let target = buf.initialize_unfilled_to(take);
                let mut window = ReadBuf::new(target);
                ready!(Pin::new(&mut *io).poll_read(cx, &mut window))?;
                let got = window.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                buf.advance(got);
                self.remaining -= got;
                return Poll::Ready(Ok(()));
            }
            let Some(window) = self.head.get_mut(self.head_have..) else {
                return Poll::Ready(Err(invalid("shadow-tls: header window")));
            };
            let mut window = ReadBuf::new(window);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut window))?;
            let got = window.filled().len();
            if got == 0 {
                if self.head_have == 0 {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.head_have += got;
            if self.head_have < HEADER {
                continue;
            }
            self.head_have = 0;
            let [kind, _, _, hi, lo] = self.head;
            if kind != APPLICATION_DATA {
                return Poll::Ready(Err(invalid(format!(
                    "shadow-tls: unexpected TLS record type: {kind}"
                ))));
            }
            self.remaining = usize::from(u16::from_be_bytes([hi, lo]));
        }
    }
}

impl WriteLayer for V2Write {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let max = MAX_PLAINTEXT - self.prefix.map_or(0, |p| p.len());
        let prefix = &mut self.prefix;
        self.out.poll_write_record(io, cx, data, max, |out, chunk| {
            let taken = prefix.take();
            let prefix_len = taken.map_or(0, |p| p.len());
            out.extend_from_slice(&record_header(prefix_len + chunk.len()));
            if let Some(prefix) = taken {
                out.extend_from_slice(&prefix);
            }
            out.extend_from_slice(chunk);
        })
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.out.poll_drain(io, cx))?;
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.out.poll_drain(io, cx))?;
        Pin::new(io).poll_shutdown(cx)
    }
}

struct V3Read {
    verify: HmacSha1,
    ignore: Option<HmacSha1>,
    frames: FrameReader,
    pending: Vec<u8>,
    pos: usize,
    alert: Option<Arc<AtomicBool>>,
}

/// The read half cannot write, so a read failure raises `alert` and the write half queues at
/// most one ALERT record before inner shutdown begins.
struct V3Write {
    add: HmacSha1,
    out: Outgoing,
    alert: Option<Arc<AtomicBool>>,
}

pub(super) fn v3_conn(
    inner: BoxStream,
    add: HmacSha1,
    verify: HmacSha1,
    ignore: Option<HmacSha1>,
) -> BoxStream {
    let alert = Arc::new(AtomicBool::new(false));
    let read = V3Read {
        verify,
        ignore,
        frames: FrameReader::new(),
        pending: Vec::new(),
        pos: 0,
        alert: Some(Arc::clone(&alert)),
    };
    let write = V3Write {
        add,
        out: Outgoing::new(),
        alert: Some(alert),
    };
    Box::new(Layered::new(inner, read, write))
}

impl V3Write {
    fn queue_alert_if_raised(&mut self) {
        let raised = |flag: &Arc<AtomicBool>| flag.load(Ordering::Acquire);
        if !self.alert.as_ref().is_some_and(raised) {
            return;
        }
        self.alert = None;
        let mut record = [0u8; ALERT_RECORD];
        rand::RngExt::fill(&mut rand::rng(), &mut record);
        let [hi, lo] = u16::try_from(ALERT_RECORD - HEADER)
            .unwrap_or_default()
            .to_be_bytes();
        record[..HEADER].copy_from_slice(&[ALERT, 3, 3, hi, lo]);
        self.out.queue_raw(&record);
    }
}

fn verify_record(frame: &[u8], mac: &mut HmacSha1, update: bool) -> bool {
    let (Some(head), Some(payload)) = (frame.get(..HMAC_HEADER), frame.get(HMAC_HEADER..)) else {
        return false;
    };
    if head.first() != Some(&APPLICATION_DATA) || head.get(1) != Some(&3) || head.get(2) != Some(&3)
    {
        return false;
    }
    mac.update(payload);
    let expected = mac.tag();
    if update {
        mac.update(&expected);
    }
    head.get(HEADER..) == Some(expected.as_slice())
}

impl ReadLayer for V3Read {
    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        io: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(alert) = self.alert.as_ref() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let (notify, err) = loop {
            if let Some(rest) = self.pending.get(self.pos..).filter(|rest| !rest.is_empty()) {
                let take = rest.len().min(buf.remaining());
                if let Some(chunk) = rest.get(..take) {
                    buf.put_slice(chunk);
                }
                self.pos += take;
                return Poll::Ready(Ok(()));
            }
            let frame = match ready!(self.frames.poll_frame(io, cx)) {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    alert.store(true, Ordering::Release);
                    return Poll::Ready(Ok(()));
                }
                Err(err) => {
                    if err.kind() != io::ErrorKind::TimedOut {
                        alert.store(true, Ordering::Release);
                    }
                    return Poll::Ready(Err(err));
                }
            };
            match frame.first().copied() {
                Some(ALERT) => {
                    break (
                        false,
                        io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "shadow-tls: remote alert",
                        ),
                    );
                }
                Some(APPLICATION_DATA) => {
                    if let Some(ignore) = self.ignore.as_mut() {
                        if verify_record(&frame, ignore, false) {
                            continue;
                        }
                        self.ignore = None;
                    }
                    if !verify_record(&frame, &mut self.verify, true) {
                        break (
                            true,
                            invalid("shadow-tls: application data verification failed"),
                        );
                    }
                    self.pending = frame;
                    self.pos = HMAC_HEADER;
                }
                other => {
                    break (
                        true,
                        invalid(format!(
                            "shadow-tls: unexpected TLS record type: {}",
                            other.unwrap_or_default()
                        )),
                    );
                }
            }
        };
        if notify {
            alert.store(true, Ordering::Release);
        }
        self.alert = None;
        Poll::Ready(Err(err))
    }
}

impl WriteLayer for V3Write {
    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.queue_alert_if_raised();
        let add = &mut self.add;
        self.out
            .poll_write_record(io, cx, data, MAX_PLAINTEXT, |out, chunk| {
                out.extend_from_slice(&record_header(HMAC_SIZE + chunk.len()));
                add.update(chunk);
                let digest = add.tag();
                add.update(&digest);
                out.extend_from_slice(&digest);
                out.extend_from_slice(chunk);
            })
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.queue_alert_if_raised();
        ready!(self.out.poll_drain(io, cx))?;
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.queue_alert_if_raised();
        ready!(self.out.poll_drain(io, cx))?;
        self.alert = None;
        Pin::new(io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn v2_halves_move_data_both_ways_and_shutdown_keeps_reading() {
        let (near, far) = duplex(8192);
        let (mut read, mut write) = v2_conn(Box::new(near), Some([7; 8])).into_split();
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let writer = tokio::spawn(async move {
            write.write_all(b"hi").await.unwrap();
            write.shutdown().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            read.read_to_end(&mut got).await.unwrap();
            got
        });
        let mut sent = Vec::new();
        far_read.read_to_end(&mut sent).await.unwrap();
        let mut want = vec![APPLICATION_DATA, 3, 3, 0, 10];
        want.extend_from_slice(&[7; 8]);
        want.extend_from_slice(b"hi");
        assert_eq!(sent, want);
        writer.await.unwrap();
        far_write
            .write_all(&[APPLICATION_DATA, 3, 3, 0, 2, b'o', b'k'])
            .await
            .unwrap();
        far_write.shutdown().await.unwrap();
        assert_eq!(reader.await.unwrap(), b"ok");
    }

    #[test]
    fn hmac_sum_matches_rfc_2202_and_keeps_running() {
        let mut mac = new_hmac(b"Jefe");
        mac.update(b"what do ya ");
        let partial = mac.sum();
        mac.update(b"want for nothing?");
        let mut whole = new_hmac(b"Jefe");
        whole.update(b"what do ya ");
        assert_eq!(whole.sum(), partial);
        assert_eq!(
            mac.sum(),
            [
                0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5, 0xf1, 0x84,
                0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79
            ]
        );
        assert_eq!(mac.tag(), [0xef, 0xfc, 0xdf, 0x6a]);
    }

    fn pair() -> (BoxStream, BoxStream) {
        let (a, b) = duplex(8192);
        let one = new_hmac(b"one");
        let two = new_hmac(b"two");
        (
            v3_conn(Box::new(a), one.clone(), two.clone(), None),
            v3_conn(Box::new(b), two, one, None),
        )
    }

    #[tokio::test]
    async fn v3_halves_move_data_both_ways() {
        let (left, right) = pair();
        let (mut left_read, mut left_write) = left.into_split();
        let (mut right_read, mut right_write) = right.into_split();
        let left_task = tokio::spawn(async move {
            left_write.write_all(b"ping").await.unwrap();
            left_write.flush().await.unwrap();
            let mut got = [0u8; 4];
            left_read.read_exact(&mut got).await.unwrap();
            got
        });
        let right_task = tokio::spawn(async move {
            let mut got = [0u8; 4];
            right_read.read_exact(&mut got).await.unwrap();
            right_write.write_all(b"pong").await.unwrap();
            right_write.flush().await.unwrap();
            got
        });
        assert_eq!(&right_task.await.unwrap(), b"ping");
        assert_eq!(&left_task.await.unwrap(), b"pong");
    }

    #[tokio::test]
    async fn v3_clean_eof_raises_alert_to_peer() {
        let (left, right) = pair();
        let (mut left_read, mut left_write) = left.into_split();
        let (mut right_read, mut right_write) = right.into_split();
        let left_task = tokio::spawn(async move {
            left_write.write_all(b"ping").await.unwrap();
            left_write.shutdown().await.unwrap();
            let mut buf = [0u8; 8];
            left_read.read(&mut buf).await
        });
        let right_task = tokio::spawn(async move {
            let mut got = Vec::new();
            right_read.read_to_end(&mut got).await.unwrap();
            right_write.write_all(b"pong").await.unwrap();
            right_write.shutdown().await.unwrap();
            got
        });
        assert_eq!(right_task.await.unwrap(), b"ping");
        let err = left_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn v3_verification_failure_sends_an_alert_on_the_write_half() {
        let (near, far) = duplex(8192);
        let one = new_hmac(b"one");
        let two = new_hmac(b"two");
        let (mut read, mut write) = v3_conn(Box::new(near), one, two, None).into_split();
        let (mut far_read, mut far_write) = tokio::io::split(far);
        far_write
            .write_all(&[APPLICATION_DATA, 3, 3, 0, 5, 0, 0, 0, 0, b'x'])
            .await
            .unwrap();
        assert!(read.read(&mut [0u8; 8]).await.is_err());
        write.flush().await.unwrap();
        write.shutdown().await.unwrap();
        let mut sent = Vec::new();
        far_read.read_to_end(&mut sent).await.unwrap();
        assert_eq!(sent.len(), ALERT_RECORD);
        assert_eq!(sent.first(), Some(&ALERT));
    }

    #[test]
    fn v2_and_v3_cancelled_writes_with_replacement_preserve_both_records() {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        let mut io2 = crate::outgoing::GateWriter::new(8);
        let mut v2 = V2Write {
            prefix: Some(*b"PREFIX12"),
            out: Outgoing::new(),
        };
        assert!(matches!(
            v2.poll_write(&mut io2, &mut cx, b"FIRST-LONG"),
            Poll::Ready(Ok(10))
        ));
        assert!(v2.poll_write(&mut io2, &mut cx, b"CANCELLED!").is_pending());
        io2.budget = usize::MAX;
        assert!(matches!(
            v2.poll_write(&mut io2, &mut cx, b"HI"),
            Poll::Ready(Ok(2))
        ));
        assert!(matches!(
            v2.poll_flush(&mut io2, &mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut want2 = Vec::new();
        want2.extend_from_slice(&record_header(18));
        want2.extend_from_slice(b"PREFIX12FIRST-LONG");
        want2.extend_from_slice(&record_header(2));
        want2.extend_from_slice(b"HI");
        assert_eq!(io2.written, want2);

        let mut io3 = crate::outgoing::GateWriter::new(8);
        let (mut v3, _) = v3_write_pair();
        assert!(matches!(
            v3.poll_write(&mut io3, &mut cx, b"FIRST-LONG"),
            Poll::Ready(Ok(10))
        ));
        assert!(v3.poll_write(&mut io3, &mut cx, b"CANCELLED!").is_pending());
        io3.budget = usize::MAX;
        assert!(matches!(
            v3.poll_write(&mut io3, &mut cx, b"HI"),
            Poll::Ready(Ok(2))
        ));
        assert!(matches!(
            v3.poll_flush(&mut io3, &mut cx),
            Poll::Ready(Ok(()))
        ));
        let mut mac = new_hmac(b"k");
        let rec1_len = HEADER + HMAC_SIZE + 10;
        assert!(verify_record(&io3.written[..rec1_len], &mut mac, true));
        assert_eq!(&io3.written[HMAC_HEADER..rec1_len], b"FIRST-LONG");
        assert!(verify_record(&io3.written[rec1_len..], &mut mac, true));
        assert_eq!(&io3.written[rec1_len + HMAC_HEADER..], b"HI");
    }

    fn v3_read_pair() -> (V3Read, Arc<AtomicBool>) {
        let alert = Arc::new(AtomicBool::new(false));
        let read = V3Read {
            verify: new_hmac(b"k"),
            ignore: None,
            frames: FrameReader::new(),
            pending: Vec::new(),
            pos: 0,
            alert: Some(Arc::clone(&alert)),
        };
        (read, alert)
    }

    fn v3_write_pair() -> (V3Write, Arc<AtomicBool>) {
        let alert = Arc::new(AtomicBool::new(false));
        let write = V3Write {
            add: new_hmac(b"k"),
            out: Outgoing::new(),
            alert: Some(Arc::clone(&alert)),
        };
        (write, alert)
    }

    fn make_v3_frame(key: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut mac = new_hmac(key);
        mac.update(payload);
        let tag = mac.tag();
        let mut frame = Vec::with_capacity(HMAC_HEADER + payload.len());
        frame.extend_from_slice(&record_header(HMAC_SIZE + payload.len()));
        frame.extend_from_slice(&tag);
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn v3_read_latches_protocol_error_and_raises_alert_once() {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut storage = [0u8; 8];

        let bad_record = [APPLICATION_DATA, 3, 3, 0, 5, 0, 0, 0, 0, b'x'];
        let mut reader = io::Cursor::new([bad_record, bad_record].concat());
        let (mut v3, alert) = v3_read_pair();
        assert!(matches!(
            v3.poll_read(&mut reader, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(alert.swap(false, Ordering::AcqRel));
        let consumed = reader.position();
        assert!(matches!(
            v3.poll_read(&mut reader, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(!alert.load(Ordering::Acquire));
        assert_eq!(reader.position(), consumed);

        let unknown_record = [super::super::frames::HANDSHAKE, 3, 3, 0, 1, 0];
        let mut unknown_reader = io::Cursor::new([unknown_record, unknown_record].concat());
        let (mut v3_unknown, alert_unknown) = v3_read_pair();
        assert!(matches!(
            v3_unknown.poll_read(&mut unknown_reader, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::InvalidData
        ));
        assert!(alert_unknown.swap(false, Ordering::AcqRel));
        let unknown_consumed = unknown_reader.position();
        assert!(matches!(
            v3_unknown.poll_read(&mut unknown_reader, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(!alert_unknown.load(Ordering::Acquire));
        assert_eq!(unknown_reader.position(), unknown_consumed);

        let remote_alert = [ALERT, 3, 3, 0, 2, 2, 20];
        let mut alert_reader = io::Cursor::new([remote_alert, remote_alert].concat());
        let (mut v3_remote, alert_remote) = v3_read_pair();
        assert!(matches!(
            v3_remote.poll_read(&mut alert_reader, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionAborted
        ));
        assert!(!alert_remote.load(Ordering::Acquire));
        let alert_consumed = alert_reader.position();
        assert!(matches!(
            v3_remote.poll_read(&mut alert_reader, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert_eq!(alert_reader.position(), alert_consumed);
    }

    #[test]
    fn v3_read_alerts_on_eof_and_non_timeout_io_errors_but_not_timeout() {
        struct ScriptReader(std::collections::VecDeque<io::Result<Vec<u8>>>);

        impl AsyncRead for ScriptReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                match self.0.pop_front() {
                    Some(Ok(mut chunk)) => {
                        let take = chunk.len().min(buf.remaining());
                        buf.put_slice(&chunk[..take]);
                        if take < chunk.len() {
                            self.0.push_front(Ok(chunk.split_off(take)));
                        }
                        Poll::Ready(Ok(()))
                    }
                    Some(Err(err)) => Poll::Ready(Err(err)),
                    None => Poll::Ready(Ok(())),
                }
            }
        }

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut storage = [0u8; 8];

        let (mut v3, alert) = v3_read_pair();
        let mut eof = ScriptReader(std::collections::VecDeque::new());
        let mut buf = ReadBuf::new(&mut storage);
        assert!(matches!(
            v3.poll_read(&mut eof, &mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert!(buf.filled().is_empty());
        assert!(alert.swap(false, Ordering::AcqRel));
        assert!(matches!(
            v3.poll_read(&mut eof, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Ok(()))
        ));

        let (mut v3_trunc, alert_trunc) = v3_read_pair();
        let mut trunc = ScriptReader(
            [Ok(vec![APPLICATION_DATA, 3, 3]), Ok(Vec::new())]
                .into_iter()
                .collect(),
        );
        assert!(matches!(
            v3_trunc.poll_read(&mut trunc, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(alert_trunc.swap(false, Ordering::AcqRel));

        let (mut v3_io, alert_io) = v3_read_pair();
        let mut reset = ScriptReader(
            [Err(io::Error::from(io::ErrorKind::ConnectionReset))]
                .into_iter()
                .collect(),
        );
        assert!(matches!(
            v3_io.poll_read(&mut reset, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset
        ));
        assert!(alert_io.swap(false, Ordering::AcqRel));

        let frame = make_v3_frame(b"k", b"ok");
        let (mut v3_to, alert_to) = v3_read_pair();
        let mut timed_out = ScriptReader(
            [
                Ok(frame[..4].to_vec()),
                Err(io::Error::from(io::ErrorKind::TimedOut)),
                Ok(frame[4..].to_vec()),
            ]
            .into_iter()
            .collect(),
        );
        assert!(matches!(
            v3_to.poll_read(&mut timed_out, &mut cx, &mut ReadBuf::new(&mut storage)),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::TimedOut
        ));
        assert!(!alert_to.load(Ordering::Acquire));
        let mut resumed = ReadBuf::new(&mut storage);
        assert!(matches!(
            v3_to.poll_read(&mut timed_out, &mut cx, &mut resumed),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(resumed.filled(), b"ok");
        assert!(!alert_to.load(Ordering::Acquire));
    }

    #[test]
    fn v3_write_queues_at_most_one_alert_under_backpressure_even_if_flag_re_raised() {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut io = crate::outgoing::GateWriter::new(4);
        let (mut v3, alert) = v3_write_pair();

        assert!(matches!(
            v3.poll_write(&mut io, &mut cx, b"DATA"),
            Poll::Ready(Ok(4))
        ));
        let data_rec_len = HMAC_HEADER + 4;

        alert.store(true, Ordering::Release);
        assert!(v3.poll_write(&mut io, &mut cx, b"NEXT").is_pending());
        assert_eq!(v3.out.buffered_len(), (data_rec_len - 4) + ALERT_RECORD);

        // Fault injection: isolate V3Write's own one-shot guard by re-raising the shared flag.
        alert.store(true, Ordering::Release);
        assert!(v3.poll_flush(&mut io, &mut cx).is_pending());
        assert!(v3.poll_write(&mut io, &mut cx, b"NEXT").is_pending());
        assert_eq!(v3.out.buffered_len(), (data_rec_len - 4) + ALERT_RECORD);

        io.budget = usize::MAX;
        assert!(matches!(
            v3.poll_flush(&mut io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(io.written.len(), data_rec_len + ALERT_RECORD);
        let mut mac = new_hmac(b"k");
        assert!(verify_record(&io.written[..data_rec_len], &mut mac, true));
        assert_eq!(&io.written[HMAC_HEADER..data_rec_len], b"DATA");
        assert_eq!(io.written[data_rec_len], ALERT);

        let mut failed_io = crate::outgoing::GateWriter::new(0);
        failed_io.write_err = Some(io::ErrorKind::BrokenPipe);
        let (mut v3_failed, alert_failed) = v3_write_pair();
        assert!(matches!(
            v3_failed.poll_write(&mut failed_io, &mut cx, b"DATA"),
            Poll::Ready(Ok(4))
        ));
        alert_failed.store(true, Ordering::Release);
        assert!(matches!(
            v3_failed.poll_flush(&mut failed_io, &mut cx),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(failed_io.written.is_empty());
    }

    struct ShutdownSpy {
        writes: usize,
        written: Vec<u8>,
        shutdown_pending: bool,
        shutdowns: usize,
    }

    impl ShutdownSpy {
        fn new(shutdown_pending: bool) -> Self {
            Self {
                writes: 0,
                written: Vec::new(),
                shutdown_pending,
                shutdowns: 0,
            }
        }
    }

    impl AsyncWrite for ShutdownSpy {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdowns += 1;
            if self.shutdown_pending {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    #[test]
    fn v3_write_revokes_alert_once_inner_shutdown_starts() {
        let mut cx = Context::from_waker(std::task::Waker::noop());

        let (mut prior, prior_alert) = v3_write_pair();
        let mut prior_io = ShutdownSpy::new(false);
        prior_alert.store(true, Ordering::Release);
        assert!(matches!(
            prior.poll_shutdown(&mut prior_io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(prior_io.written.len(), ALERT_RECORD);
        assert_eq!(prior_io.written[0], ALERT);
        assert_eq!(prior_io.shutdowns, 1);

        let (mut late, late_alert) = v3_write_pair();
        let mut late_io = ShutdownSpy::new(true);
        assert!(late.poll_shutdown(&mut late_io, &mut cx).is_pending());
        assert_eq!(late_io.shutdowns, 1);
        assert_eq!(late_io.writes, 0);

        late_alert.store(true, Ordering::Release);
        assert!(late.poll_shutdown(&mut late_io, &mut cx).is_pending());
        assert_eq!(late_io.writes, 0);
        assert_eq!(late.out.buffered_len(), 0);

        late_io.shutdown_pending = false;
        assert!(matches!(
            late.poll_shutdown(&mut late_io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            late.poll_flush(&mut late_io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            late.poll_shutdown(&mut late_io, &mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(late_io.writes, 0);

        let mut deferred_io = crate::outgoing::GateWriter::new(0);
        deferred_io.write_err = Some(io::ErrorKind::BrokenPipe);
        let (mut deferred, deferred_alert) = v3_write_pair();
        assert!(matches!(
            deferred.poll_write(&mut deferred_io, &mut cx, b"X"),
            Poll::Ready(Ok(1))
        ));
        deferred_alert.store(true, Ordering::Release);
        assert!(matches!(
            deferred.poll_shutdown(&mut deferred_io, &mut cx),
            Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(deferred_io.written.is_empty());
    }
}
