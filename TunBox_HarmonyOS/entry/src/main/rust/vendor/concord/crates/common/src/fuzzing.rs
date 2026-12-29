//! What the libFuzzer harnesses in Concord's crates share: the fuzzer's bytes read as fields,
//! cut points it chooses, and a stream that hands bytes out in the pieces those cuts make.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Cut points a harness reads ahead of its data, at most this many.
const MAX_CUTS: u8 = 16;

/// The fuzzer's bytes read as fixed-width fields; zero once they run out.
pub struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn u8(&mut self) -> u8 {
        let Some((&byte, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        byte
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    pub fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        head
    }

    pub fn rest(self) -> &'a [u8] {
        self.0
    }

    /// A count of cut marks, then the marks; [`cuts`] places them once the data's length is known.
    pub fn marks(&mut self) -> Vec<u16> {
        let count = self.u8() % (MAX_CUTS + 1);
        (0..count).map(|_| self.u16()).collect()
    }
}

/// Writes what [`Input::marks`] reads.
pub fn encode_marks(marks: &[u16]) -> Vec<u8> {
    let mut out = vec![marks.len() as u8];
    for mark in marks {
        out.extend_from_slice(&mark.to_be_bytes());
    }
    out
}

/// Distinct cut points strictly inside `0..len`, ascending.
pub fn cuts(marks: &[u16], len: usize) -> Vec<usize> {
    let mut cuts: Vec<usize> = marks
        .iter()
        .filter_map(|&mark| usize::from(mark).checked_rem(len))
        .filter(|&cut| cut > 0)
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// The pieces `cuts` splits `bytes` into, in order.
pub fn pieces<'a>(bytes: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
    let mut out = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0;
    for &end in cuts.iter().chain(std::iter::once(&bytes.len())) {
        out.push(bytes.get(start..end).unwrap_or_default());
        start = end;
    }
    out
}

/// Hands out at most one piece per read, with a stall the reader is woken from between pieces,
/// as segments arriving one by one would, then ends.
pub struct Pieces<'a> {
    pieces: Vec<&'a [u8]>,
    stall: bool,
    read: usize,
}

impl<'a> Pieces<'a> {
    pub fn new(bytes: &'a [u8], cuts: &[usize]) -> Self {
        let mut pieces = pieces(bytes, cuts);
        pieces.retain(|piece| !piece.is_empty());
        Self {
            pieces,
            stall: false,
            read: 0,
        }
    }

    /// How many bytes the reader has taken.
    pub fn read(&self) -> usize {
        self.read
    }
}

impl AsyncRead for Pieces<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.stall {
            self.stall = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let Some(piece) = self.pieces.first_mut() else {
            return Poll::Ready(Ok(()));
        };
        let len = piece.len().min(buf.remaining());
        let (taken, left) = piece.split_at(len);
        buf.put_slice(taken);
        *piece = left;
        if piece.is_empty() {
            self.pieces.remove(0);
            self.stall = !self.pieces.is_empty();
        }
        self.read += len;
        Poll::Ready(Ok(()))
    }
}

/// The far end of a connection: sends what [`Pieces`] would, then closes or, if `quiet`,
/// sends nothing more and never closes. It takes whatever is written to it and drops it.
pub struct Peer {
    pieces: VecDeque<Vec<u8>>,
    stall: bool,
    quiet: bool,
    dropped: Arc<AtomicBool>,
}

impl Peer {
    pub fn new(bytes: &[u8], cuts: &[usize], quiet: bool) -> Self {
        Self {
            pieces: pieces(bytes, cuts)
                .into_iter()
                .filter(|piece| !piece.is_empty())
                .map(<[u8]>::to_vec)
                .collect(),
            stall: false,
            quiet,
            dropped: Arc::default(),
        }
    }

    /// Set once the reader lets go of the connection.
    pub fn dropped(&self) -> Arc<AtomicBool> {
        self.dropped.clone()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Relaxed);
    }
}

impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.stall {
            self.stall = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let quiet = self.quiet;
        let Some(piece) = self.pieces.front_mut() else {
            return if quiet {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            };
        };
        let len = piece.len().min(buf.remaining());
        buf.put_slice(piece.get(..len).unwrap_or_default());
        piece.drain(..len);
        if piece.is_empty() {
            self.pieces.pop_front();
            self.stall = !self.pieces.is_empty();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Peer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl crate::Stream for Peer {}

/// A single-threaded runtime on a paused clock, which jumps to the next timer whenever every
/// task waits, so a harness's timeouts cost no wall time.
pub fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
}
