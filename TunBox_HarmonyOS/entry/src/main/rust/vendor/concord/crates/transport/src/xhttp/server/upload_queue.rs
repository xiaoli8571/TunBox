use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use concord_common::sync::lock;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::super::BoxRead;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PushError {
    Closed,
    ReaderExists,
}

impl std::fmt::Display for PushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PushError::Closed => write!(f, "io: read/write on closed pipe"),
            PushError::ReaderExists => write!(f, "uploadQueue.reader already exists"),
        }
    }
}

enum StreamReader {
    Unset,
    Installed(Option<BoxRead>),
}

struct QueueState {
    packets: HashMap<u64, Bytes>,
    next_seq: u64,
    buf: Bytes,
    reader: StreamReader,
    max_packets: usize,
    reader_waker: Option<Waker>,
}

impl QueueState {
    fn past_window(&self) -> bool {
        self.packets.len() > self.max_packets
    }
}

struct Inner {
    state: Mutex<QueueState>,
    popped: Notify,
    closed: CancellationToken,
}

#[derive(Clone)]
pub(crate) struct UploadQueue {
    inner: Arc<Inner>,
}

impl UploadQueue {
    pub(crate) fn new(max_packets: usize) -> Self {
        UploadQueue {
            inner: Arc::new(Inner {
                state: Mutex::new(QueueState {
                    packets: HashMap::new(),
                    next_seq: 0,
                    buf: Bytes::new(),
                    reader: StreamReader::Unset,
                    max_packets,
                    reader_waker: None,
                }),
                popped: Notify::new(),
                closed: CancellationToken::new(),
            }),
        }
    }

    pub(crate) fn reader(&self) -> UploadQueueReader {
        UploadQueueReader {
            inner: self.inner.clone(),
            stream_reader: None,
        }
    }

    pub(crate) fn closed_token(&self) -> &CancellationToken {
        &self.inner.closed
    }

    /// Hands back the waiting reader's waker for the caller to wake once it holds no lock.
    pub(super) fn install_reader(&self, reader: BoxRead) -> Result<Option<Waker>, PushError> {
        let mut state = lock(&self.inner.state);
        self.check_upload(&state)?;
        state.reader = StreamReader::Installed(Some(reader));
        Ok(state.reader_waker.take())
    }

    fn check_upload(&self, state: &QueueState) -> Result<(), PushError> {
        if self.inner.closed.is_cancelled() {
            return Err(PushError::Closed);
        }
        if !matches!(state.reader, StreamReader::Unset) {
            return Err(PushError::ReaderExists);
        }
        Ok(())
    }

    /// Inserts `payload` at `seq`, returning the byte length of any replaced packet at `seq`.
    pub(crate) async fn push_packet(&self, seq: u64, payload: Bytes) -> Result<usize, PushError> {
        loop {
            let notified = self.inner.popped.notified();
            tokio::pin!(notified);
            {
                let mut state = lock(&self.inner.state);
                self.check_upload(&state)?;
                if !state.past_window() {
                    let prev = state.packets.insert(seq, payload).map_or(0, |b| b.len());
                    let waker = state.reader_waker.take();
                    drop(state);
                    if let Some(w) = waker {
                        w.wake();
                    }
                    return Ok(prev);
                }
                notified.as_mut().enable();
            }
            notified.await;
        }
    }

    /// Marks the queue closed while allowing already-ordered buffered bytes to drain before EOF,
    /// matching mihomo `transport/xhttp/upload_queue.go:109-121`.
    pub(crate) fn close(&self) {
        self.finish_close(lock(&self.inner.state));
    }

    /// Closes the queue and drops all buffered payloads immediately (used on pre-auth eviction,
    /// reader drop, and listener shutdown).
    pub(crate) fn close_discard(&self) {
        let mut state = lock(&self.inner.state);
        state.packets.clear();
        state.buf = Bytes::new();
        self.finish_close(state);
    }

    fn finish_close(&self, mut state: MutexGuard<'_, QueueState>) {
        let reader = std::mem::replace(&mut state.reader, StreamReader::Unset);
        self.inner.closed.cancel();
        let waker = state.reader_waker.take();
        drop(state);
        drop(reader);
        self.inner.popped.notify_waiters();
        if let Some(w) = waker {
            w.wake();
        }
    }
}

pub(crate) struct UploadQueueReader {
    inner: Arc<Inner>,
    stream_reader: Option<BoxRead>,
}

impl Drop for UploadQueueReader {
    fn drop(&mut self) {
        self.stream_reader = None;
        UploadQueue {
            inner: self.inner.clone(),
        }
        .close_discard();
    }
}

impl UploadQueueReader {
    fn poll_stream_reader(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.inner.closed.is_cancelled() {
            self.stream_reader = None;
            return Poll::Ready(Ok(()));
        }
        let Some(reader) = self.stream_reader.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(reader).poll_read(cx, buf) {
            Poll::Ready(res) => Poll::Ready(res),
            Poll::Pending => {
                let mut state = lock(&self.inner.state);
                if self.inner.closed.is_cancelled() {
                    drop(state);
                    self.stream_reader = None;
                    return Poll::Ready(Ok(()));
                }
                state.reader_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for UploadQueueReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stream_reader.is_some() {
            return this.poll_stream_reader(cx, buf);
        }
        loop {
            let mut state = lock(&this.inner.state);
            if !state.buf.is_empty() {
                let take = state.buf.len().min(buf.remaining());
                if let Some(slice) = state.buf.get(..take) {
                    buf.put_slice(slice);
                }
                state.buf.advance(take);
                return Poll::Ready(Ok(()));
            }
            let next_seq = state.next_seq;
            if let Some(payload) = state.packets.remove(&next_seq) {
                state.next_seq = next_seq.wrapping_add(1);
                state.buf = payload;
                this.inner.popped.notify_waiters();
                continue;
            }
            if this.inner.closed.is_cancelled() {
                return Poll::Ready(Ok(()));
            }
            if let StreamReader::Installed(slot) = &mut state.reader
                && let Some(reader) = slot.take()
            {
                drop(state);
                this.stream_reader = Some(reader);
                return this.poll_stream_reader(cx, buf);
            }
            if state.past_window() {
                return Poll::Ready(Err(io::Error::other("packet queue is too large")));
            }
            state.reader_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
    }
}
