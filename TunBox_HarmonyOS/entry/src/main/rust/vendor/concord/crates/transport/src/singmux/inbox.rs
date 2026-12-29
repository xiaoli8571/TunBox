use std::collections::VecDeque;
use std::io;
use std::sync::Mutex;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use tokio::io::ReadBuf;

use concord_common::sync::lock;

#[derive(Default)]
struct State {
    chunks: VecDeque<Bytes>,
    fin: bool,
    error: Option<(io::ErrorKind, String)>,
    read_closed: bool,
}

/// Data a session task has received for one stream, until the stream reads it.
#[derive(Default)]
pub(super) struct Inbox {
    state: Mutex<State>,
    waker: AtomicWaker,
}

impl Inbox {
    /// Returns false once the read side has ended.
    pub fn push(&self, data: Bytes) -> bool {
        let mut state = lock(&self.state);
        if state.fin || state.read_closed || state.error.is_some() {
            return false;
        }
        state.chunks.push_back(data);
        drop(state);
        self.waker.wake();
        true
    }

    pub fn fin(&self) {
        lock(&self.state).fin = true;
        self.waker.wake();
    }

    pub fn finned(&self) -> bool {
        lock(&self.state).fin
    }

    pub fn fail(&self, kind: io::ErrorKind, message: &str) {
        lock(&self.state).error = Some((kind, message.to_owned()));
        self.waker.wake();
    }

    /// Drops what is buffered and returns how many bytes that was.
    pub fn close_read(&self) -> usize {
        let mut state = lock(&self.state);
        state.read_closed = true;
        let dropped = state.chunks.iter().map(Bytes::len).sum();
        state.chunks.clear();
        drop(state);
        self.waker.wake();
        dropped
    }

    /// `Ready(Ok(0))` is the end of the stream.
    pub fn poll_read(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<usize>> {
        self.waker.register(cx.waker());
        let mut state = lock(&self.state);
        if let Some(front) = state.chunks.front_mut() {
            let take = front.len().min(buf.remaining());
            buf.put_slice(front.split_to(take).as_ref());
            if front.is_empty() {
                state.chunks.pop_front();
            }
            return Poll::Ready(Ok(take));
        }
        if let Some((kind, message)) = &state.error {
            return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
        }
        if state.fin || state.read_closed {
            return Poll::Ready(Ok(0));
        }
        Poll::Pending
    }
}
