use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};

use concord_common::BoxWrite;
use concord_common::sync::lock;
use tokio::io::AsyncWrite;
use tokio::sync::oneshot;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::coop;
use tokio_util::sync::PollSemaphore;

use super::VERSION;

/// Data frames waiting for the connection, as many as a stream may leave behind its own
/// write; the frame being written comes on top.
pub(super) const DEPTH: usize = 64;
/// SYN and FIN frames waiting beside them; one more ends the session.
pub(super) const MAX_CONTROL: usize = 3072;

pub(super) fn put_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, payload: &[u8]) {
    let len = u16::try_from(payload.len())
        .unwrap_or(u16::MAX)
        .to_le_bytes();
    let [s0, s1, s2, s3] = sid.to_le_bytes();
    out.reserve(8 + payload.len());
    out.extend_from_slice(&[VERSION, cmd, len[0], len[1], s0, s1, s2, s3]);
    out.extend_from_slice(payload);
}

fn broken() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

pub(super) enum Item {
    /// Holds its place in the queue until the connection's writer takes it.
    Data(Vec<u8>, OwnedSemaphorePermit),
    /// A SYN or FIN, counted by the queue while it waits.
    Control(Vec<u8>),
    /// Answered once everything queued before it has been flushed.
    Flush(oneshot::Sender<()>),
}

/// The session's write half, as smux's `sendLoop`: streams hand frames to one queue and the
/// session's driver is the only one that writes them, in the order they were queued.
/// A write returns once its frame is queued, and then the frame belongs to the session: it
/// goes out before the stream's FIN, and is dropped only if the session closes first. A
/// write waits only for one of [`DEPTH`] places, in the order they asked, so one that is
/// cancelled leaves nothing queued, and one that stops polling holds a single place.
/// SYN and FIN frames take no such place, which keeps a FIN from waiting behind data.
pub(super) struct FrameWriter {
    queue: Mutex<Queue>,
    room: Arc<Semaphore>,
    out: Mutex<Out>,
}

/// What is queued, and whether any more may be: one lock covers a frame's joining and the
/// queue's closing, so a close takes every frame that joined, and the count of control frames
/// waiting follows each one in and out.
struct Queue {
    items: VecDeque<Item>,
    control: usize,
    closed: bool,
    driver: Option<Waker>,
}

struct Out {
    io: Option<BoxWrite>,
    frame: Vec<u8>,
    off: usize,
    unflushed: bool,
    flush: Option<oneshot::Sender<()>>,
    driver: Option<Waker>,
}

/// What a write half's next flush has to wait for.
enum Flush {
    Clean,
    Unflushed,
    Waiting(oneshot::Receiver<()>),
}

/// A write half's place in line for room, and its flush while that waits.
pub(super) struct Port {
    writer: Arc<FrameWriter>,
    room: Option<PollSemaphore>,
    flush: Flush,
}

impl Port {
    pub(super) fn new(writer: Arc<FrameWriter>) -> Self {
        Port {
            room: Some(PollSemaphore::new(writer.room.clone())),
            writer,
            flush: Flush::Clean,
        }
    }

    /// A frame of this stream was queued, so its next flush waits for that one too.
    pub(super) fn queued(&mut self) {
        self.flush = Flush::Unflushed;
    }

    /// Gives up the place in line for good; a write after this fails.
    pub(super) fn retire(&mut self) {
        self.room = None;
    }

    /// Queues the frame `make` builds once there is room.
    pub(super) fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        make: impl FnOnce(&mut Vec<u8>),
    ) -> Poll<io::Result<()>> {
        let Some(room) = self.room.as_mut() else {
            return Poll::Ready(Err(broken()));
        };
        let Some(place) = ready!(room.poll_acquire(cx)) else {
            return Poll::Ready(Err(broken()));
        };
        let mut frame = Vec::new();
        make(&mut frame);
        self.queued();
        Poll::Ready(self.writer.push(Item::Data(frame, place)))
    }

    /// Ready once everything this half queued has been written and flushed.
    pub(super) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.flush, Flush::Unflushed) {
            let (done, flushed) = oneshot::channel();
            self.writer.push(Item::Flush(done))?;
            self.flush = Flush::Waiting(flushed);
        }
        if let Flush::Waiting(flushed) = &mut self.flush {
            let result = ready!(Pin::new(flushed).poll(cx));
            self.flush = Flush::Clean;
            result.map_err(|_| broken())?;
        }
        let closed = lock(&self.writer.queue).closed;
        Poll::Ready(if closed { Err(broken()) } else { Ok(()) })
    }
}

impl FrameWriter {
    pub(super) fn new(io: BoxWrite) -> Arc<Self> {
        Arc::new(FrameWriter {
            queue: Mutex::new(Queue {
                items: VecDeque::new(),
                control: 0,
                closed: false,
                driver: None,
            }),
            room: Arc::new(Semaphore::new(DEPTH)),
            out: Mutex::new(Out {
                io: Some(io),
                frame: Vec::new(),
                off: 0,
                unflushed: false,
                flush: None,
                driver: None,
            }),
        })
    }

    fn push(&self, item: Item) -> io::Result<()> {
        let parked = {
            let mut queue = lock(&self.queue);
            if queue.closed {
                return Err(broken());
            }
            if matches!(item, Item::Control(_)) {
                if queue.control == MAX_CONTROL {
                    return Err(io::Error::other(
                        "smux: too many frames waiting to be written",
                    ));
                }
                queue.control += 1;
            }
            queue.items.push_back(item);
            queue.driver.take()
        };
        if let Some(driver) = parked {
            driver.wake();
        }
        Ok(())
    }

    /// The next queued item; none once the queue is closed and empty.
    fn next(&self, cx: &mut Context<'_>) -> Poll<Option<Item>> {
        let mut queue = lock(&self.queue);
        match queue.items.pop_front() {
            Some(item) => {
                if matches!(item, Item::Control(_)) {
                    queue.control -= 1;
                }
                Poll::Ready(Some(item))
            }
            None if queue.closed => Poll::Ready(None),
            None => {
                queue.driver = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Queues a SYN or FIN at once, behind what is queued; an error ends the session.
    pub(super) fn send_control(&self, make: impl FnOnce(&mut Vec<u8>)) -> io::Result<()> {
        let mut frame = Vec::new();
        make(&mut frame);
        self.push(Item::Control(frame))
    }

    /// Writes what is queued, ready only once the queue has ended and been flushed. The
    /// connection's lock is let go between frames, and what a frame's end frees or answers is
    /// handed on after it, where a writer that is woken may close the writer.
    fn drive(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let (mut answered, mut spent) = (None, None);
            let step = self.advance(cx, &mut answered, &mut spent);
            if let Some(done) = answered {
                let _ = done.send(());
            }
            drop(spent);
            if !ready!(step)? {
                return Poll::Ready(Ok(()));
            }
        }
    }

    /// Writes the frame in hand and takes the next item; true if more may follow.
    fn advance(
        &self,
        cx: &mut Context<'_>,
        answered: &mut Option<oneshot::Sender<()>>,
        spent: &mut Option<OwnedSemaphorePermit>,
    ) -> Poll<io::Result<bool>> {
        let mut guard = lock(&self.out);
        let Out {
            io,
            frame,
            off,
            unflushed,
            flush,
            driver,
        } = &mut *guard;
        match driver {
            Some(waker) => waker.clone_from(cx.waker()),
            None => *driver = Some(cx.waker().clone()),
        }
        let Some(io) = io.as_mut() else {
            return Poll::Ready(Err(broken()));
        };
        while let Some(rest) = frame.get(*off..).filter(|rest| !rest.is_empty()) {
            match ready!(Pin::new(&mut *io).poll_write(cx, rest))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => *off += n,
            }
            *unflushed = true;
        }
        if flush.is_some() {
            if *unflushed {
                ready!(Pin::new(&mut *io).poll_flush(cx))?;
                *unflushed = false;
            }
            *answered = flush.take();
        }
        let turn = ready!(coop::poll_proceed(cx));
        let item = self.next(cx);
        if item.is_ready() {
            turn.made_progress();
        }
        match item {
            Poll::Ready(Some(Item::Data(next, place))) => {
                *frame = next;
                *off = 0;
                *spent = Some(place);
            }
            Poll::Ready(Some(Item::Control(next))) => {
                *frame = next;
                *off = 0;
            }
            Poll::Ready(Some(Item::Flush(done))) => *flush = Some(done),
            Poll::Ready(None) | Poll::Pending if *unflushed => {
                ready!(Pin::new(io).poll_flush(cx))?;
                *unflushed = false;
            }
            Poll::Ready(None) => return Poll::Ready(Ok(false)),
            Poll::Pending => return Poll::Pending,
        }
        Poll::Ready(Ok(true))
    }

    /// The session's driver: the one writer of the connection while the session lives.
    pub(super) fn poll_drive(&self, cx: &mut Context<'_>) -> Poll<()> {
        let _ = ready!(self.drive(cx));
        self.close();
        Poll::Ready(())
    }

    /// Takes no more frames, writes the ones queued and shuts the connection down. Only the
    /// drain of a dropped session calls this, after the driver task is aborted.
    pub(super) fn poll_shutdown(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.queue).closed = true;
        ready!(self.drive(cx))?;
        match lock(&self.out).io.as_mut() {
            Some(io) => Pin::new(io).poll_shutdown(cx),
            None => Poll::Ready(Err(broken())),
        }
    }

    /// Takes no more frames, and hands back what was queued so that the caller can drop it
    /// where nothing it wakes can reach the caller's locks.
    pub(super) fn seal(&self) -> VecDeque<Item> {
        let mut queue = lock(&self.queue);
        queue.closed = true;
        queue.control = 0;
        std::mem::take(&mut queue.items)
    }

    /// Fails every write and flush and drops what was queued. Nothing is dropped or woken
    /// while a lock is held, and the two locks are never held together.
    pub(super) fn finish(&self, queued: VecDeque<Item>) {
        self.room.close();
        drop(queued);
        let parked = lock(&self.queue).driver.take();
        let (io, frame, flush, driver) = {
            let mut out = lock(&self.out);
            out.off = 0;
            (
                out.io.take(),
                std::mem::take(&mut out.frame),
                out.flush.take(),
                out.driver.take(),
            )
        };
        drop((io, frame, flush));
        for waker in [parked, driver].into_iter().flatten() {
            waker.wake();
        }
    }

    pub(super) fn close(&self) {
        self.finish(self.seal());
    }
}
