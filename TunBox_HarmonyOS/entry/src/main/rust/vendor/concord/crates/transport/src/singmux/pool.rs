use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use concord_common::shared;
use concord_common::sync::lock;
use futures_util::FutureExt as _;
use futures_util::future::{BoxFuture, Shared, WeakShared};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{MuxSession, SingMuxClient};
use crate::DialScope;
use crate::h2io::{StreamGuard, reserve_stream};

type Dialed = Result<Arc<dyn MuxSession>, Arc<io::Error>>;
type Dial = BoxFuture<'static, Dialed>;

tokio::task_local! {
    /// Set while a session is being dialed. A dial made on the way, through another mux node, must
    /// not await a dial already under way: two [`Shared`] futures that await each other wake each
    /// other while holding their own locks, which deadlocks the thread.
    static DIALING: ();
}

/// A session being dialed. The callers waiting for it hold the dial and run it, so it is dropped
/// with the last of them.
struct Dialing {
    id: u64,
    dial: WeakShared<Dial>,
    /// Each waiter holds its own guard against the same count the session will use.
    reserved: Arc<AtomicUsize>,
    /// Cancels the dial when a reset takes it out of the pool.
    _cancel: DropGuard,
}

#[derive(Default)]
pub(super) struct SessionPool {
    sessions: Vec<Arc<dyn MuxSession>>,
    dialing: Vec<Dialing>,
    dials: u64,
}

impl SessionPool {
    fn prune(&mut self) {
        self.sessions.retain(|session| {
            let closed = session.is_closed();
            if closed {
                session.close();
            }
            !closed
        });
        self.dialing
            .retain(|dialing| dialing.dial.upgrade().is_some());
    }

    /// Empties the pool, cancelling the dials under way.
    pub(super) fn drain(&mut self) -> Vec<Arc<dyn MuxSession>> {
        self.dialing.clear();
        std::mem::take(&mut self.sessions)
    }
}

fn reset_during_dial() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        "mux session reset during dial",
    )
}

enum Pick<'a> {
    Ready(&'a Arc<dyn MuxSession>),
    Dialing(Shared<Dial>, &'a Arc<AtomicUsize>),
}

impl SingMuxClient {
    /// A session with a stream to give, waiting for it if it is still being dialed
    /// (sing-mux `client.go:190-226`).
    pub(super) async fn offer(
        self: &Arc<Self>,
        scope: &DialScope,
    ) -> io::Result<(Arc<dyn MuxSession>, StreamGuard)> {
        let (dial, guard) = {
            let mut pool = lock(&self.pool);
            pool.prune();
            match self.select(&pool) {
                Some(Pick::Ready(session)) => return Ok((session.clone(), session.reserve())),
                Some(Pick::Dialing(dial, reserved)) => (dial, reserve_stream(reserved)),
                None => self.start_dial(&mut pool, scope.clone()),
            }
        };
        let session = dial.await.map_err(|err| shared(&err))?;
        Ok((session, guard))
    }

    /// The session to use among those in the pool, none when another should be dialed. One still
    /// being dialed has as many streams as it has callers waiting.
    fn select<'a>(&self, pool: &'a SessionPool) -> Option<Pick<'a>> {
        let brutal = self.opts.brutal.is_some();
        // A session that may have gone silent gets no new stream, unless it is brutal's only one.
        let ready = pool
            .sessions
            .iter()
            .filter(|session| {
                session.can_take_new_request() && (brutal || !session.reset_unanswered())
            })
            .map(|session| (session.streams(), Pick::Ready(session)));
        let nested = DIALING.try_with(|_| ()).is_ok();
        let dialing = pool.dialing.iter().filter_map(|dialing| {
            let dial = dialing.dial.upgrade().filter(|_| !nested)?;
            let waiting = dialing.reserved.load(Ordering::Relaxed);
            Some((waiting, Pick::Dialing(dial, &dialing.reserved)))
        });
        let mut candidates = ready.chain(dialing);
        if brutal {
            return candidates.next().map(|(_, pick)| pick);
        }
        let (streams, pick) = candidates.min_by_key(|(streams, _)| *streams)?;
        let reuse = streams == 0
            || if self.opts.max_connections > 0 {
                pool.sessions.len() + pool.dialing.len() >= self.opts.max_connections
                    || streams < self.opts.min_streams
            } else {
                streams < self.opts.max_streams
            };
        reuse.then_some(pick)
    }

    fn start_dial(
        self: &Arc<Self>,
        pool: &mut SessionPool,
        scope: DialScope,
    ) -> (Shared<Dial>, StreamGuard) {
        pool.dials += 1;
        let id = pool.dials;
        let reserved = Arc::default();
        let guard = reserve_stream(&reserved);
        let streams = reserved.clone();
        let client = self.clone();
        let cancel = CancellationToken::new();
        let cancelled = cancel.clone();
        let dial = concord_common::dial::inherit(async move {
            let session = DIALING.scope((), client.new_session(&scope, streams));
            let session = tokio::time::timeout(client.opts.tcp_timeout, session);
            let made = match cancelled.run_until_cancelled(session).await {
                Some(Ok(made)) => made,
                Some(Err(_)) => Err(io::ErrorKind::TimedOut.into()),
                None => Err(reset_during_dial()),
            };
            client.settle(id, made)
        })
        .boxed()
        .shared();
        let cancel = cancel.drop_guard();
        pool.dialing.extend(dial.downgrade().map(|dial| Dialing {
            id,
            dial,
            reserved,
            _cancel: cancel,
        }));
        (dial, guard)
    }

    fn settle(&self, id: u64, made: io::Result<Arc<dyn MuxSession>>) -> Dialed {
        let mut pool = lock(&self.pool);
        let at = pool.dialing.iter().position(|dialing| dialing.id == id);
        let ours = at.map(|at| pool.dialing.remove(at));
        let session = made.map_err(Arc::new)?;
        // A reset on another thread can take the entry while the dial is being finished.
        if ours.is_none() {
            session.close();
            return Err(Arc::new(reset_during_dial()));
        }
        pool.sessions.push(session.clone());
        Ok(session)
    }
}

#[cfg(test)]
mod tests;
