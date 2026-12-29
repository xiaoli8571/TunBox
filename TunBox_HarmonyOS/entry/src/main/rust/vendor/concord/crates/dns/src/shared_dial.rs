use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};

use concord_common::shared;
use concord_common::sync::lock;
use tokio::sync::watch;

use crate::resets::overtaken;

#[derive(Clone)]
enum Outcome {
    Pending,
    Done(Result<(), Arc<io::Error>>),
    /// A reset ran while the dial was under way: what it makes went out on
    /// the network the reset left, so the waiters join a dial on the new one.
    Overtaken,
}

type Flight = watch::Sender<Outcome>;

/// One upstream session shared by concurrent queries: a live cached session is
/// handed out, and a caller that misses it joins the dial already in progress
/// instead of starting another.
pub(crate) struct SharedDial<T> {
    state: Mutex<Slot<T>>,
}

enum Slot<T> {
    Empty,
    Connecting(Arc<Flight>),
    Ready(Arc<T>),
}

pub(crate) struct Got<T> {
    pub(crate) value: Arc<T>,
    /// The session was cached before this caller asked, so a failure on it may
    /// only mean the server dropped an idle connection.
    pub(crate) reused: bool,
}

enum Join<'a, T> {
    Ready(Got<T>),
    Dial(Turn<'a, T>),
}

/// The caller's turn to dial. Waiters are released by `publish` or
/// `fail`; dropping the turn unfinished fails them as cancelled.
struct Turn<'a, T> {
    slot: &'a SharedDial<T>,
    flight: Arc<Flight>,
}

impl<T> SharedDial<T> {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(Slot::Empty),
        }
    }

    pub(crate) fn take_if_same(&self, session: &Arc<T>) -> Option<Arc<T>> {
        let mut slot = lock(&self.state);
        if matches!(&*slot, Slot::Ready(current) if Arc::ptr_eq(current, session))
            && let Slot::Ready(value) = std::mem::replace(&mut *slot, Slot::Empty)
        {
            return Some(value);
        }
        None
    }

    /// Evicts the cached session after a network change and overtakes any dial
    /// in progress, which may never finish on the network it began on.
    pub(crate) fn reset(&self) -> Option<Arc<T>> {
        let mut state = lock(&self.state);
        match std::mem::replace(&mut *state, Slot::Empty) {
            Slot::Empty => None,
            Slot::Connecting(flight) => {
                flight.send_replace(Outcome::Overtaken);
                None
            }
            Slot::Ready(value) => Some(value),
        }
    }

    pub(crate) async fn get(
        &self,
        live: impl Fn(&T) -> bool,
        dial: impl Future<Output = io::Result<T>>,
    ) -> io::Result<Got<T>> {
        let turn = match self.join(live).await? {
            Join::Ready(got) => return Ok(got),
            Join::Dial(turn) => turn,
        };
        let mut reset = turn.flight.subscribe();
        tokio::select! {
            biased;
            _ = reset.wait_for(|outcome| matches!(outcome, Outcome::Overtaken)) => Err(overtaken()),
            dialled = dial => match dialled {
                Ok(value) => {
                    let value = Arc::new(value);
                    if turn.publish(value.clone()) {
                        Ok(Got {
                            value,
                            reused: false,
                        })
                    } else {
                        Err(overtaken())
                    }
                }
                Err(err) => Err(turn.fail(err)),
            },
        }
    }

    pub(crate) async fn exchange<D, X, R>(
        &self,
        live: impl Fn(&T) -> bool,
        dial: impl Fn() -> D,
        round_trip: impl Fn(Arc<T>) -> X,
        close: impl Fn(Option<Arc<T>>),
    ) -> io::Result<R>
    where
        D: Future<Output = io::Result<T>>,
        X: Future<Output = io::Result<R>>,
    {
        let mut may_retry = true;
        loop {
            let session = self.get(&live, dial()).await?;
            match round_trip(session.value.clone()).await {
                Ok(answer) => return Ok(answer),
                Err(err) => {
                    close(self.take_if_same(&session.value));
                    if !may_retry || !session.reused {
                        return Err(err);
                    }
                    may_retry = false;
                }
            }
        }
    }

    async fn join(&self, live: impl Fn(&T) -> bool) -> io::Result<Join<'_, T>> {
        let mut reused = true;
        loop {
            let mut outcome = {
                let mut state = lock(&self.state);
                if matches!(&*state, Slot::Ready(value) if !live(value)) {
                    *state = Slot::Empty;
                }
                match &*state {
                    Slot::Ready(value) => {
                        return Ok(Join::Ready(Got {
                            value: value.clone(),
                            reused,
                        }));
                    }
                    Slot::Connecting(flight) => {
                        reused = false;
                        flight.subscribe()
                    }
                    Slot::Empty => {
                        let flight = Arc::new(watch::Sender::new(Outcome::Pending));
                        *state = Slot::Connecting(Arc::clone(&flight));
                        return Ok(Join::Dial(Turn { slot: self, flight }));
                    }
                }
            };
            let result = outcome
                .wait_for(|outcome| !matches!(outcome, Outcome::Pending))
                .await
                .map_err(io::Error::other)?
                .clone();
            if let Outcome::Done(Err(err)) = result {
                return Err(shared(&err));
            }
        }
    }
}

impl<T> Turn<'_, T> {
    fn publish(self, session: Arc<T>) -> bool {
        let mut state = lock(&self.slot.state);
        if !self.current(&state) {
            return false;
        }
        *state = Slot::Ready(session);
        self.flight.send_replace(Outcome::Done(Ok(())));
        true
    }

    fn fail(self, err: io::Error) -> io::Error {
        let err = Arc::new(err);
        self.finish_err(Arc::clone(&err));
        shared(&err)
    }

    fn finish_err(&self, err: Arc<io::Error>) {
        let mut state = lock(&self.slot.state);
        if self.current(&state) {
            *state = Slot::Empty;
            self.flight.send_replace(Outcome::Done(Err(err)));
        }
    }

    fn current(&self, state: &Slot<T>) -> bool {
        matches!(state, Slot::Connecting(flight) if Arc::ptr_eq(flight, &self.flight))
    }
}

impl<T> Drop for Turn<'_, T> {
    fn drop(&mut self) {
        self.finish_err(Arc::new(io::Error::new(
            io::ErrorKind::Interrupted,
            "DNS session dial cancelled",
        )));
    }
}
