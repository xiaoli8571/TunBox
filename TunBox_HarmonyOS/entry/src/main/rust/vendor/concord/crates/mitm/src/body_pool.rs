use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use tokio::sync::oneshot;

/// Gives `buf` room for `need` bytes: its capacity, doubled up to `cap` when it is short,
/// is put to `charge` first, and nothing is reserved if that refuses.
pub(crate) fn reserve_charged(
    buf: &mut Vec<u8>,
    need: usize,
    cap: usize,
    charge: impl FnOnce(usize) -> bool,
) -> bool {
    let mut target = buf.capacity();
    if need > target {
        target = target.saturating_mul(2).min(cap).max(need);
    }
    if !charge(target) {
        return false;
    }
    buf.reserve_exact(target - buf.len());
    true
}

struct Waiter {
    id: u64,
    bytes: usize,
    tx: oneshot::Sender<BodyPermit>,
}

struct State {
    used: usize,
    limit: usize,
    next_id: u64,
    waiters: VecDeque<Waiter>,
}

impl State {
    fn fits(&self, bytes: usize) -> bool {
        bytes <= self.limit.saturating_sub(self.used)
    }
}

/// Cross-reload dynamic FIFO budget shared across all [`crate::engine::MitmEngine`]
/// generations: bytes of bodies, and what [`crate::limits::ScriptPool`] counts.
pub(crate) struct BodyPool {
    state: Mutex<State>,
}

/// RAII byte permit against a [`BodyPool`]. Releases its bytes and wakes queued waiters on drop.
pub(crate) struct BodyPermit {
    pool: Arc<BodyPool>,
    bytes: usize,
}

impl BodyPermit {
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn merge(&mut self, mut other: BodyPermit) {
        self.bytes = self.bytes.saturating_add(std::mem::take(&mut other.bytes));
    }
}

impl Drop for BodyPermit {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        if bytes > 0 {
            let mut state = lock(&self.pool.state);
            state.used = state.used.saturating_sub(bytes);
            self.pool.grant_waiters_locked(&mut state);
        }
    }
}

/// Body-pool permits held for one body's buffers. A clone shares those held so far, each
/// released once its last holder drops, and acquires apart from then on.
#[derive(Clone)]
pub(crate) struct BodyLease {
    pool: Arc<BodyPool>,
    held: Vec<Arc<BodyPermit>>,
}

impl BodyLease {
    #[cfg(test)]
    pub(crate) fn for_test(cap: usize) -> Self {
        Self::empty(BodyPool::new(cap.max(1)))
    }

    pub(crate) fn empty(pool: Arc<BodyPool>) -> Self {
        Self {
            pool,
            held: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_permit(permit: BodyPermit) -> Self {
        let mut lease = Self::empty(Arc::clone(&permit.pool));
        lease.add_permit(permit);
        lease
    }

    pub(crate) fn accounted(&self) -> usize {
        self.held.iter().map(|permit| permit.bytes).sum()
    }

    /// An empty lease on the same pool, for a buffer freed on its own.
    pub(crate) fn sibling(&self) -> Self {
        Self::empty(self.pool.clone())
    }

    /// Gives back what this lease alone holds.
    pub(crate) fn release(&mut self) {
        self.held.clear();
    }

    pub(crate) fn add_permit(&mut self, permit: BodyPermit) {
        assert!(
            Arc::ptr_eq(&self.pool, &permit.pool),
            "BodyPermit belongs to a different BodyPool"
        );
        match self.held.last_mut().and_then(Arc::get_mut) {
            Some(own) => own.merge(permit),
            None => self.held.push(Arc::new(permit)),
        }
    }

    pub(crate) fn ensure(&mut self, needed: usize) -> bool {
        let current = self.accounted();
        if needed <= current {
            return true;
        }
        let Some(acquired) = self.pool.try_acquire(needed - current) else {
            return false;
        };
        self.add_permit(acquired);
        true
    }
}

struct CancelWaiter<'a>(&'a Arc<BodyPool>, u64);

impl Drop for CancelWaiter<'_> {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.waiters.retain(|w| w.id != self.1);
        self.0.grant_waiters_locked(&mut state);
    }
}

impl BodyPool {
    pub(crate) fn usage(&self) -> (u64, u64) {
        let state = lock(&self.state);
        (state.used as u64, state.limit as u64)
    }

    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                used: 0,
                limit: limit.max(1),
                next_id: 0,
                waiters: VecDeque::new(),
            }),
        })
    }

    fn take_locked(self: &Arc<Self>, state: &mut State, bytes: usize) -> BodyPermit {
        state.used += bytes;
        BodyPermit {
            pool: Arc::clone(self),
            bytes,
        }
    }

    /// Grants front waiters FIFO while the head fits. Oversized waiters (`bytes > limit`) are
    /// rejected on enqueue and evicted across the whole queue on `set_limit`; a cancelled one
    /// leaves through its [`CancelWaiter`].
    fn grant_waiters_locked(self: &Arc<Self>, state: &mut State) {
        while let Some(front) = state.waiters.front() {
            if !state.fits(front.bytes) {
                break;
            }
            let waiter = state.waiters.pop_front().expect("checked front");
            if let Err(mut returned) = waiter.tx.send(self.take_locked(state, waiter.bytes)) {
                state.used = state
                    .used
                    .saturating_sub(std::mem::take(&mut returned.bytes));
            }
        }
    }

    fn try_take_locked(self: &Arc<Self>, state: &mut State, bytes: usize) -> Option<BodyPermit> {
        let next = state.waiters.is_empty() && state.fits(bytes);
        (bytes == 0 || next).then(|| self.take_locked(state, bytes))
    }

    pub(crate) fn set_limit(self: &Arc<Self>, limit: usize) {
        let mut state = lock(&self.state);
        let limit = limit.max(1);
        state.limit = limit;
        state.waiters.retain(|w| w.bytes <= limit);
        self.grant_waiters_locked(&mut state);
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<BodyPermit> {
        self.try_take_locked(&mut lock(&self.state), bytes)
    }

    /// Waits its turn for `bytes`, for a caller that holds none: more than the limit is refused,
    /// here and by `set_limit`.
    pub(crate) async fn acquire(self: &Arc<Self>, bytes: usize) -> Option<BodyPermit> {
        let (id, rx) = {
            let mut state = lock(&self.state);
            if bytes > state.limit {
                return None;
            }
            if let Some(permit) = self.try_take_locked(&mut state, bytes) {
                return Some(permit);
            }
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            let (tx, rx) = oneshot::channel();
            state.waiters.push_back(Waiter { id, bytes, tx });
            (id, rx)
        };
        let guard = CancelWaiter(self, id);
        let permit = rx.await.ok();
        std::mem::forget(guard);
        permit
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use super::*;

    impl BodyPool {
        pub(crate) fn available_permits(&self) -> usize {
            let state = lock(&self.state);
            state.limit.saturating_sub(state.used)
        }

        pub(crate) fn used(&self) -> usize {
            lock(&self.state).used
        }

        pub(crate) fn limit(&self) -> usize {
            lock(&self.state).limit
        }
    }

    #[test]
    fn memory_stats_preserve_overcommit_until_release() {
        let pool = BodyPool::new(32);
        let held = pool.try_acquire(24).unwrap();
        pool.set_limit(8);
        assert_eq!(pool.usage(), (24, 8));
        assert_eq!(pool.usage(), (24, 8));
        drop(held);
        assert_eq!(pool.usage(), (0, 8));
    }

    fn poll_once<F: Future>(fut: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        fut.poll(&mut cx)
    }

    #[tokio::test]
    async fn body_pool_enforces_fifo_queue_cancel_head_and_dynamic_limit() {
        let pool = BodyPool::new(100);
        let p1 = pool.try_acquire(60).unwrap();
        assert_eq!(pool.used(), 60);

        // 1. Queued large waiter blocks BOTH later try_acquire AND later smaller acquire (FIFO).
        let mut large = Box::pin(pool.acquire(80));
        assert!(poll_once(large.as_mut()).is_pending());
        assert!(
            pool.try_acquire(10).is_none(),
            "try_acquire must not cut ahead of a queued waiter"
        );
        let mut small = Box::pin(pool.acquire(20));
        assert!(
            poll_once(small.as_mut()).is_pending(),
            "smaller waiter behind a queued head must wait in FIFO order"
        );

        // 2. Cancelling the queued head immediately wakes eligible waiters behind it.
        drop(large);
        let small_permit = match poll_once(small.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("cancelling head waiter must wake queued smaller waiter"),
        };
        assert_eq!(small_permit.bytes, 20);
        assert_eq!(pool.used(), 80);
        drop(small_permit);
        assert_eq!(pool.used(), 60);

        // 3. Releasing bytes wakes queued waiters in strict FIFO order.
        let mut large2 = Box::pin(pool.acquire(80));
        assert!(poll_once(large2.as_mut()).is_pending());
        let mut small2 = Box::pin(pool.acquire(20));
        assert!(poll_once(small2.as_mut()).is_pending());
        drop(p1);
        let p80 = match poll_once(large2.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("head waiter must wake once full bytes free"),
        };
        let p20 = match poll_once(small2.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("second waiter must wake once remaining bytes fit"),
        };
        assert_eq!(pool.used(), 100);
        drop(p20);
        assert_eq!(pool.used(), 80);

        // 4. Tightening limit holds queued waiters until used drops below new limit, then wakes
        //    in FIFO order; raising limit wakes queued waiters immediately.
        let mut w50 = Box::pin(pool.acquire(50));
        assert!(poll_once(w50.as_mut()).is_pending());
        let mut w10 = Box::pin(pool.acquire(10));
        assert!(poll_once(w10.as_mut()).is_pending());
        pool.set_limit(60);
        assert!(poll_once(w50.as_mut()).is_pending());
        assert!(poll_once(w10.as_mut()).is_pending());
        drop(p80);
        let g50 = match poll_once(w50.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("w50 must wake after p80 drops under limit 60"),
        };
        let g10 = match poll_once(w10.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("w10 must wake with remaining 10 under limit 60"),
        };
        assert_eq!(pool.used(), 60);
        drop(g10);

        let mut w40 = Box::pin(pool.acquire(40));
        assert!(poll_once(w40.as_mut()).is_pending());
        pool.set_limit(100);
        let g40 = match poll_once(w40.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("raising limit must wake queued waiter immediately"),
        };
        assert_eq!(pool.used(), 90);
        drop((g50, g40));
        assert_eq!(pool.used(), 0);
    }

    async fn wait_for_waiters(pool: &Arc<BodyPool>, expected: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while lock(&pool.state).waiters.len() < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("waiter did not enqueue within 2s");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_acquire_returns_none_on_enqueue_and_on_limit_shrink() {
        let pool = BodyPool::new(100);
        let p1 = pool.try_acquire(60).unwrap();

        // 1. Oversized request (> limit) returns None immediately and does not queue ahead.
        let oversized =
            tokio::time::timeout(std::time::Duration::from_millis(500), pool.acquire(120))
                .await
                .expect("oversized acquire must return None immediately instead of queuing");
        assert!(oversized.is_none());
        let probe = pool
            .try_acquire(10)
            .expect("oversized acquire must not leave a waiter blocking try_acquire");
        drop(probe);

        // 2. Non-head oversized waiter behind a LIVE satisfiable head must be evicted immediately
        //    on `set_limit` without releasing or cancelling the head.
        let live_head = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.acquire(50).await }
        });
        wait_for_waiters(&pool, 1).await;
        let non_head = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.acquire(80).await }
        });
        wait_for_waiters(&pool, 2).await;

        pool.set_limit(75);
        let non_head_res = tokio::time::timeout(std::time::Duration::from_secs(2), non_head)
            .await
            .expect("non-head oversized waiter behind live head must wake immediately on shrink")
            .unwrap();
        assert!(non_head_res.is_none());
        assert_eq!(
            lock(&pool.state).waiters.len(),
            1,
            "satisfiable live head must remain queued while non-head oversized waiter was evicted"
        );
        drop(p1);
        let head_permit = tokio::time::timeout(std::time::Duration::from_secs(2), live_head)
            .await
            .expect("live head must wake once p1 releases")
            .unwrap()
            .expect("live head must receive 50 B");
        assert_eq!(head_permit.bytes, 50);
        drop(head_permit);
        assert_eq!(pool.used(), 0);

        // 3. A shrink wakes and refuses a waiter the new limit can never cover.
        pool.set_limit(128);
        let other = pool.try_acquire(40).unwrap();
        let queued = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.acquire(128).await }
        });
        wait_for_waiters(&pool, 1).await;
        pool.set_limit(96);
        let evicted = tokio::time::timeout(std::time::Duration::from_secs(2), queued)
            .await
            .expect("a waiter over the shrunk limit must wake immediately")
            .unwrap();
        assert!(evicted.is_none());
        drop(other);
        assert_eq!(pool.used(), 0);
    }
}
