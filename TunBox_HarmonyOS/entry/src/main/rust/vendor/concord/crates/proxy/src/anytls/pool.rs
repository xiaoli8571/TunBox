use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::Tasks;
use tokio::task::JoinHandle;

use super::session::ClientSession;
use crate::session_slot::{Resets, Ticket};
use crate::util::lock;

/// Idle sessions and every live one. Sessions report back here when they end
/// or when a stream they carried finishes.
pub(super) struct Pool {
    all: Mutex<Live>,
    pub(super) disable_reuse: bool,
    min_idle: usize,
    cleaner: Mutex<Option<JoinHandle<()>>>,
    pub(super) tasks: Tasks,
}

#[derive(Default)]
struct Live {
    resets: Resets,
    idle: Vec<(ClientSession, Instant)>,
    sessions: HashMap<u64, ClientSession>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(task) = lock(&self.cleaner).take() {
            task.abort();
        }
        self.close_all();
    }
}

impl Pool {
    pub(super) fn new(disable_reuse: bool, min_idle: usize, tasks: Tasks) -> Arc<Pool> {
        Arc::new(Pool {
            all: Mutex::new(Live::default()),
            disable_reuse,
            min_idle,
            cleaner: Mutex::new(None),
            tasks,
        })
    }

    #[cfg(test)]
    pub(super) fn session_count(&self) -> usize {
        lock(&self.all).sessions.len()
    }

    #[cfg(test)]
    pub(super) fn idle_count(&self) -> usize {
        lock(&self.all).idle.len()
    }

    #[cfg(test)]
    pub(super) fn single_session(&self) -> Option<ClientSession> {
        let all = lock(&self.all);
        if all.sessions.len() == 1 {
            all.sessions.values().next().cloned()
        } else {
            None
        }
    }

    /// The newest idle session.
    pub(super) fn take_idle(&self) -> Option<ClientSession> {
        let mut all = lock(&self.all);
        let newest = all
            .idle
            .iter()
            .enumerate()
            .max_by_key(|(_, (session, _))| session.client_seq())
            .map(|(index, _)| index)?;
        Some(all.idle.swap_remove(newest).0)
    }

    pub(super) fn ticket(&self) -> Ticket {
        lock(&self.all).resets.ticket()
    }

    /// Takes in a session dialled under `ticket`. On false a reset ran since or the session is
    /// already closed, and the caller closes the session.
    pub(super) fn register(&self, session: ClientSession, ticket: Ticket) -> bool {
        let mut all = lock(&self.all);
        if !all.resets.none_since(ticket) || session.is_closed() {
            return false;
        }
        all.sessions.insert(session.client_seq(), session);
        true
    }

    pub(super) fn return_idle(&self, seq: u64) {
        let mut all = lock(&self.all);
        if let Some(session) = all.sessions.get(&seq).filter(|s| !s.is_closed()).cloned() {
            all.idle.push((session, Instant::now()));
        }
    }

    pub(super) fn gone(&self, seq: u64) {
        let mut all = lock(&self.all);
        all.idle.retain(|(session, _)| session.client_seq() != seq);
        all.sessions.remove(&seq);
    }

    pub(super) fn close_all(&self) {
        let sessions: Vec<_> = {
            let mut all = lock(&self.all);
            all.resets.bump();
            all.idle.clear();
            all.sessions.drain().map(|(_, session)| session).collect()
        };
        for session in sessions {
            session.close();
        }
    }

    pub(super) fn start_cleaner(self: &Arc<Self>, interval: Duration, timeout: Duration) {
        if self.disable_reuse {
            return;
        }
        let mut cleaner = lock(&self.cleaner);
        if cleaner.is_some() {
            return;
        }
        let pool = Arc::downgrade(self);
        *cleaner = Some(self.tasks.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = pool.upgrade() else {
                    return;
                };
                pool.clean(timeout);
            }
        }));
    }

    fn clean(&self, timeout: Duration) {
        let now = Instant::now();
        let mut expired = Vec::new();
        {
            let mut all = lock(&self.all);
            all.idle
                .sort_by_key(|(session, _)| std::cmp::Reverse(session.client_seq()));
            let mut active = 0;
            all.idle.retain_mut(|(session, since)| {
                if now.duration_since(*since) > timeout {
                    if active >= self.min_idle {
                        expired.push(session.clone());
                        return false;
                    }
                    *since = now;
                }
                active += 1;
                true
            });
        }
        for session in expired {
            session.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arc_swap::ArcSwap;

    use super::*;
    use crate::anytls::padding::Padding;
    use crate::anytls::session::Session;

    #[tokio::test]
    async fn borrows_the_newest_connection_even_if_an_older_one_returns_last() {
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let (near, _older_peer) = tokio::io::duplex(4096);
        let older = Session::start(Box::new(near), 1, &pool, padding.clone(), "");
        let (near, _newer_peer) = tokio::io::duplex(4096);
        let newer = Session::start(Box::new(near), 2, &pool, padding, "");
        for session in [&newer, &older] {
            assert!(pool.register(session.clone(), pool.ticket()));
            pool.return_idle(session.client_seq());
        }
        assert_eq!(pool.take_idle().unwrap().client_seq(), 2);
        assert_eq!(pool.take_idle().unwrap().client_seq(), 1);
    }

    #[tokio::test]
    async fn an_idle_session_kept_by_the_pool_floor_gets_a_fresh_timeout() {
        let pool = Pool::new(false, 1, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let (near, _older_peer) = tokio::io::duplex(4096);
        let older = Session::start(Box::new(near), 1, &pool, padding.clone(), "");
        let (near, _newer_peer) = tokio::io::duplex(4096);
        let newer = Session::start(Box::new(near), 2, &pool, padding, "");
        for session in [&older, &newer] {
            assert!(pool.register(session.clone(), pool.ticket()));
        }

        let timeout = Duration::from_secs(60);
        pool.return_idle(older.client_seq());
        lock(&pool.all).idle[0].1 = Instant::now() - timeout - Duration::from_secs(1);
        pool.clean(timeout);
        assert!(!older.is_closed(), "the pool floor keeps the older session");

        pool.return_idle(newer.client_seq());
        pool.clean(timeout);
        assert!(
            !older.is_closed(),
            "the older session was kept for a fresh timeout"
        );
        assert_eq!(pool.take_idle().unwrap().client_seq(), 2);
        assert_eq!(pool.take_idle().unwrap().client_seq(), 1);
    }

    #[tokio::test]
    async fn reset_clears_idle_and_stale_release_never_reinserts() {
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let (near, _far) = tokio::io::duplex(4096);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let ticket = pool.ticket();
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        assert!(pool.register(session.clone(), ticket));
        pool.return_idle(session.client_seq());
        pool.close_all();
        assert!(pool.take_idle().is_none());
        pool.return_idle(session.client_seq());
        assert!(pool.take_idle().is_none());
    }

    #[tokio::test]
    async fn register_rejects_session_closed_after_gone_ran() {
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let (near, _far) = tokio::io::duplex(4096);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let ticket = pool.ticket();
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        // Close completes `pool.gone(1)` BEFORE `pool.register` runs.
        session.close();
        assert!(
            !pool.register(session.clone(), ticket),
            "register must reject a session whose close/gone already finished"
        );
        assert!(lock(&pool.all).sessions.is_empty());
        assert!(pool.take_idle().is_none());
    }
}
