//! Background tasks of the crates below the engine (nodes, the resolver, groups, the tunnel), owned
//! by the engine: every one is registered with the engine's tracker, so shutdown can stop them and
//! wait until they are gone.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::future::{self, FutureExt as _};
use pin_project_lite::pin_project;
use tokio::runtime::{EnterGuard, Handle};
use tokio::task::JoinHandle;
use tokio_util::future::FutureExt as _;
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

/// Guarantees the parent tracker token drops strictly BEFORE outer and inner child scope
/// tokens on completion, cancellation, panic, or pre-poll drop (Rust drops struct fields in
/// declaration order and `Vec` elements front-to-back).
struct ScopedTokens {
    _parent: TaskTrackerToken,
    _scopes: Vec<TaskTrackerToken>,
}

#[derive(Clone)]
pub struct Tasks {
    tracker: TaskTracker,
    scopes: Vec<TaskTracker>,
    stop: CancellationToken,
    handle: Handle,
}

impl std::fmt::Debug for Tasks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tasks")
            .field("running", &self.tracker.len())
            .finish_non_exhaustive()
    }
}

impl Tasks {
    pub fn metrics(&self) -> tokio::runtime::RuntimeMetrics {
        self.handle.metrics()
    }

    /// Tasks spawned through this run on `handle`, also when spawned from a `Drop` outside it.
    pub fn new(tracker: TaskTracker, stop: CancellationToken, handle: Handle) -> Self {
        Tasks {
            tracker,
            scopes: Vec::new(),
            stop,
            handle,
        }
    }

    /// On the runtime this is called from. Panics outside one, like `Handle::current`.
    pub fn current(tracker: TaskTracker, stop: CancellationToken) -> Self {
        Self::new(tracker, stop, Handle::current())
    }

    /// The same tracker and runtime, watching `stop` instead.
    pub fn with_stop(&self, stop: CancellationToken) -> Self {
        Tasks {
            tracker: self.tracker.clone(),
            scopes: self.scopes.clone(),
            stop,
            handle: self.handle.clone(),
        }
    }

    /// Creates a child `Tasks` watching `stop` whose tasks are tracked by the parent
    /// `TaskTracker`, any existing outer child scopes, and the returned per-scope `TaskTracker`.
    pub fn child_scope(&self, stop: CancellationToken) -> (Self, TaskTracker) {
        let scope = TaskTracker::new();
        let mut scopes = self.scopes.clone();
        scopes.push(scope.clone());
        let child = Tasks {
            tracker: self.tracker.clone(),
            scopes,
            stop,
            handle: self.handle.clone(),
        };
        (child, scope)
    }

    fn tokens(&self) -> ScopedTokens {
        ScopedTokens {
            _parent: self.tracker.token(),
            _scopes: self.scopes.iter().map(TaskTracker::token).collect(),
        }
    }

    /// Enters the runtime the tasks run on, for building what needs one (a socket taken from
    /// std) where the caller may be off it.
    pub fn enter(&self) -> EnterGuard<'_> {
        self.handle.enter()
    }

    /// Runs `work` on the blocking pool, tracked like the rest. The stop cannot cancel it, so a
    /// long one holds shutdown up to its grace.
    pub fn spawn_blocking<F, R>(&self, work: F) -> JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let held = (work, self.tokens());
        // Handed on whole: taken apart in the closure, the two would drop in no stated order
        // when it never runs.
        self.handle.spawn_blocking(move || run_then_release(held))
    }

    /// Runs `task` until it ends or the owner stops.
    pub fn spawn<F>(&self, task: F) -> JoinHandle<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.handle
            .spawn(self.tracked(self.until_stopped(task).map(drop)))
    }

    /// Like `spawn`, for a caller that awaits the output: `None` when the owner stopped first.
    pub fn spawn_returning<F>(&self, task: F) -> JoinHandle<Option<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(self.tracked(self.until_stopped(task)))
    }

    /// A teardown nothing waits for, started on the owner's runtime even from a `Drop` off it.
    /// Ends when the owner stops, like `spawn`.
    pub fn spawn_detached<F>(&self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        drop(self.spawn(task));
    }

    /// Runs `task` to its end even after the owner stops, on the owner's runtime. Only for a
    /// task something else bounds: a QUIC connection draining after its close, a device that
    /// aborts and joins its own tasks, a flow the connection table closes.
    pub fn spawn_to_end<F>(&self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        drop(self.spawn_to_end_join(task));
    }

    /// Like `spawn_to_end`, with a handle for a caller that needs the result.
    pub fn spawn_to_end_join<F>(&self, task: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(self.tracked(task))
    }

    /// Spawns a task on this runtime handle without registering it on `self.tracker`, for
    /// lifecycle switches already serialized by an external guard (such as a config lock).
    pub fn spawn_independent<F>(&self, task: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(task)
    }

    /// Runs blocking work on this runtime's blocking pool without registering it on `self.tracker`,
    /// for lifecycle switches already serialized by an external guard (such as a config lock).
    pub fn spawn_blocking_independent<F, R>(&self, work: F) -> JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.handle.spawn_blocking(work)
    }

    pub fn stopped(&self) -> WaitForCancellationFuture<'_> {
        self.stop.cancelled()
    }

    pub fn child_token(&self) -> CancellationToken {
        self.stop.child_token()
    }

    /// `work`, then the release of its tracker tokens, which also come after it when the task is
    /// dropped half way or before its first poll.
    ///
    /// Built from combinators, as `until_stopped` is: an async block, ours or
    /// `run_until_cancelled_owned`'s, holds the future it was given a second time, and the
    /// layers multiply.
    fn tracked<F: Future>(&self, work: F) -> impl Future<Output = F::Output> + use<F> {
        let tokens = self.tokens();
        work.map(move |output| {
            drop(tokens);
            output
        })
    }

    fn until_stopped<F: Future>(
        &self,
        task: F,
    ) -> impl Future<Output = Option<F::Output>> + use<F> {
        let stop = self.stop.clone();
        // `lazy`, so that a stop is looked for at the first poll and not at the spawn.
        future::lazy(move |_| task.with_cancellation_token_owned(stop)).flatten()
    }
}

fn run_then_release<R>((work, tokens): (impl FnOnce() -> R, ScopedTokens)) -> R {
    let output = work();
    drop(tokens);
    output
}

/// Polls `cancel.cancelled()` strictly before `fut` on every poll (including resumes from
/// `Pending`), unlike `CancellationToken::run_until_cancelled` which polls `fut` first.
pub fn until_cancelled<F: Future>(
    cancel: &CancellationToken,
    fut: F,
) -> impl Future<Output = Option<F::Output>> + use<'_, F> {
    UntilCancelled {
        fut,
        cancelled: cancel.cancelled(),
    }
}

pin_project! {
    // A struct, because an `async fn` holds a future it was given twice.
    struct UntilCancelled<'a, F> {
        #[pin]
        fut: F,
        #[pin]
        cancelled: WaitForCancellationFuture<'a>,
    }
}

impl<F: Future> Future for UntilCancelled<'_, F> {
    type Output = Option<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        if this.cancelled.poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        this.fut.poll(cx).map(Some)
    }
}

/// The worker threads of the runtime this thread is in, if it is in one.
pub fn runtime_workers() -> Option<usize> {
    Handle::try_current()
        .ok()
        .map(|runtime| runtime.metrics().num_workers())
}

/// hyper's HTTP/2 connections start a task per request body through their executor.
#[cfg(feature = "hyper")]
impl<F> hyper::rt::Executor<F> for Tasks
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        self.spawn(future.map(drop));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use futures_util::future::BoxFuture;
    use tokio::task::AbortHandle;

    use super::*;

    fn tasks() -> (Tasks, TaskTracker, CancellationToken) {
        let tracker = TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::new(tracker.clone(), stop.clone(), Handle::current());
        (tasks, tracker, stop)
    }

    #[tokio::test]
    async fn stopping_ends_spawned_and_detached_tasks_but_not_one_run_to_its_end() {
        let (tasks, tracker, stop) = tasks();
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let ended = Arc::new(AtomicBool::new(false));
        tasks.spawn(std::future::pending());
        tasks.spawn_detached(std::future::pending());
        tasks.spawn_to_end({
            let ended = ended.clone();
            async move {
                let _ = finished.await;
                ended.store(true, Ordering::SeqCst);
            }
        });
        assert_eq!(tracker.len(), 3);
        stop.cancel();
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), 1);
        finish.send(()).unwrap();
        tracker.close();
        tracker.wait().await;
        assert!(ended.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_to_end_runs_from_drop_outside_runtime_on_owner_handle() {
        let (tasks, tracker, _stop) = tasks();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_bg = ran.clone();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                tasks.spawn_to_end(async move {
                    ran_bg.store(true, Ordering::SeqCst);
                });
            });
        });
        tracker.close();
        tracker.wait().await;
        assert!(ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn until_cancelled_polls_cancel_before_ready_future() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let polls = Arc::new(AtomicUsize::new(0));
        let p = polls.clone();
        let out = until_cancelled(
            &cancel,
            std::future::poll_fn(move |_| {
                p.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::Ready(42usize)
            }),
        )
        .await;
        assert_eq!(out, None);
        assert_eq!(polls.load(Ordering::SeqCst), 0);
    }

    /// Notes how many tasks the tracker still counts when the task's future is dropped.
    struct NoteAtDrop(TaskTracker, Arc<AtomicUsize>);

    impl Drop for NoteAtDrop {
        fn drop(&mut self) {
            self.1.store(self.0.len(), Ordering::SeqCst);
        }
    }

    /// Work that keeps `held` for as long as the future itself lives, past its completion.
    fn keeping(
        held: NoteAtDrop,
        polled: fn() -> std::task::Poll<()>,
    ) -> impl Future<Output = ()> + Send + 'static {
        std::future::poll_fn(move |_| {
            let _ = &held;
            polled()
        })
    }

    #[derive(Debug, Clone, Copy)]
    enum End {
        Completes,
        Stopped,
        Aborted,
        AbortedUnpolled,
        Panics,
    }

    #[derive(Debug, Clone, Copy)]
    enum Entry {
        Spawn,
        Returning,
        ToEnd,
    }

    fn start(
        tasks: &Tasks,
        entry: Entry,
        work: impl Future<Output = ()> + Send + 'static,
    ) -> (AbortHandle, BoxFuture<'static, ()>) {
        fn parts<T: Send + 'static>(
            handle: JoinHandle<T>,
        ) -> (AbortHandle, BoxFuture<'static, ()>) {
            (handle.abort_handle(), handle.map(drop).boxed())
        }
        match entry {
            Entry::Spawn => parts(tasks.spawn(work)),
            Entry::Returning => parts(tasks.spawn_returning(work)),
            Entry::ToEnd => parts(tasks.spawn_to_end_join(work)),
        }
    }

    #[tokio::test]
    async fn a_tasks_future_is_dropped_while_the_tracker_still_counts_it() {
        for end in [
            End::Completes,
            End::Stopped,
            End::Aborted,
            End::AbortedUnpolled,
            End::Panics,
        ] {
            for entry in [Entry::Spawn, Entry::Returning, Entry::ToEnd] {
                if matches!((entry, end), (Entry::ToEnd, End::Stopped)) {
                    continue;
                }
                let (tasks, tracker, stop) = tasks();
                let seen = Arc::new(AtomicUsize::new(usize::MAX));
                let polled: fn() -> Poll<()> = match end {
                    End::Completes => || Poll::Ready(()),
                    End::Panics => || panic!("the task panics"),
                    _ => || Poll::Pending,
                };
                let work = keeping(NoteAtDrop(tracker.clone(), seen.clone()), polled);
                let (abort, joined) = start(&tasks, entry, work);
                if !matches!(end, End::AbortedUnpolled) {
                    tokio::task::yield_now().await;
                }
                match end {
                    End::Stopped => stop.cancel(),
                    End::Aborted | End::AbortedUnpolled => abort.abort(),
                    End::Completes | End::Panics => {}
                }
                joined.await;
                assert_eq!(seen.load(Ordering::SeqCst), 1, "{entry:?}, {end:?}");
                assert!(tracker.is_empty(), "{entry:?}, {end:?}");
            }
        }
    }

    #[test]
    fn a_blocking_tasks_work_is_dropped_while_the_tracker_still_counts_it() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            for abort in [false, true] {
                let (tasks, tracker, _stop) = tasks();
                let (release, released) = std::sync::mpsc::channel::<()>();
                let wait = std::time::Duration::from_secs(10);
                let blocker = tokio::task::spawn_blocking(move || released.recv_timeout(wait));
                let seen = Arc::new(AtomicUsize::new(usize::MAX));
                let note = NoteAtDrop(tracker.clone(), seen.clone());
                let queued = tasks.spawn_blocking(move || drop(note));
                if abort {
                    queued.abort();
                }
                release.send(()).unwrap();
                blocker.await.unwrap().unwrap();
                assert_eq!(queued.await.is_err(), abort);
                assert_eq!(seen.load(Ordering::SeqCst), 1, "aborted: {abort}");
                assert!(tracker.is_empty(), "aborted: {abort}");
            }
        });
    }

    #[tokio::test]
    async fn a_task_stopped_before_its_first_poll_never_runs() {
        let (tasks, tracker, stop) = tasks();
        let polls = Arc::new(AtomicUsize::new(0));
        let counted = || {
            let polls = polls.clone();
            std::future::poll_fn(move |_| {
                polls.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::Ready(())
            })
        };
        let spawned = tasks.spawn(counted());
        let returning = tasks.spawn_returning(counted());
        stop.cancel();
        spawned.await.unwrap();
        assert_eq!(returning.await.unwrap(), None);
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn until_cancelled_looks_at_the_cancel_before_it_resumes_the_future() {
        let cancel = CancellationToken::new();
        let polls = Arc::new(AtomicUsize::new(0));
        let counted = polls.clone();
        let second_poll_answers =
            std::future::poll_fn(move |_| match counted.fetch_add(1, Ordering::SeqCst) {
                0 => Poll::Pending,
                _ => Poll::Ready(()),
            });
        let mut waiting = std::pin::pin!(until_cancelled(&cancel, second_poll_answers));
        let first = std::future::poll_fn(|cx| Poll::Ready(waiting.as_mut().poll(cx))).await;
        assert!(first.is_pending());
        cancel.cancel();
        assert_eq!(waiting.await, None);
        assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nested_child_scope_preserves_outer_scope_registration() {
        let (root, parent_tracker, _stop) = tasks();
        let (outer, outer_scope) = root.child_scope(root.child_token());
        let (inner, inner_scope) = outer.child_scope(outer.child_token());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        inner.spawn(async move {
            let _ = rx.await;
        });
        assert_eq!(parent_tracker.len(), 1);
        assert_eq!(outer_scope.len(), 1);
        assert_eq!(inner_scope.len(), 1);
        tx.send(()).unwrap();
        inner_scope.close();
        inner_scope.wait().await;
        assert!(outer_scope.is_empty());
        assert!(parent_tracker.is_empty());
    }
}
