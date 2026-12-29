use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{DialEnv, Tasks};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::launch::ManagedNode;
use crate::slot::{ExitReason, LifecycleReceipt, TailnetSlot};
use crate::via::Via;

// Field order is the release order: the receipt completes only after `cts_stop` returns, also
// when a failed thread spawn drops the payload unrun.
struct ClosePayload {
    node: Option<ManagedNode>,
    _scope_token: TaskTrackerToken,
}

/// Owns the attempt's sole completion receipt and (once started) its `ManagedNode` handle so
/// `drop(node)` (`cts_stop`) never runs inside a lock or on a Tokio worker: a dispatched ticket
/// stops on a blocking worker, a dropped one (or one whose queued closure the shut-down pool
/// drops) on a `tsnet-stop` thread, and only a failing thread spawn stops it in place.
pub(crate) struct CloseTicket {
    payload: Option<ClosePayload>,
}

impl CloseTicket {
    fn empty(tracker: &TaskTracker) -> Self {
        Self {
            payload: Some(ClosePayload {
                node: None,
                _scope_token: tracker.token(),
            }),
        }
    }

    /// Must be called off-lock. A ticket without a node completes its receipt in place.
    pub(crate) fn dispatch_on(mut self, tasks: &Tasks) {
        if self.payload.as_ref().is_some_and(|p| p.node.is_some()) {
            tasks.spawn_blocking(move || drop(self.payload.take()));
        }
    }
}

impl Drop for CloseTicket {
    fn drop(&mut self) {
        let Some(payload) = self.payload.take() else {
            return;
        };
        if payload.node.is_none() {
            return;
        }
        if let Err(err) = std::thread::Builder::new()
            .name("tsnet-stop".into())
            .spawn(move || drop(payload))
        {
            tracing::error!(
                "[Tailscale] failed to spawn tsnet-stop thread ({err}); stopped the node on the caller"
            );
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateStage {
    Unstarted,
    Launching,
    Open,
    Revoked,
}

struct NodeSlotInner {
    stage: GateStage,
    ticket: Option<CloseTicket>,
}

impl NodeSlotInner {
    fn node(&mut self) -> Result<&mut ManagedNode, GateReject> {
        if self.stage != GateStage::Open {
            return Err(GateReject::Revoked);
        }
        self.ticket
            .as_mut()
            .and_then(|ticket| ticket.payload.as_mut())
            .and_then(|payload| payload.node.as_mut())
            .ok_or(GateReject::Revoked)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateReject {
    Revoked,
    StaleRev,
}

#[cfg(test)]
pub(crate) type GatePause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

/// Gate owning an attempt's one-shot launch permit, FFI handle submission lock, and sole
/// `CloseTicket`. Lock order: never acquired while holding `Mesh.current`, `SlotInner.state`,
/// `DirReceipts.map`, or `Bridge.desired_lock`.
pub(crate) struct NodeSlot {
    rev: AtomicU64,
    inner: Mutex<NodeSlotInner>,
    #[cfg(test)]
    before_gate_ffi: Mutex<Option<GatePause>>,
    #[cfg(test)]
    on_drain_contended: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl NodeSlot {
    pub(crate) fn empty(tracker: &TaskTracker) -> Arc<Self> {
        Arc::new(Self {
            rev: AtomicU64::new(0),
            inner: Mutex::new(NodeSlotInner {
                stage: GateStage::Unstarted,
                ticket: Some(CloseTicket::empty(tracker)),
            }),
            #[cfg(test)]
            before_gate_ffi: Mutex::new(None),
            #[cfg(test)]
            on_drain_contended: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_before_gate_ffi(&self, pause: Option<GatePause>) {
        *lock(&self.before_gate_ffi) = pause;
    }

    #[cfg(test)]
    pub(crate) fn set_on_drain_contended(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *lock(&self.on_drain_contended) = hook;
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(node: ManagedNode) -> Arc<Self> {
        Self::new_for_test_with_receipt(node).0
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_receipt(node: ManagedNode) -> (Arc<Self>, LifecycleReceipt) {
        let tracker = TaskTracker::new();
        let slot = Self::empty(&tracker);
        tracker.close();
        assert!(slot.launch(|| Ok(node)).is_ok());
        (slot, tracker)
    }

    /// Writes the slot's current view revision (`SeqCst`) under `SlotInner.state`; Gate 2/3 read
    /// it inside `NodeSlot.inner` without introducing a lock edge (`§13.7 ②`).
    pub(crate) fn set_rev(&self, rev: u64) {
        self.rev.store(rev, Ordering::SeqCst);
    }

    /// Invalidation barrier (`§13.7 ③.2` stage 2): acquires and releases `NodeSlot.inner` off
    /// slot/current locks so any synchronous FFI call that already passed the `(Open, rev)`
    /// check finishes enqueuing before the new view becomes visible.
    pub(crate) fn drain(&self) {
        #[cfg(test)]
        if matches!(
            self.inner.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ) && let Some(hook) = lock(&self.on_drain_contended).clone()
        {
            hook();
        }
        drop(lock(&self.inner));
    }

    /// One-way revocation (Step 2 of teardown). Idempotent; must be called off slot/current locks.
    pub(crate) fn revoke(&self) {
        lock(&self.inner).stage = GateStage::Revoked;
    }

    /// Consumes the one-shot launch permit (`Unstarted -> Launching`), invokes `start_fn`
    /// off-lock, and installs the resulting handle into the pre-created `CloseTicket`. If
    /// `revoke()` ran before the permit was taken, `start_fn` is never called; if `revoke()` ran
    /// during `start_fn`, the handle is still installed into the original ticket and `Err` is
    /// returned so `AttemptExit` drains it.
    pub(crate) fn launch<F>(&self, start_fn: F) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<ManagedNode>,
    {
        {
            let mut inner = lock(&self.inner);
            if inner.stage != GateStage::Unstarted {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            inner.stage = GateStage::Launching;
        }
        let node = match start_fn() {
            Ok(node) => node,
            Err(err) => {
                let mut inner = lock(&self.inner);
                if inner.stage == GateStage::Launching {
                    inner.stage = GateStage::Revoked;
                }
                return Err(err);
            }
        };
        let mut inner = lock(&self.inner);
        inner
            .ticket
            .as_mut()
            .and_then(|ticket| ticket.payload.as_mut())
            .expect("only this attempt's finalizer takes the ticket, and not during `start_fn`")
            .node = Some(node);
        if inner.stage == GateStage::Revoked {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        inner.stage = GateStage::Open;
        Ok(())
    }

    pub(crate) fn with<R>(&self, f: impl FnOnce(&ManagedNode) -> R) -> io::Result<R> {
        self.with_mut(|node| f(node))
    }

    fn admitted_node<'a>(
        &self,
        inner: &'a mut NodeSlotInner,
        rev: u64,
    ) -> Result<&'a mut ManagedNode, GateReject> {
        let node = inner.node()?;
        if self.rev.load(Ordering::SeqCst) != rev {
            return Err(GateReject::StaleRev);
        }
        Ok(node)
    }

    /// Gate 2 (view-authorized DNS): checks `(Open, rev)` inside `NodeSlot.inner`
    /// and executes `f(node)` under that same lock so view revision invalidation (`set_rev` +
    /// `drain()`) and FFI submission are strictly serialized (`§13.7 ③.2`, 三审 3).
    pub(crate) fn with_admitted_rev<R>(
        &self,
        rev: u64,
        f: impl FnOnce(&ManagedNode) -> R,
    ) -> Result<R, GateReject> {
        let mut inner = lock(&self.inner);
        let node = self.admitted_node(&mut inner, rev)?;
        #[cfg(test)]
        if let Some((entered, release)) = lock(&self.before_gate_ffi).take() {
            let _ = entered.send(());
            let _ = release.recv_timeout(std::time::Duration::from_secs(5));
        }
        Ok(f(node))
    }

    /// Runs `f` under the gate while the node is open, so revocation waits for it. `f` may only
    /// read the published view: no slot lock, no waiting.
    pub(crate) fn while_open<R>(&self, f: impl FnOnce() -> R) -> Result<R, GateReject> {
        lock(&self.inner).node().map(|_| f())
    }

    pub(crate) fn with_mut<R>(&self, f: impl FnOnce(&mut ManagedNode) -> R) -> io::Result<R> {
        lock(&self.inner)
            .node()
            .map(f)
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// Pops the sole receipt-carrying `CloseTicket` for off-lock dispatch.
    pub(crate) fn take_close_ticket(&self) -> Option<CloseTicket> {
        let mut inner = lock(&self.inner);
        inner.stage = GateStage::Revoked;
        inner.ticket.take()
    }
}

/// Per-start-attempt identity, cancellation scope, pre-allocated `NodeSlot` (holding the empty
/// `CloseTicket`), `Via` connection table, and unified `LifecycleReceipt`.
#[derive(Clone)]
pub(crate) struct Attempt {
    pub(crate) id: u64,
    pub(crate) generation: u64,
    pub(crate) stop: CancellationToken,
    pub(crate) node: Arc<NodeSlot>,
    pub(crate) conns: Arc<Via>,
    pub(crate) receipt: LifecycleReceipt,
}

impl Attempt {
    pub(crate) fn new(
        id: u64,
        name: Arc<str>,
        via: Option<Arc<str>>,
        env: Arc<ArcSwap<DialEnv>>,
        tasks: &Tasks,
    ) -> (Self, Tasks) {
        let stop = tasks.child_token();
        let (node_tasks, receipt) = tasks.child_scope(stop.clone());
        let node = NodeSlot::empty(&receipt);
        let conns = Arc::new(Via::new(name, via, env, node_tasks.clone()));
        receipt.close();
        (
            Self {
                id,
                generation: 0,
                stop,
                node,
                conns,
                receipt,
            },
            node_tasks,
        )
    }

    /// Step 2 of teardown (off current/slot locks, idempotent): revokes `NodeSlot` then seals
    /// `Via` against new carrier registrations.
    pub(crate) fn revoke(&self) {
        self.node.revoke();
        self.conns.seal();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_for_unit(id: u64, tasks: &Tasks) -> (Self, Tasks) {
        let env = Arc::new(ArcSwap::from_pointee(crate::testing::test_env()));
        Self::new(id, Arc::from("ts"), None, env, tasks)
    }
}

pub(crate) type AttemptExitSlot = Arc<Mutex<Option<AttemptExit>>>;

struct AttemptExitState {
    slot: TailnetSlot,
    attempt: Attempt,
    tasks: Tasks,
    drop_reason: ExitReason,
}

/// Sole teardown owner for one start attempt: constructed BEFORE `node_tasks.spawn(run_start(..))`
/// and transferred synchronously into `supervise` inside `Launch::spawn_supervise`. Runs the
/// shared 3-step teardown (declare if still Active -> off-lock revoke -> idempotent publish)
/// and dispatches the single `CloseTicket`.
pub(crate) struct AttemptExit(Option<AttemptExitState>);

impl AttemptExit {
    pub(crate) fn for_start(slot: TailnetSlot, attempt: Attempt, tasks: Tasks) -> Self {
        Self(Some(AttemptExitState {
            slot,
            attempt,
            tasks,
            drop_reason: ExitReason::StartCancelled,
        }))
    }

    pub(crate) fn into_supervisor(mut self) -> Self {
        if let Some(state) = self.0.as_mut() {
            state.drop_reason = ExitReason::SupervisorDropped;
        }
        self
    }

    fn finalize(&mut self, reason: ExitReason) {
        let Some(state) = self.0.take() else {
            return;
        };
        state.slot.complete_attempt_exit(&state.attempt, reason);
        if let Some(ticket) = state.attempt.node.take_close_ticket() {
            ticket.dispatch_on(&state.tasks);
        }
    }

    pub(crate) fn finish(mut self, reason: ExitReason) {
        self.finalize(reason);
    }
}

impl Drop for AttemptExit {
    fn drop(&mut self) {
        let reason = self
            .0
            .as_ref()
            .map_or(ExitReason::SupervisorDropped, |state| {
                state.drop_reason.clone()
            });
        self.finalize(reason);
    }
}
