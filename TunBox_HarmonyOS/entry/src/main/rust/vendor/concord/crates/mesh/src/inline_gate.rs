use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_proxy::stack::{Stack, StackDriver};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Bit-packed borrow counter: bit 0 marks `Detaching`, bits `1..` hold active borrow count.
struct BorrowCount(AtomicUsize);

impl BorrowCount {
    fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn acquire(&self) {
        let _prev = self.0.fetch_add(2, Ordering::AcqRel);
        debug_assert_eq!(_prev & 1, 0);
    }

    /// Returns `true` iff this was the last active borrow while detaching (`3 -> 1`).
    fn release(&self) -> bool {
        self.0.fetch_sub(2, Ordering::AcqRel) == 3
    }

    /// Sets the detaching bit; returns `true` if no borrows were active (and resets to 0).
    fn begin_detach(&self) -> bool {
        if self.0.fetch_or(1, Ordering::AcqRel) == 0 {
            self.reset();
            true
        } else {
            false
        }
    }

    fn is_drained(&self) -> bool {
        self.0.load(Ordering::Acquire) == 1
    }

    fn reset(&self) {
        self.0.store(0, Ordering::Release);
    }
}

/// Sole consumable stop authority for one `Tunnel` (`send_stop` + `driver`), taken at most once.
pub(super) struct StopHandle {
    send_stop: CancellationToken,
    driver: StackDriver,
}

impl StopHandle {
    pub(super) fn new(send_stop: CancellationToken, driver: StackDriver) -> Self {
        Self { send_stop, driver }
    }

    pub(super) fn fire(self) {
        self.send_stop.cancel();
        self.driver.stop();
    }
}

enum GateState {
    Idle,
    Attached { stack: Arc<Stack> },
    Detaching { stack: Arc<Stack> },
}

pub(super) enum DetachStart {
    Detached,
    Draining,
}

struct BorrowRelease<'a>(&'a InlineGate);

impl Drop for BorrowRelease<'_> {
    fn drop(&mut self) {
        // Never lock `state` on any callback exit path — only decrement `in_flight` and notify.
        if self.0.in_flight.release() {
            self.0.drained.notify_one();
        }
    }
}

pub(super) struct InlineBorrowGuard<'a> {
    // Field drop order is load-bearing: `stack` drops before `_release` decrements `in_flight`,
    // so `GateState` still holds a ref and `Stack::drop` never runs on the callback thread.
    stack: Arc<Stack>,
    _release: BorrowRelease<'a>,
}

impl InlineBorrowGuard<'_> {
    pub(super) fn stack(&self) -> &Stack {
        &self.stack
    }
}

/// Strict leaf-lock gate for `Bridge` inline RX: `try_borrow()` releases `state` before
/// `Stack::try_inline_rx()`; borrow exit never locks `state` (only decrements `in_flight` and
/// notifies the cold-side owner when the last borrow drains).
pub(super) struct InlineGate {
    state: Mutex<GateState>,
    in_flight: BorrowCount,
    drained: Notify,
    #[cfg(test)]
    on_detach_contended: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl InlineGate {
    pub(super) fn new() -> Self {
        let state = Mutex::new(GateState::Idle);
        // Pre-warm std::sync::Mutex so first foreign-thread try_lock allocates 0 bytes on macOS.
        drop(lock(&state));
        Self {
            state,
            in_flight: BorrowCount::new(),
            drained: Notify::new(),
            #[cfg(test)]
            on_detach_contended: std::sync::OnceLock::new(),
        }
    }

    pub(super) fn attach(&self, stack: Arc<Stack>) -> bool {
        let mut state = lock(&self.state);
        if matches!(*state, GateState::Idle) {
            debug_assert_eq!(self.in_flight.0.load(Ordering::Acquire), 0);
            *state = GateState::Attached { stack };
            return true;
        }
        drop(state);
        drop(stack);
        false
    }

    pub(super) fn try_borrow(&self) -> Option<InlineBorrowGuard<'_>> {
        let guard = self.state.try_lock().ok()?;
        let GateState::Attached { stack } = &*guard else {
            return None;
        };
        self.in_flight.acquire();
        let stack = Arc::clone(stack);
        drop(guard);
        Some(InlineBorrowGuard {
            stack,
            _release: BorrowRelease(self),
        })
    }

    pub(super) async fn wait_drained(&self) {
        #[cfg(test)]
        if let Some(hook) = self.on_detach_contended.get() {
            hook();
        }
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight.is_drained() {
                return;
            }
            notified.await;
        }
    }

    /// Completes a `Detaching` cycle after `in_flight` has drained (`3 -> 1`), dropping the
    /// gate's `Arc<Stack>` off-lock. Caller must be the sole cold-side owner after `wait_drained`.
    pub(super) fn finish_detach(&self) {
        let stack = {
            let mut state = lock(&self.state);
            let GateState::Detaching { stack } = std::mem::replace(&mut *state, GateState::Idle)
            else {
                panic!("InlineGate::finish_detach called outside Detaching");
            };
            assert!(
                self.in_flight.is_drained(),
                "InlineGate::finish_detach called before borrows drained"
            );
            self.in_flight.reset();
            stack
        };
        drop(stack);
    }

    /// `Draining` leaves the gate holding `target` until the caller has seen `wait_drained` and
    /// called `finish_detach`; a callback that never returns keeps it there, with everything the
    /// stack and its tasks retain. A `target` the gate does not hold is already detached.
    pub(super) fn begin_detach(&self, target: &Arc<Stack>) -> DetachStart {
        let (start, removed) = {
            let mut state = lock(&self.state);
            match std::mem::replace(&mut *state, GateState::Idle) {
                GateState::Attached { stack } if Arc::ptr_eq(&stack, target) => {
                    if self.in_flight.begin_detach() {
                        (DetachStart::Detached, Some(stack))
                    } else {
                        *state = GateState::Detaching { stack };
                        (DetachStart::Draining, None)
                    }
                }
                GateState::Detaching { stack } if Arc::ptr_eq(&stack, target) => {
                    *state = GateState::Detaching { stack };
                    (DetachStart::Draining, None)
                }
                other => {
                    *state = other;
                    (DetachStart::Detached, None)
                }
            }
        };
        drop(removed);
        start
    }

    #[cfg(test)]
    pub(super) fn set_on_detach_contended(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_detach_contended.set(Arc::new(hook));
    }

    #[cfg(test)]
    pub(super) fn in_flight(&self) -> usize {
        self.in_flight.0.load(Ordering::Acquire) >> 1
    }

    #[cfg(test)]
    pub(super) fn is_drained(&self) -> bool {
        self.in_flight.is_drained()
    }

    #[cfg(test)]
    pub(super) fn is_idle(&self) -> bool {
        matches!(*lock(&self.state), GateState::Idle)
    }
}
