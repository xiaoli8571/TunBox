//! Wakers waiting on something many senders share, such as one socket or one queue.

use std::any::Any;
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};

use crate::packet::SendFuture;
use crate::sync::lock;

/// `poll` as a send future that owns the ticket `poll` registers with.
pub fn send_future<'a>(
    mut poll: impl FnMut(&mut Context<'_>, Option<&mut Ticket>) -> Poll<io::Result<()>> + Send + 'a,
) -> SendFuture<'a> {
    let mut ticket = Ticket::default();
    Box::pin(poll_fn(move |cx| poll(cx, Some(&mut ticket))))
}

/// Wakers held until the resource can take more, then woken together.
///
/// A send future or poller registers with a [`Ticket`] it owns, so dropping it takes its waker
/// out. A bare `poll_*` has nowhere to keep one: its waker is held once, until the next wake.
#[derive(Default)]
pub struct Waiters {
    table: Arc<Mutex<Table>>,
}

#[derive(Default)]
struct Table {
    /// Moves on with every wake, so a ticket from before it cannot reach its slot's next holder.
    generation: u64,
    slots: Vec<Option<Waker>>,
    free: Vec<usize>,
    bare: Vec<Waker>,
    awaited: bool,
}

/// One waiter's place: among the [`Waiters`] it last registered with, or in a queue that grants
/// its places in order. Dropping it gives the place up.
#[derive(Default)]
pub struct Ticket(Wait);

#[derive(Default)]
enum Wait {
    #[default]
    Idle,
    Registered(Slot),
    Held(Box<dyn Any + Send + Sync>),
}

impl Ticket {
    /// Runs `with` on what this ticket holds for a queue of its own order, made by `make` when
    /// it holds none.
    pub fn with_held<T: Any + Send + Sync, R>(
        &mut self,
        make: impl FnOnce() -> T,
        with: impl FnOnce(&mut T) -> R,
    ) -> R {
        let mut held = match std::mem::take(&mut self.0) {
            Wait::Held(held) => held.downcast::<T>().unwrap_or_else(|_| Box::new(make())),
            _ => Box::new(make()),
        };
        let result = with(&mut held);
        self.0 = Wait::Held(held);
        result
    }
}

struct Slot {
    table: Weak<Mutex<Table>>,
    generation: u64,
    index: usize,
}

impl Waiters {
    /// Holds `waker` until the next wake, or until `ticket` is dropped. True for the first
    /// registration since the last wake.
    pub fn register(&self, ticket: Option<&mut Ticket>, waker: &Waker) -> bool {
        // Wakers and slots are dropped outside the lock: a waker can own the last reference to
        // a task, whose future holds a ticket of this table.
        let mut replaced = None;
        let mut fresh = None;
        let first;
        {
            let mut guard = lock(&self.table);
            let table = &mut *guard;
            first = !std::mem::replace(&mut table.awaited, true);
            match ticket.as_deref() {
                None => {
                    if !table.bare.iter().any(|held| held.will_wake(waker)) {
                        table.bare.push(waker.clone());
                    }
                }
                Some(Ticket(wait)) => {
                    let slot = match wait {
                        Wait::Registered(slot) => Some(slot),
                        _ => None,
                    };
                    let held = slot
                        .filter(|slot| {
                            slot.generation == table.generation
                                && std::ptr::eq(slot.table.as_ptr(), Arc::as_ptr(&self.table))
                        })
                        .map(|slot| slot.index);
                    if let Some(Some(held)) = held.and_then(|index| table.slots.get_mut(index)) {
                        if !held.will_wake(waker) {
                            replaced = Some(std::mem::replace(held, waker.clone()));
                        }
                    } else {
                        let index = table.free.pop().unwrap_or_else(|| {
                            table.slots.push(None);
                            table.slots.len() - 1
                        });
                        if let Some(free) = table.slots.get_mut(index) {
                            *free = Some(waker.clone());
                        }
                        fresh = Some(Slot {
                            table: Arc::downgrade(&self.table),
                            generation: table.generation,
                            index,
                        });
                    }
                }
            }
        }
        drop(replaced);
        if let (Some(ticket), Some(fresh)) = (ticket, fresh) {
            ticket.0 = Wait::Registered(fresh);
        }
        first
    }

    /// Whether anything has registered since the last wake, still waiting or not.
    pub fn awaited(&self) -> bool {
        lock(&self.table).awaited
    }

    /// Takes every waker, for an owner that wakes them once it has released a lock of its own.
    #[must_use]
    pub fn take(&self) -> Vec<Waker> {
        let (mut wakers, slots) = {
            let mut table = lock(&self.table);
            if !std::mem::take(&mut table.awaited) {
                return Vec::new();
            }
            table.generation += 1;
            table.free.clear();
            (
                std::mem::take(&mut table.bare),
                std::mem::take(&mut table.slots),
            )
        };
        wakers.extend(slots.into_iter().flatten());
        wakers
    }

    pub fn wake_all(&self) {
        self.take().into_iter().for_each(Waker::wake);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Some(table) = self.table.upgrade() else {
            return;
        };
        let waker = {
            let mut guard = lock(&table);
            if guard.generation != self.generation {
                return;
            }
            let waker = guard.slots.get_mut(self.index).and_then(Option::take);
            if waker.is_some() {
                guard.free.push(self.index);
            }
            waker
        };
        drop(waker);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    use super::*;

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn waiter() -> (Arc<Count>, Waker) {
        let count = Arc::new(Count::default());
        (count.clone(), Waker::from(count))
    }

    #[test]
    fn dropping_a_ticket_takes_its_waker_out() {
        let waiters = Waiters::default();
        let (count, waker) = waiter();
        let mut ticket = Ticket::default();
        waiters.register(Some(&mut ticket), &waker);
        assert_eq!(Arc::strong_count(&count), 3);
        drop(ticket);
        assert_eq!(Arc::strong_count(&count), 2);
        waiters.wake_all();
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_ticket_from_before_a_wake_leaves_the_next_holder_of_its_slot() {
        let waiters = Waiters::default();
        let (_, first) = waiter();
        let mut stale = Ticket::default();
        waiters.register(Some(&mut stale), &first);
        waiters.wake_all();
        let (count, second) = waiter();
        let mut held = Ticket::default();
        waiters.register(Some(&mut held), &second);
        assert!(matches!(&held.0, Wait::Registered(slot) if slot.index == 0));
        drop(stale);
        waiters.wake_all();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_ticket_that_registers_again_keeps_one_slot() {
        let waiters = Waiters::default();
        let (old, first) = waiter();
        let (new, second) = waiter();
        let mut ticket = Ticket::default();
        waiters.register(Some(&mut ticket), &first);
        waiters.register(Some(&mut ticket), &second);
        assert_eq!(Arc::strong_count(&old), 2);
        waiters.wake_all();
        assert_eq!(new.0.load(Ordering::Relaxed), 1);
        waiters.register(Some(&mut ticket), &second);
        waiters.wake_all();
        assert_eq!(new.0.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn a_bare_waker_is_held_once_and_apart_from_a_tickets() {
        let waiters = Waiters::default();
        let (count, waker) = waiter();
        waiters.register(None, &waker);
        waiters.register(None, &waker);
        assert_eq!(Arc::strong_count(&count), 3);
        let mut ticket = Ticket::default();
        waiters.register(Some(&mut ticket), &waker);
        drop(ticket);
        waiters.wake_all();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn freed_slots_are_used_again() {
        let waiters = Waiters::default();
        let (_, waker) = waiter();
        for _ in 0..8 {
            let mut ticket = Ticket::default();
            waiters.register(Some(&mut ticket), &waker);
        }
        assert_eq!(lock(&waiters.table).slots.len(), 1);
    }

    #[test]
    fn only_the_first_registration_since_a_wake_says_so() {
        let waiters = Waiters::default();
        let (_, waker) = waiter();
        let mut ticket = Ticket::default();
        assert!(waiters.register(Some(&mut ticket), &waker));
        drop(ticket);
        assert!(waiters.awaited());
        assert!(!waiters.register(None, &waker));
        waiters.wake_all();
        assert!(!waiters.awaited());
        assert!(waiters.register(None, &waker));
    }

    #[test]
    fn wakers_run_outside_the_lock() {
        struct Probe {
            table: Weak<Mutex<Table>>,
            unlocked: AtomicUsize,
        }

        impl Wake for Probe {
            fn wake(self: Arc<Self>) {
                let table = self.table.upgrade();
                if table.is_some_and(|table| table.try_lock().is_ok()) {
                    self.unlocked.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let waiters = Waiters::default();
        let probe = Arc::new(Probe {
            table: Arc::downgrade(&waiters.table),
            unlocked: AtomicUsize::new(0),
        });
        let waker = Waker::from(probe.clone());
        let mut ticket = Ticket::default();
        waiters.register(None, &waker);
        waiters.register(Some(&mut ticket), &waker);
        waiters.wake_all();
        assert_eq!(probe.unlocked.load(Ordering::Relaxed), 2);
    }
}
