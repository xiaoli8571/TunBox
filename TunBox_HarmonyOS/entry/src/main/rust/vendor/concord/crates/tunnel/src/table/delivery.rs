use std::collections::VecDeque;
use std::sync::Mutex;

use concord_common::sync::lock;

use super::Note;

/// The one place that decides when the sink hears an event: events wait here in order and one
/// thread at a time hands them over with no lock held; a note raised from inside the sink is
/// handed over after the call that raised it.
#[derive(Default)]
pub(super) struct Delivery {
    pub(super) queue: Mutex<Queue>,
}

#[derive(Default)]
pub(super) struct Queue {
    pub(super) notes: VecDeque<Note>,
    pub(super) draining: bool,
}

impl Delivery {
    pub(super) fn push(&self, note: Note) {
        lock(&self.queue).notes.push_back(note);
    }

    /// Hands over everything queued, or returns at once when a thread already is: it takes
    /// what was queued here too. A call that unwinds releases the queue for another drainer.
    pub(super) fn drain(&self, mut dispatch: impl FnMut(Note)) {
        let mut queue = lock(&self.queue);
        if std::mem::replace(&mut queue.draining, true) {
            return;
        }
        while let Some(note) = queue.notes.pop_front() {
            drop(queue);
            let dispatching = Dispatching(self);
            dispatch(note);
            std::mem::forget(dispatching);
            queue = lock(&self.queue);
        }
        queue.draining = false;
    }
}

struct Dispatching<'a>(&'a Delivery);

impl Drop for Dispatching<'_> {
    fn drop(&mut self) {
        lock(&self.0.queue).draining = false;
    }
}
