//! Single ordered event outlet owned by [`super::Engine`].
//!
//! All sequenced `StateChange` events (`Applied`, `Selected`, `General`, and background selection
//! changes) and MITM `ResourceUpdate` events flow through this single FIFO queue and are delivered
//! by one consumer task outside all engine, intent, and store locks.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_common::{Change, CoreEvent, EventSink, Origin, ResourceUpdate, StateChange, Tasks};

#[derive(Default)]
struct QueueState {
    queue: VecDeque<CoreEvent>,
    running: bool,
}

#[derive(Clone)]
pub(crate) struct OrderedEvents {
    sink: Arc<dyn EventSink>,
    own: Tasks,
    inner: Arc<Mutex<QueueState>>,
}

impl OrderedEvents {
    pub(crate) fn new(sink: Arc<dyn EventSink>, own: Tasks) -> Self {
        OrderedEvents {
            sink,
            own,
            inner: Arc::new(Mutex::new(QueueState::default())),
        }
    }

    pub(crate) fn sink(&self) -> &Arc<dyn EventSink> {
        &self.sink
    }

    /// Allocates the next `seq` (caller must hold `Engine.intent`) and enqueues the state change
    /// for FIFO delivery by the single consumer without waiting for drain.
    pub(crate) fn enqueue_state(&self, seq: &mut u64, origin: Origin, change: Change) {
        *seq += 1;
        self.enqueue(CoreEvent::State(StateChange {
            seq: *seq,
            origin,
            change,
        }));
    }

    pub(crate) fn enqueue_mitm_resource(&self, update: ResourceUpdate) {
        self.enqueue(CoreEvent::Resource(update));
    }

    fn enqueue(&self, event: CoreEvent) {
        let should_spawn = {
            let mut state = lock(&self.inner);
            state.queue.push_back(event);
            if state.running {
                false
            } else {
                state.running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let this = self.clone();
        self.own.spawn_to_end(async move {
            this.drain_async().await;
        });
    }

    async fn drain_async(&self) {
        loop {
            let next = {
                let mut state = lock(&self.inner);
                match state.queue.pop_front() {
                    Some(event) => event,
                    None => {
                        state.running = false;
                        return;
                    }
                }
            };
            if self.sink.enabled() {
                self.sink.publish(next);
            }
        }
    }
}
