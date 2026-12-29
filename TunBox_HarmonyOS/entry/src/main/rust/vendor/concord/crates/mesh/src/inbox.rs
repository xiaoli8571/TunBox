use std::sync::Arc;

use concord_proxy::stack::DirectRx;
use concord_tsnet::RxRing;
use tokio::sync::Notify;

/// Bridges one exclusive `concord_tsnet::RxRing` into `Stack::drive_loop` as a `DirectRx` source.
pub(super) struct RingRx {
    ring: RxRing,
    wake: Arc<Notify>,
}

impl RingRx {
    pub(super) fn new(ring: RxRing, wake: Arc<Notify>) -> Self {
        RingRx { ring, wake }
    }
}

impl DirectRx for RingRx {
    fn open(&mut self) {
        self.ring.open();
    }

    fn close(&mut self) {
        self.ring.close();
    }

    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        self.ring.drain_batches(visit);
    }

    fn try_drain_single(&mut self, visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.ring.try_drain_single(visit)
    }

    fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    fn prepare_park(&mut self) -> bool {
        self.ring.prepare_park()
    }

    fn unpark(&mut self) {
        self.ring.unpark();
    }
}
