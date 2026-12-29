use std::collections::VecDeque;
use std::sync::Arc;

use gotatun::packet::Packet;
use tokio::sync::{Notify, mpsc, oneshot};

/// Receives the exclusive `DirectRx` back once `Stack`'s driver exits and closes it.
pub type RxReturn = oneshot::Receiver<Option<Box<dyn DirectRx>>>;
pub(super) type RxReturnTx = oneshot::Sender<Option<Box<dyn DirectRx>>>;

/// Exclusive pull-based batch packet source owned by one `Stack` driver (`Send + !Sync`),
/// avoiding an intermediate relay task and enforcing single-consumer ownership across stack swaps.
pub trait DirectRx: Send + 'static {
    /// Discards stale batches and opens the source for this driver.
    fn open(&mut self);
    /// Stops accepting incoming batches and wakes any blocked producer.
    fn close(&mut self);
    /// Drains ready batches. Each `visit` slice stays valid until `visit` returns so `Gather` can
    /// coalesce writes across the whole batch before buffers are recycled.
    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]]));
    /// Offers the sole queued packet when exactly one packet is waiting, advancing the source only
    /// if `visit` consumes it.
    fn try_drain_single(&mut self, visit: &mut dyn FnMut(&[u8]) -> bool) -> bool;
    /// Returns the wakeup handle signaled when the producer wakes a parked driver.
    fn wake(&self) -> Arc<Notify>;
    /// Called before `drive_loop` parks; returns `true` if packets arrived concurrently so the
    /// loop must drain again instead of sleeping.
    fn prepare_park(&mut self) -> bool {
        false
    }
    /// Called after `drive_loop` wakes from parking.
    fn unpark(&mut self) {}
}

/// The `DirectRx` a driver holds, with the sender that hands it back. A panic mid-drain drops
/// both, which `RxReturn` reports as an error.
pub(super) struct Direct {
    pub(super) source: Box<dyn DirectRx>,
    pub(super) return_tx: RxReturnTx,
}

impl Direct {
    pub(super) fn close_and_return(mut self) {
        self.source.close();
        let _ = self.return_tx.send(Some(self.source));
    }
}

pub(super) enum RxSource {
    Channel(mpsc::Receiver<Packet>),
    Direct,
}

impl RxSource {
    pub(super) async fn recv_channel(&mut self) -> Option<Packet> {
        match self {
            RxSource::Channel(rx) => rx.recv().await,
            RxSource::Direct => std::future::pending().await,
        }
    }

    pub(super) fn drain_channel_ready(&mut self, queue: &mut VecDeque<Packet>, limit: usize) {
        if let RxSource::Channel(rx) = self {
            while queue.len() < limit {
                match rx.try_recv() {
                    Ok(more) => queue.push_back(more),
                    Err(_) => break,
                }
            }
        }
    }

    pub(super) async fn drain_channel_to_end(&mut self) {
        if let RxSource::Channel(rx) = self {
            while rx.recv().await.is_some() {}
        }
    }
}
