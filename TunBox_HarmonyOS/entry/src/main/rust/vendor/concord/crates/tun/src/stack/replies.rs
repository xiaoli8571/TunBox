//! UDP sessions whose replies the driver receives and writes itself, as sing-tun's engine
//! polls each flow's socket from its own loop (`stack_go_splice.go:842-909`): a ready source
//! wakes the driver once, not once a datagram, and its replies go straight into pool slots.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};

use concord_common::packet::RECV_MAX;
use concord_common::sync::lock;
use concord_common::{Address, Replies, ReplyOut, ReplySource, SocketWatcher};

use super::pool::{Slot, TxPool};
use super::reply_packet::{ReplyPacket, most_reply_slots, reply_slots};
use super::stats::StackStats;

/// What other threads hand the driver: newly adopted sources and the ones that became ready.
pub(crate) struct ReplyQueue {
    pending: Mutex<Pending>,
    pool: Arc<TxPool>,
}

#[derive(Default)]
struct Pending {
    adopted: Vec<(SocketAddr, Arc<dyn ReplySource>)>,
    ready: Vec<usize>,
}

impl ReplyQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, Pending> {
        lock(&self.pending)
    }

    /// `local` is the client the source's replies go to.
    pub(crate) fn adopt(&self, local: SocketAddr, source: Arc<dyn ReplySource>) {
        self.lock().adopted.push((local, source));
        self.pool.wake_driver();
    }
}

/// Wakes the driver for one source, once until the driver polls it again.
struct Wakeup {
    index: usize,
    queued: AtomicBool,
    queue: Weak<ReplyQueue>,
}

impl Wake for Wakeup {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(queue) = self.queue.upgrade() {
            queue.lock().ready.push(self.index);
            queue.pool.wake_driver();
        }
    }
}

struct Source {
    source: Arc<dyn ReplySource>,
    local: SocketAddr,
    ready: Arc<Wakeup>,
    waker: Waker,
}

/// The driver's side: each source in turn, one batch at a time, while the pool has room.
pub(crate) struct ReplySources {
    queue: Arc<ReplyQueue>,
    sources: Vec<Option<Source>>,
    vacant: Vec<usize>,
    order: VecDeque<usize>,
    /// Swapped with the queue's lists under its lock, so taking them keeps both allocations.
    taken: Pending,
    slots: Vec<Slot>,
    mtu: usize,
    /// The most slots one reply can take, so the room for a datagram whose size is unknown.
    most: usize,
    stats: Arc<StackStats>,
    watcher: Option<Arc<dyn SocketWatcher + Send + Sync>>,
}

impl ReplySources {
    pub(crate) fn new(pool: Arc<TxPool>, mtu: usize, stats: Arc<StackStats>) -> Self {
        let most = most_reply_slots(mtu).min(pool.capacity()).max(1);
        ReplySources {
            queue: Arc::new(ReplyQueue {
                pending: Mutex::default(),
                pool,
            }),
            sources: Vec::new(),
            vacant: Vec::new(),
            order: VecDeque::new(),
            taken: Pending::default(),
            slots: Vec::with_capacity(RECV_MAX),
            mtu,
            most,
            stats,
            watcher: None,
        }
    }

    /// Adopted sources are offered the queue poller, as sing-tun registers each flow's socket
    /// in its queue's own epoll (`stack_go_io_linux.go:230`).
    pub(crate) fn watch_with(&mut self, watcher: Option<Arc<dyn SocketWatcher + Send + Sync>>) {
        self.watcher = watcher;
    }

    /// Reply handles hold this weakly, so a session that outlives the driver adopts nothing.
    pub(crate) fn queue(&self) -> Weak<ReplyQueue> {
        Arc::downgrade(&self.queue)
    }

    /// Serves each ready source once, in the order they became ready; true when one used up its
    /// turn's slots and may have more. A source whose next reply does not fit what the pool has
    /// left stops with that reply in its socket, and waits for [`servable`](Self::servable).
    pub(crate) fn drain(&mut self) -> bool {
        self.take_pending();
        let pool = Arc::clone(&self.queue.pool);
        let mut more = false;
        for _ in 0..self.order.len() {
            let Some(index) = self.order.pop_front() else {
                break;
            };
            let Some(Some(entry)) = self.sources.get(index) else {
                continue;
            };
            let taken = pool.take_up_to(&mut self.slots, RECV_MAX);
            if taken == 0 {
                pool.give_back(&mut self.slots, 0);
                self.order.push_front(index);
                break;
            }
            entry.ready.queued.store(false, Ordering::Release);
            let mut out = SlotOut {
                slots: &mut self.slots,
                used: 0,
                quota: taken,
                most: self.most,
                local: entry.local,
                mtu: self.mtu,
                pool: &pool,
                stats: &self.stats,
            };
            let polled = entry
                .source
                .poll_replies(&mut Context::from_waker(&entry.waker), &mut out);
            let used = out.used;
            pool.give_back(&mut self.slots, used);
            match polled {
                Poll::Ready(Replies::Received) => {
                    if !entry.ready.queued.swap(true, Ordering::AcqRel) {
                        self.order.push_back(index);
                    }
                    // Short of its turn, a source stopped at a reply that does not fit; running
                    // it again before the pool frees slots would only measure that reply again.
                    more |= used >= taken;
                }
                Poll::Ready(Replies::Ended) => {
                    // The socket may still hold this waker; left unqueued, a late wake would
                    // queue the index again after another source took it.
                    entry.ready.queued.store(true, Ordering::Release);
                    self.remove(index);
                }
                Poll::Ready(Replies::Drained) | Poll::Pending => {}
            }
        }
        more
    }

    /// A source waits and the pool has room for a reply of any size, so for the one it waits on.
    pub(crate) fn servable(&self) -> bool {
        !self.order.is_empty() && self.queue.pool.free_count() >= self.most
    }

    /// Polls every source again: when the queue's sockets move between its poller and Tokio's
    /// reactor, a waker left with the old one is never woken.
    pub(crate) fn requeue(&mut self) {
        for (index, entry) in self.sources.iter().enumerate() {
            if let Some(entry) = entry
                && !entry.ready.queued.swap(true, Ordering::AcqRel)
            {
                self.order.push_back(index);
            }
        }
    }

    fn take_pending(&mut self) {
        {
            let mut pending = self.queue.lock();
            std::mem::swap(&mut pending.ready, &mut self.taken.ready);
            std::mem::swap(&mut pending.adopted, &mut self.taken.adopted);
        }
        self.order.extend(self.taken.ready.drain(..));
        let mut adopted = std::mem::take(&mut self.taken.adopted);
        for (local, source) in adopted.drain(..) {
            if let Some(watcher) = &self.watcher {
                source.watch(&**watcher);
            }
            let index = self.vacant.pop().unwrap_or(self.sources.len());
            let ready = Arc::new(Wakeup {
                index,
                queued: AtomicBool::new(true),
                queue: Arc::downgrade(&self.queue),
            });
            let entry = Source {
                source,
                local,
                waker: Waker::from(Arc::clone(&ready)),
                ready,
            };
            match self.sources.get_mut(index) {
                Some(vacant) => *vacant = Some(entry),
                None => self.sources.push(Some(entry)),
            }
            self.order.push_back(index);
        }
        self.taken.adopted = adopted;
    }

    fn remove(&mut self, index: usize) {
        if let Some(entry) = self.sources.get_mut(index)
            && entry.take().is_some()
        {
            self.vacant.push(index);
        }
    }
}

/// Builds each reply in the next of the slots taken for this batch. The room it reports is in
/// slots it holds, so no other writer takes them before the datagrams it was counted for land.
struct SlotOut<'a> {
    slots: &'a mut Vec<Slot>,
    used: usize,
    /// The slots this source may fill in its turn.
    quota: usize,
    most: usize,
    local: SocketAddr,
    mtu: usize,
    pool: &'a TxPool,
    stats: &'a StackStats,
}

impl ReplyOut for SlotOut<'_> {
    /// The rest of its turn while it holds room for the longest reply. The replies taken so far
    /// can still need more slots than the pool has, and those past it are dropped and counted.
    fn room(&mut self) -> usize {
        if self.hold(self.most) < self.most {
            return 0;
        }
        self.quota.saturating_sub(self.used)
    }

    /// A reply that cannot be cut, or needs more slots than the pool has, fits nowhere ever, so
    /// it is taken and dropped rather than left to stop its source for good.
    fn fits(&mut self, len: usize) -> bool {
        if self.used >= self.quota {
            return false;
        }
        match reply_slots(len, self.local, self.mtu) {
            Some(need) if need <= self.pool.capacity() => self.hold(need) >= need,
            _ => true,
        }
    }

    fn put(&mut self, payload: &[u8], from: &Address) -> io::Result<()> {
        let reply = ReplyPacket::new(payload, from, self.local)?;
        if reply.len() > self.mtu {
            return self.put_fragments(&reply);
        }
        let pool = self.pool;
        let Some([slot]) = self.next_slots(1) else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        reply.write(slot, pool.checksum)?;
        self.used += 1;
        self.stats.udp_replies.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl SlotOut<'_> {
    /// Takes free slots from the pool until it holds `want` unused ones or the pool runs out;
    /// returns how many unused ones it holds.
    fn hold(&mut self, want: usize) -> usize {
        let held = self.slots.len() - self.used;
        if held < want {
            self.pool.take_up_to(self.slots, want - held);
        }
        self.slots.len() - self.used
    }

    /// The next `count` slots, taking free ones from the pool without waiting once those of
    /// this batch run short.
    fn next_slots(&mut self, count: usize) -> Option<&mut [Slot]> {
        let end = self.used.checked_add(count)?;
        if end > self.slots.len() {
            self.pool.take_up_to(self.slots, end - self.slots.len());
        }
        self.slots.get_mut(self.used..end)
    }

    /// A reply past the MTU needs several slots; one the pool has none for is dropped.
    fn put_fragments(&mut self, reply: &ReplyPacket<'_>) -> io::Result<()> {
        let pool = self.pool;
        let slots = reply.fragments(self.mtu)?.and_then(|fragments| {
            let slots = self.next_slots(fragments.count)?;
            Some((fragments, slots))
        });
        let Some((fragments, slots)) = slots else {
            self.stats.udp_oversize.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        let count = fragments.count;
        fragments.write(slots, pool.next_ident())?;
        self.used += count;
        self.stats.udp_replies.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use concord_netstack::wire::{parse_ip, parse_udp};

    use super::*;
    use crate::stack::udp::UdpTable;

    /// Puts as many datagrams as it is given room for, and past that one that fits, or waits,
    /// or ends.
    #[derive(Default)]
    struct Fake {
        polls: AtomicUsize,
        watched: AtomicUsize,
        waits: AtomicBool,
        /// Puts its script and reports the socket empty.
        drains: AtomicBool,
        ends: AtomicBool,
        waker: Mutex<Option<Waker>>,
        /// Payloads to put in order; when empty and not waiting, it fills `room` with one byte.
        script: Mutex<VecDeque<Vec<u8>>>,
    }

    impl ReplySource for Fake {
        fn poll_replies(&self, cx: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            if self.ends.load(Ordering::SeqCst) {
                return Poll::Ready(Replies::Ended);
            }
            if self.waits.load(Ordering::SeqCst) {
                *lock(&self.waker) = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let from = Address::Socket("1.1.1.1:53".parse().unwrap());
            let mut script = lock(&self.script);
            let endless = script.is_empty();
            loop {
                let next = if endless {
                    vec![0]
                } else if let Some(payload) = script.front() {
                    payload.clone()
                } else {
                    break;
                };
                if out.room() == 0 && !out.fits(next.len()) {
                    break;
                }
                out.put(&next, &from).unwrap();
                script.pop_front();
            }
            if self.drains.load(Ordering::SeqCst) {
                *lock(&self.waker) = Some(cx.waker().clone());
                return Poll::Ready(Replies::Drained);
            }
            Poll::Ready(Replies::Received)
        }

        fn watch(&self, _watcher: &dyn SocketWatcher) {
            self.watched.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Unused;

    impl SocketWatcher for Unused {
        fn watch(
            &self,
            _socket: Arc<std::net::UdpSocket>,
        ) -> io::Result<Arc<dyn concord_common::SocketWatch>> {
            Err(io::Error::other("unused"))
        }
    }

    fn watched(fakes: &[Arc<Fake>]) -> Vec<usize> {
        fakes
            .iter()
            .map(|fake| fake.watched.load(Ordering::SeqCst))
            .collect()
    }

    fn sources(slots: usize) -> (ReplySources, Arc<TxPool>) {
        sources_at(slots, 9000)
    }

    fn sources_at(slots: usize, mtu: usize) -> (ReplySources, Arc<TxPool>) {
        let pool = Arc::new(TxPool::new(slots, mtu, Default::default()));
        (
            ReplySources::new(Arc::clone(&pool), mtu, Arc::default()),
            pool,
        )
    }

    fn local() -> SocketAddr {
        "10.0.0.2:5000".parse().unwrap()
    }

    fn adopt(replies: &ReplySources, count: usize) -> Vec<Arc<Fake>> {
        (0..count)
            .map(|_| {
                let fake = Arc::new(Fake::default());
                replies.queue.adopt(local(), fake.clone());
                fake
            })
            .collect()
    }

    fn written(pool: &TxPool) -> usize {
        let mut count = 0;
        while let Some(slot) = pool.pop_filled() {
            pool.release(slot);
            count += 1;
        }
        count
    }

    fn polls(fakes: &[Arc<Fake>]) -> Vec<usize> {
        fakes
            .iter()
            .map(|fake| fake.polls.load(Ordering::SeqCst))
            .collect()
    }

    /// Puts everything it holds, as a source does with what one receive took.
    struct Burst(Vec<Vec<u8>>);

    impl ReplySource for Burst {
        fn poll_replies(&self, _cx: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies> {
            let from = Address::Socket("1.1.1.1:53".parse().unwrap());
            for payload in &self.0 {
                out.put(payload, &from).unwrap();
            }
            Poll::Ready(Replies::Drained)
        }
    }

    /// A socket's queue, read as `Adopted` reads one: up to the room it is given, and past
    /// that only a datagram whose length shows that it fits.
    struct Queued(Mutex<VecDeque<Vec<u8>>>);

    impl Queued {
        fn new(lens: impl IntoIterator<Item = usize>) -> Arc<Self> {
            Arc::new(Queued(Mutex::new(
                lens.into_iter().map(|len| vec![0; len]).collect(),
            )))
        }

        fn left(&self) -> usize {
            lock(&self.0).len()
        }
    }

    impl ReplySource for Queued {
        fn poll_replies(&self, _cx: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies> {
            let from = Address::Socket("1.1.1.1:53".parse().unwrap());
            let mut queue = lock(&self.0);
            loop {
                let mut room = out.room();
                if room == 0 {
                    let next = queue.front().map_or(0, Vec::len);
                    if !out.fits(0) || !out.fits(next) {
                        return Poll::Ready(Replies::Received);
                    }
                    room = 1;
                }
                if queue.is_empty() {
                    return Poll::Ready(Replies::Drained);
                }
                let take = room.min(queue.len());
                for payload in queue.drain(..take) {
                    let _ = out.put(&payload, &from);
                }
            }
        }
    }

    /// Drains the sources, writing out what they queue as the device would, until every one is
    /// empty; returns how many replies went out.
    fn deliver(replies: &mut ReplySources, pool: &TxPool, sources: &[Arc<Queued>]) -> u64 {
        for _ in 0..1000 {
            replies.drain();
            written(pool);
            if sources.iter().all(|source| source.left() == 0) {
                break;
            }
            replies.requeue();
        }
        replies.stats.udp_replies.load(Ordering::Relaxed)
    }

    fn adopt_queued(replies: &ReplySources, sources: &[Arc<Queued>]) {
        for source in sources {
            replies.queue.adopt(local(), source.clone());
        }
    }

    #[test]
    fn after_a_burst_a_source_reads_only_the_replies_the_pool_still_fits() {
        let (mut replies, pool) = sources_at(64, 1500);
        let sources = [Queued::new([8000; 7]), Queued::new([8000; 4])];
        adopt_queued(&replies, &sources);

        replies.drain();
        assert_eq!(
            sources[1].left(),
            1,
            "the 22 slots the first left fit three replies of six fragments"
        );
        assert!(!replies.servable());

        assert_eq!(deliver(&mut replies, &pool, &sources), 11);
        assert_eq!(replies.stats.udp_oversize.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn replies_that_fit_are_read_while_the_pool_is_short_of_the_longest() {
        let (mut replies, pool) = sources_at(64, 1500);
        let mut held = Vec::new();
        pool.take_up_to(&mut held, 58);
        let source = Queued::new([10; 6]);
        adopt_queued(&replies, std::slice::from_ref(&source));

        replies.drain();

        assert_eq!(source.left(), 0);
        assert_eq!(written(&pool), 6);
    }

    #[test]
    fn small_replies_behind_a_large_one_that_does_not_fit_wait_rather_than_drop() {
        let (mut replies, pool) = sources_at(64, 1500);
        let mut held = Vec::new();
        pool.take_up_to(&mut held, 59);
        let source = Queued::new([8000, 10, 10, 10, 10, 10]);
        adopt_queued(&replies, std::slice::from_ref(&source));

        assert!(!replies.drain());
        assert_eq!(
            source.left(),
            6,
            "five free slots, and the first reply takes six"
        );
        assert!(
            !replies.servable(),
            "and nothing runs the driver again for it"
        );
        pool.give_back(&mut held, 0);
        assert!(replies.servable());

        assert_eq!(deliver(&mut replies, &pool, &[source]), 6);
        assert_eq!(replies.stats.udp_oversize.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn with_room_for_the_longest_reply_a_source_takes_its_whole_turn_blind() {
        let (mut replies, pool) = sources_at(64, 1500);
        let mut held = Vec::new();
        pool.take_up_to(&mut held, 18);
        let source = Queued::new([10; 60]);
        adopt_queued(&replies, std::slice::from_ref(&source));

        replies.drain();

        assert_eq!(
            written(&pool),
            32,
            "46 free slots, as many as the longest reply takes"
        );
    }

    #[test]
    fn replies_past_the_batch_take_the_slots_the_pool_still_has() {
        let (mut replies, pool) = sources_at(40, 256);
        let mut burst = vec![vec![0]; RECV_MAX - 1];
        // Three fragments at this MTU of 256, with one slot of the batch left.
        burst.push(vec![0; 600]);
        burst.push(vec![0]);
        replies.queue.adopt(local(), Arc::new(Burst(burst)));

        replies.drain();

        assert_eq!(written(&pool), (RECV_MAX - 1) + 3 + 1);
    }

    #[test]
    fn each_adopted_source_is_offered_the_queue_s_watcher_once() {
        let (mut replies, _pool) = sources(40);
        replies.watch_with(Some(Arc::new(Unused)));
        let fakes = adopt(&replies, 2);

        replies.drain();
        replies.drain();

        assert_eq!(watched(&fakes), [1, 1]);
    }

    #[test]
    fn a_queue_without_a_watcher_leaves_its_sources_where_they_are() {
        let (mut replies, _pool) = sources(40);
        let fakes = adopt(&replies, 2);

        replies.drain();

        assert_eq!(watched(&fakes), [0, 0]);
    }

    #[test]
    fn requeueing_polls_every_source_again() {
        let (mut replies, _pool) = sources(40);
        let fakes = adopt(&replies, 3);
        for fake in &fakes {
            fake.waits.store(true, Ordering::SeqCst);
        }
        replies.drain();
        replies.drain();
        assert_eq!(polls(&fakes), [1; 3]);

        replies.requeue();
        replies.drain();

        assert_eq!(polls(&fakes), [2; 3]);
    }

    #[test]
    fn ready_sources_take_turns_while_the_pool_has_room() {
        let (mut replies, pool) = sources(40);
        let fakes = adopt(&replies, 6);
        for _ in 0..12 {
            assert!(replies.drain());
            assert_eq!(written(&pool), 40, "a batch of 32, then the 8 left");
        }
        assert_eq!(polls(&fakes), [4; 6]);
    }

    #[test]
    fn a_full_pool_polls_nobody_until_slots_come_back() {
        let (mut replies, pool) = sources(16);
        let fakes = adopt(&replies, 3);
        let mut held = Vec::new();
        pool.take_up_to(&mut held, usize::MAX);
        for _ in 0..100 {
            assert!(!replies.drain());
        }
        assert_eq!(polls(&fakes), [0; 3]);
        pool.give_back(&mut held, 0);
        assert!(replies.drain());
        assert_eq!(
            polls(&fakes),
            [1, 0, 0],
            "the first source queues every free slot and leaves none for the rest"
        );
    }

    #[test]
    fn a_waiting_source_is_polled_once_per_wake() {
        let (mut replies, _pool) = sources(16);
        let fakes = adopt(&replies, 1);
        fakes[0].waits.store(true, Ordering::SeqCst);
        assert!(!replies.drain());
        assert!(!replies.drain());
        assert_eq!(polls(&fakes), [1]);
        let waker = lock(&fakes[0].waker).take().unwrap();
        waker.wake_by_ref();
        waker.wake();
        assert!(!replies.drain());
        assert!(!replies.drain());
        assert_eq!(polls(&fakes), [2]);
    }

    #[test]
    fn a_source_that_emptied_its_socket_leaves_nothing_to_come_back_for() {
        let (mut replies, pool) = sources(16);
        let fakes = adopt(&replies, 1);
        fakes[0].drains.store(true, Ordering::SeqCst);
        lock(&fakes[0].script).push_back(vec![7]);
        assert!(!replies.drain(), "nothing left: the driver is not busy");
        assert_eq!(written(&pool), 1);
        assert!(!replies.drain());
        assert_eq!(polls(&fakes), [1]);
        lock(&fakes[0].script).push_back(vec![8]);
        lock(&fakes[0].waker).take().unwrap().wake();
        assert!(!replies.drain());
        assert_eq!(polls(&fakes), [2]);
        assert_eq!(written(&pool), 1);
    }

    #[test]
    fn an_ended_source_is_dropped_and_its_place_reused() {
        let (mut replies, _pool) = sources(16);
        let fakes = adopt(&replies, 1);
        fakes[0].ends.store(true, Ordering::SeqCst);
        assert!(!replies.drain());
        assert_eq!(Arc::strong_count(&fakes[0]), 1);
        let next = adopt(&replies, 1);
        next[0].waits.store(true, Ordering::SeqCst);
        replies.drain();
        assert_eq!(replies.sources.len(), 1);
        assert_eq!(polls(&next), [1]);
    }

    #[test]
    fn a_late_wake_of_an_ended_source_does_not_reach_the_one_in_its_place() {
        let (mut replies, _pool) = sources(16);
        let ended = adopt(&replies, 1);
        ended[0].waits.store(true, Ordering::SeqCst);
        replies.drain();
        let stale = lock(&ended[0].waker).take().unwrap();
        ended[0].ends.store(true, Ordering::SeqCst);
        stale.wake_by_ref();
        replies.drain();
        let next = adopt(&replies, 1);
        next[0].waits.store(true, Ordering::SeqCst);
        replies.drain();
        assert_eq!(replies.sources.len(), 1);
        stale.wake();
        replies.drain();
        assert_eq!(polls(&next), [1]);
    }

    #[test]
    fn replies_go_out_in_order_to_the_client_from_the_address_it_sent_to() {
        let (mut replies, pool) = sources(16);
        let fakes = adopt(&replies, 1);
        lock(&fakes[0].script).extend([b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);
        replies.drain();
        for want in [&b"one"[..], b"two", b"three"] {
            let slot = pool.pop_filled().unwrap();
            let view = parse_ip(slot.packet()).unwrap();
            let udp = parse_udp(&view).unwrap();
            assert_eq!(view.dst, local().ip());
            assert_eq!(view.src, "1.1.1.1".parse::<std::net::IpAddr>().unwrap());
            assert_eq!((udp.src_port, udp.dst_port), (53, 5000));
            assert_eq!(udp.payload, want);
            pool.release(slot);
        }
        assert_eq!(pool.free_count(), 16);
    }

    #[test]
    fn a_source_stays_with_the_queue_that_adopted_it() {
        let (mut first, _) = sources(16);
        let (mut second, second_pool) = sources(16);
        let mut table = UdpTable::new(1_000_000, Arc::clone(&second_pool), first.queue(), 256, 16);
        let fake = Arc::new(Fake::default());
        fake.waits.store(true, Ordering::SeqCst);
        assert!(table.reply_for(local()).adopt(fake.clone()).is_ok());
        second.drain();
        assert_eq!(fake.polls.load(Ordering::SeqCst), 0);
        first.drain();
        assert_eq!(fake.polls.load(Ordering::SeqCst), 1);
        drop(first);
        let refused = table
            .reply_for("10.0.0.3:5000".parse().unwrap())
            .adopt(fake.clone());
        assert!(refused.is_err(), "a stopped driver adopts nothing");
    }

    /// A source whose socket stays on Tokio's reactor, as an adopted one does without a
    /// queue poller.
    struct OnReactor {
        socket: tokio::net::UdpSocket,
        received: AtomicUsize,
    }

    impl ReplySource for OnReactor {
        fn poll_replies(&self, cx: &mut Context<'_>, _out: &mut dyn ReplyOut) -> Poll<Replies> {
            while let Poll::Ready(ready) = self.socket.poll_recv_ready(cx) {
                ready.unwrap();
                if self.socket.try_recv(&mut [0; 1]).is_ok() {
                    self.received.fetch_add(1, Ordering::SeqCst);
                    return Poll::Ready(Replies::Drained);
                }
            }
            Poll::Pending
        }

        fn watch(&self, _watcher: &dyn SocketWatcher) {}
    }

    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    #[tokio::test]
    async fn a_source_refused_for_lack_of_budget_is_polled_again() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = socket.local_addr().unwrap();
        socket.send_to(b"x", to).await.unwrap();
        socket.readable().await.unwrap();
        let source = Arc::new(OnReactor {
            socket,
            received: AtomicUsize::new(0),
        });
        let (mut replies, _pool) = sources(16);
        replies.queue.adopt(local(), source.clone());

        while tokio::task::coop::has_budget_remaining() {
            tokio::task::coop::consume_budget().await;
        }
        replies.drain();
        assert_eq!(source.received.load(Ordering::SeqCst), 0);

        tokio::task::yield_now().await;
        replies.drain();
        assert_eq!(source.received.load(Ordering::SeqCst), 1);
    }
}
