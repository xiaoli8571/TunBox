use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll, Waker};
use std::time::SystemTime;

use concord_common::sync::lock;
use concord_common::{ConnEnd, ConnRecord, CoreEvent as EngineEvent, EventSink, TrafficDelta};
use concord_engine::Engine as EngineCore;
use concord_proto::StreamPolicy;
use concord_proto::types::{ConnectionDelta, CoreEvent, DnsEntry, LogEntry, LogLevel, RouteStamp};
use futures_util::stream::Stream;

use concord_engine::{EventCapacities, RouteWatch};

use crate::convert;
use crate::logging::{IgnoreLevel, LogGate};
use crate::stream::{Delivery, PolicyQueue, QueueStream, policy_of};

type Hook = Box<dyn Fn(bool) + Send + Sync>;

/// The subscribers of one kind of event. The first subscriber and the last one
/// leaving each run `hook`, which is how production starts and stops.
pub struct Topic<S> {
    subs: Mutex<Vec<Weak<S>>>,
    count: AtomicUsize,
    any: Arc<AtomicUsize>,
    hook: Option<Hook>,
}

impl<S> Topic<S> {
    fn new(any: Arc<AtomicUsize>, hook: Option<Hook>) -> Arc<Self> {
        Arc::new(Topic {
            subs: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
            any,
            hook,
        })
    }

    pub fn active(&self) -> bool {
        self.count.load(Ordering::Relaxed) > 0
    }

    pub fn subscribers(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub fn join(self: &Arc<Self>, sub: &Arc<S>) -> Membership<S> {
        {
            let mut subs = lock(&self.subs);
            subs.push(Arc::downgrade(sub));
            self.any.fetch_add(1, Ordering::SeqCst);
            if self.count.fetch_add(1, Ordering::SeqCst) == 0
                && let Some(hook) = &self.hook
            {
                hook(true);
            }
        }
        Membership {
            topic: self.clone(),
            sub: sub.clone(),
        }
    }

    fn leave(&self, sub: &Arc<S>) {
        let mut subs = lock(&self.subs);
        subs.retain(|held| held.upgrade().is_some_and(|held| !Arc::ptr_eq(&held, sub)));
        self.any.fetch_sub(1, Ordering::SeqCst);
        if self.count.fetch_sub(1, Ordering::SeqCst) == 1
            && let Some(hook) = &self.hook
        {
            hook(false);
        }
    }

    fn each(&self, mut visit: impl FnMut(&S)) {
        for sub in &self.live() {
            visit(sub);
        }
    }

    fn live(&self) -> Vec<Arc<S>> {
        lock(&self.subs).iter().filter_map(Weak::upgrade).collect()
    }
}

/// Holds a subscription in its topic until dropped.
pub struct Membership<S> {
    topic: Arc<Topic<S>>,
    sub: Arc<S>,
}

impl<S> Drop for Membership<S> {
    fn drop(&mut self) {
        self.topic.leave(&self.sub);
    }
}

impl<T: Clone + Send + 'static> Topic<QueueSub<T>> {
    fn enqueue(&self, event: impl FnOnce() -> T) -> Box<dyn FnOnce() + Send> {
        // A subscriber may leave meanwhile, so this can hold the last reference to its queue and
        // the waker in it: it is released with the notice, outside the caller's lock.
        let subs = self.live();
        let mut wakers = Vec::new();
        if !subs.is_empty() {
            let event = event();
            for sub in &subs {
                wakers.extend(sub.push_unwoken(event.clone()));
            }
        }
        Box::new(move || {
            wakers.into_iter().for_each(Waker::wake);
            drop(subs);
        })
    }
}

type Filter<T> = Box<dyn Fn(&T) -> bool + Send + Sync>;

pub struct QueueSub<T> {
    queue: Arc<PolicyQueue<T>>,
    accept: Option<Filter<T>>,
}

impl<T> QueueSub<T> {
    fn push(&self, item: T) {
        if self.accept.as_ref().is_none_or(|accept| accept(&item)) {
            self.queue.push(item);
        }
    }

    fn push_unwoken(&self, item: T) -> Option<Waker> {
        let accepted = self.accept.as_ref().is_none_or(|accept| accept(&item));
        accepted.then(|| self.queue.push_unwoken(item)).flatten()
    }
}

struct Closed {
    totals: (u64, u64),
    end: ConnEnd,
}

#[derive(Default)]
struct ConnPending {
    opened: Vec<Arc<ConnRecord>>,
    opened_ids: HashSet<u64>,
    closed: HashMap<u64, Closed>,
    counters: HashMap<u64, (u64, u64)>,
    overflowed: bool,
    resync_sent: bool,
    waker: Option<Waker>,
}

impl ConnPending {
    fn len(&self) -> usize {
        self.opened.len() + self.closed.len() + self.counters.len()
    }

    fn record_opened(&mut self, record: Arc<ConnRecord>, counters: bool) {
        if counters {
            let seq = record.seq;
            self.opened_ids.insert(seq);
            self.counters.remove(&seq);
        }
        self.opened.push(record);
    }

    fn record_closed(&mut self, seq: u64, totals: (u64, u64), end: &ConnEnd) {
        self.counters.remove(&seq);
        self.closed.insert(
            seq,
            Closed {
                totals,
                end: end.clone(),
            },
        );
    }
}

/// The changes to the connection table since a `connection.watch` last looked.
/// Counters coalesce by id; opens and closes are queued up to a bound, past
/// which the subscriber is told to resync rather than lose one silently. A
/// close keeps the connection's final totals, which every subscriber gets.
pub struct ConnSub {
    pending: Mutex<ConnPending>,
    counters: bool,
    capacity: usize,
}

impl ConnSub {
    fn new(counters: bool, capacity: usize) -> Arc<Self> {
        Arc::new(ConnSub {
            pending: Mutex::default(),
            counters,
            capacity,
        })
    }

    fn change(&self, apply: impl FnOnce(&mut ConnPending)) {
        let waker = {
            let mut pending = lock(&self.pending);
            if pending.overflowed {
                return;
            }
            apply(&mut pending);
            if pending.len() > self.capacity {
                pending.overflowed = true;
                let _ = std::mem::take(&mut pending.opened);
                let _ = std::mem::take(&mut pending.opened_ids);
                let _ = std::mem::take(&mut pending.closed);
                let _ = std::mem::take(&mut pending.counters);
            }
            pending.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn opened(&self, record: Arc<ConnRecord>) {
        self.change(|pending| pending.record_opened(record, self.counters));
    }

    fn closed(&self, seq: u64, totals: (u64, u64), end: &ConnEnd) {
        self.change(|pending| pending.record_closed(seq, totals, end));
    }

    fn failed(&self, record: Arc<ConnRecord>, totals: (u64, u64), end: &ConnEnd) {
        self.change(|pending| {
            let seq = record.seq;
            pending.record_opened(record, self.counters);
            pending.record_closed(seq, totals, end);
        });
    }

    fn counters(&self, deltas: &[TrafficDelta]) {
        if !self.counters || deltas.is_empty() {
            return;
        }
        self.change(|pending| {
            for delta in deltas {
                if pending.opened_ids.contains(&delta.seq)
                    || pending.closed.contains_key(&delta.seq)
                {
                    continue;
                }
                pending
                    .counters
                    .insert(delta.seq, (delta.upload, delta.download));
                if pending.len() > self.capacity {
                    break;
                }
            }
        });
    }

    fn poll_delta(&self, cx: &mut Context<'_>) -> Poll<Option<Delivery<ConnectionDelta>>> {
        let taken = {
            let mut pending = lock(&self.pending);
            if pending.overflowed {
                if pending.resync_sent {
                    return Poll::Ready(None);
                }
                pending.resync_sent = true;
                return Poll::Ready(Some(Delivery::Resync));
            }
            if pending.opened.is_empty() && pending.closed.is_empty() && pending.counters.is_empty()
            {
                pending.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let _ = std::mem::take(&mut pending.opened_ids);
            (
                std::mem::take(&mut pending.opened),
                std::mem::take(&mut pending.closed),
                std::mem::take(&mut pending.counters),
            )
        };
        let (opened, closed, mut counters) = taken;
        counters.extend(closed.iter().map(|(id, closed)| (*id, closed.totals)));
        let mut ended: Vec<_> = closed
            .iter()
            .map(|(id, closed)| convert::connection_end(*id, &closed.end))
            .collect();
        ended.sort_unstable_by_key(|end| end.id);
        let mut closed: Vec<u64> = closed.into_keys().collect();
        closed.sort_unstable();
        let opened = opened
            .iter()
            .map(|record| convert::connection_info(record))
            .collect::<Vec<_>>();
        let mut counters: Vec<_> = counters
            .into_iter()
            .map(
                |(id, (upload, download))| concord_proto::types::ConnectionCounter {
                    id,
                    upload,
                    download,
                },
            )
            .collect();
        counters.sort_unstable_by_key(|counter| counter.id);
        Poll::Ready(Some(Delivery::Event {
            data: ConnectionDelta {
                opened,
                closed,
                counters,
                ended,
            },
            dropped: 0,
        }))
    }
}

struct CounterInterest(Arc<AtomicUsize>);

impl Drop for CounterInterest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct ConnStream {
    sub: Arc<ConnSub>,
    _counter_interest: Option<CounterInterest>,
    _membership: Membership<ConnSub>,
}

impl Stream for ConnStream {
    type Item = Delivery<ConnectionDelta>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.sub.poll_delta(cx)
    }
}

/// Fans the engine's events out to the subscriptions that exist. An event no one
/// subscribed to is dropped before anything is encoded, and `enabled` is false
/// while there is no subscription at all, which is what lets the engine skip
/// building events.
pub struct EventBus {
    any: Arc<AtomicUsize>,
    conn_counters: Arc<AtomicUsize>,
    gate: Arc<LogGate>,
    log: Arc<Topic<QueueSub<LogEntry>>>,
    dns: Arc<Topic<QueueSub<DnsEntry>>>,
    route: Arc<Topic<QueueSub<RouteStamp>>>,
    events: Arc<Topic<QueueSub<CoreEvent>>>,
    conn: Arc<Topic<ConnSub>>,
    route_watch: Arc<OnceLock<RouteWatch>>,
    capacities: EventCapacities,
}

impl EventBus {
    pub fn new() -> Arc<Self> {
        Self::with_capacities(EventCapacities::default())
    }

    pub fn with_capacities(capacities: EventCapacities) -> Arc<Self> {
        let any = Arc::new(AtomicUsize::new(0));
        let conn_counters = Arc::new(AtomicUsize::new(0));
        let gate = LogGate::new();
        let route_watch: Arc<OnceLock<RouteWatch>> = Arc::new(OnceLock::new());
        let log_gate = gate.clone();
        let watch = route_watch.clone();
        Arc::new(EventBus {
            log: Topic::new(
                any.clone(),
                Some(Box::new(move |on| log_gate.set_streaming(on))),
            ),
            dns: Topic::new(any.clone(), None),
            route: Topic::new(
                any.clone(),
                Some(Box::new(move |on| {
                    if let Some(handle) = watch.get() {
                        handle.set(on);
                    }
                })),
            ),
            events: Topic::new(any.clone(), None),
            conn: Topic::new(any.clone(), None),
            any,
            conn_counters,
            gate,
            route_watch,
            capacities,
        })
    }

    pub fn gate(&self) -> &Arc<LogGate> {
        &self.gate
    }

    pub(crate) fn attach(&self, engine: &Arc<EngineCore>) {
        let _ = self.route_watch.set(engine.route_watch_handle());
    }

    pub fn subscribers(&self) -> usize {
        self.any.load(Ordering::SeqCst)
    }

    fn queue_stream<T: Clone + Send + Sync + 'static>(
        topic: &Arc<Topic<QueueSub<T>>>,
        policy: StreamPolicy,
        capacity: usize,
        accept: Option<Filter<T>>,
    ) -> QueueStream<T, Membership<QueueSub<T>>> {
        let queue = PolicyQueue::new(policy, capacity);
        let sub = Arc::new(QueueSub {
            queue: queue.clone(),
            accept,
        });
        let membership = topic.join(&sub);
        QueueStream::new(queue, membership)
    }

    /// Without `ignore_log_level` an entry also has to reach the profile's `log-level`, which
    /// another subscription that ignores it may have opened the gate below.
    pub fn watch_log(
        &self,
        min: LogLevel,
        ignore_log_level: bool,
    ) -> QueueStream<LogEntry, (Membership<QueueSub<LogEntry>>, Option<IgnoreLevel>)> {
        let hold =
            ignore_log_level.then(|| self.gate.ignore_level_from(convert::engine_level(min)));
        let accept: Filter<LogEntry> = if ignore_log_level {
            Box::new(move |entry: &LogEntry| entry.level >= min)
        } else {
            let gate = self.gate.clone();
            Box::new(move |entry: &LogEntry| {
                entry.level >= min && entry.level >= convert::log_level(gate.level())
            })
        };
        Self::queue_stream(
            &self.log,
            policy_of("log.watch"),
            self.capacities.log.get(),
            Some(accept),
        )
        .holding(hold)
    }

    pub fn watch_dns(&self) -> QueueStream<DnsEntry, Membership<QueueSub<DnsEntry>>> {
        Self::queue_stream(
            &self.dns,
            policy_of("dns.watch"),
            self.capacities.dns.get(),
            None,
        )
    }

    pub fn watch_route(&self) -> QueueStream<RouteStamp, Membership<QueueSub<RouteStamp>>> {
        Self::queue_stream(&self.route, policy_of("route.watch"), 1, None)
    }

    pub fn watch_events(
        &self,
        delays: bool,
        state: bool,
    ) -> QueueStream<CoreEvent, Membership<QueueSub<CoreEvent>>> {
        Self::queue_stream(
            &self.events,
            policy_of("events.watch"),
            self.capacities.events.get(),
            Some(Box::new(move |event: &CoreEvent| match event {
                CoreEvent::Delay { .. } => delays,
                CoreEvent::StateChanged { .. } => state,
                _ => true,
            })),
        )
    }

    pub fn watch_connections(&self, counters: bool) -> ConnStream {
        let sub = ConnSub::new(counters, self.capacities.connections.get());
        let membership = self.conn.join(&sub);
        let counter_interest = counters.then(|| {
            self.conn_counters.fetch_add(1, Ordering::SeqCst);
            CounterInterest(self.conn_counters.clone())
        });
        ConnStream {
            sub,
            _counter_interest: counter_interest,
            _membership: membership,
        }
    }

    pub fn topic_counts(&self) -> [usize; 5] {
        [
            self.log.subscribers(),
            self.dns.subscribers(),
            self.route.subscribers(),
            self.events.subscribers(),
            self.conn.subscribers(),
        ]
    }
}

impl EventSink for EventBus {
    fn enabled(&self) -> bool {
        self.any.load(Ordering::Relaxed) > 0
    }

    fn wants_connection_counters(&self) -> bool {
        self.conn_counters.load(Ordering::Relaxed) > 0
    }

    fn wants_dns(&self) -> bool {
        self.dns.active()
    }

    fn publish(&self, event: EngineEvent) {
        match event {
            EngineEvent::Log(record) => {
                if self.log.active() {
                    let entry = LogEntry {
                        level: convert::log_level(record.level),
                        time: convert::unix_millis(SystemTime::now()),
                        text: record.payload,
                    };
                    self.log.each(|sub| sub.push(entry.clone()));
                }
            }
            EngineEvent::Dns(record) => {
                if self.dns.active() {
                    let entry = convert::dns_entry(&record);
                    self.dns.each(|sub| sub.push(entry.clone()));
                }
            }
            EngineEvent::Request(record) => {
                if self.conn.active() {
                    self.conn.each(|sub| sub.opened(record.clone()));
                }
            }
            EngineEvent::RequestTraffic(deltas) => {
                if self.wants_connection_counters() {
                    self.conn.each(|sub| sub.counters(&deltas));
                }
            }
            EngineEvent::RouteChanged(view) => {
                if let Some(notify) = self.enqueue_route(view) {
                    notify();
                }
            }
            EngineEvent::Delay(result) => self.publish_event(delay_event(result)),
            EngineEvent::Resource(update) => {
                self.publish_event(convert::resource_event(update));
            }
            EngineEvent::DialerLoop(name) => self.publish_event(CoreEvent::DialerLoop {
                name: name.to_string(),
            }),
            EngineEvent::State(change) => self.publish_event(convert::state_event(change)),
            EngineEvent::ScriptNotification(notice) => {
                self.publish_event(CoreEvent::ScriptNotification {
                    script: notice.script,
                    title: notice.title,
                    subtitle: notice.subtitle,
                    body: notice.body,
                    url: notice.url,
                    at: Some(convert::unix_millis(notice.at)),
                    connection: notice.connection,
                    exchange: notice.exchange,
                });
            }
        }
    }

    fn enqueue<'a>(&'a self, event: EngineEvent) -> Box<dyn FnOnce() + Send + 'a> {
        let EngineEvent::Delay(result) = event else {
            return Box::new(move || self.publish(event));
        };
        if !self.events.active() {
            return Box::new(|| {});
        }
        self.events.enqueue(|| delay_event(result))
    }

    fn enqueue_route(&self, view: concord_common::RouteView) -> Option<Box<dyn FnOnce() + Send>> {
        self.route
            .active()
            .then(|| self.route.enqueue(|| convert::route_stamp(view)))
    }

    fn closed(&self, record: &ConnRecord) {
        self.settled(record, |sub, totals, end| {
            sub.closed(record.seq, totals, end)
        });
    }

    fn failed(&self, record: Arc<ConnRecord>) {
        self.settled(&record, |sub, totals, end| {
            sub.failed(record.clone(), totals, end);
        });
    }
}

fn delay_event(result: concord_common::DelayResult) -> CoreEvent {
    CoreEvent::Delay {
        name: result.name,
        url: result.url,
        value: result.value,
    }
}

impl EventBus {
    fn settled(&self, record: &ConnRecord, notify: impl Fn(&ConnSub, (u64, u64), &ConnEnd)) {
        if self.conn.active() {
            let totals = (
                record.upload.load(Ordering::Relaxed),
                record.download.load(Ordering::Relaxed),
            );
            let end = record.settle_end();
            self.conn.each(|sub| notify(sub, totals, end));
        }
    }

    fn publish_event(&self, event: CoreEvent) {
        if self.events.active() {
            self.events.each(|sub| sub.push(event.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use concord_common::{
        ConnMeta, DnsMode, Host, InboundInfo, InboundKind, Network as CommonNetwork,
    };
    use concord_proto::types::ConnectionEndReason;
    use futures_util::{FutureExt, StreamExt};

    use super::*;

    fn record() -> Arc<ConnRecord> {
        let meta = ConnMeta {
            network: CommonNetwork::Tcp,
            inbound: InboundInfo::new(InboundKind::Socks5),
            src: "127.0.0.1:1000".parse().unwrap(),
            dst_ip: None,
            dst_port: 443,
            host: Host::from("example.com"),
            sniff_host: Host::default(),
            dns_mode: Some(DnsMode::Normal),
            uid: None,
            process: String::new(),
            process_path: String::new(),
            remote_destination: String::new(),
            src_geoip: None,
            dst_geoip: None,
            src_asn: String::new(),
            dst_asn: String::new(),
            rematch_name: String::new(),
            special_rules: String::new(),
            special_proxy: String::new(),
        };
        Arc::new(ConnRecord::new(
            meta,
            vec![Arc::from("DIRECT")].into_boxed_slice(),
            Box::new([]),
            Arc::from("MATCH"),
            Arc::from(""),
            true,
            0,
        ))
    }

    fn delta(seq: u64, upload: u64) -> TrafficDelta {
        TrafficDelta {
            seq,
            upload,
            download: 0,
        }
    }

    fn pull(stream: &mut ConnStream) -> Option<Delivery<ConnectionDelta>> {
        stream.next().now_or_never().flatten()
    }

    #[test]
    fn an_enqueued_delay_is_in_the_queue_before_its_subscriber_is_woken() {
        struct Wakes(AtomicUsize);
        impl std::task::Wake for Wakes {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let bus = EventBus::new();
        let mut stream = bus.watch_events(true, false);
        let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut stream).poll_next(&mut cx).is_pending());

        let notify = bus.enqueue(EngineEvent::Delay(concord_common::DelayResult {
            url: "http://probe.test/".into(),
            name: "a".into(),
            value: 20,
        }));
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        assert_eq!(
            stream
                .next()
                .now_or_never()
                .flatten()
                .map(|delivery| matches!(
                    delivery,
                    Delivery::Event {
                        data: CoreEvent::Delay { value: 20, .. },
                        ..
                    }
                )),
            Some(true)
        );

        assert!(Pin::new(&mut stream).poll_next(&mut cx).is_pending());
        let notify_second = bus.enqueue(EngineEvent::Delay(concord_common::DelayResult {
            url: "http://probe.test/".into(),
            name: "a".into(),
            value: 30,
        }));
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        notify_second();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        notify();
    }

    fn twenty() -> EngineEvent {
        EngineEvent::Delay(concord_common::DelayResult {
            url: "http://probe.test/".into(),
            name: "a".into(),
            value: 20,
        })
    }

    struct OnDrop(Mutex<Option<Box<dyn FnOnce() + Send>>>);

    #[expect(
        clippy::manual_noop_waker,
        reason = "a no-op waker has no destructor to observe"
    )]
    impl std::task::Wake for OnDrop {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for OnDrop {
        fn drop(&mut self) {
            if let Some(run) = lock(&self.0).take() {
                run();
            }
        }
    }

    fn poll_with<S: Stream + Unpin>(stream: &mut S, waker: &Waker) -> bool {
        Pin::new(stream)
            .poll_next(&mut Context::from_waker(waker))
            .is_pending()
    }

    #[test]
    fn a_replaced_waker_is_dropped_outside_the_queue_lock() {
        use std::sync::mpsc::channel;
        let limit = std::time::Duration::from_secs(20);
        let bus = EventBus::new();
        let mut stream = bus.watch_events(true, false);
        // Stands for the network epoch: held while a delay is enqueued, taken by a network change.
        let epoch = Arc::new(Mutex::new(()));
        let (dropping, on_dropping) = channel();
        let (held, on_held) = channel();
        let (done, finished) = channel();
        let (in_drop, polled) = (epoch.clone(), done.clone());
        let waker = Waker::from(Arc::new(OnDrop(Mutex::new(Some(Box::new(move || {
            dropping.send(()).unwrap();
            on_held.recv().unwrap();
            drop(lock(&in_drop));
        }))))));
        assert!(poll_with(&mut stream, &waker));
        drop(waker);
        std::thread::spawn(move || {
            assert!(poll_with(&mut stream, Waker::noop()));
            polled.send(()).unwrap();
        });
        std::thread::spawn(move || {
            on_dropping.recv().unwrap();
            let guard = lock(&epoch);
            held.send(()).unwrap();
            let notify = bus.enqueue(twenty());
            drop(guard);
            notify();
            done.send(()).unwrap();
        });
        for _ in 0..2 {
            finished
                .recv_timeout(limit)
                .expect("the old waker was dropped under the queue lock");
        }
    }

    #[test]
    fn a_subscriber_leaving_before_the_notice_is_released_with_it() {
        let bus = EventBus::new();
        let mut stream = bus.watch_events(false, false);
        let dropped = Arc::new(AtomicUsize::new(0));
        let count = dropped.clone();
        let waker = Waker::from(Arc::new(OnDrop(Mutex::new(Some(Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }))))));
        assert!(poll_with(&mut stream, &waker));
        drop(waker);
        let notify = bus.enqueue(twenty());
        drop(stream);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        notify();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn route_notice_holds_a_departing_queue_even_without_a_waker() {
        let bus = EventBus::new();
        let stream = bus.watch_route();
        let queue = Arc::downgrade(&bus.route.live()[0].queue);
        let notify = bus.enqueue_route(Default::default()).unwrap();
        drop(stream);
        assert_eq!(bus.subscribers(), 0);
        assert_eq!(queue.upgrade().unwrap().len(), 1);
        notify();
        assert!(queue.upgrade().is_none());
    }

    #[test]
    fn nothing_is_enabled_until_someone_subscribes() {
        let bus = EventBus::new();
        assert!(!bus.enabled());
        let stream = bus.watch_connections(true);
        assert!(bus.enabled());
        drop(stream);
        assert!(!bus.enabled());
        assert_eq!(bus.subscribers(), 0);
    }

    #[test]
    fn connection_changes_coalesce_until_the_consumer_pulls() {
        let bus = EventBus::new();
        let mut stream = bus.watch_connections(true);
        assert!(pull(&mut stream).is_none(), "nothing happened yet");
        let (first, second) = (record(), record());
        bus.publish(EngineEvent::Request(first.clone()));
        bus.publish(EngineEvent::Request(second.clone()));
        bus.publish(EngineEvent::RequestTraffic(vec![
            delta(first.seq, 10),
            delta(second.seq, 5),
        ]));
        bus.publish(EngineEvent::RequestTraffic(vec![delta(first.seq, 40)]));
        second.upload.store(7, Ordering::Relaxed);
        bus.closed(&second);

        let Some(Delivery::Event { data, .. }) = pull(&mut stream) else {
            panic!("a change was pending");
        };

        assert_eq!(
            data.opened.len(),
            2,
            "a connection that closed before the pull is still reported, so a client keeping a history sees it"
        );
        assert_eq!(data.opened[0].id, first.seq);
        assert_eq!(data.opened[1].id, second.seq);
        assert_eq!(data.closed, [second.seq]);
        assert_eq!(
            totals(&data),
            [(second.seq, 7, 0)],
            "an opened entry carries its counters, and a closed one its final totals"
        );
        assert!(pull(&mut stream).is_none());

        bus.publish(EngineEvent::RequestTraffic(vec![
            delta(first.seq, 90),
            delta(first.seq, 91),
        ]));
        let Some(Delivery::Event { data, .. }) = pull(&mut stream) else {
            panic!("counters were pending");
        };
        assert_eq!(data.counters.len(), 1, "only the changed id, once");
        assert_eq!(data.counters[0].upload, 91);
    }

    fn totals(delta: &ConnectionDelta) -> Vec<(u64, u64, u64)> {
        delta
            .counters
            .iter()
            .map(|counter| (counter.id, counter.upload, counter.download))
            .collect()
    }

    #[test]
    fn a_stream_without_counters_hears_of_opens_and_closes_with_final_totals_only() {
        let bus = EventBus::new();
        let mut stream = bus.watch_connections(false);
        let (first, second) = (record(), record());
        bus.publish(EngineEvent::RequestTraffic(vec![delta(first.seq, 10)]));
        assert!(
            pull(&mut stream).is_none(),
            "a counter alone does not wake it"
        );
        bus.publish(EngineEvent::Request(first.clone()));
        bus.publish(EngineEvent::Request(second.clone()));
        bus.publish(EngineEvent::RequestTraffic(vec![delta(first.seq, 40)]));
        first.upload.store(40, Ordering::Relaxed);
        first.download.store(9, Ordering::Relaxed);
        bus.closed(&first);
        let Some(Delivery::Event { data, .. }) = pull(&mut stream) else {
            panic!("two opens and a close were pending");
        };
        assert_eq!(data.opened.len(), 2);
        assert_eq!(data.closed, [first.seq]);
        assert_eq!(totals(&data), [(first.seq, 40, 9)]);

        bus.publish(EngineEvent::RequestTraffic(vec![delta(second.seq, 3)]));
        assert!(pull(&mut stream).is_none());
        second.upload.store(3, Ordering::Relaxed);
        second.download.store(12, Ordering::Relaxed);
        bus.closed(&second);
        let Some(Delivery::Event { data, .. }) = pull(&mut stream) else {
            panic!("a close was pending");
        };
        assert!(data.opened.is_empty());
        assert_eq!(data.closed, [second.seq]);
        assert_eq!(
            totals(&data),
            [(second.seq, 3, 12)],
            "a connection opened in an earlier batch still closes with its totals"
        );
    }

    #[test]
    fn every_close_says_why_the_connection_ended() {
        let bus = EventBus::new();
        let mut stream = bus.watch_connections(false);
        let (told, closed, failed) = (record(), record(), record());
        let mut remote = concord_common::ConnEnd::new(concord_common::EndReason::Remote);
        remote.at = std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_000_123);
        told.set_end(remote);
        closed.close();
        failed.set_end(concord_common::ConnEnd::of_error(&std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )));
        for record in [&told, &closed, &failed] {
            bus.closed(record);
        }
        let data = pull_event(&mut stream);
        assert_eq!(data.closed, [told.seq, closed.seq, failed.seq]);
        let ended: Vec<_> = data
            .ended
            .iter()
            .map(|end| (end.id, end.reason, end.message.is_empty()))
            .collect();
        assert_eq!(
            ended,
            [
                (told.seq, ConnectionEndReason::Remote, true),
                (closed.seq, ConnectionEndReason::Core, true),
                (failed.seq, ConnectionEndReason::Reset, false),
            ]
        );
        assert_eq!(data.ended[0].ended_at, 1_700_000_000_123);
    }

    #[test]
    fn a_close_reports_what_moved_after_the_last_counter() {
        let bus = EventBus::new();
        let mut stream = bus.watch_connections(true);
        let first = record();
        bus.publish(EngineEvent::Request(first.clone()));
        assert!(pull(&mut stream).is_some());
        bus.publish(EngineEvent::RequestTraffic(vec![delta(first.seq, 10)]));
        assert_eq!(totals(&pull_event(&mut stream)), [(first.seq, 10, 0)]);
        bus.publish(EngineEvent::RequestTraffic(vec![delta(first.seq, 20)]));
        first.upload.store(25, Ordering::Relaxed);
        first.download.store(4, Ordering::Relaxed);
        bus.closed(&first);
        let data = pull_event(&mut stream);
        assert_eq!(data.closed, [first.seq]);
        assert_eq!(
            totals(&data),
            [(first.seq, 25, 4)],
            "the close's totals replace the pending counter"
        );
    }

    fn pull_event(stream: &mut ConnStream) -> ConnectionDelta {
        match pull(stream) {
            Some(Delivery::Event { data, .. }) => data,
            _ => panic!("a change was pending"),
        }
    }

    #[test]
    fn a_closed_id_that_repeats_is_sent_once() {
        let bus = EventBus::new();
        let mut stream = bus.watch_connections(true);
        let first = record();
        bus.closed(&first);
        first.upload.store(2, Ordering::Relaxed);
        bus.closed(&first);
        let data = pull_event(&mut stream);
        assert_eq!(data.closed, [first.seq]);
        assert_eq!(totals(&data), [(first.seq, 2, 0)]);
    }

    #[test]
    fn too_many_pending_changes_end_in_a_resync_and_nothing_is_dropped_silently() {
        let bus = EventBus::new();
        let mut stream = bus.watch_connections(true);
        for _ in 0..=EventCapacities::default().connections.get() {
            bus.closed(&record());
        }
        assert!(matches!(pull(&mut stream), Some(Delivery::Resync)));
        bus.closed(&record());
        assert!(
            pull(&mut stream).is_none(),
            "the stream ends after the resync"
        );
    }

    #[test]
    fn a_subscription_holds_as_many_connection_changes_as_the_bus_was_given() {
        let bus = EventBus::with_capacities(EventCapacities {
            connections: std::num::NonZeroUsize::new(2).unwrap(),
            ..EventCapacities::default()
        });
        let mut stream = bus.watch_connections(true);
        for _ in 0..2 {
            bus.closed(&record());
        }
        assert_eq!(pull_event(&mut stream).closed.len(), 2);
        for _ in 0..3 {
            bus.closed(&record());
        }
        assert!(matches!(pull(&mut stream), Some(Delivery::Resync)));
    }

    #[test]
    fn events_nobody_subscribed_to_are_dropped_before_they_cost_anything() {
        let bus = EventBus::new();
        bus.publish(EngineEvent::Request(record()));
        let mut stream = bus.watch_connections(true);
        assert!(
            pull(&mut stream).is_none(),
            "a connection from before the subscription is the snapshot's job"
        );
    }

    #[test]
    fn an_events_subscriber_without_delays_gets_the_rest() {
        let bus = EventBus::new();
        let mut plain = bus.watch_events(false, false);
        let mut full = bus.watch_events(true, false);
        bus.publish(EngineEvent::Delay(concord_common::DelayResult {
            url: "u".into(),
            name: "n".into(),
            value: 3,
        }));
        bus.publish(EngineEvent::Resource(concord_common::ResourceUpdate {
            kind: concord_common::ResourceKind::ProxyProvider,
            name: Arc::from("p"),
            phase: concord_common::ResourcePhase::Updated,
        }));

        let kinds = |stream: &mut QueueStream<CoreEvent, Membership<QueueSub<CoreEvent>>>| {
            let mut out = Vec::new();
            while let Some(Some(Delivery::Event { data, .. })) = stream.next().now_or_never() {
                out.push(match data {
                    CoreEvent::Delay { .. } => "delay",
                    CoreEvent::ResourceUpdate { .. } => "loaded",
                    _ => "other",
                });
            }
            out
        };
        assert_eq!(kinds(&mut plain), ["loaded"]);
        assert_eq!(kinds(&mut full), ["delay", "loaded"]);
    }

    #[test]
    fn leaving_a_topic_a_holder_poisoned_still_turns_its_gate_off() {
        let bus = EventBus::new();
        let stream = bus.watch_log(LogLevel::Info, false);
        concord_test_support::poison(&bus.log.subs);
        drop(stream);
        assert!(!bus.gate.wants(concord_common::LogLevel::Error));
        assert!(!bus.enabled());
        assert_eq!(bus.subscribers(), 0);
        let again = bus.watch_log(LogLevel::Info, false);
        assert!(bus.gate.wants(concord_common::LogLevel::Error));
        drop(again);
    }

    #[test]
    fn the_log_gate_streams_while_a_log_subscription_lives() {
        let bus = EventBus::new();
        assert!(!bus.gate.wants(concord_common::LogLevel::Error));
        let first = bus.watch_log(LogLevel::Info, false);
        let second = bus.watch_log(LogLevel::Info, false);
        assert!(bus.gate.wants(concord_common::LogLevel::Error));
        drop(first);
        assert!(bus.gate.wants(concord_common::LogLevel::Error));
        drop(second);
        assert!(!bus.gate.wants(concord_common::LogLevel::Error));
    }

    #[test]
    fn wants_dns_only_while_dns_records_are_watched() {
        let bus = EventBus::new();
        let _log = bus.watch_log(LogLevel::Info, false);
        assert!(bus.enabled());
        assert!(!bus.wants_dns());
        let dns = bus.watch_dns();
        assert!(bus.wants_dns());
        drop(dns);
        assert!(!bus.wants_dns());
    }

    #[test]
    fn wants_connection_counters_tracks_only_counter_enabled_connection_watchers() {
        let bus = EventBus::new();
        assert!(!bus.enabled());
        assert!(!bus.wants_connection_counters());

        let log = bus.watch_log(LogLevel::Info, false);
        let dns = bus.watch_dns();
        let route = bus.watch_route();
        let events = bus.watch_events(true, true);
        assert!(bus.enabled());
        assert!(!bus.wants_connection_counters());

        let mut no_counters = bus.watch_connections(false);
        assert!(bus.enabled());
        assert!(!bus.wants_connection_counters());

        let mut first = bus.watch_connections(true);
        assert!(bus.wants_connection_counters());
        let mut second = bus.watch_connections(true);
        assert!(bus.wants_connection_counters());

        let conn = record();
        bus.publish(EngineEvent::Request(conn.clone()));
        assert!(pull(&mut no_counters).is_some());
        assert!(pull(&mut first).is_some());
        assert!(pull(&mut second).is_some());

        bus.publish(EngineEvent::RequestTraffic(vec![delta(conn.seq, 12)]));
        assert!(pull(&mut no_counters).is_none());
        assert_eq!(totals(&pull_event(&mut first)), [(conn.seq, 12, 0)]);
        assert_eq!(totals(&pull_event(&mut second)), [(conn.seq, 12, 0)]);

        drop(first);
        assert!(bus.wants_connection_counters());
        drop(second);
        assert!(!bus.wants_connection_counters());
        assert!(bus.enabled());

        conn.upload.store(25, Ordering::Relaxed);
        conn.download.store(7, Ordering::Relaxed);
        bus.closed(&conn);
        let closed = pull_event(&mut no_counters);
        assert_eq!(closed.closed, [conn.seq]);
        assert_eq!(totals(&closed), [(conn.seq, 25, 7)]);

        drop((log, dns, route, events, no_counters));
        assert!(!bus.enabled());
        assert!(!bus.wants_connection_counters());
    }

    #[test]
    fn pending_deduplicates_same_window_counters_for_opened_and_closed_connections() {
        let bus = EventBus::new();
        let mut stream = bus.watch_connections(true);
        let (opened_only, short_lived, existing) = (record(), record(), record());

        bus.publish(EngineEvent::Request(opened_only.clone()));
        bus.publish(EngineEvent::Request(short_lived.clone()));
        bus.publish(EngineEvent::RequestTraffic(vec![
            delta(opened_only.seq, 10),
            delta(short_lived.seq, 20),
            delta(existing.seq, 30),
        ]));
        {
            let pending = lock(&stream.sub.pending);
            assert_eq!(pending.opened.len(), 2);
            assert_eq!(pending.closed.len(), 0);
            assert_eq!(
                pending.counters.len(),
                1,
                "same-window opened connections skip separate counter slots"
            );
            assert!(pending.counters.contains_key(&existing.seq));
        }

        short_lived.upload.store(25, Ordering::Relaxed);
        existing.upload.store(35, Ordering::Relaxed);
        bus.closed(&short_lived);
        bus.closed(&existing);
        bus.publish(EngineEvent::RequestTraffic(vec![
            delta(short_lived.seq, 999),
            delta(existing.seq, 999),
        ]));
        {
            let pending = lock(&stream.sub.pending);
            assert_eq!(pending.opened.len(), 2);
            assert_eq!(pending.closed.len(), 2);
            assert!(
                pending.counters.is_empty(),
                "closing removes pending counters and ignores late ones"
            );
        }

        let data = pull_event(&mut stream);
        assert_eq!(lock(&stream.sub.pending).opened_ids.capacity(), 0);
        let opened_ids: Vec<u64> = data.opened.iter().map(|info| info.id).collect();
        assert_eq!(opened_ids, [opened_only.seq, short_lived.seq]);
        let mut expected_closed = vec![short_lived.seq, existing.seq];
        expected_closed.sort_unstable();
        assert_eq!(data.closed, expected_closed);
        assert_eq!(
            totals(&data),
            [(short_lived.seq, 25, 0), (existing.seq, 35, 0)]
        );

        let mut no_counters = bus.watch_connections(false);
        bus.publish(EngineEvent::Request(record()));
        assert_eq!(lock(&no_counters.sub.pending).opened_ids.capacity(), 0);
        assert_eq!(pull_event(&mut no_counters).opened.len(), 1);
    }

    #[test]
    fn pending_capacity_boundaries_hold_across_pure_short_and_counted_bursts() {
        // Pure opens: 8,192 fits, 8,193 resyncs.
        {
            let bus = EventBus::new();
            let mut stream = bus.watch_connections(true);
            for _ in 0..EventCapacities::default().connections.get() {
                bus.publish(EngineEvent::Request(record()));
            }
            assert_eq!(
                pull_event(&mut stream).opened.len(),
                EventCapacities::default().connections.get()
            );
            for _ in 0..=EventCapacities::default().connections.get() {
                bus.publish(EngineEvent::Request(record()));
            }
            assert!(matches!(pull(&mut stream), Some(Delivery::Resync)));
            assert!(pull(&mut stream).is_none());
        }

        // Pure closes: 8,192 fits, 8,193 resyncs.
        {
            let bus = EventBus::new();
            let mut stream = bus.watch_connections(true);
            for _ in 0..EventCapacities::default().connections.get() {
                bus.closed(&record());
            }
            assert_eq!(
                pull_event(&mut stream).closed.len(),
                EventCapacities::default().connections.get()
            );
            for _ in 0..=EventCapacities::default().connections.get() {
                bus.closed(&record());
            }
            assert!(matches!(pull(&mut stream), Some(Delivery::Resync)));
            assert!(pull(&mut stream).is_none());
        }

        // Pure counters: 8,192 fits (and closing one of them replaces its slot instead of overflowing), 8,193 resyncs.
        {
            let bus = EventBus::new();
            let mut stream = bus.watch_connections(true);
            let mut records = Vec::with_capacity(EventCapacities::default().connections.get());
            for _ in 0..EventCapacities::default().connections.get() {
                records.push(record());
            }
            let batch: Vec<_> = records.iter().map(|rec| delta(rec.seq, 1)).collect();
            bus.publish(EngineEvent::RequestTraffic(batch));
            records[0].upload.store(9, Ordering::Relaxed);
            bus.closed(&records[0]);
            let data = pull_event(&mut stream);
            assert_eq!(
                data.counters.len(),
                EventCapacities::default().connections.get()
            );
            assert_eq!(data.closed, [records[0].seq]);
            assert_eq!(
                data.counters
                    .iter()
                    .find(|counter| counter.id == records[0].seq)
                    .map(|counter| counter.upload),
                Some(9)
            );

            let overflow: Vec<_> = (0..=EventCapacities::default().connections.get())
                .map(|i| delta(i as u64 + 1, 1))
                .collect();
            bus.publish(EngineEvent::RequestTraffic(overflow));
            assert!(matches!(pull(&mut stream), Some(Delivery::Resync)));
            assert!(pull(&mut stream).is_none());
        }

        // Short-lived connections with open + counter + close take 2 slots each:
        // 2,730, 2,731, and 4,096 all fit without Resync; 4,097 overflows.
        for count in [
            2_730usize,
            2_731,
            EventCapacities::default().connections.get() / 2,
        ] {
            let bus = EventBus::new();
            let mut stream = bus.watch_connections(true);
            let mut seqs = Vec::with_capacity(count);
            for idx in 0..count {
                let rec = record();
                let seq = rec.seq;
                seqs.push(seq);
                bus.publish(EngineEvent::Request(rec.clone()));
                bus.publish(EngineEvent::RequestTraffic(vec![delta(seq, idx as u64)]));
                rec.upload.store(idx as u64 + 1, Ordering::Relaxed);
                bus.closed(&rec);
            }
            assert_eq!(lock(&stream.sub.pending).len(), count * 2);
            assert!(lock(&stream.sub.pending).counters.is_empty());
            let data = pull_event(&mut stream);
            assert_eq!(data.opened.len(), count);
            assert_eq!(data.closed.len(), count);
            assert_eq!(data.ended.len(), count);
            assert_eq!(data.counters.len(), count);
            assert_eq!(
                data.opened.iter().map(|info| info.id).collect::<Vec<_>>(),
                seqs
            );
            assert!(data.closed.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(data.ended.windows(2).all(|pair| pair[0].id < pair[1].id));
            assert!(data.counters.windows(2).all(|pair| pair[0].id < pair[1].id));
        }

        {
            let bus = EventBus::new();
            let mut stream = bus.watch_connections(true);
            for _ in 0..=(EventCapacities::default().connections.get() / 2) {
                let rec = record();
                bus.publish(EngineEvent::Request(rec.clone()));
                bus.publish(EngineEvent::RequestTraffic(vec![delta(rec.seq, 1)]));
                bus.closed(&rec);
            }
            assert!(matches!(pull(&mut stream), Some(Delivery::Resync)));
            assert!(pull(&mut stream).is_none());
        }
    }

    #[test]
    fn huge_counter_batch_and_slow_subscriber_overflow_boundedly_without_affecting_fast_one() {
        let bus = EventBus::new();
        let mut fast = bus.watch_connections(true);
        let mut slow = bus.watch_connections(true);
        let mut no_counters = bus.watch_connections(false);

        for round in 0..3 {
            let batch: Vec<_> = (0..3_000u64)
                .map(|idx| delta(round * 3_000 + idx + 1, 5))
                .collect();
            bus.publish(EngineEvent::RequestTraffic(batch));
            assert_eq!(pull_event(&mut fast).counters.len(), 3_000);
        }
        assert!(matches!(pull(&mut slow), Some(Delivery::Resync)));
        assert!(pull(&mut slow).is_none());
        assert!(pull(&mut no_counters).is_none());

        let rec = record();
        rec.upload.store(42, Ordering::Relaxed);
        bus.publish(EngineEvent::Request(rec.clone()));
        bus.closed(&rec);
        assert_eq!(totals(&pull_event(&mut fast)), [(rec.seq, 42, 0)]);
        assert_eq!(totals(&pull_event(&mut no_counters)), [(rec.seq, 42, 0)]);

        let mut single_burst = bus.watch_connections(true);
        let huge: Vec<_> = (0..20_000u64).map(|idx| delta(idx + 1, 1)).collect();
        bus.publish(EngineEvent::RequestTraffic(huge));
        {
            let pending = lock(&single_burst.sub.pending);
            assert!(pending.overflowed);
            assert!(pending.counters.is_empty());
        }
        assert!(matches!(pull(&mut single_burst), Some(Delivery::Resync)));
        assert!(pull(&mut single_burst).is_none());
    }

    #[test]
    fn failed_connection_delivers_open_and_close_on_the_first_wake() {
        use std::sync::atomic::AtomicUsize;
        use std::task::{Context, Poll, Wake};

        struct PollOnWake {
            sub: Arc<ConnSub>,
            wakes: AtomicUsize,
            first_delta: Mutex<Option<ConnectionDelta>>,
        }

        impl Wake for PollOnWake {
            fn wake(self: Arc<Self>) {
                self.wakes.fetch_add(1, Ordering::SeqCst);
                let noop = std::task::Waker::noop();
                let mut cx = Context::from_waker(noop);
                if let Poll::Ready(Some(Delivery::Event { data, .. })) =
                    self.sub.poll_delta(&mut cx)
                {
                    let mut slot = lock(&self.first_delta);
                    if slot.is_none() {
                        *slot = Some(data);
                    }
                }
            }
        }

        let bus = EventBus::new();
        let stream = bus.watch_connections(true);
        let watcher = Arc::new(PollOnWake {
            sub: stream.sub.clone(),
            wakes: AtomicUsize::new(0),
            first_delta: Mutex::new(None),
        });
        let waker = std::task::Waker::from(watcher.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(stream.sub.poll_delta(&mut cx), Poll::Pending));

        let failed = record();
        failed.set_end(concord_common::ConnEnd::new(
            concord_common::EndReason::Failed,
        ));
        failed.close();
        bus.failed(failed.clone());

        assert_eq!(watcher.wakes.load(Ordering::SeqCst), 1);
        let delta = lock(&watcher.first_delta)
            .take()
            .expect("first wake should deliver the failed connection delta");
        assert_eq!(delta.opened.len(), 1);
        assert_eq!(delta.opened[0].id, failed.seq);
        assert_eq!(
            delta.closed,
            [failed.seq],
            "failed open and close must arrive in the same delta"
        );
        assert_eq!(delta.ended.len(), 1);
        assert_eq!(delta.ended[0].reason, ConnectionEndReason::Failed);
        assert_eq!(totals(&delta), [(failed.seq, 0, 0)]);
        let mut stream = stream;
        assert!(pull(&mut stream).is_none());
    }
}
