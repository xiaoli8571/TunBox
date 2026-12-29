use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use concord_common::exchange_query::{ContentKind, StatusClass};
use concord_common::intercept::{ConnTag, RuleLabel};
use concord_common::sync::lock;
use time::OffsetDateTime;

use crate::limits::{Limits, PRESSURE_NO_BODIES, Pressure};
use crate::script::HeaderList;

mod query;
mod wire;

pub use query::{App, Facets, QueryAnswer, RateBucket};
use query::{mime_of, split_url};
pub use wire::{Action, AnsweredBy, Body, Exchange, ExchangeList, ExchangeSummary, RouteNote};

const EXCHANGE_OVERHEAD: i64 = std::mem::size_of::<Capture>() as i64;

pub const PHASE_REQUEST: &str = "request";
pub const PHASE_RESPONSE: &str = "response";

#[derive(Default)]
struct KeptBody {
    data: Vec<u8>,
    truncated: bool,
    length: i64,
}

struct Record {
    exchange: Exchange,
    request_body: KeptBody,
    response_body: KeptBody,
}

pub struct Capture {
    store: Arc<CaptureStore>,
    id: i64,
    started: Instant,
    body_limit: i64,
    connection: Mutex<Option<Arc<ConnTag>>>,
    /// The store's version when this last changed, written under the store's lock.
    changed: AtomicU64,
    size: AtomicI64,
    dropped: AtomicBool,
    request_size: AtomicI64,
    response_size: AtomicI64,
    record: Mutex<Record>,
}

struct StoreInner {
    since: OffsetDateTime,
    last_id: i64,
    /// Counts every change to a held exchange, for the `since` of a query.
    version: u64,
    records: VecDeque<Arc<Capture>>,
    by_id: HashMap<i64, Arc<Capture>>,
    by_connection: HashMap<String, Vec<Arc<Capture>>>,
    bytes: i64,
    max_entries: usize,
    max_bytes: i64,
    max_body: i64,
}

pub struct CaptureStore {
    on: AtomicBool,
    inner: Mutex<StoreInner>,
    pressure: Arc<Pressure>,
}

impl CaptureStore {
    pub fn new(pressure: Arc<Pressure>) -> Arc<CaptureStore> {
        let defaults = Limits::defaults();
        Arc::new(CaptureStore {
            on: AtomicBool::new(false),
            inner: Mutex::new(StoreInner {
                since: OffsetDateTime::now_utc(),
                last_id: 0,
                version: 0,
                records: VecDeque::new(),
                by_id: HashMap::new(),
                by_connection: HashMap::new(),
                bytes: 0,
                max_entries: defaults.capture_entries,
                max_bytes: defaults.capture_bytes,
                max_body: defaults.max_body_size,
            }),
            pressure,
        })
    }

    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// Turning it off drops what was recorded.
    pub fn set_capture(&self, on: bool) {
        let mut inner = lock(&self.inner);
        if self.on.load(Ordering::Relaxed) == on {
            return;
        }
        self.on.store(on, Ordering::Relaxed);
        inner.clear();
    }

    pub fn clear(&self) {
        lock(&self.inner).clear();
    }

    pub fn limit(&self, entries: usize, bytes: i64, body: i64) {
        let mut inner = lock(&self.inner);
        (inner.max_entries, inner.max_bytes, inner.max_body) = (entries, bytes, body);
        inner.evict();
    }

    pub(crate) fn byte_usage(&self) -> Option<(u64, u64)> {
        let inner = lock(&self.inner);
        Some((
            inner.bytes.try_into().ok()?,
            inner.max_bytes.try_into().ok()?,
        ))
    }

    pub fn max_entries(&self) -> usize {
        lock(&self.inner).max_entries
    }

    pub fn exchanges(&self, connection: &str) -> ExchangeList {
        let inner = lock(&self.inner);
        let capturing = self.is_on();
        let mut exchanges: Vec<ExchangeSummary> = inner
            .by_connection
            .get(connection)
            .map(|list| {
                list.iter()
                    .map(|c| c.view(|view| c.summary_of(view)))
                    .collect()
            })
            .unwrap_or_default();
        exchanges.sort_by_key(|summary| summary.id);
        ExchangeList {
            capturing,
            since: capturing.then_some(inner.since),
            exchanges,
        }
    }

    pub fn find(&self, id: i64) -> Option<Exchange> {
        let inner = lock(&self.inner);
        inner.by_id.get(&id).map(|c| c.snapshot())
    }

    pub fn find_body(&self, id: i64, response: bool) -> Option<Body> {
        let (data, truncated, encoding, limit) = {
            let inner = lock(&self.inner);
            let capture = inner.by_id.get(&id)?;
            let record = lock(&capture.record);
            let (body, header) = if response {
                (
                    &record.response_body,
                    record.exchange.response_header.as_ref(),
                )
            } else {
                (&record.request_body, Some(&record.exchange.request_header))
            };
            let encoding = header
                .and_then(|header| header.get("Content-Encoding"))
                .map(|values| values.join(", "))
                .unwrap_or_default();
            (
                body.data.clone(),
                body.truncated,
                encoding,
                capture.body_limit,
            )
        };
        Some(crate::capture_body::decode_body(
            data, truncated, &encoding, limit,
        ))
    }

    /// Lets go of the bodies kept so far, which read as cut short.
    pub fn shed(&self) {
        let mut inner = lock(&self.inner);
        let mut freed_total = 0;
        for capture in &inner.records {
            let mut record = lock(&capture.record);
            let freed =
                (record.request_body.data.capacity() + record.response_body.data.capacity()) as i64;
            record.request_body = KeptBody {
                truncated: true,
                ..KeptBody::default()
            };
            record.response_body = KeptBody {
                truncated: true,
                ..KeptBody::default()
            };
            capture.size.fetch_sub(freed, Ordering::Relaxed);
            freed_total += freed;
        }
        inner.bytes -= freed_total;
    }

    pub fn begin(
        self: &Arc<Self>,
        method: &str,
        url: &str,
        proto: &str,
        request_header: impl FnOnce() -> HeaderList,
    ) -> Cap {
        if !self.is_on() {
            return Cap::default();
        }
        let request_header = request_header();
        let mut inner = lock(&self.inner);
        if !self.is_on() {
            return Cap::default();
        }
        inner.last_id += 1;
        inner.version += 1;
        let id = inner.last_id;
        let now = OffsetDateTime::now_utc();
        let (host, path) = split_url(url);
        let exchange = Exchange {
            summary: ExchangeSummary {
                id,
                start: now,
                pending: true,
                duration: 0,
                method: method.to_string(),
                url: url.to_string(),
                status: 0,
                request_size: 0,
                response_size: 0,
                error: String::new(),
                host: host.to_string(),
                path: path.to_string(),
                content_type: String::new(),
                status_class: StatusClass::Pending,
                kind: ContentKind::Other,
                rewritten: false,
                action_kinds: Vec::new(),
                answer: None,
                connection_id: None,
                app: None,
            },
            connection: String::new(),
            original_url: String::new(),
            proto: proto.to_string(),
            reason: "",
            ttfb: 0,
            request_header,
            response_header: None,
            actions: Vec::new(),
            route: None,
        };
        let size = exchange.footprint();
        let capture = Arc::new(Capture {
            store: self.clone(),
            id,
            started: Instant::now(),
            body_limit: inner.max_body,
            connection: Mutex::new(None),
            changed: AtomicU64::new(inner.version),
            size: AtomicI64::new(size),
            dropped: AtomicBool::new(false),
            request_size: AtomicI64::new(0),
            response_size: AtomicI64::new(0),
            record: Mutex::new(Record {
                exchange,
                request_body: KeptBody::default(),
                response_body: KeptBody::default(),
            }),
        });
        inner.records.push_back(capture.clone());
        inner.by_id.insert(id, capture.clone());
        inner.bytes += size;
        inner.evict();
        Cap {
            capture: Some(capture),
            sent_on: Arc::default(),
        }
    }

    fn grow(&self, capture: &Capture, delta: i64) {
        let mut inner = lock(&self.inner);
        if capture.dropped.load(Ordering::Relaxed) {
            return;
        }
        inner.grow(capture, delta);
    }

    /// The change is already in the record, so a query that reads it before the version moves
    /// sends it again with the next `since` rather than missing it.
    fn changed(&self, capture: &Capture, delta: i64) {
        let mut inner = lock(&self.inner);
        if capture.dropped.load(Ordering::Relaxed) {
            return;
        }
        inner.version += 1;
        capture.changed.store(inner.version, Ordering::Relaxed);
        if delta != 0 {
            inner.grow(capture, delta);
        }
    }
}

impl StoreInner {
    fn grow(&mut self, capture: &Capture, delta: i64) {
        capture.size.fetch_add(delta, Ordering::Relaxed);
        self.bytes += delta;
        self.evict();
    }

    fn clear(&mut self) {
        for capture in &self.records {
            capture.drop_data();
        }
        self.records.clear();
        self.by_id.clear();
        self.by_connection.clear();
        self.bytes = 0;
        self.since = OffsetDateTime::now_utc();
    }

    /// Drops the oldest records, which also started first.
    fn evict(&mut self) {
        while self.records.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some(capture) = self.records.pop_front() else {
                break;
            };
            capture.drop_data();
            self.bytes -= capture.size.load(Ordering::Relaxed);
            let started = lock(&capture.record).exchange.summary.start;
            self.by_id.remove(&capture.id);
            self.unlink(&capture);
            self.since = started;
        }
    }

    fn unlink(&mut self, capture: &Arc<Capture>) {
        let Some(connection) = lock(&capture.connection).take() else {
            return;
        };
        if let Some(list) = self.by_connection.get_mut(&connection.id) {
            list.retain(|other| !Arc::ptr_eq(other, capture));
            if list.is_empty() {
                self.by_connection.remove(&connection.id);
            }
        }
    }
}

fn action_footprint(action: &Action) -> usize {
    action.phase.len() + action.detail.len() + action.module.len()
}

impl Exchange {
    fn rewritten(&self) -> bool {
        !self.actions.is_empty()
    }

    fn footprint(&self) -> i64 {
        let actions: usize = self.actions.iter().map(action_footprint).sum();
        let route = self.route.as_ref().map_or(0, |route| {
            route.rule.len()
                + route.rule_payload.len()
                + route.chains.iter().map(String::len).sum::<usize>()
        });
        EXCHANGE_OVERHEAD
            + (self.summary.method.len()
                + self.summary.url.len()
                + self.original_url.len()
                + self.summary.error.len()
                + self.summary.host.len()
                + self.summary.path.len()
                + self.summary.content_type.len()
                + header_size(Some(&self.request_header))
                + header_size(self.response_header.as_ref())
                + actions
                + route) as i64
    }
}

fn header_size(header: Option<&HeaderList>) -> usize {
    header.map_or(0, |header| {
        header
            .iter()
            .map(|(name, values)| name.len() + values.iter().map(String::len).sum::<usize>())
            .sum()
    })
}

impl Capture {
    fn drop_data(&self) {
        self.dropped.store(true, Ordering::Relaxed);
        let mut record = lock(&self.record);
        record.request_body.data = Vec::new();
        record.response_body.data = Vec::new();
    }

    fn snapshot(&self) -> Exchange {
        self.view(|view| {
            let mut exchange = view.exchange.clone();
            exchange.summary = self.summary_of(view);
            exchange.connection = view.conn.map(|conn| conn.id.clone()).unwrap_or_default();
            exchange.reason = u16::try_from(exchange.summary.status)
                .ok()
                .and_then(|status| http::StatusCode::from_u16(status).ok())
                .and_then(|status| status.canonical_reason())
                .unwrap_or_default();
            exchange
        })
    }

    fn update(&self, change: impl FnOnce(&mut Exchange)) {
        let delta = {
            let mut record = lock(&self.record);
            let before = record.exchange.footprint();
            change(&mut record.exchange);
            record.exchange.footprint() - before
        };
        self.store.changed(self, delta);
    }

    /// Counts what a body holds, sized from its declared length so that growing it copies nothing.
    fn keep(&self, response: bool, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let grown = {
            let mut record = lock(&self.record);
            let body = if response {
                &mut record.response_body
            } else {
                &mut record.request_body
            };
            let mut take = data.len() as i64;
            if self.store.pressure.level() >= PRESSURE_NO_BODIES
                || self.dropped.load(Ordering::Relaxed)
                || body.truncated
            {
                take = 0;
            } else {
                take = take.min(self.body_limit - body.data.len() as i64);
            }
            take = take.max(0);
            if take < data.len() as i64 {
                body.truncated = true;
            }
            let mut grown = 0;
            if take > 0 {
                let held = body.data.capacity() as i64;
                if body.data.capacity() == 0 && body.length > take {
                    let declared = usize::try_from(body.length.min(self.body_limit)).unwrap_or(0);
                    // A length no `Vec` can take, as 2 GiB on a 32-bit target, grows instead.
                    let _ = body.data.try_reserve_exact(declared);
                }
                body.data
                    .extend_from_slice(data.get(..take as usize).unwrap_or(data));
                grown = body.data.capacity() as i64 - held;
            }
            grown
        };
        if grown > 0 {
            self.store.grow(self, grown);
        }
    }
}

fn millis(since: Instant) -> i64 {
    i64::try_from(since.elapsed().as_millis()).unwrap_or(i64::MAX)
}

/// A capture that may not exist: every method does nothing while capture is off.
#[derive(Clone, Default)]
pub struct Cap {
    capture: Option<Arc<Capture>>,
    /// Kept with capture off too, for the scripts that run on the exchange.
    sent_on: Arc<Mutex<Option<Arc<ConnTag>>>>,
}

impl Cap {
    /// The id of the upstream connection the exchange last went out on.
    pub fn connection(&self) -> Option<u64> {
        lock(&self.sent_on).as_ref().map(|conn| conn.seq)
    }

    pub fn exchange(&self) -> Option<i64> {
        self.capture.as_ref().map(|c| c.id)
    }

    pub fn is_some(&self) -> bool {
        self.capture.is_some()
    }

    pub fn note(&self, kind: &'static str, phase: &str, detail: &str, module: Option<&str>) {
        if let Some(c) = &self.capture {
            let action = Action {
                kind,
                phase: phase.to_string(),
                detail: detail.to_string(),
                module: module.unwrap_or_default().to_string(),
            };
            let delta = action_footprint(&action) as i64;
            {
                lock(&c.record).exchange.actions.push(action);
            }
            c.store.changed(c, delta);
        }
    }

    pub fn answered(&self, answer: AnsweredBy) {
        if let Some(c) = &self.capture {
            c.update(|e| e.summary.answer = Some(answer));
        }
    }

    pub fn set_request_length(&self, length: i64) {
        if let Some(c) = &self.capture {
            lock(&c.record).request_body.length = length;
        }
    }

    pub fn retargeted(&self, url: &str) {
        if let Some(c) = &self.capture {
            let url = url.to_string();
            c.update(|e| {
                if url != e.summary.url && e.original_url.is_empty() {
                    e.original_url = e.summary.url.clone();
                }
                let (host, path) = split_url(&url);
                (e.summary.host, e.summary.path) = (host.to_string(), path.to_string());
                e.summary.url = url;
            });
        }
    }

    pub fn sent(&self, header: impl FnOnce() -> HeaderList) {
        if let Some(c) = &self.capture {
            let header = header();
            c.update(|e| e.request_header = header);
        }
    }

    pub fn routed(&self, chain: &[Arc<str>], rule: Option<&RuleLabel>) {
        if let Some(c) = &self.capture {
            let note = RouteNote {
                rule: rule.map_or_else(String::new, |rule| rule.name.to_string()),
                rule_payload: rule.map_or_else(String::new, |rule| rule.payload.to_string()),
                chains: chain.iter().map(ToString::to_string).collect(),
            };
            c.update(|e| e.route = Some(note));
        }
    }

    pub fn responded(&self, status: u16, header: impl FnOnce() -> HeaderList) {
        if let Some(c) = &self.capture {
            let header = header();
            let ttfb = millis(c.started);
            if let Some(length) = header
                .get("Content-Length")
                .and_then(|values| values.first())
                .and_then(|text| text.parse::<i64>().ok())
            {
                lock(&c.record).response_body.length = length;
            }
            let content_type = header
                .get("Content-Type")
                .and_then(|values| values.first())
                .map(|value| mime_of(value))
                .unwrap_or_default();
            c.update(|e| {
                e.summary.status = i32::from(status);
                e.summary.content_type = content_type;
                e.response_header = Some(header);
                e.ttfb = ttfb;
            });
        }
    }

    pub fn fail(&self, error: &str) {
        if let Some(c) = &self.capture {
            c.update(|e| {
                if e.summary.error.is_empty() {
                    e.summary.error = error.to_string();
                }
            });
        }
    }

    pub fn finish(&self) {
        if let Some(c) = &self.capture {
            c.update(|e| {
                e.summary.pending = false;
                e.summary.duration = millis(c.started);
            });
        }
    }

    pub fn add_request_size(&self, bytes: usize) {
        if let Some(c) = &self.capture {
            c.request_size.fetch_add(bytes as i64, Ordering::Relaxed);
        }
    }

    pub fn add_response_size(&self, bytes: usize) {
        if let Some(c) = &self.capture {
            c.response_size.fetch_add(bytes as i64, Ordering::Relaxed);
        }
    }

    pub fn keep_request(&self, data: &[u8]) {
        if let Some(c) = &self.capture {
            c.keep(false, data);
        }
    }

    pub fn keep_response(&self, data: &[u8]) {
        if let Some(c) = &self.capture {
            c.keep(true, data);
        }
    }

    /// Files the exchange under the upstream connection it went out on; HTTP/2
    /// may retry it on another.
    pub fn attach(&self, connection: Option<&Arc<ConnTag>>) {
        if let Some(connection) = connection {
            *lock(&self.sent_on) = Some(connection.clone());
        }
        let (Some(c), Some(connection)) = (&self.capture, connection) else {
            return;
        };
        let mut inner = lock(&c.store.inner);
        if c.dropped.load(Ordering::Relaxed)
            || lock(&c.connection)
                .as_ref()
                .is_some_and(|held| held.id == connection.id)
        {
            return;
        }
        inner.unlink(c);
        *lock(&c.connection) = Some(connection.clone());
        inner
            .by_connection
            .entry(connection.id.clone())
            .or_default()
            .push(c.clone());
        inner.version += 1;
        c.changed.store(inner.version, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn id(&self) -> Option<i64> {
        self.capture
            .as_ref()
            .map(|c| lock(&c.record).exchange.summary.id)
    }

    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> i64 {
        self.capture
            .as_ref()
            .map_or(0, |c| c.size.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
impl CaptureStore {
    pub(crate) fn tracked_bytes(&self) -> i64 {
        lock(&self.inner).bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (Arc<Pressure>, Arc<CaptureStore>) {
        let pressure = Arc::new(Pressure::default());
        let store = CaptureStore::new(pressure.clone());
        store.set_capture(true);
        (pressure, store)
    }

    fn conn(id: &str) -> Arc<ConnTag> {
        Arc::new(ConnTag {
            id: id.to_string(),
            ..ConnTag::default()
        })
    }

    fn begin(store: &Arc<CaptureStore>, url: &str) -> Cap {
        store.begin("GET", url, "HTTP/1.1", HeaderList::new)
    }

    #[test]
    fn exchanges_are_filed_under_the_connection_they_went_out_on() {
        let (_, store) = store();
        let a = begin(&store, "https://a.test/1");
        let b = begin(&store, "https://a.test/2");
        a.attach(Some(&conn("c1")));
        b.attach(Some(&conn("c1")));
        b.attach(Some(&conn("c2")));
        a.finish();
        let list = store.exchanges("c1");
        assert!(list.capturing && list.since.is_some());
        assert_eq!(list.exchanges.len(), 1);
        assert_eq!(list.exchanges[0].url, "https://a.test/1");
        assert!(!list.exchanges[0].pending);
        assert_eq!(store.exchanges("c2").exchanges.len(), 1);
        assert_eq!(store.find(b.id().unwrap()).unwrap().connection, "c2");
    }

    #[test]
    fn a_retargeted_request_keeps_the_original_url() {
        let (_, store) = store();
        let cap = begin(&store, "https://a.test/old");
        cap.retargeted("https://a.test/new");
        let exchange = store.find(cap.id().unwrap()).unwrap();
        assert_eq!(exchange.summary.url, "https://a.test/new");
        assert_eq!(exchange.original_url, "https://a.test/old");
    }

    #[test]
    fn the_oldest_goes_first_past_the_entry_limit() {
        let defaults = Limits::defaults();
        let (_, store) = store();
        store.limit(2, defaults.capture_bytes, defaults.max_body_size);
        let caps: Vec<Cap> = (0..3)
            .map(|i| begin(&store, &format!("https://a.test/{i}")))
            .collect();
        for cap in &caps {
            cap.attach(Some(&conn("c")));
        }
        let list = store.exchanges("c");
        assert_eq!(list.exchanges.len(), 2);
        assert_eq!(list.exchanges[0].url, "https://a.test/1");
        assert!(store.find(caps[0].id().unwrap()).is_none());
        assert!(list.since.unwrap() <= list.exchanges[0].start);
        store.set_capture(false);
        let off = store.exchanges("c");
        assert!(!off.capturing && off.exchanges.is_empty() && off.since.is_none());
        assert!(begin(&store, "https://a.test/off").id().is_none());
    }

    #[test]
    fn bodies_are_kept_up_to_the_limit_and_never_resume() {
        let defaults = Limits::defaults();
        let (_, store) = store();
        store.limit(10, defaults.capture_bytes, 8);
        let cap = begin(&store, "https://a.test/");
        cap.keep_response(b"12345");
        cap.keep_response(b"6789ab");
        cap.keep_response(b"x");
        let body = store.find_body(cap.id().unwrap(), true).unwrap();
        assert_eq!(body.data, b"12345678");
        assert!(body.truncated);
        let request = store.find_body(cap.id().unwrap(), false).unwrap();
        assert!(request.data.is_empty() && !request.truncated);
    }

    #[test]
    fn pressure_leaves_bodies_out_and_sheds_what_was_kept() {
        let (pressure, store) = store();
        let cap = begin(&store, "https://a.test/");
        cap.keep_request(b"kept");
        assert!(pressure.set(PRESSURE_NO_BODIES));
        store.shed();
        let body = store.find_body(cap.id().unwrap(), false).unwrap();
        assert!(body.data.is_empty() && body.truncated);
        cap.keep_request(b"more");
        assert!(
            store
                .find_body(cap.id().unwrap(), false)
                .unwrap()
                .data
                .is_empty()
        );
    }

    #[test]
    fn a_declared_length_no_buffer_can_take_grows_by_what_is_kept() {
        let (_, store) = store();
        store.limit(2, i64::MAX, i64::MAX);
        let cap = begin(&store, "https://a.test/");
        cap.set_request_length(i64::MAX);
        cap.keep_request(&[7u8; 100]);
        let kept = store.find_body(cap.id().unwrap(), false).unwrap();
        assert_eq!(kept.data.len(), 100);
    }

    #[test]
    fn the_memory_a_body_holds_is_counted() {
        let (_, store) = store();
        let cap = begin(&store, "https://a.test/");
        let before = cap.held_bytes();
        cap.set_request_length(1000);
        cap.keep_request(&[7u8; 100]);
        assert!(cap.held_bytes() - before >= 1000);
        assert_eq!(store.tracked_bytes(), cap.held_bytes());
        store.shed();
        assert_eq!(store.tracked_bytes(), cap.held_bytes());
        assert!(cap.held_bytes() <= before + 1);
    }

    #[test]
    fn the_byte_limit_drops_the_oldest() {
        let defaults = Limits::defaults();
        let (_, store) = store();
        store.limit(100, 3 * EXCHANGE_OVERHEAD, defaults.max_body_size);
        let first = begin(&store, "https://a.test/1");
        for i in 0..4 {
            begin(&store, &format!("https://a.test/{i}"));
        }
        assert!(store.find(first.id().unwrap()).is_none());
        assert!(store.tracked_bytes() <= 3 * EXCHANGE_OVERHEAD + 100);
    }

    #[test]
    fn an_exchange_names_its_reason_actions_and_answer() {
        let (_, store) = store();
        let cap = begin(&store, "https://a.test/");
        cap.responded(200, || {
            HeaderList::from([("Content-Length".to_string(), vec!["3".to_string()])])
        });
        cap.note("header-rewrite", PHASE_REQUEST, "", None);
        cap.note("script", PHASE_RESPONSE, "Sample", Some("Sample note"));
        cap.note("header-rewrite", PHASE_REQUEST, "", Some("Sample note"));
        cap.answered(AnsweredBy::MapLocal);
        let exchange = store.find(cap.id().unwrap()).unwrap();
        assert!(exchange.summary.error.is_empty() && exchange.connection.is_empty());
        assert_eq!(exchange.reason, "OK");
        let pending = begin(&store, "https://a.test/pending");
        let unnamed = begin(&store, "https://a.test/unnamed");
        unnamed.responded(599, HeaderList::new);
        for cap in [pending, unnamed] {
            assert_eq!(store.find(cap.id().unwrap()).unwrap().reason, "");
        }
        assert_eq!(exchange.actions[1].kind, "script");
        assert_eq!(exchange.summary.action_kinds, ["header-rewrite", "script"]);
        assert_eq!(exchange.summary.answer, Some(AnsweredBy::MapLocal));
    }

    #[test]
    fn incremental_note_footprint_eviction_and_exchanges_match_full_recomputation() {
        let (_, cap_store) = store();
        let cap = begin(&cap_store, "https://a.test/many");
        cap.attach(Some(&conn("c1")));
        cap.responded(200, || {
            HeaderList::from([("Content-Type".to_string(), vec!["application/json".into()])])
        });
        for i in 0..25 {
            let detail = if i % 5 == 0 {
                String::new()
            } else {
                format!("rule-{i}")
            };
            let module = (i % 3 == 0).then(|| format!("mod-{i}"));
            let phase = if i % 2 == 0 {
                PHASE_REQUEST
            } else {
                PHASE_RESPONSE
            };
            cap.note("header-rewrite", phase, &detail, module.as_deref());
            let snap = cap_store.find(cap.id().unwrap()).unwrap();
            assert_eq!(cap.held_bytes(), snap.footprint());
            assert_eq!(cap_store.tracked_bytes(), cap.held_bytes());
        }
        let via_list = cap_store.exchanges("c1").exchanges;
        let via_find = cap_store.find(cap.id().unwrap()).unwrap().summary;
        assert_eq!(via_list.len(), 1);
        assert_eq!(format!("{:?}", via_list[0]), format!("{via_find:?}"));

        let (_, evict_store) = store();
        let first = begin(&evict_store, "https://a.test/first");
        let second = begin(&evict_store, "https://a.test/second");
        let combined = first.held_bytes() + second.held_bytes();
        let defaults = Limits::defaults();
        evict_store.limit(100, combined + 64, defaults.max_body_size);
        assert!(evict_store.find(first.id().unwrap()).is_some());
        second.note(
            "header-rewrite",
            PHASE_REQUEST,
            &"x".repeat(256),
            Some("overflow"),
        );
        assert!(
            evict_store.find(first.id().unwrap()).is_none(),
            "crossing max_bytes inside note must evict the oldest record"
        );
        let kept = evict_store.find(second.id().unwrap()).unwrap();
        assert_eq!(second.held_bytes(), kept.footprint());
        assert_eq!(evict_store.tracked_bytes(), second.held_bytes());
        first.note("script", PHASE_RESPONSE, "late", Some("gone"));
        assert_eq!(evict_store.tracked_bytes(), second.held_bytes());
    }
}
