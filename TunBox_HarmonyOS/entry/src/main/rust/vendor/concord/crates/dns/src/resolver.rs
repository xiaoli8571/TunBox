use std::borrow::Cow;
use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::query_trail;
use concord_common::sync::lock;
use concord_common::{CoreError, EventSink, Initiator, Joined, LookupIps, Tasks, shared};
use concord_config::dns::CacheAlgorithm;
use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::client::{ClientRef, timed_out};
use crate::dialer::{self, Cx};
use crate::lru::{ArcCache, LruCache};
use crate::record::Trace;
use crate::trie::DomainTrie;
use crate::{DomainMatch, IpMatch, msg};

pub(crate) use concord_common::dns_relay::DNS_TIMEOUT;
const DEFAULT_CACHE_SIZE: usize = 4096;

/// How many answers a group caches: the profile's `cache-max-size` where it sets one, else the
/// host's, else the resolver's own.
pub(crate) fn cache_capacity(configured: i32, host: Option<NonZeroUsize>) -> usize {
    usize::try_from(configured)
        .ok()
        .and_then(NonZeroUsize::new)
        .or(host)
        .map_or(DEFAULT_CACHE_SIZE, NonZeroUsize::get)
}
const DEFAULT_IPV6_WAIT: Duration = Duration::from_millis(100);

pub(crate) struct Batch {
    pub msg: Message,
    pub upstream: String,
    pub cache: bool,
}

/// All clients at once, first usable answer wins. A SERVFAIL or REFUSED does
/// not count as one; an `rcode://` client answers at once and is not cached.
pub(crate) async fn batch_exchange(
    clients: &[ClientRef],
    req: &Message,
    cx: Cx,
) -> io::Result<Batch> {
    let mut pending = FuturesUnordered::new();
    for client in clients {
        if client.is_rcode() {
            let msg = client.exchange(req, cx).await?;
            return Ok(Batch {
                msg,
                upstream: client.address(),
                cache: false,
            });
        }
        pending.push(async move {
            let answer = client.exchange(req, cx).await;
            (client, answer)
        });
    }
    let mut first_error: Option<io::Error> = None;
    while let Some((client, result)) = pending.next().await {
        match result {
            Ok(msg)
                if matches!(
                    msg.metadata.response_code,
                    ResponseCode::ServFail | ResponseCode::Refused
                ) =>
            {
                first_error.get_or_insert_with(|| {
                    io::Error::other(format!(
                        "server failure: {}",
                        msg::rcode_name(msg.metadata.response_code)
                    ))
                });
            }
            Ok(msg) => {
                return Ok(Batch {
                    msg,
                    upstream: client.address(),
                    cache: true,
                });
            }
            Err(err) => {
                first_error.get_or_insert(err);
            }
        }
    }
    let kind = if tokio::time::Instant::now() >= cx.deadline {
        io::ErrorKind::TimedOut
    } else {
        first_error
            .as_ref()
            .map(io::Error::kind)
            .unwrap_or(io::ErrorKind::Other)
    };
    Err(io::Error::new(
        kind,
        AllFailed(Joined(first_error.into_iter().collect())),
    ))
}

/// Every upstream of a batch failed. The first failure is kept as one of several attempts, so a
/// reader can still tell what it was, but no one upstream's failure stands for the batch.
#[derive(Debug)]
struct AllFailed(Joined);

impl fmt::Display for AllFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("all DNS requests failed")?;
        match self.0.0.first() {
            Some(err) => write!(f, ", first error: {err}"),
            None => Ok(()),
        }
    }
}

impl Error for AllFailed {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

fn spawn_batch(
    tasks: &Tasks,
    clients: Vec<ClientRef>,
    req: Message,
    cx: Cx,
) -> JoinHandle<Option<io::Result<Batch>>> {
    dialer::spawn(
        tasks,
        async move { batch_exchange(&clients, &req, cx).await },
    )
}

async fn joined(handle: JoinHandle<Option<io::Result<Batch>>>) -> io::Result<Batch> {
    handle
        .await
        .map_err(io::Error::other)?
        .unwrap_or_else(|| Err(io::Error::from(io::ErrorKind::Interrupted)))
}

pub(crate) enum PolicyItem {
    Trie(DomainTrie<Vec<ClientRef>>),
    Matcher(Arc<dyn DomainMatch>, Vec<ClientRef>),
}

impl PolicyItem {
    fn clients_for(&self, domain: &str) -> Option<&[ClientRef]> {
        let found = match self {
            PolicyItem::Trie(trie) => trie.search(domain).map(Vec::as_slice),
            PolicyItem::Matcher(matcher, clients) => {
                matcher.matches(domain).then_some(clients.as_slice())
            }
        };
        found.filter(|clients| !clients.is_empty())
    }
}

#[derive(Clone)]
struct Entry {
    msg: Arc<Message>,
    expire: Instant,
    upstream: Arc<str>,
}

impl Entry {
    fn from_batch(query: &Query, batch: &Batch) -> Option<(String, Self)> {
        if !batch.cache || msg::is_acme_challenge(query) {
            return None;
        }
        let ttl = msg::cache_ttl(&batch.msg);
        if ttl == 0 {
            return None;
        }
        let mut copy = batch.msg.clone();
        copy.edns = None;
        Some((
            msg::cache_key(query),
            Self {
                msg: Arc::new(copy),
                expire: Instant::now() + Duration::from_secs(u64::from(ttl)),
                upstream: Arc::from(batch.upstream.as_str()),
            },
        ))
    }
}

enum Age {
    Stale,
    Remaining(u32),
}

enum Cache {
    Lru(LruCache<String, Entry>),
    Arc(ArcCache<String, Entry>),
}

impl Cache {
    fn usage(&self) -> (u64, u64, u64) {
        match self {
            Self::Lru(c) => (c.len() as u64, c.capacity() as u64, c.storage_bytes()),
            Self::Arc(c) => (c.len() as u64, c.capacity() as u64, c.storage_bytes()),
        }
    }

    fn new(algorithm: CacheAlgorithm, size: usize) -> Self {
        if algorithm == CacheAlgorithm::Arc {
            Cache::Arc(ArcCache::new(size))
        } else {
            Cache::Lru(LruCache::new(size))
        }
    }

    fn get(&mut self, key: &str) -> Option<Entry> {
        match self {
            Cache::Lru(cache) => cache.get(key),
            Cache::Arc(cache) => cache.get(key),
        }
        .cloned()
    }

    fn peek(&self, key: &str) -> Option<Entry> {
        match self {
            Cache::Lru(cache) => cache.peek(key),
            Cache::Arc(cache) => cache.peek(key),
        }
        .cloned()
    }

    fn put(&mut self, key: String, entry: Entry) {
        match self {
            Cache::Lru(cache) => cache.insert(key, entry),
            Cache::Arc(cache) => cache.insert(key, entry),
        }
    }

    fn clear(&mut self) {
        match self {
            Cache::Lru(cache) => cache.clear(),
            Cache::Arc(cache) => cache.clear(),
        }
    }
}

/// The answer and the id of the record that told it, which every caller joining the flight notes.
type Outcome = (Result<Arc<Message>, Arc<io::Error>>, Option<u64>);
type Flight = watch::Receiver<Option<Outcome>>;
/// A question, whether a node asks it, and the nodes it is asked through.
type FlightKey = (String, bool, Arc<[concord_common::dial::DnsHop]>);

enum Retry {
    Once,
    Never,
}

pub(crate) struct GroupParts {
    pub main: Vec<ClientRef>,
    pub fallback: Vec<ClientRef>,
    pub fallback_domain: Vec<Arc<dyn DomainMatch>>,
    pub fallback_ip: Vec<Arc<dyn IpMatch>>,
    pub fallback_lazy: bool,
    pub policy: Arc<Vec<PolicyItem>>,
    pub cache_algorithm: CacheAlgorithm,
    pub cache_size: usize,
    pub ipv6_timeout: Duration,
    pub tasks: Tasks,
}

struct GroupState {
    cache: Cache,
    flights: HashMap<FlightKey, Flight>,
}

/// One of the resolvers mihomo builds: its servers, its policy, its own cache.
pub(crate) struct Group {
    parts: GroupParts,
    state: Mutex<GroupState>,
    events: Arc<dyn EventSink>,
}

impl Group {
    pub(crate) fn cache_usage(&self) -> (u64, u64, u64) {
        lock(&self.state).cache.usage()
    }

    pub(crate) fn try_cache_usage(&self) -> Option<(u64, u64, u64)> {
        Some(self.state.try_lock().ok()?.cache.usage())
    }

    pub(crate) fn new(parts: GroupParts, events: Arc<dyn EventSink>) -> Arc<Self> {
        Arc::new(Group {
            state: Mutex::new(GroupState {
                cache: Cache::new(parts.cache_algorithm, parts.cache_size),
                flights: HashMap::new(),
            }),
            parts,
            events,
        })
    }

    pub(crate) fn policy(&self) -> Arc<Vec<PolicyItem>> {
        Arc::clone(&self.parts.policy)
    }

    pub(crate) fn clear_cache(&self) {
        let mut state = lock(&self.state);
        state.flights.clear();
        state.cache.clear();
    }

    fn cached(&self, query: &hickory_proto::op::Query) -> Option<Entry> {
        msg::with_cache_key(query, |key| lock(&self.state).cache.get(key))
    }

    fn should_ip_fallback(&self, ip: IpAddr) -> bool {
        self.parts
            .fallback_ip
            .iter()
            .any(|filter| filter.matches(ip))
    }

    async fn ip_exchange(&self, req: &Message, cx: Cx) -> io::Result<Batch> {
        let main = spawn_batch(&self.parts.tasks, self.parts.main.clone(), req.clone(), cx);
        let fallback = (!self.parts.fallback_lazy).then(|| {
            spawn_batch(
                &self.parts.tasks,
                self.parts.fallback.clone(),
                req.clone(),
                cx,
            )
        });
        if let Ok(batch) = joined(main).await {
            let ips = msg::answer_ips(&batch.msg);
            if !ips.is_empty() && ips.iter().all(|ip| !self.should_ip_fallback(*ip)) {
                if let Some(handle) = &fallback {
                    handle.abort();
                }
                return Ok(batch);
            }
        }
        if let Some(handle) = fallback {
            joined(handle).await
        } else if tokio::time::Instant::now() >= cx.deadline {
            Err(timed_out())
        } else {
            batch_exchange(&self.parts.fallback, req, cx).await
        }
    }

    pub(crate) async fn run_query(&self, asked: &Asked<'_>, cx: Cx) -> io::Result<Batch> {
        let (req, query) = (asked.message(), asked.query());
        let ip = msg::is_ip_request(query);
        let domain = msg::query_domain(query);
        let domain = (!domain.is_empty()).then_some(domain.as_str());
        let policy =
            domain.and_then(|name| self.parts.policy.iter().find_map(|p| p.clients_for(name)));
        let mut batch = if let Some(clients) = policy {
            batch_exchange(clients, req, cx).await
        } else if !ip || self.parts.fallback.is_empty() {
            batch_exchange(&self.parts.main, req, cx).await
        } else if domain
            .is_some_and(|name| self.parts.fallback_domain.iter().any(|f| f.matches(name)))
        {
            batch_exchange(&self.parts.fallback, req, cx).await
        } else {
            self.ip_exchange(req, cx).await
        }?;
        batch.cache |= ip;
        Ok(batch)
    }

    fn spawn_flight(
        self: &Arc<Self>,
        key: FlightKey,
        asked: Asked<'static>,
        initiator: Initiator,
        tx: watch::Sender<Option<Outcome>>,
        retry: Retry,
    ) {
        let group = Arc::clone(self);
        dialer::spawn(&self.parts.tasks, async move {
            let query = asked.query();
            let trace = Trace::new(query, initiator);
            let result = group.run_query(&asked, Cx::new(initiator)).await;
            let cached = result
                .as_ref()
                .ok()
                .and_then(|batch| Entry::from_batch(query, batch));
            let successor = {
                let mut state = lock(&group.state);
                if state
                    .flights
                    .get(&key)
                    .is_some_and(|rx| rx.same_channel(&tx.subscribe()))
                {
                    state.flights.remove(&key);
                    if let Some((key, entry)) = cached {
                        state.cache.put(key, entry);
                    }
                    (result.is_err() && matches!(retry, Retry::Once)).then(|| {
                        let (next_tx, next_rx) = watch::channel(None);
                        state.flights.insert(key.clone(), next_rx);
                        next_tx
                    })
                } else {
                    None
                }
            };
            let (answer, id) = match result {
                Ok(batch) => {
                    let id = trace.emit(
                        group.events.as_ref(),
                        Ok(&batch.msg),
                        &batch.upstream,
                        false,
                    );
                    (Ok(Arc::new(batch.msg)), id)
                }
                Err(err) => {
                    let id = trace.emit(group.events.as_ref(), Err(&err), "", false);
                    (Err(Arc::new(err)), id)
                }
            };
            tx.send_replace(Some((answer, id)));
            if let Some(next_tx) = successor {
                group.spawn_flight(key, asked, initiator, next_tx, Retry::Never);
            }
        });
    }

    fn join_flight(
        self: &Arc<Self>,
        asked: &Asked<'_>,
        initiator: Initiator,
        retry: Retry,
    ) -> Flight {
        // A node asking for its own server must not join the flight that dials it.
        let key = (
            msg::cache_key(asked.query()),
            initiator == Initiator::Proxy,
            dialer::through(),
        );
        let (tx, rx) = {
            let mut state = lock(&self.state);
            // A flight task that panicked or was stopped leaves its entry with no sender.
            if let Some(rx) = state.flights.get(&key)
                && rx.has_changed().is_ok()
            {
                return rx.clone();
            }
            let (tx, rx) = watch::channel(None);
            state.flights.insert(key.clone(), rx.clone());
            (tx, rx)
        };
        self.spawn_flight(key, asked.to_owned(), initiator, tx, retry);
        rx
    }

    async fn exchange_uncached(
        self: &Arc<Self>,
        asked: &Asked<'_>,
        initiator: Initiator,
    ) -> io::Result<Message> {
        let mut flight = self.join_flight(asked, initiator, Retry::Once);
        let outcome = flight
            .wait_for(Option::is_some)
            .await
            .map_err(|_| io::Error::other("dns query was dropped"))?
            .clone();
        let Some((result, id)) = outcome else {
            return Err(io::Error::other("dns query was dropped"));
        };
        note_for(initiator, id);
        match result {
            Ok(message) => Ok((*message).clone()),
            Err(err) => Err(shared(&err)),
        }
    }

    /// A fresh cache entry, or a stale one that a refresh was started for. The message is
    /// the cached one: its TTLs are those of the moment it was stored.
    fn hit(
        self: &Arc<Self>,
        asked: &Asked<'_>,
        initiator: Initiator,
    ) -> Option<(Arc<Message>, Age)> {
        let held = self.cached(asked.query())?;
        Some(self.answer_from(asked, initiator, held))
    }

    fn answer_from(
        self: &Arc<Self>,
        asked: &Asked<'_>,
        initiator: Initiator,
        Entry {
            msg: cached,
            expire,
            upstream,
        }: Entry,
    ) -> (Arc<Message>, Age) {
        let query = asked.query();
        let now = Instant::now();
        let age = if expire < now {
            self.join_flight(asked, initiator, Retry::Never);
            Age::Stale
        } else {
            Age::Remaining(u32::try_from(expire.duration_since(now).as_secs()).unwrap_or(u32::MAX))
        };
        if self.events.enabled() {
            let id = Trace::new(query, initiator).emit(
                self.events.as_ref(),
                Ok(&cached),
                &upstream,
                true,
            );
            note_for(initiator, id);
        }
        (cached, age)
    }

    /// `ExchangeContext`: the cache first, a stale entry is answered with TTL 1
    /// and refreshed behind the caller.
    pub(crate) async fn exchange(
        self: &Arc<Self>,
        req: &Message,
        initiator: Initiator,
    ) -> io::Result<Message> {
        self.exchange_asked(&Asked::of(req)?, initiator).await
    }

    pub(crate) async fn exchange_asked(
        self: &Arc<Self>,
        asked: &Asked<'_>,
        initiator: Initiator,
    ) -> io::Result<Message> {
        let req = asked.message();
        let Some((cached, age)) = self.hit(asked, initiator) else {
            let mut resp = self.exchange_uncached(asked, initiator).await?;
            resp.metadata.id = req.metadata.id;
            return Ok(resp);
        };
        let mut owned = Message::clone(&cached);
        match age {
            Age::Stale => msg::set_msg_ttl(&mut owned, 1),
            Age::Remaining(remaining) => msg::update_msg_ttl(&mut owned, remaining),
        }
        owned.metadata.id = req.metadata.id;
        Ok(owned)
    }

    /// As `exchange`, for a caller that only reads the answer: a cache hit is read in
    /// place, without the copy `exchange` patches TTLs and the id into.
    pub(crate) async fn exchange_with<R>(
        self: &Arc<Self>,
        req: &Message,
        initiator: Initiator,
        read: impl FnOnce(&Message) -> R + Send,
    ) -> io::Result<R> {
        let asked = Asked::of(req)?;
        if let Some((cached, _)) = self.hit(&asked, initiator) {
            return Ok(read(&cached));
        }
        let resp = self.exchange_uncached(&asked, initiator).await?;
        Ok(read(&resp))
    }

    async fn lookup_one(
        self: &Arc<Self>,
        host: &str,
        record_type: RecordType,
        initiator: Initiator,
    ) -> io::Result<Vec<IpAddr>> {
        let query = question(host, record_type)?;
        let ips = self.addresses_of(&query, record_type, initiator).await?;
        found(host, ips)
    }

    async fn addresses_of(
        self: &Arc<Self>,
        query: &Message,
        record_type: RecordType,
        initiator: Initiator,
    ) -> io::Result<Vec<IpAddr>> {
        self.exchange_with(query, initiator, |resp| addresses(resp, record_type))
            .await
    }

    pub(crate) async fn lookup_v4(
        self: &Arc<Self>,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        Ok(LookupIps {
            v4: self.lookup_one(host, RecordType::A, initiator).await?,
            v6: Vec::new(),
        })
    }

    pub(crate) async fn lookup_v6(
        self: &Arc<Self>,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        Ok(LookupIps {
            v4: Vec::new(),
            v6: self.lookup_one(host, RecordType::AAAA, initiator).await?,
        })
    }

    /// A and AAAA at once; the AAAA answer is waited for only `ipv6-timeout`
    /// (100 ms by default) after the A answer.
    pub(crate) async fn lookup_dual(
        self: &Arc<Self>,
        host: &str,
        initiator: Initiator,
    ) -> io::Result<LookupIps> {
        let a = question(host, RecordType::A)?;
        let aaaa = question(host, RecordType::AAAA)?;
        if let Some(cached) =
            self.dual_from_cache(host, &Asked::of(&a)?, &Asked::of(&aaaa)?, initiator)
        {
            return cached;
        }
        let group = Arc::clone(self);
        let v6_task = dialer::spawn(
            &self.parts.tasks,
            query_trail::on_trail(async move {
                group.addresses_of(&aaaa, RecordType::AAAA, initiator).await
            }),
        );
        let v4 = self.addresses_of(&a, RecordType::A, initiator).await;
        let v4 = v4.and_then(|ips| found(host, ips));
        let wait = if self.parts.ipv6_timeout.is_zero() {
            DEFAULT_IPV6_WAIT
        } else {
            self.parts.ipv6_timeout
        };
        let v6 = match tokio::time::timeout(wait, v6_task).await {
            Ok(Ok(Some(Ok(ips)))) => ips,
            _ => Vec::new(),
        };
        either_family(v4, v6)
    }

    /// Both families, when both are cached. Both entries are held before either is answered
    /// from, so neither can turn into an upstream wait that `ipv6-timeout` does not bound.
    fn dual_from_cache(
        self: &Arc<Self>,
        host: &str,
        a: &Asked<'_>,
        aaaa: &Asked<'_>,
        initiator: Initiator,
    ) -> Option<io::Result<LookupIps>> {
        let first = self.cached(a.query())?;
        let second = self.cached(aaaa.query())?;
        let (v4, _) = self.answer_from(a, initiator, first);
        let (v6, _) = self.answer_from(aaaa, initiator, second);
        Some(either_family(
            found(host, addresses(&v4, RecordType::A)),
            addresses(&v6, RecordType::AAAA),
        ))
    }

    /// Unexpired entries only: answering from a stale one starts a refresh.
    pub(crate) fn cached_ips(
        &self,
        host: &str,
        v4: bool,
        v6: bool,
    ) -> Option<io::Result<LookupIps>> {
        let read = |wanted: bool, record_type: RecordType| {
            if !wanted {
                return Some(Vec::new());
            }
            let query = question(host, record_type).ok()?;
            let asked = Asked::of(&query).ok()?;
            let held = msg::with_cache_key(asked.query(), |key| lock(&self.state).cache.peek(key))?;
            (held.expire >= Instant::now()).then(|| addresses(&held.msg, record_type))
        };
        let (a, aaaa) = (read(v4, RecordType::A)?, read(v6, RecordType::AAAA)?);
        Some(if v4 {
            either_family(found(host, a), aaaa)
        } else {
            found(host, aaaa).map(|v6| LookupIps { v4: Vec::new(), v6 })
        })
    }

    pub(crate) async fn lookup_ips(
        self: &Arc<Self>,
        host: &str,
        ipv6: bool,
        cx: Cx,
    ) -> io::Result<Vec<IpAddr>> {
        let initiator = if cx.initiator == Initiator::Proxy {
            Initiator::Proxy
        } else {
            Initiator::Other
        };
        let found = if ipv6 {
            self.lookup_dual(host, initiator).await?
        } else {
            self.lookup_v4(host, initiator).await?
        };
        Ok(found.v4.into_iter().chain(found.v6).collect())
    }
}

fn question(host: &str, record_type: RecordType) -> io::Result<Message> {
    msg::build_query(host, record_type)
        .ok_or_else(|| CoreError::IpNotFound(host.to_string()).into())
}

fn addresses(resp: &Message, record_type: RecordType) -> Vec<IpAddr> {
    msg::ips_in(resp)
        .filter(|ip| ip.is_ipv4() == (record_type == RecordType::A))
        .collect()
}

fn found(host: &str, ips: Vec<IpAddr>) -> io::Result<Vec<IpAddr>> {
    if ips.is_empty() {
        return Err(CoreError::IpNotFound(host.to_string()).into());
    }
    Ok(ips)
}

fn either_family(v4: io::Result<Vec<IpAddr>>, v6: Vec<IpAddr>) -> io::Result<LookupIps> {
    match v4 {
        Ok(v4) => Ok(LookupIps { v4, v6 }),
        Err(_) if !v6.is_empty() => Ok(LookupIps { v4: Vec::new(), v6 }),
        Err(err) => Err(err),
    }
}

/// A request known to hold a question.
pub(crate) struct Asked<'a>(Cow<'a, Message>);

impl<'a> Asked<'a> {
    pub(crate) fn of(message: &'a Message) -> io::Result<Self> {
        if msg::first_query(message).is_none() {
            return Err(io::Error::other("should have one question at least"));
        }
        Ok(Self(Cow::Borrowed(message)))
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`of` admits no request without one"
    )]
    pub(crate) fn query(&self) -> &Query {
        &self.0.queries[0]
    }

    pub(crate) fn message(&self) -> &Message {
        &self.0
    }

    pub(crate) fn to_owned(&self) -> Asked<'static> {
        Asked(Cow::Owned(self.0.as_ref().clone()))
    }

    /// The same request asking `name`.
    #[expect(
        clippy::indexing_slicing,
        reason = "`of` admits no request without one"
    )]
    pub(crate) fn renamed(&self, name: Name) -> Asked<'static> {
        let mut message = self.0.as_ref().clone();
        message.queries[0].name = name;
        Asked(Cow::Owned(message))
    }
}

/// A node's lookup of its own server is the node's, not the connection's.
fn note_for(initiator: Initiator, id: Option<u64>) {
    if let Some(id) = id
        && initiator != Initiator::Proxy
    {
        query_trail::note_query(id);
    }
}

#[cfg(test)]
mod memory_tests {
    use crate::tests::support::{build, config};

    #[tokio::test]
    async fn busy_groups_do_not_produce_partial_totals() {
        let (resolver, _) = build(&config(&["127.0.0.1".into()]));
        let guard = concord_common::sync::lock(&resolver.default.state);
        let stats = resolver.memory_usage();
        assert_eq!(stats.main_cache.0, 0);
        assert_eq!(stats.cache_storage_bytes, None);
        assert_eq!(stats.cache_entries, None);
        drop(guard);
        assert_eq!(resolver.memory_usage().cache_entries, Some(0));
    }

    #[test]
    fn main_cache_and_fake_ip_survive_a_busy_then_poisoned_main_group() {
        let mut cfg = config(&["127.0.0.1".into()]);
        cfg.enhanced_mode = concord_config::dns::EnhancedMode::FakeIp;
        cfg.fake_ip_range = concord_config::net::IpCidr::parse("198.18.0.1/16");
        let (resolver, _) = build(&cfg);
        let expected = resolver.memory_usage();
        assert_eq!(expected.fake_ip_v4.unwrap().0, 0);
        let state = &resolver.main.state;
        let (held, ready) = std::sync::mpsc::sync_channel(0);
        let (release, resume) = std::sync::mpsc::sync_channel(0);
        std::thread::scope(|scope| {
            let owner = scope.spawn(move || {
                let _guard = concord_common::sync::lock(state);
                held.send(()).unwrap();
                resume.recv().unwrap();
                panic!("release the main cache through unwind");
            });
            ready.recv().unwrap();
            assert!(resolver.main.try_cache_usage().is_none());
            release.send(()).unwrap();
            let sample = resolver.memory_usage();
            assert!(owner.join().is_err());
            assert_eq!(sample, expected);
        });
    }
}

#[cfg(test)]
mod read_only_tests {
    use hickory_proto::rr::RData;
    use hickory_proto::rr::rdata::A;

    use super::*;
    use crate::tests::support::Sink;

    fn kept_after_a_read_only_walk(algorithm: CacheAlgorithm, walk: bool) -> [bool; 3] {
        let group = Group::new(
            GroupParts {
                main: Vec::new(),
                fallback: Vec::new(),
                fallback_domain: Vec::new(),
                fallback_ip: Vec::new(),
                fallback_lazy: false,
                policy: Arc::new(Vec::new()),
                cache_algorithm: algorithm,
                cache_size: 2,
                ipv6_timeout: Duration::ZERO,
                tasks: concord_common::Tasks::current(Default::default(), Default::default()),
            },
            Arc::new(Sink::default()),
        );
        let hosts = ["a.test", "b.test", "c.test"];
        let queries = hosts.map(|host| question(host, RecordType::A).unwrap());
        let keys = queries.map(|query| msg::cache_key(msg::first_query(&query).unwrap()));
        let put = |key: &String| {
            let mut answer = question("x.test", RecordType::A).unwrap();
            answer.add_answer(hickory_proto::rr::Record::from_rdata(
                Name::from_ascii("x.test.").unwrap(),
                60,
                RData::A(A::new(10, 0, 0, 1)),
            ));
            let entry = Entry {
                msg: Arc::new(answer),
                expire: Instant::now() + Duration::from_secs(60),
                upstream: Arc::from(""),
            };
            lock(&group.state).cache.put(key.clone(), entry);
        };
        put(&keys[0]);
        put(&keys[1]);
        if walk {
            assert!(group.cached_ips(hosts[0], true, false).unwrap().is_ok());
            assert!(group.cached_ips(hosts[0], true, true).is_none());
        }
        put(&keys[2]);
        let state = lock(&group.state);
        keys.map(|key| state.cache.peek(&key).is_some())
    }

    #[tokio::test]
    async fn a_read_only_walk_leaves_the_lru_eviction_order() {
        let untouched = kept_after_a_read_only_walk(CacheAlgorithm::Lru, false);
        assert_eq!(untouched, [false, true, true]);
        assert_eq!(
            kept_after_a_read_only_walk(CacheAlgorithm::Lru, true),
            untouched
        );
    }

    #[tokio::test]
    async fn a_read_only_walk_leaves_the_arc_eviction_order() {
        let untouched = kept_after_a_read_only_walk(CacheAlgorithm::Arc, false);
        assert_eq!(untouched, [false, true, true]);
        assert_eq!(
            kept_after_a_read_only_walk(CacheAlgorithm::Arc, true),
            untouched
        );
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    use crate::tests::support::{Sink, deps};

    #[tokio::test]
    async fn a_resolver_caches_as_many_answers_as_the_profile_or_else_the_host_says() {
        for (configured, host, expected) in [
            (0, None, 4096),
            (-1, None, 4096),
            (0, NonZeroUsize::new(1024), 1024),
            (-1, NonZeroUsize::new(1024), 1024),
            (0, NonZeroUsize::new(1), 1),
            (77, NonZeroUsize::new(1024), 77),
            (77, None, 77),
        ] {
            let config = concord_config::dns::DnsConfig {
                cache_max_size: configured,
                ..Default::default()
            };
            let deps = crate::ResolverDeps {
                cache_entries: host,
                ..deps(&Arc::new(Sink::default()))
            };
            let resolver = crate::Resolver::new(&config, &Default::default(), deps).unwrap();
            assert_eq!(
                resolver.memory_usage().main_cache.1,
                expected,
                "{configured} {host:?}"
            );
        }
    }
}
