use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::HttpFacts;
use concord_common::intercept::{
    ConnMark, ConnTag, HeldConn, InterceptFlow, Route, RuleLabel, UpstreamRequest,
};
use concord_common::sync::lock;
use concord_common::{BoxStream, ConnStep, Tasks};
use hyper::client::conn::{http1 as client1, http2 as client2};
use hyper::server::conn::{http1 as server1, http2 as server2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_util::future::FutureExt as _;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::body::Body;
use crate::capture::Cap;
use crate::engine::{ALPN_H2, ALPN_HTTP1, Core, HANDSHAKE_TIMEOUT};
use crate::script::ScriptDial;

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_IDLE_PER_HOST: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheme {
    Http,
    Https,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PoolKey {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// The chain a request routed on its own leaves through; none when the session's
    /// route holds for it.
    pub route: Option<Arc<[Arc<str>]>>,
}

/// A request's own route, still to be dialed, and what it was decided on.
pub(crate) struct Routed {
    pub route: Option<Route>,
    pub http: Arc<HttpFacts>,
}

pub(crate) enum Sender {
    H1(client1::SendRequest<Body>),
    H2(client2::SendRequest<Body>),
}

pub(crate) struct UpConn {
    pub sender: Sender,
    pub conn: Option<Arc<ConnTag>>,
    pub hop: Arc<Hop>,
}

/// The route a connection was dialed by.
#[derive(Debug)]
pub(crate) struct Hop {
    pub chain: Arc<[Arc<str>]>,
    pub rule: Option<RuleLabel>,
}

impl Hop {
    fn of(route: &Route) -> Arc<Hop> {
        Arc::new(Hop {
            chain: route.chain.clone(),
            rule: route.rule.clone(),
        })
    }
}

impl UpConn {
    fn closed(&self) -> bool {
        match &self.sender {
            Sender::H1(sender) => sender.is_closed(),
            Sender::H2(sender) => sender.is_closed(),
        }
    }

    pub fn is_h2(&self) -> bool {
        matches!(self.sender, Sender::H2(_))
    }

    fn duplicate(&self) -> Option<UpConn> {
        match &self.sender {
            Sender::H2(sender) => Some(UpConn {
                sender: Sender::H2(sender.clone()),
                conn: self.conn.clone(),
                hop: self.hop.clone(),
            }),
            Sender::H1(_) => None,
        }
    }
}

struct Ready {
    tls: tokio_rustls::client::TlsStream<BoxStream>,
    conn: Option<Arc<ConnTag>>,
    hop: Arc<Hop>,
}

#[derive(Default)]
struct Activity {
    inflight: AtomicUsize,
    last: Mutex<Option<Instant>>,
    done: Notify,
}

pub(crate) struct ActivityGuard(Arc<Activity>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        {
            let mut last = lock(&self.0.last);
            *last = Some(Instant::now());
        }
        if self.0.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.done.notify_one();
        }
    }
}

/// Serves the decrypted requests of one client connection.
pub(crate) struct Session {
    pub core: Arc<Core>,
    pub scheme: Scheme,
    pub host: String,
    pub flow: InterceptFlow,
    pool: Mutex<HashMap<PoolKey, Vec<UpConn>>>,
    key_locks: Mutex<HashMap<PoolKey, Arc<tokio::sync::Mutex<()>>>>,
    ready: Mutex<Option<Ready>>,
    held: Mutex<Option<Arc<dyn HeldConn>>>,
    /// The upstream connection `connect` opened, which names a request not yet sent.
    opened: Mutex<Option<Arc<ConnTag>>>,
    /// The rules may route this session's requests apart, by their URL or User-Agent.
    per_request: AtomicBool,
    /// The h2 streams, upstream drivers and upgrades of this client connection. They end when
    /// it is served, when the session drops, or when the engine stops.
    tasks: Tasks,
    ended: CancellationToken,
    relays: Mutex<Vec<JoinHandle<()>>>,
    _dropped: DropGuard,
    activity: Arc<Activity>,
}

impl Session {
    pub fn new(core: Arc<Core>, scheme: Scheme, host: String, flow: InterceptFlow) -> Arc<Session> {
        let ended = core.tasks.child_token();
        let tasks = core.tasks.with_stop(ended.clone());
        let per_request = scheme == Scheme::Http && core.shared.dialer.reads_http(&flow);
        Arc::new(Session {
            core,
            scheme,
            host,
            flow,
            pool: Mutex::default(),
            key_locks: Mutex::default(),
            ready: Mutex::new(None),
            held: Mutex::new(None),
            opened: Mutex::new(None),
            per_request: AtomicBool::new(per_request),
            tasks,
            ended: ended.clone(),
            relays: Mutex::default(),
            _dropped: ended.drop_guard(),
            activity: Arc::default(),
        })
    }

    pub fn https(&self) -> bool {
        self.scheme == Scheme::Https
    }

    pub fn begin_request(&self) -> ActivityGuard {
        self.activity.inflight.fetch_add(1, Ordering::Relaxed);
        ActivityGuard(self.activity.clone())
    }

    pub fn spawn_relay(&self, relay: impl Future<Output = ()> + Send + 'static) {
        lock(&self.relays).push(self.tasks.spawn(relay));
    }

    /// The client connection's flow for the server it came for, so that it is
    /// routed as it would be undecrypted, and a copy pointed at any other
    /// address a rewrite sends a request to.
    pub fn upstream_flow(&self, host: &str, port: u16) -> InterceptFlow {
        if port == self.flow.port && host.eq_ignore_ascii_case(&self.host) {
            return self.flow.clone();
        }
        self.flow.retarget(host, port)
    }

    /// Opens the connection the first request goes out on before the client's
    /// handshake is answered: a server the rules reject, or one that cannot be
    /// reached or verified, leaves the client to the tunnel as if its host were
    /// not listed. One the joined network refuses (`Refused`) is not: routed again it
    /// could leave the network. A server rejected only until its requests are read is not
    /// dialed, and its requests are routed one by one.
    pub async fn connect(&self) -> io::Result<()> {
        let attempt = async {
            let dialer = &self.core.shared.dialer;
            let request = UpstreamRequest {
                flow: self.flow.clone(),
                hold: true,
                http: None,
            };
            let route = dialer
                .route(&request)
                .await
                .map_err(|failure| failure.error)?;
            self.per_request
                .store(route.http_pending, Ordering::Relaxed);
            if route.reject_kind().is_some() && route.http_pending {
                return Ok(());
            }
            let hop = Hop::of(&route);
            let upstream = route.dial(request).await.map_err(|failure| failure.error)?;
            let conn = upstream
                .conn
                .clone()
                .or_else(|| upstream.held.as_ref().map(|held| held.conn().clone()));
            *lock(&self.held) = upstream.held;
            lock(&self.opened).clone_from(&conn);
            let tls = self
                .tls_connect(
                    upstream.stream,
                    &self.host,
                    self.flow.port,
                    &[ALPN_H2, ALPN_HTTP1],
                )
                .await?;
            if let Some(held) = lock(&self.held).as_ref() {
                held.mark(ConnStep::TargetTls);
            }
            *lock(&self.ready) = Some(Ready { tls, conn, hop });
            Ok(())
        };
        let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        if result.is_err() {
            self.release();
        }
        result
    }

    /// The connection `connect` opened, when a request to `host` and `port` would go out on it.
    pub(crate) fn opened_for(&self, host: &str, port: u16) -> Option<u64> {
        if self.per_request.load(Ordering::Relaxed)
            || port != self.flow.port
            || !host.eq_ignore_ascii_case(&self.host)
        {
            return None;
        }
        lock(&self.opened).as_ref().map(|conn| conn.seq)
    }

    /// Lists the connection `connect` opened as one requests are decrypted on.
    pub fn decrypted(&self) {
        self.mark(ConnMark::Decrypted);
    }

    /// Lists it as one whose client refused the certificate.
    pub fn refused(&self) {
        self.mark(ConnMark::Refused);
    }

    fn mark(&self, mark: ConnMark) {
        if let Some(held) = lock(&self.held).take() {
            held.release(mark);
        }
    }

    pub fn release(&self) {
        *lock(&self.ready) = None;
        self.mark(ConnMark::Plain);
    }

    async fn tls_connect(
        &self,
        stream: BoxStream,
        host: &str,
        port: u16,
        protocols: &[&str],
    ) -> io::Result<tokio_rustls::client::TlsStream<BoxStream>> {
        let config = self.core.client_config(protocols, host, port)?;
        let name = ServerName::try_from(host.to_string()).map_err(io::Error::other)?;
        TlsConnector::from(config).connect(name, stream).await
    }

    /// Whether a request to `host` and `port` is routed on its own: the session's route
    /// could leave it elsewhere, or it goes to a server a rewrite chose.
    pub fn routes_apart(&self, host: &str, port: u16) -> bool {
        self.per_request.load(Ordering::Relaxed)
            || (port != self.flow.port || !host.eq_ignore_ascii_case(&self.host))
                && self.core.shared.dialer.reads_http(&self.flow)
    }

    /// Shows `chain` on the exchange and lists a connection that never opened, closed at once.
    pub(crate) fn record_route(
        &self,
        cap: &Cap,
        flow: &InterceptFlow,
        chain: &[Arc<str>],
        rule: Option<&RuleLabel>,
    ) {
        cap.routed(chain, rule);
        if let Some(id) = self.core.shared.dialer.record_closed(flow, chain, rule) {
            cap.attach(Some(&id));
        }
    }

    /// Dials the server a request goes to, by the route decided for it when it has one,
    /// listing a failed dial under the exchange as a connection of its own.
    async fn dial(
        &self,
        host: &str,
        port: u16,
        cap: &Cap,
        routed: Option<&mut Routed>,
    ) -> io::Result<(BoxStream, Option<Arc<ConnTag>>, Arc<Hop>)> {
        let flow = self.upstream_flow(host, port);
        let dialer = &self.core.shared.dialer;
        let request = UpstreamRequest {
            flow: flow.clone(),
            hold: false,
            http: routed.as_ref().map(|routed| routed.http.clone()),
        };
        let route = match routed.and_then(|routed| routed.route.take()) {
            Some(route) => Ok(route),
            None => dialer.route(&request).await,
        };
        let dialed = match route {
            Ok(route) => {
                let hop = Hop::of(&route);
                route.dial(request).await.map(|upstream| (upstream, hop))
            }
            Err(failure) => Err(failure),
        };
        match dialed {
            Ok((upstream, hop)) => Ok((upstream.stream, upstream.conn, hop)),
            Err(failure) => {
                if !failure.chain.is_empty() {
                    self.record_route(cap, &flow, &failure.chain, failure.rule.as_ref());
                }
                Err(failure.error)
            }
        }
    }

    fn key_lock(&self, key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = lock(&self.key_locks);
        match locks.get(key) {
            Some(held) => held.clone(),
            None => locks.entry(key.clone()).or_default().clone(),
        }
    }

    fn take_ready(&self, key: &PoolKey, http1: bool) -> Option<Ready> {
        let mut slot = lock(&self.ready);
        let ready = slot.as_ref()?;
        let negotiated_h2 = ready.tls.get_ref().1.alpn_protocol() == Some(ALPN_H2.as_bytes());
        let fits = key.https
            && key.port == self.flow.port
            && key.host.eq_ignore_ascii_case(&self.host)
            && key
                .route
                .as_ref()
                .is_none_or(|chain| *chain == ready.hop.chain)
            && !(http1 && negotiated_h2);
        if fits { slot.take() } else { None }
    }

    /// A connection to the server of `key`: an idle one, the one dialed ahead,
    /// or a new one. HTTP/2 is offered unless the request that needs it is an upgrade.
    pub async fn connection_for(
        &self,
        key: &PoolKey,
        http1: bool,
        cap: &Cap,
        routed: Option<&mut Routed>,
    ) -> io::Result<(UpConn, bool)> {
        let guard = self.key_lock(key);
        let _serialized = guard.lock().await;
        if let Some(found) = self.pooled(key, http1) {
            cap.attach(found.conn.as_ref());
            cap.routed(&found.hop.chain, found.hop.rule.as_ref());
            return Ok((found, true));
        }
        if let Some(ready) = self.take_ready(key, http1) {
            let h2 = ready.tls.get_ref().1.alpn_protocol() == Some(ALPN_H2.as_bytes());
            let conn = self.start(ready.tls, h2, ready.conn, ready.hop).await?;
            return Ok(self.register(key, conn, cap));
        }
        let (stream, upstream, hop) = self.dial(&key.host, key.port, cap, routed).await?;
        cap.attach(upstream.as_ref());
        let conn = if key.https {
            let protocols: &[&str] = if http1 {
                &[ALPN_HTTP1]
            } else {
                &[ALPN_H2, ALPN_HTTP1]
            };
            let handshake = self.tls_connect(stream, &key.host, key.port, protocols);
            let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))?;
            let h2 = tls.get_ref().1.alpn_protocol() == Some(ALPN_H2.as_bytes());
            self.start(tls, h2, upstream, hop).await?
        } else {
            self.start(stream, false, upstream, hop).await?
        };
        Ok(self.register(key, conn, cap))
    }

    fn register(&self, key: &PoolKey, conn: UpConn, cap: &Cap) -> (UpConn, bool) {
        cap.attach(conn.conn.as_ref());
        cap.routed(&conn.hop.chain, conn.hop.rule.as_ref());
        if let Some(shared) = conn.duplicate() {
            lock(&self.pool)
                .entry(key.clone())
                .or_default()
                .push(shared);
        }
        (conn, false)
    }

    fn pooled(&self, key: &PoolKey, http1: bool) -> Option<UpConn> {
        let mut pool = lock(&self.pool);
        let entries = pool.get_mut(key)?;
        entries.retain(|conn| !conn.closed());
        if !http1
            && let Some(shared) = entries
                .iter()
                .find(|conn| conn.is_h2())
                .and_then(UpConn::duplicate)
        {
            return Some(shared);
        }
        let at = entries.iter().position(|conn| match &conn.sender {
            Sender::H1(sender) => sender.is_ready(),
            Sender::H2(_) => false,
        })?;
        Some(entries.swap_remove(at))
    }

    /// An HTTP/1 connection goes back once its response head is in.
    pub fn give_back(&self, key: PoolKey, conn: UpConn) {
        if conn.is_h2() || conn.closed() {
            return;
        }
        let mut pool = lock(&self.pool);
        let entries = pool.entry(key).or_default();
        entries.retain(|other| !other.closed());
        if entries.iter().filter(|other| !other.is_h2()).count() < MAX_IDLE_PER_HOST {
            entries.push(conn);
        }
    }

    async fn start<S>(
        &self,
        io: S,
        h2: bool,
        conn: Option<Arc<ConnTag>>,
        hop: Arc<Hop>,
    ) -> io::Result<UpConn>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let sender = if h2 {
            let (sender, conn) = client2::Builder::new(self.tasks.clone())
                .handshake(TokioIo::new(io))
                .await
                .map_err(io::Error::other)?;
            self.tasks.spawn(async move {
                let _ = conn.await;
            });
            Sender::H2(sender)
        } else {
            let (sender, conn) = client1::Builder::new()
                .title_case_headers(true)
                .handshake(TokioIo::new(io))
                .await
                .map_err(io::Error::other)?;
            self.tasks.spawn(async move {
                let _ = conn.with_upgrades().await;
            });
            Sender::H1(sender)
        };
        Ok(UpConn { sender, conn, hop })
    }

    /// Serves the client connection until it closes, it sits idle or its engine is replaced.
    pub async fn serve<S>(self: &Arc<Self>, io: S, h2: bool)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.carry(io, h2).await;
        self.finish();
    }

    /// [`serve`](Self::serve), also ended, relays included, once the CA it decrypts under is
    /// retired.
    pub async fn serve_until_retired<S>(
        self: &Arc<Self>,
        io: S,
        h2: bool,
        retired: &CancellationToken,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.carry(io, h2).with_cancellation_token(retired).await;
        self.finish();
    }

    /// Drives the connection, then waits for the hijacked ones (WebSockets) still being relayed.
    async fn carry<S>(self: &Arc<Self>, io: S, h2: bool)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let this = self.clone();
        let service = service_fn(move |request| {
            let session = this.clone();
            // Counted as hyper takes the request: an h2 stream task first runs later, and
            // `idle_watch` must not find the connection idle in between.
            let guard = session.begin_request();
            session.handle(request, guard)
        });
        let idle = idle_watch(self.activity.clone());
        let replaced = &self.core.replaced;
        if h2 {
            let conn = server2::Builder::new(self.tasks.clone())
                .timer(TokioTimer::new())
                .serve_connection(TokioIo::new(io), service);
            tokio::pin!(conn);
            drive(conn, |conn| conn.graceful_shutdown(), idle, replaced).await;
        } else {
            let conn = server1::Builder::new()
                // hyper's head timer also runs while a kept-alive connection waits for its next
                // request; `idle_watch` bounds both, as for h2, since a partial head is no activity.
                .header_read_timeout(None)
                .title_case_headers(true)
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades();
            tokio::pin!(conn);
            drive(conn, |conn| conn.graceful_shutdown(), idle, replaced).await;
        }
        let relays = std::mem::take(&mut *lock(&self.relays));
        for relay in relays {
            let _ = relay.await;
        }
    }

    fn finish(&self) {
        self.ended.cancel();
        lock(&self.pool).clear();
        self.release();
    }
}

/// Serves a client connection until it closes or `ends`. Once its engine is replaced, the
/// requests under way finish (an h2 client is sent GOAWAY) and the connection closes.
async fn drive<C>(
    mut conn: Pin<&mut C>,
    shutdown: impl FnOnce(Pin<&mut C>),
    ends: impl Future<Output = ()>,
    replaced: &CancellationToken,
) where
    C: Future<Output = Result<(), hyper::Error>>,
{
    tokio::pin!(ends);
    tokio::select! {
        result = conn.as_mut() => return log_end(result),
        () = &mut ends => return,
        () = replaced.cancelled() => shutdown(conn.as_mut()),
    }
    tokio::select! {
        result = conn => log_end(result),
        () = ends => {}
    }
}

fn log_end(result: Result<(), hyper::Error>) {
    if let Err(err) = result {
        tracing::debug!("[MITM] client connection ended: {err}");
    }
}

async fn idle_watch(activity: Arc<Activity>) {
    let mut started = None;
    loop {
        if activity.inflight.load(Ordering::Acquire) > 0 {
            activity.done.notified().await;
            continue;
        }
        let now = Instant::now();
        let since = lock(&activity.last).unwrap_or_else(|| *started.get_or_insert(now));
        let deadline = since + IDLE_TIMEOUT;
        if now >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

pub(crate) struct SessionDial {
    pub session: Arc<Session>,
}

#[async_trait]
impl ScriptDial for SessionDial {
    async fn dial(&self, host: &str, port: u16) -> io::Result<BoxStream> {
        let flow = self.session.upstream_flow(host, port);
        self.session
            .core
            .shared
            .dialer
            .dial(UpstreamRequest {
                flow,
                hold: false,
                http: None,
            })
            .await
            .map(|upstream| upstream.stream)
            .map_err(|failure| failure.error)
    }

    fn tasks(&self) -> Tasks {
        self.session.tasks.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_activity_ends_even_after_a_holder_poisoned_its_clock() {
        let activity = Arc::new(Activity::default());
        activity.inflight.fetch_add(1, Ordering::Relaxed);
        let guard = ActivityGuard(activity.clone());
        concord_test_support::poison(&activity.last);
        drop(guard);
        assert_eq!(activity.inflight.load(Ordering::Relaxed), 0);
        assert!(lock(&activity.last).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_watch_waits_for_long_inflight_requests_then_expires_at_idle_timeout() {
        let activity = Arc::new(Activity::default());
        activity.inflight.fetch_add(1, Ordering::AcqRel);
        let guard = ActivityGuard(activity.clone());
        let watch = tokio::spawn(idle_watch(activity));
        tokio::task::yield_now().await;

        tokio::time::advance(IDLE_TIMEOUT * 2).await;
        tokio::task::yield_now().await;
        assert!(
            !watch.is_finished(),
            "inflight request must keep session alive"
        );

        drop(guard);
        tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !watch.is_finished(),
            "must wait full IDLE_TIMEOUT after request ends"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), watch)
            .await
            .expect("expires at IDLE_TIMEOUT")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_watch_expires_a_session_that_never_received_a_request() {
        let activity = Arc::new(Activity::default());
        let watch = tokio::spawn(idle_watch(activity));
        tokio::task::yield_now().await;

        tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !watch.is_finished(),
            "zero-request session must stay alive until IDLE_TIMEOUT"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), watch)
            .await
            .expect("expires at IDLE_TIMEOUT")
            .unwrap();
    }
}
