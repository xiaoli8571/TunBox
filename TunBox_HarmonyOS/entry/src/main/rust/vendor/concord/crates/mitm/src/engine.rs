use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::intercept::{ConnInterceptor, InterceptFlow, Offer, UpstreamDialer};
use concord_common::mesh::Refused;
use concord_common::sync::lock;
use concord_common::{BoxStream, CoreEvent, EventSink, ScriptNotification};
use concord_config::mitm::ScriptKind;
use concord_tls::{ClientConfig, TlsError, TrustStore};
use rustls::AlertDescription;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::body_pool::{BodyLease, BodyPool};
use crate::ca::Authority;
use crate::capture::CaptureStore;
use crate::clienthello::{Alpn, ClientHello, Peeker, RECORD_TYPE_HANDSHAKE, peek_client_hello};
use crate::config::Config;
use crate::cron::LocalClock;
use crate::leave::{Authorization, Section};
use crate::limits::{
    JqGate, PRESSURE_NO_SCRIPTS, PRESSURE_RELAY, Pressure, ScriptPermit, ScriptPool,
};
use crate::script::{Script, ScriptError, ScriptHost, ScriptInvocation, ScriptResult};
use crate::session::{Scheme, Session};
use crate::target::{HTTP_PORT, HTTPS_PORT};
use crate::task::Tasks;

const FIRST_BYTE_WAIT: Duration = Duration::from_secs(5);
const HEAD_WAIT: Duration = Duration::from_secs(10);
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);
const QUIC_CACHE_SIZE: usize = 4096;
const HTTP_METHODS: [&[u8]; 8] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
];

pub(crate) const ALPN_HTTP1: &str = "http/1.1";
pub(crate) const ALPN_H2: &str = "h2";

/// What every engine of a process shares: the CA, the captures and the host's
/// services. It outlives the configs.
pub(crate) struct Shared {
    pub authority: Arc<Authority>,
    pub captures: Arc<CaptureStore>,
    pub pressure: Arc<Pressure>,
    pub trust: Arc<ArcSwap<TrustStore>>,
    pub dialer: Arc<dyn UpstreamDialer>,
    pub scripts: Arc<ScriptHost>,
    pub clock: Arc<dyn LocalClock>,
    pub events: Arc<dyn EventSink>,
    pub script_pool: ScriptPool,
    /// Cross-reload gate for dedicated `"mitm-jq"` OS threads: a timed-out thread keeps its permit
    /// until it exits, even after a reload tightens the limit.
    pub jq: JqGate,
    /// Cross-reload dynamic byte budget shared across winding-down and active engines.
    pub bodies: Arc<BodyPool>,
}

#[derive(Default)]
struct QuicCache {
    drops: HashMap<(IpAddr, u16), bool>,
}

impl QuicCache {
    fn get(&self, key: &(IpAddr, u16)) -> Option<bool> {
        self.drops.get(key).copied()
    }

    fn set(&mut self, key: (IpAddr, u16), drop: bool) {
        if self.drops.len() >= QUIC_CACHE_SIZE {
            self.drops.clear();
        }
        self.drops.insert(key, drop);
    }
}

pub(crate) struct Core {
    pub config: Config,
    /// What `config` lets decrypt.
    section: Section,
    pub shared: Arc<Shared>,
    /// Where this section's sessions, scripts and schedule run; the engine stops them.
    pub tasks: concord_common::Tasks,
    /// Cancelled once another section's engine takes over or MITM is turned off: each
    /// session finishes the requests it is serving and takes no new one.
    pub replaced: CancellationToken,
    sessions: AtomicUsize,
    quic: Mutex<QuicCache>,
    trust: Arc<TrustStore>,
    client_h2: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
    client_h1: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
    unverified_h2: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
    unverified_h1: OnceLock<Result<Arc<ClientConfig>, Arc<TlsError>>>,
}

pub(crate) struct SessionSlot {
    core: Arc<Core>,
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.core.sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) fn host_of(flow: &InterceptFlow) -> String {
    match (flow.domain(), flow.dst_ip) {
        ("", Some(ip)) => ip.to_string(),
        (domain, _) => domain.to_string(),
    }
}

/// Formats `ip` into a stack buffer (RFC 4291 IPv6 text form is at most 45 bytes).
fn fmt_ip(ip: std::net::IpAddr, buf: &mut [u8; 45]) -> &str {
    use std::io::Write as _;
    let mut cur = io::Cursor::new(&mut buf[..]);
    let _ = write!(cur, "{ip}");
    let len = cur.position() as usize;
    std::str::from_utf8(&buf[..len]).unwrap_or_default()
}

fn looks_like_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| data.starts_with(method))
}

fn may_become_http(data: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|method| method.starts_with(data))
}

fn refused_certificate(err: &io::Error) -> bool {
    let Some(rustls::Error::AlertReceived(alert)) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return false;
    };
    matches!(
        alert,
        AlertDescription::BadCertificate
            | AlertDescription::UnsupportedCertificate
            | AlertDescription::CertificateRevoked
            | AlertDescription::CertificateExpired
            | AlertDescription::CertificateUnknown
            | AlertDescription::UnknownCA
    )
}

impl Core {
    pub fn client_protocols(&self) -> &'static [&'static str] {
        if self.config.h2 {
            &[ALPN_H2, ALPN_HTTP1]
        } else {
            &[ALPN_HTTP1]
        }
    }

    /// The TLS client for a server, which checks its certificate unless the switch or the
    /// list of hosts it is skipped for says otherwise.
    pub fn client_config(
        &self,
        protocols: &[&str],
        host: &str,
        port: u16,
    ) -> io::Result<Arc<ClientConfig>> {
        let skip = self.config.skip_server_cert_verify
            || self.config.skip_verify_hosts.matches(host, port);
        let slot = match (protocols.contains(&ALPN_H2), skip) {
            (true, false) => &self.client_h2,
            (false, false) => &self.client_h1,
            (true, true) => &self.unverified_h2,
            (false, true) => &self.unverified_h1,
        };
        slot.get_or_init(|| {
            concord_tls::http_client_config(self.trust.clone(), skip, protocols).map_err(Arc::new)
        })
        .clone()
        .map_err(io::Error::other)
    }

    /// Fast check for whether TLS decryption currently has the leave, avoiding `Arc<Ca>` clone.
    fn has_authority(&self) -> bool {
        self.shared.authority.may_decrypt(&self.section)
    }

    /// The CA decrypted connections are signed with and the leave to use it, `None` while
    /// TLS is not to be decrypted.
    pub fn authority(&self) -> Option<Authorization> {
        self.shared.authority.authorize(&self.section)
    }

    /// Runs for every TCP connection, so it has to be cheap. Without TLS
    /// decryption only plain HTTP is offered, which never runs on 443.
    pub fn match_tcp(&self, flow: &InterceptFlow) -> bool {
        if flow.is_own()
            || self.shared.pressure.level() >= PRESSURE_RELAY
            || !self.config.sources.allows(flow.meta.src.ip())
        {
            return false;
        }
        let hosts = &self.config.hosts;
        let port = flow.port;
        let domain = flow.domain();
        if port == HTTP_PORT && (self.config.plain_http || self.shared.dialer.reads_http(flow)) {
            return match (domain, flow.dst_ip) {
                ("", Some(ip)) => {
                    let mut buf = [0u8; 45];
                    !hosts.excludes(fmt_ip(ip, &mut buf), port)
                }
                (domain, _) => !hosts.excludes(domain, port),
            };
        }
        if port == HTTPS_PORT && !self.has_authority() {
            return false;
        }
        if !domain.is_empty() {
            return if flow.name.is_sniffed() {
                hosts.matches_sniffed(domain, port)
            } else {
                hosts.matches(domain, port)
            };
        }
        let Some(ip) = flow.dst_ip else {
            return false;
        };
        if port == HTTPS_PORT && hosts.includes_any() {
            return true;
        }
        let mut buf = [0u8; 45];
        hosts.matches(fmt_ip(ip, &mut buf), port)
    }

    pub fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        if !self.config.auto_quic_block
            || self.shared.pressure.level() >= PRESSURE_RELAY
            || !self.has_authority()
            || !self.config.sources.allows(flow.meta.src.ip())
        {
            return false;
        }
        let (None, Some(ip)) = (flow.name.rule(), flow.dst_ip) else {
            return self.config.hosts.matches(flow.domain(), flow.port);
        };
        let key = (ip, flow.port);
        let cached = lock(&self.quic).get(&key);
        if let Some(drop) = cached {
            return drop;
        }
        let host = host_of(flow);
        let drop = self.config.hosts.matches(&host, flow.port);
        lock(&self.quic).set(key, drop);
        if drop {
            tracing::debug!(
                "[MITM] drop UDP to {host}:{}, its client falls back to TCP",
                flow.port
            );
        }
        drop
    }

    #[cfg(test)]
    pub(crate) fn open_sessions(&self) -> usize {
        self.sessions.load(Ordering::Relaxed)
    }

    /// Leaves a connection past the session limit to the tunnel.
    pub fn enter_session(self: &Arc<Self>) -> Option<SessionSlot> {
        let limit = self.config.limits.max_sessions;
        if self.sessions.fetch_add(1, Ordering::Relaxed) + 1 > limit && limit > 0 {
            self.sessions.fetch_sub(1, Ordering::Relaxed);
            tracing::debug!("[MITM] {limit} sessions are open, a new one is relayed as is");
            return None;
        }
        Some(SessionSlot { core: self.clone() })
    }

    pub(crate) fn check_script_pressure(&self, kind: ScriptKind) -> Result<(), &'static str> {
        match kind {
            // Skipping a routing script could bypass what it rejects.
            ScriptKind::Rule | ScriptKind::Dns => return Ok(()),
            ScriptKind::HttpRequest
            | ScriptKind::HttpResponse
            | ScriptKind::Cron
            | ScriptKind::Event
            | ScriptKind::Generic => {}
        }
        if self.shared.pressure.level() >= PRESSURE_NO_SCRIPTS {
            return Err("scripts are paused, memory is short");
        }
        Ok(())
    }

    pub async fn invoke(
        &self,
        script: &Script,
        mut invocation: ScriptInvocation,
    ) -> Result<(ScriptResult, Arc<ScriptPermit>), ScriptError> {
        let deadline = Instant::now() + script.timeout;
        let Some(slot) = self.shared.script_pool.enter(script.timeout).await else {
            return Err(ScriptError("every script slot stayed taken".to_string()));
        };
        self.check_script_pressure(script.kind)
            .map_err(|reason| ScriptError(reason.into()))?;
        invocation.name.clone_from(&script.name);
        invocation.path.clone_from(&script.path);
        invocation.kind = script.kind.name().to_string();
        invocation.argument.clone_from(&script.argument);
        invocation.body_mode = script.body_mode;
        invocation.full_header = script.full_header;
        invocation.max_body_size = self.config.limits.max_body_size;
        invocation.memory_limit = slot.memory_limit();
        let slot = Arc::new(slot);
        invocation.permit = Some(slot.clone());
        invocation.input_pool = Some(self.shared.bodies.clone());
        invocation.trust = Some(self.trust.clone());
        let events = self.shared.events.clone();
        let (connection, exchange) = (invocation.connection, invocation.exchange);
        invocation.notify = Some(Arc::new(move |mut notice: ScriptNotification| {
            if events.enabled() {
                notice.connection = connection;
                notice.exchange = exchange;
                events.publish(CoreEvent::ScriptNotification(notice));
            }
        }));
        match timeout_at(deadline, script.program.run(invocation)).await {
            // The slot bounds what was returned until the caller has taken it.
            Ok(result) => result.map(|result| (result, slot)),
            Err(_) => Err(ScriptError("the script ran out of time".to_string())),
        }
    }
}

/// The engine of one `mitm` section. The host keeps it while the section stays the same.
pub struct MitmEngine {
    pub(crate) core: Arc<Core>,
    pub(crate) tasks: Arc<Tasks>,
    /// Tells this engine's scripts from those of every engine before it.
    pub(crate) generation: u64,
}

impl MitmEngine {
    pub(crate) fn new(
        config: Config,
        shared: Arc<Shared>,
        trust: Arc<TrustStore>,
        tasks: concord_common::Tasks,
    ) -> MitmEngine {
        shared
            .authority
            .set_cache_size(config.limits.certificate_cache);
        shared.captures.limit(
            config.limits.capture_entries,
            config.limits.capture_bytes,
            config.limits.max_body_size,
        );
        let limits = config.limits;
        shared
            .script_pool
            .configure(limits.script_memory as usize, limits.script_concurrency);
        shared.jq.slots.set_limit(limits.script_concurrency);
        shared
            .bodies
            .set_limit(usize::try_from(limits.body_buffer).unwrap_or(1));
        let core = Arc::new(Core {
            section: Section::of(config.decrypt_tls, &config.ca_fingerprint),
            config,
            shared,
            trust,
            tasks,
            replaced: CancellationToken::new(),
            sessions: AtomicUsize::new(0),
            quic: Mutex::default(),
            client_h2: OnceLock::new(),
            client_h1: OnceLock::new(),
            unverified_h2: OnceLock::new(),
            unverified_h1: OnceLock::new(),
        });
        static ENGINES: AtomicU64 = AtomicU64::new(0);
        MitmEngine {
            core,
            tasks: Arc::default(),
            generation: ENGINES.fetch_add(1, Ordering::Relaxed) + 1,
        }
    }

    /// Lets its sessions finish what they serve and close, as [Core::replaced] says.
    pub(crate) fn wind_down(&self) {
        self.core.replaced.cancel();
    }

    pub fn config(&self) -> &Config {
        &self.core.config
    }

    pub(crate) fn trusts(&self, store: &Arc<TrustStore>) -> bool {
        Arc::ptr_eq(&self.core.trust, store)
    }

    pub(crate) fn trust_store(&self) -> Arc<TrustStore> {
        self.core.trust.clone()
    }

    pub fn match_tcp(&self, flow: &InterceptFlow) -> bool {
        self.core.match_tcp(flow)
    }

    async fn offer_tls(
        &self,
        flow: &InterceptFlow,
        mut peeker: Peeker,
        deadline: Instant,
    ) -> Offer {
        let core = &self.core;
        if !core.has_authority() {
            return declined(peeker);
        }
        let protocols = core.client_protocols();
        let Some(hello) = read_hello(flow, &mut peeker, protocols, deadline).await else {
            return declined(peeker);
        };
        let mut flow = flow.clone();
        let server_name = if hello.server_name.is_empty() {
            host_of(&flow)
        } else {
            flow.name.sniff_unnamed(&hello.server_name);
            hello.server_name.clone()
        };
        if !core.config.hosts.matches_sniffed(&server_name, flow.port) {
            return declined(peeker);
        }
        if hello.alpn == Alpn::Unserved {
            tracing::debug!("[MITM] {server_name} offers no protocol served here, relayed as is");
            return declined(peeker);
        }
        let Some(slot) = core.enter_session() else {
            return declined(peeker);
        };
        let session = Session::new(
            core.clone(),
            Scheme::Https,
            server_name.clone(),
            flow.clone(),
        );
        if let Err(err) = session.connect().await {
            return unconnected(&flow, &server_name, peeker, &err);
        }
        // Taken only now, so trust withdrawn while the hello and the upstream were awaited holds.
        let Some(authorized) = core.authority() else {
            session.release();
            return declined(peeker);
        };
        let ca = &authorized.ca;
        let deadline = Instant::now() + ACCEPT_TIMEOUT;
        let handshake = async {
            let signing = ca.server_config_async(&server_name, protocols, &core.tasks);
            let config = match timeout_at(deadline, signing).await {
                Ok(Ok(config)) => config,
                Ok(Err(err)) => {
                    tracing::debug!("[MITM] no certificate for {server_name}: {err}");
                    return None;
                }
                Err(_) => {
                    tracing::debug!(
                        "[MITM] certificate for {} ({server_name}) timed out",
                        flow.meta.src
                    );
                    return None;
                }
            };
            let io = peeker.into_replay();
            Some(timeout_at(deadline, TlsAcceptor::from(config).accept(io)).await)
        };
        let handshake = authorized.revoked.run_until_cancelled(handshake).await;
        let Some(accepted) = authorized.admits(handshake) else {
            tracing::debug!("[MITM] trust was withdrawn while {server_name} was in handshake");
            session.release();
            return Offer::Taken;
        };
        let Some(accepted) = accepted else {
            session.release();
            return Offer::Taken;
        };
        match accepted {
            Ok(Ok(tls)) => {
                session.decrypted();
                let h2 = tls.get_ref().1.alpn_protocol() == Some(ALPN_H2.as_bytes());
                let retired = ca.retired().clone();
                return Offer::Serve(Box::pin(async move {
                    let _slot = slot;
                    session.serve_until_retired(tls, h2, &retired).await;
                }));
            }
            Ok(Err(err)) if refused_certificate(&err) => {
                session.refused();
                tracing::warn!(
                    "[MITM] {} refused the certificate for {server_name}: install the CA, or exclude the host if the app pins its certificate",
                    flow.meta.src
                );
                session.release();
            }
            Ok(Err(err)) => {
                tracing::debug!(
                    "[MITM] handshake with {} for {server_name} failed: {err}",
                    flow.meta.src
                );
                session.release();
            }
            Err(_) => {
                tracing::debug!(
                    "[MITM] handshake with {} for {server_name} timed out",
                    flow.meta.src
                );
                session.release();
            }
        }
        Offer::Taken
    }
}

enum Sniffed {
    /// A TLS record, whose ClientHello is due by the deadline.
    Tls(Instant),
    Http,
    Other,
}

/// What a connection's first bytes begin: a TLS record, an HTTP request, or neither.
async fn sniff(peeker: &mut Peeker) -> Sniffed {
    if !matches!(timeout(FIRST_BYTE_WAIT, peeker.fill(1)).await, Ok(Ok(()))) {
        return Sniffed::Other;
    }
    let deadline = Instant::now() + HEAD_WAIT;
    if peeker.buf.first() == Some(&RECORD_TYPE_HANDSHAKE) {
        return Sniffed::Tls(deadline);
    }
    let method = async {
        while !looks_like_http(&peeker.buf) {
            let more = peeker.buf.len() + 1;
            if !may_become_http(&peeker.buf) || peeker.fill(more).await.is_err() {
                return Sniffed::Other;
            }
        }
        Sniffed::Http
    };
    timeout_at(deadline, method).await.unwrap_or(Sniffed::Other)
}

/// The ClientHello due by `deadline`; `None`, logged when it is malformed, to relay as is.
async fn read_hello(
    flow: &InterceptFlow,
    peeker: &mut Peeker,
    served: &[&str],
    deadline: Instant,
) -> Option<ClientHello> {
    match timeout_at(deadline, peek_client_hello(peeker, served)).await {
        Ok(Ok(hello)) => Some(hello),
        Ok(Err(err)) => {
            tracing::debug!(
                "[MITM] {} --> {} is relayed as is: {err}",
                flow.meta.src,
                flow.meta.dst
            );
            None
        }
        Err(_) => None,
    }
}

/// A client whose first upstream failed is relayed as is, unless the joined network refused it:
/// routed again it could leave the network, so its connection ends here.
fn unconnected(flow: &InterceptFlow, server_name: &str, peeker: Peeker, err: &io::Error) -> Offer {
    if Refused::is(err) {
        tracing::debug!(
            "[MITM] {} --> {server_name} is closed, the network refused it: {err}",
            flow.meta.src
        );
        return Offer::Taken;
    }
    tracing::debug!(
        "[MITM] {} --> {server_name} is relayed as is: {err}",
        flow.meta.src
    );
    declined(peeker)
}

fn declined(peeker: Peeker) -> Offer {
    let (stream, head) = peeker.into_parts();
    Offer::Declined { stream, head }
}

#[async_trait]
impl ConnInterceptor for MitmEngine {
    async fn offer(&self, flow: &InterceptFlow, stream: BoxStream, head: Vec<u8>) -> Offer {
        let core = &self.core;
        if !core.match_tcp(flow) {
            let head = head.into();
            return Offer::Declined { stream, head };
        }
        let lease = BodyLease::empty(core.shared.bodies.clone());
        let mut peeker = Peeker::new(stream, head, lease);
        match sniff(&mut peeker).await {
            Sniffed::Tls(deadline) => return self.offer_tls(flow, peeker, deadline).await,
            Sniffed::Other => return declined(peeker),
            Sniffed::Http => {}
        }
        let Some(slot) = core.enter_session() else {
            return declined(peeker);
        };
        let session = Session::new(core.clone(), Scheme::Http, host_of(flow), flow.clone());
        let io = peeker.into_replay();
        Offer::Serve(Box::pin(async move {
            let _slot = slot;
            session.serve(io, false).await;
        }))
    }

    fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        self.core.drop_quic(flow)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[test]
    fn http_methods_are_told_by_their_first_bytes() {
        assert!(looks_like_http(b"GET / HTTP/1.1"));
        assert!(looks_like_http(b"OPTIONS *"));
        assert!(!looks_like_http(b"SSH-2.0-OpenSSH_9.9\r\n"));
        assert!(!looks_like_http(b"GE"));
    }

    fn peeker() -> (tokio::io::DuplexStream, Peeker) {
        let (far, near) = tokio::io::duplex(1 << 16);
        let lease = BodyLease::empty(BodyPool::new(1 << 20));
        (far, Peeker::new(Box::new(near), Vec::new(), lease))
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_first_byte_and_a_slow_hello_are_still_read() {
        let wire = crate::engine_tests::hello("slow.example.test", &["http/1.1"]);
        let (mut far, mut peeker) = peeker();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(4900)).await;
            far.write_all(wire.get(..1).unwrap()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(9)).await;
            far.write_all(wire.get(1..).unwrap()).await.unwrap();
            far
        });
        let Sniffed::Tls(deadline) = sniff(&mut peeker).await else {
            panic!("the first byte was not read");
        };
        let flow = crate::testing::flow("slow.example.test", 443);
        let hello = read_hello(&flow, &mut peeker, &[ALPN_HTTP1], deadline).await;
        assert_eq!(hello.unwrap().server_name, "slow.example.test");
        drop(writer.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_is_given_up_on_after_five_seconds() {
        let (_far, mut peeker) = peeker();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_no_request_starts_with_are_relayed_at_once() {
        for wire in [&b"\x00\x01"[..], b"GEX"] {
            let (mut far, mut peeker) = peeker();
            far.write_all(wire).await.unwrap();
            let started = Instant::now();
            assert!(matches!(sniff(&mut peeker).await, Sniffed::Other));
            assert_eq!(started.elapsed(), Duration::ZERO, "{wire:?}");
        }
        let (mut far, mut peeker) = peeker();
        far.write_all(b"GET").await.unwrap();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other));
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(10),
            "a method still arriving"
        );
    }

    #[test]
    fn the_quic_cache_stays_bounded() {
        let mut cache = QuicCache::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(cache.get(&(ip, 443)), None);
        cache.set((ip, 443), true);
        assert_eq!(cache.get(&(ip, 443)), Some(true));
        for port in 0..(QUIC_CACHE_SIZE as u16 + 10) {
            cache.set((ip, port), false);
        }
        assert!(cache.drops.len() <= QUIC_CACHE_SIZE);
    }
}
