use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use concord_config::listener::Hysteria2RealmServer;
use futures_util::Stream;
use regex::Regex;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use super::RealmError;
use crate::util::lock;

pub(super) const SESSION_TTL: Duration = Duration::from_secs(60);
pub(super) const REAPER_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const EVENTS_BUFFER: usize = 16;
pub(super) const MAX_PENDING: usize = 16;
pub(super) const MAX_ADDRESSES: usize = 8;
pub(super) const NONCE_HEX_LEN: usize = 32;
pub(super) const OBFS_HEX_LEN: usize = 64;

pub(super) struct SessionEvent {
    pub(super) kind: &'static str,
    pub(super) data: Value,
}

struct Session {
    id: String,
    addresses: Vec<String>,
    expires: Instant,
    events_tx: mpsc::Sender<SessionEvent>,
    /// Held here whenever no [`Subscription`] has it.
    events_rx: Option<mpsc::Receiver<SessionEvent>>,
    done: CancellationToken,
    client_ip: String,
    pending: HashMap<String, oneshot::Sender<Vec<String>>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.done.cancel();
    }
}

/// A session is open exactly while it is in this table, keyed by realm name.
type Realms = HashMap<String, Session>;

fn session<'a>(
    realms: &'a mut Realms,
    realm_id: &str,
    session_id: &str,
) -> Option<&'a mut Session> {
    realms
        .get_mut(realm_id)
        .filter(|sess| verify_slices_are_equal(session_id.as_bytes(), sess.id.as_bytes()).is_ok())
}

fn unexpired_session<'a>(
    realms: &'a mut Realms,
    realm_id: &str,
    session_id: &str,
    now: Instant,
) -> Result<&'a mut Session, RealmError> {
    session(realms, realm_id, session_id)
        .filter(|sess| now <= sess.expires)
        .ok_or(RealmError::InvalidSessionToken)
}

pub(super) struct RealmState {
    realms: Mutex<Realms>,
    /// The listener's configuration less its TLS; a reload keeps the state only while this
    /// is unchanged.
    pub(super) settings: Hysteria2RealmServer,
    pattern: Regex,
}

impl RealmState {
    pub(super) fn new(settings: Hysteria2RealmServer) -> Result<Self, regex::Error> {
        let pattern = Regex::new(&settings.realm_name_pattern)?;
        Ok(RealmState {
            realms: Mutex::default(),
            settings,
            pattern,
        })
    }

    pub(super) fn valid_realm_id(&self, id: &str) -> bool {
        self.pattern.is_match(id)
    }

    pub(super) fn check_realm_token(&self, token: &str) -> bool {
        let expected = self.settings.token.as_bytes();
        !expected.is_empty() && verify_slices_are_equal(token.as_bytes(), expected).is_ok()
    }

    pub(super) fn register(
        &self,
        realm_id: String,
        addresses: Vec<String>,
        client_ip: String,
        now: Instant,
    ) -> Result<String, RealmError> {
        let mut realms = lock(&self.realms);
        if realms.contains_key(&realm_id) {
            return Err(RealmError::RealmTaken);
        }
        let limit = self.settings.max_realms;
        if limit > 0 && realms.len() >= limit {
            return Err(RealmError::RealmLimit);
        }
        let ip_limit = self.settings.max_realms_per_ip;
        let of_ip = realms.values().filter(|sess| sess.client_ip == client_ip);
        if ip_limit > 0 && of_ip.take(ip_limit).count() == ip_limit {
            return Err(RealmError::IpLimit);
        }
        let id = rand_token();
        let (events_tx, events_rx) = mpsc::channel(EVENTS_BUFFER);
        realms.insert(
            realm_id,
            Session {
                id: id.clone(),
                addresses,
                expires: now + SESSION_TTL,
                events_tx,
                events_rx: Some(events_rx),
                done: CancellationToken::new(),
                client_ip,
                pending: HashMap::new(),
            },
        );
        Ok(id)
    }

    pub(super) fn authorize(
        &self,
        realm_id: &str,
        session_id: &str,
        now: Instant,
    ) -> Result<(), RealmError> {
        unexpired_session(&mut lock(&self.realms), realm_id, session_id, now).map(|_| ())
    }

    pub(super) fn deregister(
        &self,
        realm_id: &str,
        session_id: &str,
        now: Instant,
    ) -> Result<(), RealmError> {
        let mut realms = lock(&self.realms);
        unexpired_session(&mut realms, realm_id, session_id, now)?;
        realms.remove(realm_id);
        Ok(())
    }

    /// Renews a session that [`Self::authorize`] admitted before the body was read, even
    /// if its TTL has passed since and the reaper has not run.
    pub(super) fn heartbeat(
        &self,
        realm_id: &str,
        session_id: &str,
        addresses: Option<Vec<String>>,
        now: Instant,
    ) -> Result<(), RealmError> {
        let mut realms = lock(&self.realms);
        let sess =
            session(&mut realms, realm_id, session_id).ok_or(RealmError::InvalidSessionToken)?;
        sess.expires = now + SESSION_TTL;
        if let Some(addrs) = addresses {
            sess.addresses = addrs;
        }
        let _ = sess.events_tx.try_send(SessionEvent {
            kind: "heartbeat_ack",
            data: json!({ "ttl": SESSION_TTL.as_secs() }),
        });
        Ok(())
    }

    /// Subscribes to a session's SSE channel. A single active events stream owns the
    /// receiver; a second concurrent call replaces it with a fresh channel so the previous
    /// stream closes cleanly (deliberate difference from mihomo, where concurrent `/events`
    /// streams compete on one channel; see `.agents/reference-choices.md`).
    pub(super) fn subscribe(
        self: &Arc<Self>,
        realm_id: &str,
        session_id: &str,
        now: Instant,
    ) -> Result<Subscription, RealmError> {
        let (rx, done) = {
            let mut realms = lock(&self.realms);
            let sess = unexpired_session(&mut realms, realm_id, session_id, now)?;
            let rx = sess.events_rx.take().unwrap_or_else(|| {
                let (tx, rx) = mpsc::channel(EVENTS_BUFFER);
                sess.events_tx = tx;
                rx
            });
            (rx, sess.done.clone())
        };
        Ok(Subscription {
            state: self.clone(),
            realm_id: realm_id.to_owned(),
            session_id: session_id.to_owned(),
            rx: Some(rx),
            closed: Box::pin(done.cancelled_owned()),
        })
    }

    pub(super) fn start_connect(
        &self,
        realm_id: &str,
        client_addresses: Vec<String>,
        nonce: &str,
        obfs: &str,
        now: Instant,
    ) -> Result<PendingConnect, RealmError> {
        let punch = SessionEvent {
            kind: "punch",
            data: json!({
                "addresses": client_addresses,
                "nonce": nonce,
                "obfs": obfs,
            }),
        };
        let (tx, reply) = oneshot::channel();
        let addresses = {
            let mut realms = lock(&self.realms);
            let sess = realms
                .get_mut(realm_id)
                .filter(|sess| now <= sess.expires)
                .ok_or(RealmError::RealmNotFound)?;
            // An attempt nobody awaits any more gives up its nonce and its place here.
            sess.pending.retain(|_, tx| !tx.is_closed());
            if sess.pending.len() >= MAX_PENDING || sess.pending.contains_key(nonce) {
                return Err(RealmError::RateLimited(
                    "too many in-flight connect attempts",
                ));
            }
            sess.events_tx
                .try_send(punch)
                .map_err(|_| RealmError::RateLimited("server event buffer full"))?;
            sess.pending.insert(nonce.to_owned(), tx);
            sess.addresses.clone()
        };
        Ok(PendingConnect { addresses, reply })
    }

    pub(super) fn deliver_pending(
        &self,
        realm_id: &str,
        session_id: &str,
        nonce: &str,
        addresses: Vec<String>,
    ) -> Result<(), RealmError> {
        let mut realms = lock(&self.realms);
        session(&mut realms, realm_id, session_id)
            .and_then(|sess| sess.pending.remove(nonce))
            .and_then(|tx| tx.send(addresses).ok())
            .ok_or(RealmError::AttemptNotFound)
    }

    pub(super) fn reap_expired(&self, now: Instant) {
        lock(&self.realms).retain(|_, sess| now <= sess.expires);
    }

    pub(super) fn close_all(&self) {
        lock(&self.realms).clear();
    }
}

/// A session's events stream. It ends once the session is removed, dropping what is still
/// buffered; dropped earlier, it hands the receiver back unless a later subscription has
/// replaced the channel.
pub(super) struct Subscription {
    state: Arc<RealmState>,
    realm_id: String,
    session_id: String,
    rx: Option<mpsc::Receiver<SessionEvent>>,
    closed: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Stream for Subscription {
    type Item = SessionEvent;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<SessionEvent>> {
        if self.closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        match self.rx.as_mut() {
            Some(rx) => rx.poll_recv(cx),
            None => Poll::Ready(None),
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let Some(rx) = self.rx.take() else {
            return;
        };
        let mut realms = lock(&self.state.realms);
        // The session owns the only sender, so replacement closes the old channel.
        if let Some(sess) = session(&mut realms, &self.realm_id, &self.session_id)
            && !rx.is_closed()
        {
            sess.events_rx = Some(rx);
        }
    }
}

/// A connect attempt waiting for the realm's server to answer on `reply`, which fails if
/// the session is removed first.
pub(super) struct PendingConnect {
    /// The server addresses registered when the attempt started.
    pub(super) addresses: Vec<String>,
    pub(super) reply: oneshot::Receiver<Vec<String>>,
}

fn rand_token() -> String {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes[..]);
    hex::encode(bytes)
}

pub(super) fn validate_addresses(addrs: &[String]) -> Result<(), RealmError> {
    if addrs.is_empty() {
        return Err(RealmError::BadRequest(
            "at least one address required".to_owned(),
        ));
    }
    if addrs.len() > MAX_ADDRESSES {
        return Err(RealmError::BadRequest(format!(
            "too many addresses (max {MAX_ADDRESSES})"
        )));
    }
    for addr in addrs {
        if addr.parse::<SocketAddr>().is_err() {
            return Err(RealmError::BadRequest(format!("invalid address: {addr}")));
        }
    }
    Ok(())
}

pub(super) fn validate_hex(name: &str, value: &str, length: usize) -> Result<(), RealmError> {
    if value.len() != length {
        return Err(RealmError::BadRequest(format!(
            "{name} must be {length} hex characters"
        )));
    }
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RealmError::BadRequest(format!("{name} must be valid hex")));
    }
    Ok(())
}

pub(super) fn extract_client_ip(header_value: Option<&str>, remote: SocketAddr) -> String {
    if let Some(raw) = header_value.filter(|s| !s.is_empty()) {
        let first = raw.split(',').next().unwrap_or(raw).trim();
        if let Ok(addr) = first.parse::<SocketAddr>() {
            return addr.ip().to_canonical().to_string();
        }
        if let Ok(ip) = first.parse::<IpAddr>() {
            return ip.to_canonical().to_string();
        }
    }
    remote.ip().to_canonical().to_string()
}
