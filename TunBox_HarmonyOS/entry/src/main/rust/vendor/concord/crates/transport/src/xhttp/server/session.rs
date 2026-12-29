use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::sync::lock;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::task::AbortOnDropHandle;

use super::super::BoxRead;
use super::SessionId;
use super::upload_queue::{PushError, UploadQueue};
use super::{ORPHAN_TIMEOUT, PRE_AUTH_SESSION_OVERHEAD};

pub(crate) struct HttpSession {
    key: SessionId,
    seq_id: u64,
    pub queue: UploadQueue,
    authenticated: AtomicBool,
}

impl HttpSession {
    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }
}

struct PreAuthEntry {
    session: Arc<HttpSession>,
    bytes: usize,
    /// Held until the session's download connects; dropping it disarms the expiry.
    orphan_timer: Option<AbortOnDropHandle<()>>,
}

impl PreAuthEntry {
    fn set_charge(&mut self, total: &mut usize, bytes: usize) {
        *total = *total - self.bytes + bytes;
        self.bytes = bytes;
    }
}

#[derive(Default)]
struct Sessions {
    next_id: u64,
    map: HashMap<SessionId, Arc<HttpSession>>,
    pre_auth: BTreeMap<u64, PreAuthEntry>,
    pre_auth_bytes: usize,
    max_packets: usize,
    max_pre_auth_bytes: usize,
}

impl Sessions {
    fn contains(&self, session: &Arc<HttpSession>) -> bool {
        self.map
            .get(&session.key)
            .is_some_and(|current| Arc::ptr_eq(current, session))
    }

    fn release(&mut self, id: u64) {
        if let Some(mut entry) = self.pre_auth.remove(&id) {
            entry.set_charge(&mut self.pre_auth_bytes, 0);
        }
    }

    fn detach(&mut self, session: &HttpSession) {
        self.map.remove(&session.key);
        self.release(session.seq_id);
    }

    fn evict(&mut self, id: u64) -> Option<Arc<HttpSession>> {
        let session = self.pre_auth.get(&id)?.session.clone();
        self.detach(&session);
        Some(session)
    }

    /// Makes room for `bytes` more, for `target` or for a new session, by evicting the oldest
    /// sessions. When evicting every session older than `target` would not be enough, `target`
    /// alone goes.
    fn make_room(
        &mut self,
        evicted: &mut Vec<Arc<HttpSession>>,
        target: Option<u64>,
        bytes: usize,
    ) -> bool {
        if let Some(remaining) = self.max_pre_auth_bytes.checked_sub(bytes) {
            if self.pre_auth_bytes <= remaining {
                return true;
            }
            let kept: usize = target.map_or(0, |id| {
                self.pre_auth
                    .range(id..)
                    .map(|(_, entry)| entry.bytes)
                    .sum()
            });
            if kept <= remaining {
                while self.pre_auth_bytes > remaining
                    && let Some((&oldest, _)) = self.pre_auth.first_key_value()
                {
                    evicted.extend(self.evict(oldest));
                }
                return true;
            }
        }
        evicted.extend(target.and_then(|id| self.evict(id)));
        false
    }

    fn charge_entry(
        &mut self,
        evicted: &mut Vec<Arc<HttpSession>>,
        id: u64,
        bytes: usize,
    ) -> Option<()> {
        self.pre_auth.get(&id)?;
        self.make_room(evicted, Some(id), bytes).then_some(())?;
        let entry = self.pre_auth.get_mut(&id)?;
        entry.set_charge(&mut self.pre_auth_bytes, entry.bytes + bytes);
        Some(())
    }

    fn insert(
        &mut self,
        evicted: &mut Vec<Arc<HttpSession>>,
        key: SessionId,
        bytes: usize,
        orphan_timer: impl FnOnce(u64) -> Option<AbortOnDropHandle<()>>,
    ) -> Option<Arc<HttpSession>> {
        let bytes = PRE_AUTH_SESSION_OVERHEAD
            .saturating_add(key.len())
            .saturating_add(bytes);
        self.make_room(evicted, None, bytes).then_some(())?;
        self.next_id = self.next_id.wrapping_add(1);
        let seq_id = self.next_id;
        let session = Arc::new(HttpSession {
            key,
            seq_id,
            queue: UploadQueue::new(self.max_packets),
            authenticated: AtomicBool::new(false),
        });
        self.map.insert(session.key.clone(), session.clone());
        let mut entry = PreAuthEntry {
            session: session.clone(),
            bytes: 0,
            orphan_timer: orphan_timer(seq_id),
        };
        entry.set_charge(&mut self.pre_auth_bytes, bytes);
        self.pre_auth.insert(seq_id, entry);
        Some(session)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectError {
    AlreadyConnected,
    BudgetTooSmall,
}

pub(crate) enum StreamUpError {
    BudgetExceeded,
    Queue(PushError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketPushError {
    Queue(PushError),
    Evicted,
    TimedOut,
}

pub(crate) struct SessionStore {
    sessions: Mutex<Sessions>,
}

impl Drop for SessionStore {
    fn drop(&mut self) {
        let sessions = std::mem::take(&mut lock(&self.sessions).map);
        for (_, session) in sessions {
            session.queue.close_discard();
        }
    }
}

impl SessionStore {
    pub(crate) fn new(max_packets: usize, max_pre_auth_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(Sessions {
                max_packets,
                max_pre_auth_bytes,
                ..Sessions::default()
            }),
        })
    }

    fn change<T>(&self, op: impl FnOnce(&mut Sessions, &mut Vec<Arc<HttpSession>>) -> T) -> T {
        let mut evicted = Vec::new();
        let result = op(&mut lock(&self.sessions), &mut evicted);
        for session in evicted {
            session.queue.close_discard();
        }
        result
    }

    /// The expiry of a session an upload created: [`ORPHAN_TIMEOUT`] from now.
    fn orphan_timer(
        self: &Arc<Self>,
        tasks: &Tasks,
    ) -> impl FnOnce(u64) -> Option<AbortOnDropHandle<()>> {
        let store = Arc::downgrade(self);
        let deadline = Instant::now() + ORPHAN_TIMEOUT;
        move |id| {
            Some(AbortOnDropHandle::new(tasks.spawn(async move {
                sleep_until(deadline).await;
                if let Some(store) = store.upgrade() {
                    store.expire(id);
                }
            })))
        }
    }

    fn expire(&self, id: u64) {
        self.change(|s, evicted| {
            let orphan = |entry: &PreAuthEntry| entry.orphan_timer.is_some();
            if s.pre_auth.get(&id).is_some_and(orphan) {
                evicted.extend(s.evict(id));
            }
        });
    }

    pub(crate) fn admit_stream_up(
        self: &Arc<Self>,
        session_id: SessionId,
        reader: BoxRead,
        tasks: &Tasks,
    ) -> Result<Arc<HttpSession>, StreamUpError> {
        let (session, waker) = self.change(|s, evicted| {
            let session = match s.map.get(&session_id) {
                Some(current) => current.clone(),
                None => s
                    .insert(evicted, session_id, 0, self.orphan_timer(tasks))
                    .ok_or(StreamUpError::BudgetExceeded)?,
            };
            let waker = session
                .queue
                .install_reader(reader)
                .map_err(StreamUpError::Queue)?;
            Ok((session, waker))
        })?;
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(session)
    }

    pub(crate) fn connect(&self, key: SessionId) -> Result<Arc<HttpSession>, ConnectError> {
        self.change(|s, evicted| {
            if let Some(session) = s.map.get(&key).cloned() {
                let awaited = s
                    .pre_auth
                    .get_mut(&session.seq_id)
                    .and_then(|entry| entry.orphan_timer.take());
                return awaited
                    .map(|_| session)
                    .ok_or(ConnectError::AlreadyConnected);
            }
            s.insert(evicted, key, 0, |_| None)
                .ok_or(ConnectError::BudgetTooSmall)
        })
    }

    pub(crate) fn mark_authenticated(&self, session: &Arc<HttpSession>) {
        let mut s = lock(&self.sessions);
        if s.contains(session) {
            s.release(session.seq_id);
            session.authenticated.store(true, Ordering::Release);
        }
    }

    /// Reserves everything the upload may hold, `body_len` included, before any of it is read.
    pub(crate) fn begin_packet_up(
        self: &Arc<Self>,
        key: SessionId,
        request_overhead: usize,
        header_and_cookie: [Vec<u8>; 2],
        body_len: usize,
        tasks: &Tasks,
    ) -> Option<PacketUpload<'_>> {
        let [mut payload, cookie] = header_and_cookie;
        let bytes = request_overhead
            .saturating_add(payload.len())
            .saturating_add(cookie.len())
            .saturating_add(body_len);
        let (session, reserved) = self.change(|s, evicted| {
            if let Some(session) = s.map.get(&key).cloned() {
                if session.is_authenticated() {
                    return Some((session, None));
                }
                s.charge_entry(evicted, session.seq_id, bytes)?;
                return Some((session, Some(bytes)));
            }
            let session = s.insert(evicted, key, bytes, self.orphan_timer(tasks))?;
            Some((session, Some(bytes)))
        })?;
        if payload.is_empty() {
            payload = cookie;
        } else {
            payload.extend_from_slice(&cookie);
        }
        Some(PacketUpload {
            store: self,
            session,
            reserved,
            payload,
        })
    }

    /// Whether the session still has to authenticate, or `None` once it was removed before it
    /// did. An authenticated upload finishes against its original queue either way.
    fn awaits_auth(&self, session: &Arc<HttpSession>) -> Option<bool> {
        if session.is_authenticated() {
            return Some(false);
        }
        let sessions = lock(&self.sessions);
        sessions
            .contains(session)
            .then(|| !session.is_authenticated())
    }

    pub(crate) fn delete_if_same(&self, session: &Arc<HttpSession>) {
        {
            let mut s = lock(&self.sessions);
            if s.contains(session) {
                s.detach(session);
            }
        }
        session.queue.close();
    }

    /// `reserved` is charged only while the entry exists: authentication releases it.
    fn settle_packet(
        &self,
        session: &Arc<HttpSession>,
        reserved: usize,
        stored: usize,
        replaced: usize,
    ) {
        let s = &mut *lock(&self.sessions);
        if s.contains(session)
            && let Some(entry) = s.pre_auth.get_mut(&session.seq_id)
        {
            let refund = reserved - stored + replaced;
            entry.set_charge(&mut s.pre_auth_bytes, entry.bytes - refund);
        }
    }

    #[cfg(test)]
    pub(crate) fn pre_auth_snapshot(&self) -> (usize, usize, usize) {
        let s = lock(&self.sessions);
        let orphans = s
            .pre_auth
            .values()
            .filter(|entry| entry.orphan_timer.is_some());
        (s.pre_auth.len(), s.pre_auth_bytes, orphans.count())
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        lock(&self.sessions).map.len()
    }
}

pub(crate) struct PacketUpload<'a> {
    store: &'a SessionStore,
    session: Arc<HttpSession>,
    reserved: Option<usize>,
    payload: Vec<u8>,
}

impl PacketUpload<'_> {
    pub(crate) async fn cancelled(&self) {
        self.session.queue.closed_token().cancelled().await;
    }

    pub(super) fn len(&self) -> usize {
        self.payload.len()
    }

    /// The caller keeps the body within the `body_len` it reserved.
    pub(super) fn append(&mut self, bytes: &[u8]) {
        self.payload.extend_from_slice(bytes);
    }

    pub(super) async fn push(mut self, seq: u64) -> Result<(), PacketPushError> {
        let payload = Bytes::from(std::mem::take(&mut self.payload));
        let len = payload.len();
        let awaits_auth = self.store.awaits_auth(&self.session);
        let push = self.session.queue.push_packet(seq, payload);
        let replaced = match awaits_auth {
            None => return Err(PacketPushError::Evicted),
            Some(false) => push.await,
            Some(true) => timeout(HANDSHAKE_TIMEOUT, push)
                .await
                .map_err(|_| PacketPushError::TimedOut)?,
        }
        .map_err(PacketPushError::Queue)?;
        if let Some(reserved) = self.reserved.take() {
            self.store
                .settle_packet(&self.session, reserved, len, replaced);
        }
        Ok(())
    }
}

impl Drop for PacketUpload<'_> {
    fn drop(&mut self) {
        if let Some(reserved) = self.reserved {
            self.store.settle_packet(&self.session, reserved, 0, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::XhttpServer;
    use super::*;
    use concord_common::xhttp::XhttpServerOptions;

    #[test]
    fn an_upload_that_no_eviction_can_admit_takes_only_its_own_session() {
        let unit = PRE_AUTH_SESSION_OVERHEAD + 1;
        let mut sessions = Sessions {
            max_packets: 30,
            max_pre_auth_bytes: 4 * unit,
            ..Sessions::default()
        };
        let mut evicted = Vec::new();
        let older = sessions.insert(&mut evicted, b"a".as_slice().into(), 0, |_| None);
        let target = sessions.insert(&mut evicted, b"b".as_slice().into(), 0, |_| None);
        let newer = sessions.insert(&mut evicted, b"c".as_slice().into(), unit, |_| None);
        let (older, target, newer) = (older.unwrap(), target.unwrap(), newer.unwrap());
        assert_eq!((evicted.len(), sessions.pre_auth_bytes), (0, 4 * unit));

        let admitted = sessions.charge_entry(&mut evicted, target.seq_id, 2 * unit);

        assert!(admitted.is_none());
        assert_eq!(evicted.len(), 1);
        assert!(Arc::ptr_eq(evicted.first().unwrap(), &target));
        assert!(sessions.contains(&older) && sessions.contains(&newer));
        assert_eq!(sessions.pre_auth_bytes, 3 * unit);
    }

    #[test]
    fn listener_defaults_reach_the_session_store() {
        let server = XhttpServer::new(XhttpServerOptions::default());
        let sessions = lock(&server.store.sessions);
        assert_eq!(sessions.max_pre_auth_bytes, 32 * 1024 * 1024);
        assert_eq!(sessions.max_packets, 30);
    }
}
