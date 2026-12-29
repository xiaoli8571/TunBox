use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use indexmap::IndexMap;

use crate::mieru::cipher::{
    check_user_hint, derive_keys_for_epoch, hash_password, open_stateless, rounded_epoch,
};
use crate::mieru::meta::{
    ACK_C2S, CLOSE_REQUEST, CLOSE_RESPONSE, DATA_C2S, DATA_C2S_LOW, META_LEN, Meta, NONCE_LEN,
    OPEN_REQUEST, TAG_LEN,
};
use crate::util::lock;

const REPLAY_CAPACITY: usize = 131_072;
const REPLAY_EXPIRE: Duration = Duration::from_secs(360);

/// Replay signatures kept across reloads (`pkg/protocol/underlay_{stream,packet}.go:43-45`).
pub(crate) struct Replays {
    pub(super) stream: ReplayCache,
    pub(super) packet: ReplayCache,
}

impl Default for Replays {
    fn default() -> Self {
        Replays {
            stream: ReplayCache::new(REPLAY_CAPACITY, REPLAY_EXPIRE),
            packet: ReplayCache::new(REPLAY_CAPACITY, REPLAY_EXPIRE),
        }
    }
}

#[cfg(test)]
impl Replays {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Replays {
            stream: ReplayCache::new(capacity, REPLAY_EXPIRE),
            packet: ReplayCache::new(capacity, REPLAY_EXPIRE),
        }
    }
}

struct Generations {
    current: HashMap<[u8; TAG_LEN], Option<SocketAddr>>,
    previous: HashMap<[u8; TAG_LEN], Option<SocketAddr>>,
    expire_at: Instant,
}

/// Two-generation replay filter (`enfein/mieru/v3` `pkg/replay/replay.go:43-124`).
/// Callers invoke this only after AEAD decryption succeeds so unauthenticated probes
/// cannot pollute or evict authenticated nonces. When `peer` is `Some`, exact repeats
/// from the same peer are allowed (UDP retransmits).
pub(super) struct ReplayCache {
    capacity: usize,
    expire_interval: Duration,
    inner: Mutex<Generations>,
}

impl ReplayCache {
    pub(super) fn new(capacity: usize, expire_interval: Duration) -> Self {
        ReplayCache {
            capacity,
            expire_interval,
            inner: Mutex::new(Generations {
                current: HashMap::new(),
                previous: HashMap::new(),
                expire_at: Instant::now() + expire_interval,
            }),
        }
    }

    pub(super) fn is_duplicate(
        &self,
        prefix: &[u8],
        peer: Option<SocketAddr>,
        now: Instant,
    ) -> bool {
        if self.capacity == 0 {
            return false;
        }
        let Ok(sig): Result<[u8; TAG_LEN], _> =
            prefix.get(..TAG_LEN).unwrap_or_default().try_into()
        else {
            return false;
        };
        let mut gens = lock(&self.inner);
        if now.saturating_duration_since(gens.expire_at) > self.expire_interval {
            gens.current.clear();
            gens.previous.clear();
            gens.expire_at = now + self.expire_interval;
        }
        if gens.current.len() >= self.capacity || now > gens.expire_at {
            gens.previous = std::mem::take(&mut gens.current);
            gens.expire_at = now + self.expire_interval;
        }
        if let Some(existing) = gens.current.get(&sig) {
            return is_conflict(*existing, peer);
        }
        if let Some(existing) = gens.previous.get(&sig) {
            let conflict = is_conflict(*existing, peer);
            if !conflict {
                gens.current.insert(sig, peer);
            }
            return conflict;
        }
        gens.current.insert(sig, peer);
        false
    }
}

fn is_conflict(existing: Option<SocketAddr>, incoming: Option<SocketAddr>) -> bool {
    match (existing, incoming) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

struct UserEntry {
    name: Arc<str>,
    hashed: [u8; 32],
    cached: Mutex<Option<(i64, [[u8; 32]; 3])>>,
}

impl UserEntry {
    fn keys_for(&self, epoch: i64) -> [[u8; 32]; 3] {
        let mut cached = lock(&self.cached);
        if let Some((at, keys)) = *cached
            && at == epoch
        {
            return keys;
        }
        let keys = derive_keys_for_epoch(&self.hashed, epoch);
        *cached = Some((epoch, keys));
        keys
    }
}

pub(super) struct AuthHit {
    pub(super) user: Arc<str>,
    pub(super) key: [u8; 32],
    pub(super) meta_bytes: Vec<u8>,
}

/// Registered server users, sorted deterministically by name (`serveruser/registry.go:273`).
pub(super) struct Users {
    entries: Vec<UserEntry>,
}

impl Users {
    pub(super) fn new(users: &IndexMap<String, String>) -> Self {
        let mut pairs: Vec<(&String, &String)> = users.iter().collect();
        pairs.sort_by(|a, b| a.0.cmp(b.0));
        let entries = pairs
            .into_iter()
            .map(|(name, password)| UserEntry {
                name: Arc::from(name.as_str()),
                hashed: hash_password(password, name),
                cached: Mutex::new(None),
            })
            .collect();
        Users { entries }
    }

    /// Users whose name the nonce's hint matches first, then (unless `hint_mandatory`) the rest.
    pub(super) fn discover(
        &self,
        encrypted_meta: &[u8],
        hint_mandatory: bool,
        unix_secs: i64,
    ) -> Option<AuthHit> {
        if encrypted_meta.len() != NONCE_LEN + META_LEN + TAG_LEN {
            return None;
        }
        let (nonce, sealed) = encrypted_meta.split_at(NONCE_LEN);
        let epoch = rounded_epoch(unix_secs);
        let hinted = |entry: &UserEntry| check_user_hint(&entry.name, nonce);
        let matching = self.entries.iter().filter(|entry| hinted(entry));
        let others = self
            .entries
            .iter()
            .filter(|entry| !hint_mandatory && !hinted(entry));
        matching
            .chain(others)
            .find_map(|entry| try_entry(entry, epoch, nonce, sealed))
    }
}

fn try_entry(entry: &UserEntry, epoch: i64, nonce: &[u8], sealed: &[u8]) -> Option<AuthHit> {
    for key in entry.keys_for(epoch) {
        if let Ok(meta_bytes) = open_stateless(&key, nonce, sealed)
            && meta_bytes.len() == META_LEN
        {
            return Some(AuthHit {
                user: entry.name.clone(),
                key,
                meta_bytes,
            });
        }
    }
    None
}

/// `pkg/protocol/server_session_validation.go:41-56`.
pub(super) fn valid_server_direction(meta: &Meta) -> bool {
    match *meta {
        Meta::Session { kind, .. } => {
            matches!(kind, OPEN_REQUEST | CLOSE_REQUEST | CLOSE_RESPONSE)
        }
        Meta::Data { kind, .. } => matches!(kind, DATA_C2S | DATA_C2S_LOW | ACK_C2S),
    }
}

/// `pkg/protocol/server_session_validation.go:23-35`.
pub(super) fn new_session_id(meta: &Meta) -> Option<u32> {
    match *meta {
        Meta::Session {
            kind: OPEN_REQUEST,
            id,
            ..
        } if id != 0 => Some(id),
        _ => None,
    }
}
