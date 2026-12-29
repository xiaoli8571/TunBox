//! What lets a client resume its TLS session with MITM.

use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};

/// What rustls keeps for one config; here one store serves every leaf of a CA.
const SESSION_CACHE: usize = 256;

type Store = Arc<dyn StoresServerSessions>;

fn empty_store() -> Store {
    ServerSessionMemoryCache::new(SESSION_CACHE)
}

/// The resumable sessions of one CA.
#[derive(Debug)]
pub(super) struct Sessions {
    pub(super) store: ArcSwap<Store>,
}

impl Sessions {
    pub(super) fn new() -> Sessions {
        Sessions {
            store: ArcSwap::from_pointee(empty_store()),
        }
    }

    pub(super) fn forget(&self) {
        self.store.store(Arc::new(empty_store()));
    }

    /// One leaf's part of the store: a session is resumed only through its leaf. It stays with
    /// the store of this moment, so that a handshake still running when the sessions are
    /// forgotten leaves nothing a later one finds.
    pub(super) fn of_leaf(&self, leaf: usize) -> Store {
        Arc::new(LeafSessions {
            store: Store::clone(&self.store.load()),
            leaf,
        })
    }
}

#[derive(Debug)]
struct LeafSessions {
    store: Store,
    leaf: usize,
}

impl LeafSessions {
    fn scoped(&self, key: &[u8]) -> Vec<u8> {
        [self.leaf.to_le_bytes().as_slice(), key].concat()
    }
}

impl StoresServerSessions for LeafSessions {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.store.put(self.scoped(&key), value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.store.get(&self.scoped(key))
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.store.take(&self.scoped(key))
    }

    fn can_cache(&self) -> bool {
        self.store.can_cache()
    }
}
