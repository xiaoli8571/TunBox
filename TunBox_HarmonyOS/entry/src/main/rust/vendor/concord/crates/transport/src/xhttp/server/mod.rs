pub(crate) mod dispatch;
pub(crate) mod h1;
pub(crate) mod h2;
pub(crate) mod parse;
mod session;
mod stream;
pub(crate) mod upload_queue;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use concord_common::xhttp::XhttpServerOptions;

use super::config::{PlacementRole, normalize_path};
use crate::server::AuthHandle;
pub(crate) use session::{ConnectError, HttpSession, PacketPushError, PacketUpload, SessionStore};
pub(crate) use stream::XhttpServerStream;

/// A client's session id, the bytes it sent.
pub(crate) type SessionId = Arc<[u8]>;

pub(crate) const ORPHAN_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MAX_PRE_AUTH_BYTES: usize = 32 << 20;
pub(crate) const PRE_AUTH_SESSION_OVERHEAD: usize = 2048;

/// Shared xhttp server state for one listener: resolved options and active/pre-auth sessions.
pub struct XhttpServer {
    pub(crate) config: XhttpServerOptions,
    store: Arc<SessionStore>,
}

impl XhttpServer {
    pub fn new(opts: XhttpServerOptions) -> Arc<Self> {
        Self::with_pre_auth_limit(opts, MAX_PRE_AUTH_BYTES)
    }

    pub(crate) fn with_pre_auth_limit(
        mut config: XhttpServerOptions,
        max_pre_auth_bytes: usize,
    ) -> Arc<Self> {
        config.session_placement = PlacementRole::Session.or_default(&config.session_placement);
        config.seq_placement = PlacementRole::Seq.or_default(&config.seq_placement);
        config.uplink_data_placement =
            PlacementRole::UplinkData.or_default(&config.uplink_data_placement);
        config.session_key =
            PlacementRole::Session.key(&config.session_key, &config.session_placement);
        config.seq_key = PlacementRole::Seq.key(&config.seq_key, &config.seq_placement);
        config.path = normalize_path(
            &config.path,
            &config.session_placement,
            &config.seq_placement,
        );
        let store = SessionStore::new(config.sc_max_buffered_posts.max(), max_pre_auth_bytes);
        Arc::new(XhttpServer { config, store })
    }

    pub(crate) fn under_path<'a>(&self, decoded_path: &'a [u8]) -> Option<&'a [u8]> {
        decoded_path.strip_prefix(self.config.path.as_bytes())
    }

    pub(crate) fn auth_handle(&self, session: &Arc<HttpSession>) -> AuthHandle {
        let store = Arc::downgrade(&self.store);
        let weak_session = Arc::downgrade(session);
        AuthHandle::from_fn(move || {
            if let (Some(store), Some(session)) = (store.upgrade(), weak_session.upgrade()) {
                store.mark_authenticated(&session);
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn pre_auth_snapshot(&self) -> (usize, usize, usize) {
        self.store.pre_auth_snapshot()
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        self.store.session_count()
    }
}
