use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{BoxStream, ClockOffset};
use tokio::sync::oneshot;

use super::auth::{RealityAuth, RealityReplays};
use super::cert::RealityCert;
use super::limit::FallbackLimit;
use super::serve::{RealityServer, serve};
use crate::server::ServeOutcome;
use crate::tls13::stream::Tls13Stream;

/// What a listener's `reality-config` builds (`listener/reality/reality.go:37-86`).
pub struct RealityServerOptions {
    pub private_key: [u8; 32],
    pub server_names: HashSet<String>,
    pub short_ids: HashSet<[u8; 8]>,
    /// Zero leaves the client's time unchecked.
    pub max_time_diff: Duration,
    pub upload: FallbackLimit,
    pub download: FallbackLimit,
    /// A certificate for an Ed25519 key, and the key as PKCS#8; each client gets a copy
    /// signed for it (`reality.go:200-205`).
    pub cert_der: Vec<u8>,
    pub cert_key: Vec<u8>,
}

impl RealityServer {
    pub fn new(
        options: RealityServerOptions,
        replays: Arc<RealityReplays>,
        clock: Arc<ClockOffset>,
    ) -> io::Result<Self> {
        Ok(RealityServer {
            auth: RealityAuth::new(
                &options.private_key,
                options.server_names,
                options.short_ids,
                options.max_time_diff,
                replays,
            )?,
            cert: RealityCert::new(options.cert_der, &options.cert_key)?,
            upload: options.upload,
            download: options.download,
            clock,
        })
    }

    /// Runs the handshake or relays to `dest` until that connection ends. `decided` is dropped
    /// as soon as the client is let in or turned to `dest`.
    pub async fn serve(
        &self,
        client: BoxStream,
        dest: BoxStream,
        decided: oneshot::Sender<()>,
    ) -> io::Result<ServeOutcome<Tls13Stream>> {
        serve(client, dest, self, decided).await
    }
}
