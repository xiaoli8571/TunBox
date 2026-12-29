//! Server-side Hysteria 2 `realm-opts` NAT hole-punching (`sing-quic/hysteria2/realm/server.go`,
//! `punch_conn.go`, `punch_engine.go`).

mod control;
mod lifecycle;
mod punch;
mod punch_socket;
mod sse;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::HostResolver;
use concord_common::serve::InboundCx;
use concord_config::listener::Hysteria2ServerRealm;
use concord_tls::TlsConnector;
use quinn::AsyncUdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio_util::sync::CancellationToken;

use self::control::{ControlClient, build_tls};
use self::lifecycle::StunState;
use self::punch_socket::{PunchShared, PunchSocket};
use crate::hysteria2::realm::control::{Target, target as parse_target};
use crate::server::{ServerEnv, ServerError};

const EVENT_BUFFER: usize = 16;
const MAX_PUNCH_ATTEMPTS: usize = 64;
const MAX_PUNCH_ADDRESSES: usize = 8;
const MAX_CONTROL_BODY: usize = 64 * 1024;
const MAX_SSE_BUFFER: usize = 64 * 1024;
const STUN_CACHE_TTL: Duration = Duration::from_secs(10);
const SSE_BACKOFF_MIN: Duration = Duration::from_secs(1);
const SSE_BACKOFF_MAX: Duration = Duration::from_secs(30);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_RESP_TIMEOUT: Duration = Duration::from_secs(4);
const DEREGISTER_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TTL_SECS: u64 = 60;

pub(super) struct RealmConfig {
    pub(super) target: Target,
    pub(super) token: String,
    pub(super) realm_id: String,
    pub(super) stun_servers: Vec<String>,
    pub(super) tls: TlsConnector,
    pub(super) proxy: Option<Arc<str>>,
    pub(super) resolver: Option<Arc<dyn HostResolver>>,
}

impl RealmConfig {
    pub(super) fn new(
        cfg: &Hysteria2ServerRealm,
        env: &ServerEnv<'_>,
    ) -> Result<Arc<Self>, ServerError> {
        let r = &cfg.realm;
        let target = parse_target(&r.server_url)
            .map_err(|err| ServerError::Invalid(format!("realm-opts: {err}")))?;
        let tls = build_tls(r, env.home, env.trust)?;
        Ok(Arc::new(RealmConfig {
            target,
            token: r.token.clone(),
            realm_id: r.realm_id.clone(),
            stun_servers: r.stun_servers.clone(),
            tls,
            proxy: (!cfg.proxy.is_empty()).then(|| Arc::from(cfg.proxy.as_str())),
            resolver: env.resolver.cloned(),
        }))
    }

    pub(super) fn start(
        self: &Arc<Self>,
        raw: Arc<dyn AsyncUdpSocket>,
        cx: &Arc<InboundCx>,
        stop: CancellationToken,
    ) -> Arc<dyn AsyncUdpSocket> {
        let (stun_tx, stun_rx) = mpsc::channel(EVENT_BUFFER);
        let shared = Arc::new(PunchShared::new(&raw, stun_tx));
        let (session_tx, session_rx) = watch::channel(String::new());
        let runtime = Arc::new(RealmRuntime {
            cfg: self.clone(),
            control: ControlClient::new(self.clone(), cx.clone()),
            shared: shared.clone(),
            cx: cx.clone(),
            last_published: Mutex::default(),
            session_tx,
            stun: AsyncMutex::new(StunState {
                rx: stun_rx,
                servers: None,
                addresses: Vec::new(),
                fetched_at: None,
            }),
        });
        let r_main = runtime.clone();
        let stop_main = stop.clone();
        cx.tasks
            .spawn(async move { r_main.run_lifecycle(stop_main).await });
        cx.tasks
            .spawn(async move { sse::run_sse_loop(runtime, session_rx, stop).await });
        Arc::new(PunchSocket::new(raw, shared))
    }
}

struct RealmRuntime {
    cfg: Arc<RealmConfig>,
    control: ControlClient,
    shared: Arc<PunchShared>,
    cx: Arc<InboundCx>,
    last_published: Mutex<Vec<SocketAddr>>,
    session_tx: watch::Sender<String>,
    stun: AsyncMutex<StunState>,
}
