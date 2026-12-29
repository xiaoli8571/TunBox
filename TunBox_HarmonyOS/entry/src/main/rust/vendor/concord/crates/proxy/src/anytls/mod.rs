mod frame;
mod owner;
mod padding;
mod pool;
mod reader;
mod session;
mod stream;
#[cfg(test)]
mod tests;
mod writer;

#[cfg(feature = "server")]
pub(crate) use self::stream::AnyTlsStream;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{AnyTlsOpts, ProxyDef};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use self::padding::{Padding, Size};
use self::pool::Pool;
use self::session::{ClientSession, Session};
use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::link::simple_link;
use crate::node::Link;
use crate::session_slot::overtaken;
use crate::uot;

const MIN_INTERVAL: Duration = Duration::from_secs(5);
const DEFAULT_INTERVAL: Duration = Duration::from_secs(30);
const UOT_VERSION: u8 = 2;

struct AnyTls {
    info: OutboundInfo,
    link: Link,
    password: [u8; 32],
    padding: Arc<ArcSwap<Padding>>,
    metadata: String,
    pool: Arc<Pool>,
    sessions: AtomicU64,
    check_interval: Duration,
    idle_timeout: Duration,
}

impl AnyTls {
    async fn connect_session(&self, cx: &DialCx<'_>) -> io::Result<ClientSession> {
        let ticket = cx.barred().is_none().then(|| self.pool.ticket());
        let mut conn = self.link.open(cx).await?;
        let planned = match self.padding.load().sizes(0).first() {
            Some(Size::Bytes(len)) => (*len).min(usize::from(u16::MAX)),
            _ => 0,
        };
        let mut auth = Vec::with_capacity(34 + planned);
        auth.extend_from_slice(&self.password);
        auth.extend_from_slice(&(planned as u16).to_be_bytes());
        auth.resize(34 + planned, 0);
        conn.write_all(&auth).await?;
        conn.flush().await?;
        let seq = self.sessions.fetch_add(1, Ordering::AcqRel) + 1;
        let pool = if ticket.is_some() {
            self.pool.clone()
        } else {
            Pool::new(true, 0, self.pool.tasks.clone())
        };
        let session = Session::start(conn, seq, &pool, self.padding.clone(), &self.metadata);
        if let Some(ticket) = ticket {
            if !pool.register(session.clone(), ticket) {
                session.close();
                return Err(overtaken());
            }
            pool.start_cleaner(self.check_interval, self.idle_timeout);
        }
        Ok(session)
    }

    async fn open_stream(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let mut head = Vec::new();
        SOCKS.write(dst, &mut head)?;
        let idle = cx
            .barred()
            .is_none()
            .then(|| self.pool.take_idle())
            .flatten();
        // An idle session may have ended since it was pooled, which is no fault of this dial.
        if let Some(session) = idle
            && let Ok(stream) = session.open_stream(head.clone())
        {
            return Ok(Box::new(stream));
        }
        let session = self.connect_session(cx).await?;
        Ok(Box::new(session.open_stream(head)?))
    }
}

#[async_trait]
impl Outbound for AnyTls {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.open_stream(cx, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let stream = self.open_stream(cx, &uot::destination(UOT_VERSION)).await?;
        uot::session(stream, UOT_VERSION, hint, &self.pool.tasks)
    }

    fn reset_sessions(&self) {
        self.pool.close_all();
    }
}

/// The padding scheme an anytls server's sessions send clients whose own differs.
#[cfg(feature = "server")]
pub(crate) struct ServerPadding(Arc<ArcSwap<Padding>>);

#[cfg(feature = "server")]
impl ServerPadding {
    /// `None` for a scheme that does not parse; empty is the default scheme.
    pub(crate) fn new(scheme: &str) -> Option<Self> {
        let padding = if scheme.is_empty() {
            Padding::default_scheme()
        } else {
            Padding::parse(scheme.as_bytes())?
        };
        Some(ServerPadding(Arc::new(ArcSwap::from_pointee(padding))))
    }

    /// Serves the session on `conn`, past its authentication, on `tasks`; each stream the
    /// client opens goes to `accept`.
    pub(crate) fn serve(
        &self,
        conn: BoxStream,
        tasks: &concord_common::Tasks,
        accept: impl Fn(AnyTlsStream) + Send + Sync + 'static,
    ) {
        Session::start_server(conn, self.0.clone(), tasks, Box::new(accept));
    }
}

fn interval(seconds: u32) -> Duration {
    let value = Duration::from_secs(u64::from(seconds));
    if value <= MIN_INTERVAL {
        DEFAULT_INTERVAL
    } else {
        value
    }
}

fn build_node(
    def: &ProxyDef,
    opts: &AnyTlsOpts,
    ctx: &BuildCtx,
) -> Result<Arc<AnyTls>, BuildError> {
    let mut tls = opts.tls.clone();
    tls.enabled = true;
    let link = simple_link(def, &opts.server, opts.port, &tls, ctx)?;
    let mut password = [0u8; 32];
    password.copy_from_slice(&Sha256::digest(opts.password.as_bytes()));
    Ok(Arc::new(AnyTls {
        info: link.egress.info(
            OutboundKind::AnyTls,
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        link,
        password,
        padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
        metadata: opts.client_metadata.clone(),
        pool: Pool::new(
            opts.disable_reuse,
            opts.min_idle_session as usize,
            ctx.tasks.clone(),
        ),
        sessions: AtomicU64::new(0),
        check_interval: interval(opts.idle_session_check_interval),
        idle_timeout: interval(opts.idle_session_timeout),
    }))
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &AnyTlsOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    Ok(build_node(def, opts, ctx)?)
}
