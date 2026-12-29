#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod ended;
mod gost_plugin;
mod gun;
mod h2_transport;
pub mod h2io;
pub mod h3io;
mod http1;
mod http_obfs;
mod outgoing;
mod read_byte;
mod request_target;
pub mod server;
mod shadowtls;
mod simple_obfs;
mod simple_obfs_server;
mod singmux;
mod v2ray_plugin;
pub mod ws;
mod xhttp;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{BoxStream, DialCx, DialEnv, Initiator, Tasks};
use concord_tls::TlsConnector;
use futures_util::future::BoxFuture;

pub use gun::{GrpcOptions, GunClient};
pub use h2_transport::H2Options;
pub use http_obfs::HttpOptions;
pub use outgoing::Outgoing;
pub use shadowtls::{
    Accepted as ShadowTlsAccepted, DEFAULT_ALPN, Dial as ShadowTlsDial, HandshakeTarget,
    ShadowTlsClient, ShadowTlsOptions, ShadowTlsServer, ShadowTlsServerOptions, ShadowTlsUser,
    ShadowTlsVersion, WS_ALPN, WildcardSni,
};
pub use simple_obfs::{ObfsMode, ObfsOptions};
pub use simple_obfs_server::wrap_simple_obfs_server;
pub use singmux::{
    BRUTAL_EXCHANGE_DOMAIN, Brutal, MAX_INCOMING_STREAMS, MuxDialFn, MuxProtocol, MuxStreamKind,
    MuxStreamRequest, OnMuxStream, SING_MUX_HOST, SING_MUX_PORT, SingMuxClient, SingMuxOptions,
    serve_session as serve_mux_session,
};
pub use v2ray_plugin::V2rayPluginOptions;
pub use ws::WsOptions;
pub use xhttp::{
    QuicDialFn, XhttpClient, XhttpDial, XhttpDownload, XhttpOptions, XhttpReuse, XhttpServer,
};

#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub fn xhttp_server_parse(data: &[u8]) {
        crate::xhttp::server::parse::fuzz_parse(data);
    }

    pub fn mux_session(data: &[u8]) {
        crate::singmux::fuzzing::run(data);
    }
}

/// How long a tunnel that ends with a reset rather than a half close waits for its writes first:
/// over HTTP/2 for its queued DATA to go out, over HTTP/3 for every byte to be acknowledged.
pub const RESET_DRAIN: Duration = Duration::from_secs(10);

pub type DialFn = Arc<dyn Fn() -> BoxFuture<'static, io::Result<BoxStream>> + Send + Sync>;

tokio::task_local! {
    static ACTIVE_DIAL_SCOPE: DialScope;
}

/// Per-flow dial environment and barred-node constraint carried into pooled transports (gRPC,
/// XHTTP, sing-mux), spawned upload tasks (XHTTP `packet-up`), and dynamic TLS ECH lookups.
#[derive(Clone, Default)]
pub struct DialScope {
    pub env: Option<Arc<DialEnv>>,
    pub barred: Option<Arc<str>>,
}

impl DialScope {
    pub fn from_cx(cx: &DialCx<'_>) -> Self {
        Self {
            env: Some(Arc::new(cx.env.clone())),
            barred: cx.barred().map(Arc::from),
        }
    }

    pub fn is_barred(&self) -> bool {
        self.barred.is_some()
    }

    /// The context a pooled client's dial closure dials under: the environment of the flow that
    /// asked, barred as that flow is.
    pub fn cx(&self) -> io::Result<DialCx<'_>> {
        let env = self
            .env
            .as_deref()
            .ok_or_else(|| io::Error::other("pooled dial without an environment"))?;
        let cx = DialCx::new(env, Initiator::Proxy, None);
        Ok(match self.barred.as_deref() {
            Some(node) => cx.barring(node),
            None => cx,
        })
    }

    pub async fn scoped<F, T>(&self, work: F) -> T
    where
        F: Future<Output = T>,
    {
        ACTIVE_DIAL_SCOPE.scope(self.clone(), work).await
    }
}

pub fn current_dial_scope() -> Option<DialScope> {
    ACTIVE_DIAL_SCOPE.try_with(Clone::clone).ok()
}

/// For layers that dial for themselves (`Grpc`, `Xhttp`): each stream from
/// `dial` goes through TLS, held whole by the layer's HTTP client, and
/// `required_alpn` rejects a server that picked another protocol than the layer
/// speaks.
pub fn tls_dial(
    dial: DialFn,
    connector: Arc<TlsConnector>,
    host: String,
    required_alpn: Option<&'static str>,
) -> DialFn {
    Arc::new(move || {
        let dial = dial.clone();
        let connector = connector.clone();
        let host = host.clone();
        Box::pin(async move {
            let conn = connector.connect_whole_dialing(|| dial(), &host).await?;
            if let Some(required) = required_alpn
                && conn.negotiated_alpn() != Some(required.as_bytes())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("server did not negotiate ALPN {required}"),
                ));
            }
            Ok(Box::new(conn) as BoxStream)
        })
    })
}

/// `dial` with the ShadowTLS handshake run on each new connection.
pub fn shadow_tls_dial(dial: DialFn, client: Arc<ShadowTlsClient>, host: String) -> DialFn {
    Arc::new(move || {
        let dial = dial.clone();
        let client = client.clone();
        let host = host.clone();
        Box::pin(async move { client.connect(dial().await?, &host).await })
    })
}

#[derive(Clone)]
pub enum Layer {
    Ws(WsOptions),
    /// Dials for itself, so it ignores any stream handed to `apply`.
    Grpc(Arc<GunClient>),
    H2(H2Options),
    /// Dials for itself, like `Grpc`.
    Xhttp(Arc<XhttpClient>),
    Http(HttpOptions),
    SimpleObfs(ObfsOptions),
    V2rayPlugin(V2rayPluginOptions),
    GostPlugin(V2rayPluginOptions),
    /// One smux v1 stream with its own session.
    Smux,
    Tls(Arc<TlsConnector>),
    ShadowTls(Arc<ShadowTlsClient>),
}

#[derive(Clone)]
pub struct TransportStack {
    layers: Vec<Layer>,
    tasks: Tasks,
}

impl TransportStack {
    pub fn new(layers: Vec<Layer>, tasks: Tasks) -> Self {
        TransportStack { layers, tasks }
    }

    pub fn layers(&self) -> &[Layer] {
        &self.layers
    }

    pub fn tasks(&self) -> &Tasks {
        &self.tasks
    }

    /// The stack with `layer` first, under the others.
    pub fn under(self, layer: Layer) -> Self {
        let mut layers = Vec::with_capacity(self.layers.len() + 1);
        layers.push(layer);
        layers.extend(self.layers);
        TransportStack {
            layers,
            tasks: self.tasks,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    pub fn reset_sessions(&self) {
        for layer in &self.layers {
            match layer {
                Layer::Grpc(client) => client.reset_sessions(),
                Layer::Xhttp(client) => client.reset_sessions(),
                Layer::Ws(_)
                | Layer::H2(_)
                | Layer::Http(_)
                | Layer::SimpleObfs(_)
                | Layer::V2rayPlugin(_)
                | Layer::GostPlugin(_)
                | Layer::Smux
                | Layer::Tls(_)
                | Layer::ShadowTls(_) => {}
            }
        }
    }

    pub fn owns_dial(&self) -> bool {
        matches!(self.layers.first(), Some(Layer::Grpc(_) | Layer::Xhttp(_)))
    }

    pub async fn apply(
        &self,
        io: BoxStream,
        target_host: &str,
        scope: &DialScope,
    ) -> io::Result<BoxStream> {
        scope.scoped(self.run(Some(io), target_host, scope)).await
    }

    pub async fn apply_owned(&self, target_host: &str, scope: &DialScope) -> io::Result<BoxStream> {
        scope.scoped(self.run(None, target_host, scope)).await
    }

    async fn run(
        &self,
        mut io: Option<BoxStream>,
        target_host: &str,
        scope: &DialScope,
    ) -> io::Result<BoxStream> {
        for layer in &self.layers {
            let stream = match (layer, io.take()) {
                (Layer::Grpc(client), _) => client.dial(scope).await?,
                (Layer::Xhttp(client), _) => client.dial(scope).await?,
                (_, None) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the stack has no stream to build on",
                    ));
                }
                (Layer::Ws(opts), Some(stream)) => {
                    ws::apply(stream, opts, target_host, &self.tasks).await?
                }
                (Layer::H2(opts), Some(stream)) => {
                    h2_transport::connect(stream, opts, &self.tasks).await?
                }
                (Layer::Http(opts), Some(stream)) => http_obfs::wrap(stream, opts, target_host),
                (Layer::SimpleObfs(opts), Some(stream)) => simple_obfs::wrap(stream, opts),
                (Layer::V2rayPlugin(opts), Some(stream)) => {
                    v2ray_plugin::apply(stream, opts, &self.tasks).await?
                }
                (Layer::GostPlugin(opts), Some(stream)) => {
                    gost_plugin::apply(stream, opts, &self.tasks).await?
                }
                (Layer::Smux, Some(stream)) => singmux::smux_stream(stream, &self.tasks).await?,
                (Layer::Tls(connector), Some(stream)) => {
                    Box::new(connector.connect_unaligned(stream, target_host).await?)
                }
                (Layer::ShadowTls(client), Some(stream)) => {
                    client.connect(stream, target_host).await?
                }
            };
            io = Some(stream);
        }
        io.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the stack has no stream to return",
            )
        })
    }
}
