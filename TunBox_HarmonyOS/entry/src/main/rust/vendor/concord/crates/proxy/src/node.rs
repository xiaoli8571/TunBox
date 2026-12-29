use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::{
    Address, BoxStream, ConnStep, DialCx, DialEnv, Initiator, IpVersion, OutboundInfo,
    OutboundKind, PacketSession, SockOpts, Tasks,
};
use concord_config::proxy::{CommonOpts, IpVersionPref, ProxyDef};
use concord_net::{dial_each, dial_stream};
use concord_tls::{TlsConn, TlsConnector};
use concord_transport::{DialScope, TransportStack};

pub(crate) fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn ip_version(pref: IpVersionPref) -> IpVersion {
    match pref {
        IpVersionPref::Dual => IpVersion::Dual,
        IpVersionPref::V4 => IpVersion::Ipv4,
        IpVersionPref::V6 => IpVersion::Ipv6,
        IpVersionPref::V4Prefer => IpVersion::Ipv4Prefer,
        IpVersionPref::V6Prefer => IpVersion::Ipv6Prefer,
    }
}

/// How a node reaches its own server: directly, or through another node by name.
#[derive(Clone)]
pub(crate) struct Egress {
    name: Arc<str>,
    via: Option<Arc<str>>,
    version: IpVersion,
    interface: Option<Arc<str>>,
    routing_mark: Option<u32>,
    tfo: bool,
    mptcp: bool,
}

impl Egress {
    pub(crate) fn new(name: &str, common: &CommonOpts) -> Self {
        Egress {
            name: Arc::from(name),
            via: Some(common.dialer_proxy.as_str())
                .filter(|via| !via.is_empty())
                .map(Arc::from),
            version: ip_version(common.ip_version),
            interface: Some(common.interface_name.as_str())
                .filter(|name| !name.is_empty())
                .map(Arc::from),
            routing_mark: Some(common.routing_mark).filter(|mark| *mark != 0),
            tfo: common.tfo,
            mptcp: common.mptcp,
        }
    }

    pub(crate) fn name(&self) -> &Arc<str> {
        &self.name
    }

    pub(crate) fn info(
        &self,
        kind: OutboundKind,
        server: &str,
        port: u16,
        udp: bool,
    ) -> OutboundInfo {
        OutboundInfo {
            ip_version: self.version,
            ..info(self.name.clone(), kind, server, port, udp)
        }
    }

    pub(crate) fn version(&self) -> IpVersion {
        self.version
    }

    pub(crate) fn underlay(&self) -> concord_common::Underlay<'_> {
        match self.via {
            Some(_) => concord_common::Underlay::Dialer,
            None => concord_common::Underlay::Own,
        }
    }

    pub(crate) fn is_via(&self) -> bool {
        self.via.is_some()
    }

    pub(crate) fn via(&self) -> Option<&str> {
        self.via.as_deref()
    }

    /// What carries the node's traffic to `peer`: its `dialer-proxy`, or the network the device
    /// joined when `peer` is one of its own.
    fn via_to(&self, cx: &DialCx<'_>, peer: &Address) -> Option<&str> {
        self.via().or_else(|| cx.env.mesh_policy(peer))
    }

    pub(crate) fn is_carried(&self, cx: &DialCx<'_>, peer: SocketAddr) -> bool {
        self.via_to(cx, &Address::Socket(peer)).is_some()
    }

    /// The session that carries the node's datagrams to `peer` when the device's own socket
    /// does not; `None` leaves the caller to bind one. Every UDP transport opens its carrier
    /// here, so none can reach a `dialer-proxy` and miss the joined network.
    pub(crate) async fn carrier(
        &self,
        cx: &DialCx<'_>,
        peer: SocketAddr,
    ) -> io::Result<Option<Arc<dyn PacketSession>>> {
        let peer = Address::Socket(peer);
        let Some(via) = self.via_to(cx, &peer) else {
            return Ok(None);
        };
        let inner = cx.enter(&self.name)?;
        inner.admits(via)?;
        let session = cx.env.nodes.associate_via(via, &inner, &peer).await?;
        Ok(Some(session))
    }

    pub(crate) fn sock_opts(&self, env: &DialEnv) -> SockOpts {
        let mut opts = env.sock_opts.clone();
        if self.interface.is_some() {
            opts.interface.clone_from(&self.interface);
        }
        if self.routing_mark.is_some() {
            opts.routing_mark = self.routing_mark;
        }
        opts.tfo |= self.tfo;
        opts.mptcp |= self.mptcp;
        opts
    }

    /// A server name goes to `proxy-server-nameserver`, so the dial is tagged as a proxy dial.
    pub(crate) async fn dial(&self, cx: &DialCx<'_>, server: &Address) -> io::Result<BoxStream> {
        if let Some(via) = self.via_to(cx, server) {
            let inner = cx.enter(&self.name)?;
            inner.admits(via)?;
            return cx.env.nodes.dial_via(via, &inner, server).await;
        }
        let proxy_cx = DialCx::new(cx.env, Initiator::Proxy, cx.deadline);
        let stream = dial_stream(&proxy_cx, server, self.version, &self.sock_opts(cx.env)).await?;
        cx.mark(ConnStep::Connected);
        Ok(stream)
    }
}

impl Egress {
    /// `dial` from the device's own socket. `admits` sees each endpoint as the socket will, with
    /// `dialer-ip4p-convert` already applied.
    pub(crate) async fn dial_device(
        &self,
        cx: &DialCx<'_>,
        server: SocketAddr,
        admits: impl Fn(SocketAddr) -> io::Result<()>,
    ) -> io::Result<BoxStream> {
        let opts = self.sock_opts(cx.env);
        let (opts, sockets) = (&opts, &cx.env.sockets);
        dial_each(cx, &Address::Socket(server), self.version, |addr| {
            let endpoint = sockets.ip4p(addr);
            let admitted = admits(endpoint);
            async move {
                admitted?;
                sockets.connect_endpoint(endpoint, opts).await
            }
        })
        .await
    }
}

/// A server name goes to `proxy-server-nameserver`.
pub(crate) async fn resolve_server(
    cx: &DialCx<'_>,
    server: &Address,
    version: IpVersion,
) -> io::Result<SocketAddr> {
    let resolved = match server {
        Address::Socket(addr) => *addr,
        Address::Domain(host, port) => {
            let found = cx
                .env
                .resolver
                .lookup(host, version, Initiator::Proxy)
                .await?;
            let ip = found
                .first(version)
                .ok_or_else(|| concord_common::CoreError::IpNotFound(host.to_string()))?;
            SocketAddr::new(ip, *port)
        }
    };
    Ok(cx.env.sockets.ip4p(resolved))
}

pub(crate) fn info(
    name: impl Into<Arc<str>>,
    kind: OutboundKind,
    server: &str,
    port: u16,
    udp: bool,
) -> OutboundInfo {
    OutboundInfo {
        name: name.into(),
        kind,
        addr: Arc::from(join_host_port(server, port)),
        udp,
        provider: None,
        ip_version: IpVersion::Dual,
    }
}

/// The server connection of a node: dial, TLS, then the transport layers.
pub(crate) struct Link {
    pub(crate) egress: Egress,
    pub(crate) server: Address,
    /// Boxed because most nodes of a large profile have none.
    pub(crate) tls: Option<Box<TlsConnector>>,
    pub(crate) sni_fallback: String,
    pub(crate) stack: TransportStack,
    pub(crate) transport_host: String,
}

impl Link {
    /// A bare TCP connection to the server, for callers to add TLS and layers to.
    pub(crate) fn plain(def: &ProxyDef, server: &str, port: u16, tasks: &Tasks) -> Link {
        Link {
            egress: Egress::new(&def.name, &def.common),
            server: Address::new(server, port),
            tls: None,
            sni_fallback: server.to_string(),
            stack: TransportStack::new(Vec::new(), tasks.clone()),
            transport_host: server.to_string(),
        }
    }

    pub(crate) fn tasks(&self) -> &Tasks {
        self.stack.tasks()
    }

    pub(crate) async fn open(&self, cx: &DialCx<'_>) -> io::Result<BoxStream> {
        let scope = DialScope::from_cx(cx);
        if self.stack.owns_dial() {
            if crate::link::pool_dialing(self.egress.name()) {
                return Err(
                    concord_common::CoreError::DialerLoop(self.egress.name().to_string()).into(),
                );
            }
            return self.stack.apply_owned(&self.transport_host, &scope).await;
        }
        let dial = || self.egress.dial(cx, &self.server);
        let secured: BoxStream = match &self.tls {
            Some(tls) => {
                let secured = scope.scoped(self.secure(tls, dial)).await?;
                cx.mark(ConnStep::Tls);
                Box::new(secured)
            }
            None => dial().await?,
        };
        self.stack
            .apply(secured, &self.transport_host, &scope)
            .await
    }

    /// The link keeps this connection for good, so a rustls handshake goes on to the native record engine, whose
    /// reads take the rest of a record and up to a copy buffer of the next off the socket.
    async fn secure<D, F>(&self, tls: &TlsConnector, dial: D) -> io::Result<TlsConn>
    where
        D: FnMut() -> F,
        F: Future<Output = io::Result<BoxStream>>,
    {
        tls.connect_whole_dialing(dial, &self.sni_fallback).await
    }

    pub(crate) async fn server_socket(&self, cx: &DialCx<'_>) -> io::Result<SocketAddr> {
        resolve_server(cx, &self.server, self.egress.version()).await
    }

    /// Vision needs the concrete TLS connection, so no transport layer may sit on it.
    pub(crate) async fn open_tls(&self, cx: &DialCx<'_>) -> io::Result<TlsConn> {
        let tls = self
            .tls
            .as_ref()
            .ok_or_else(|| io::Error::other("this node has no TLS"))?;
        let scope = DialScope::from_cx(cx);
        let secured = scope
            .scoped(tls.connect_dialing(|| self.egress.dial(cx, &self.server), &self.sni_fallback))
            .await?;
        cx.mark(ConnStep::Tls);
        Ok(secured)
    }

    /// Like [`Self::open_tls`], for a caller that keeps the TLS connection as its data path
    /// (such as an HTTP/2 client) and reads freely past record boundaries.
    pub(crate) async fn open_tls_whole(&self, cx: &DialCx<'_>) -> io::Result<TlsConn> {
        let tls = self
            .tls
            .as_ref()
            .ok_or_else(|| io::Error::other("this node has no TLS"))?;
        let scope = DialScope::from_cx(cx);
        let secured = scope
            .scoped(self.secure(tls, || self.egress.dial(cx, &self.server)))
            .await?;
        cx.mark(ConnStep::Tls);
        Ok(secured)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_common::BoxStream;
    use concord_config::proxy::TlsOpts;
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use concord_tls::{TlsConn, TrustStore};
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::Link;
    use crate::BuildCtx;
    use crate::tlsmap::{TlsSpec, connector};

    #[allow(clippy::unwrap_used, reason = "test helper")]
    async fn secured(client_fingerprint: &str) -> TlsConn {
        let (server, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let node = json!({"name": "n", "type": "http", "server": "127.0.0.1", "port": port});
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("the node does not parse");
        };
        let options = TlsOpts {
            enabled: true,
            skip_cert_verify: true,
            client_fingerprint: client_fingerprint.to_string(),
            ..TlsOpts::default()
        };
        let spec = TlsSpec {
            sni: "localhost".to_string(),
            alpn: Vec::new(),
        };
        let ctx = BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let tls = connector(&options, spec, &ctx, false).unwrap();
        let link = Link {
            tls: Some(Box::new(tls)),
            sni_fallback: "localhost".to_string(),
            ..Link::plain(&def, "127.0.0.1", port, &ctx.tasks)
        };

        let accept = async {
            let (io, _) = listener.accept().await.unwrap();
            tokio_rustls::TlsAcceptor::from(Arc::new(server))
                .accept(io)
                .await
                .unwrap()
        };
        let connect = async {
            let tls = link.tls.as_ref().unwrap();
            let dial = || async {
                let io = concord_test_support::tcp_connect(([127, 0, 0, 1], port).into()).await;
                Ok(Box::new(io) as BoxStream)
            };
            link.secure(tls, dial).await.unwrap()
        };
        let (_server, client) = tokio::join!(accept, connect);
        client
    }

    #[tokio::test]
    async fn a_rustls_node_reads_its_tls_on_the_native_record_engine() {
        assert!(matches!(secured("").await, TlsConn::Record(_)));
    }

    #[tokio::test]
    async fn a_fingerprinted_node_keeps_boringssl_for_its_tls() {
        assert!(matches!(secured("chrome").await, TlsConn::Buffered(_)));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used, reason = "test")]
    async fn open_tls_whole_reads_across_record_boundaries_unlike_open_tls() {
        use concord_common::{DialCx, Initiator, Stream};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn open_pair(whole: bool) -> (TlsConn, tokio::task::JoinHandle<()>) {
            let (server_cfg, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let node = json!({"name": "n", "type": "http", "server": "127.0.0.1", "port": port});
            let Ok(ProxyParse::Ok(def)) =
                parse_proxy(node.as_object().unwrap(), &Capabilities::full())
            else {
                panic!("the node does not parse");
            };
            let options = TlsOpts {
                enabled: true,
                skip_cert_verify: true,
                client_fingerprint: "chrome".to_string(),
                ..TlsOpts::default()
            };
            let spec = TlsSpec {
                sni: "localhost".to_string(),
                alpn: Vec::new(),
            };
            let ctx = BuildCtx::new(
                TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            );
            let tls = connector(&options, spec, &ctx, false).unwrap();
            let link = Link {
                tls: Some(Box::new(tls)),
                sni_fallback: "localhost".to_string(),
                ..Link::plain(&def, "127.0.0.1", port, &ctx.tasks)
            };
            let server = tokio::spawn(async move {
                let (io, _) = listener.accept().await.unwrap();
                let mut tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg))
                    .accept(io)
                    .await
                    .unwrap();
                tls.write_all(b"first").await.unwrap();
                tls.flush().await.unwrap();
                tls.write_all(b"second").await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
            });
            let env = crate::testing::test_env();
            let cx = DialCx::new(&env, Initiator::Direct, None);
            let conn = if whole {
                link.open_tls_whole(&cx).await.unwrap()
            } else {
                link.open_tls(&cx).await.unwrap()
            };
            (conn, server)
        }

        let (aligned, srv_a) = open_pair(false).await;
        assert!(matches!(aligned, TlsConn::Record(_)));
        let (mut rd_a, _wr_a) = Box::new(aligned).into_split();
        srv_a.await.unwrap();
        let mut buf = [0u8; 64];
        let n_a = rd_a.read(&mut buf).await.unwrap();
        assert_eq!(buf.get(..n_a), Some(b"first".as_slice()));

        let (whole, srv_w) = open_pair(true).await;
        assert!(matches!(whole, TlsConn::Buffered(_)));
        let (mut rd_w, _wr_w) = Box::new(whole).into_split();
        srv_w.await.unwrap();
        let n_w = rd_w.read(&mut buf).await.unwrap();
        assert_eq!(buf.get(..n_w), Some(b"firstsecond".as_slice()));
    }

    #[tokio::test]
    async fn a_carrier_is_the_dialer_proxy_or_the_joined_network_for_a_peer_of_its_own() {
        use std::net::SocketAddr;

        use concord_common::sync::lock;
        use concord_common::{DialCx, Initiator};
        use concord_config::proxy::CommonOpts;

        use super::Egress;
        use crate::testing::{Nodes, joined_env};

        let nodes = Arc::new(Nodes::default());
        let env = joined_env(nodes.clone());
        let cx = DialCx::new(&env, Initiator::Other, None);
        let peer: SocketAddr = "100.64.0.2:443".parse().unwrap();
        let outside: SocketAddr = "192.0.2.1:443".parse().unwrap();

        let plain = Egress::new("n", &CommonOpts::default());
        assert!(plain.carrier(&cx, outside).await.unwrap().is_none());
        assert!(plain.carrier(&cx, peer).await.is_err());
        assert!(!plain.is_carried(&cx, outside) && plain.is_carried(&cx, peer));

        let common = CommonOpts {
            dialer_proxy: "hop".into(),
            ..CommonOpts::default()
        };
        let hopped = Egress::new("n", &common);
        assert!(hopped.carrier(&cx, outside).await.is_err());
        assert!(hopped.carrier(&cx, peer).await.is_err());
        assert_eq!(
            *lock(&nodes.dialed),
            [
                "TAILSCALE udp 100.64.0.2:443",
                "hop udp 192.0.2.1:443",
                "hop udp 100.64.0.2:443"
            ]
        );
    }

    #[tokio::test]
    async fn every_udp_transport_asks_the_joined_network_for_a_server_of_its_own() {
        use base64::Engine;
        use concord_common::sync::lock;
        use concord_common::{Address, DialCx, Initiator};

        use crate::testing::{Nodes, joined_env};

        let ca = rcgen::generate_simple_self_signed(vec!["openvpn".to_string()]).unwrap();
        let key = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let transports = [
            json!({"type": "hysteria2", "password": "p"}),
            json!({"type": "mieru", "transport": "UDP", "username": "u", "password": "p"}),
            json!({"type": "openvpn", "ca": ca.cert.pem(), "username": "u"}),
            json!({"type": "ss", "cipher": "aes-128-gcm", "password": "p", "udp": true}),
            json!({"type": "wireguard", "private-key": key, "public-key": key, "ip": "10.7.0.2"}),
        ];
        for mut node in transports {
            let kind = node["type"].as_str().unwrap().to_string();
            node["name"] = json!("n");
            node["server"] = json!("100.64.0.2");
            node["port"] = json!(4000);
            let parsed = parse_proxy(node.as_object().unwrap(), &Capabilities::full());
            let Ok(ProxyParse::Ok(def)) = parsed else {
                panic!("{kind} did not parse");
            };
            let ctx = BuildCtx::new(
                TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            );
            let Ok(outbound) = crate::build::build_outbound(&def, &ctx) else {
                panic!("{kind} did not build");
            };
            let nodes = Arc::new(Nodes::default());
            let env = joined_env(nodes.clone());
            let cx = DialCx::new(&env, Initiator::Other, None);
            let dst = Address::new("192.0.2.9", 80);
            let patience = std::time::Duration::from_secs(5);
            let failed = match kind.as_str() {
                "ss" => outbound.associate(&cx, &dst).await.is_err(),
                _ => tokio::time::timeout(patience, outbound.connect(&cx, &dst))
                    .await
                    .is_ok_and(|dialed| dialed.is_err()),
            };
            assert!(failed, "{kind}");
            let dialed = lock(&nodes.dialed).clone();
            assert!(!dialed.is_empty(), "{kind}");
            assert!(
                dialed
                    .iter()
                    .all(|dial| dial == "TAILSCALE udp 100.64.0.2:4000"),
                "{kind}: {dialed:?}"
            );
        }
    }
}
