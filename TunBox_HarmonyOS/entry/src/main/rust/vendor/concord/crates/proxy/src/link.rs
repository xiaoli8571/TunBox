use std::io;
use std::sync::Arc;

use concord_common::Address;
use concord_common::dial::POOL_DIALS;
use concord_config::proxy::{
    GrpcOpts, H2Opts, HttpOpts, ProxyDef, ShadowTlsLayer, ShadowTlsOpts, TlsOpts, Transport,
    WsOpts, XhttpDownload as XhttpDownloadOpts, XhttpOpts, XhttpReuse,
};
use concord_tls::TlsConnector;
use concord_transport::{
    DialFn, GrpcOptions, GunClient, H2Options, HttpOptions, Layer, ShadowTlsClient,
    ShadowTlsOptions, TransportStack, WS_ALPN, WsOptions, XhttpClient, XhttpDial, XhttpDownload,
    XhttpOptions, current_dial_scope, shadow_tls_dial, tls_dial,
};

mod xhttp_quic;

use crate::ctx::{BuildCtx, BuildError};
use crate::node::{Egress, Link};
use crate::tlsmap::{TlsSpec, connector, has_client_fingerprint, tls_options};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavor {
    Vmess,
    Vless,
    Trojan,
}

pub(crate) struct LinkSpec<'a> {
    pub(crate) def: &'a ProxyDef,
    pub(crate) server: &'a str,
    pub(crate) port: u16,
    pub(crate) tls: &'a TlsOpts,
    pub(crate) transport: &'a Transport,
    pub(crate) flavor: Flavor,
}

/// Whether this task is inside a pool dial for `node`: a pool that holds a lock across
/// its dial is entered again only by a loop.
pub(crate) fn pool_dialing(node: &Arc<str>) -> bool {
    POOL_DIALS
        .try_with(|dialing| dialing.iter().any(|seen| Arc::ptr_eq(seen, node)))
        .unwrap_or(false)
}

fn http_obfs_options(opts: &HttpOpts) -> HttpOptions {
    HttpOptions {
        method: opts.method.clone(),
        paths: opts.path.clone(),
        headers: opts
            .headers
            .iter()
            .map(|(key, values)| (key.clone(), values.clone()))
            .collect(),
    }
}

fn ws_options(opts: &WsOpts) -> WsOptions {
    WsOptions {
        path: opts.path.clone(),
        headers: opts
            .headers
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
        max_early_data: usize::try_from(opts.max_early_data).unwrap_or(0),
        early_data_header_name: opts.early_data_header_name.clone(),
        v2ray_http_upgrade: opts.v2ray_http_upgrade,
        v2ray_http_upgrade_fast_open: opts.v2ray_http_upgrade_fast_open,
        random_host: false,
    }
}

fn host_header(opts: &WsOpts) -> Option<&str> {
    opts.headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty())
}

fn grpc_options(opts: &GrpcOpts, authority: String) -> GrpcOptions {
    GrpcOptions {
        service_name: opts.service_name.clone(),
        user_agent: opts.user_agent.clone(),
        authority,
        ping_interval: opts.ping_interval,
        max_connections: opts.max_connections as usize,
        min_streams: opts.min_streams as usize,
        max_streams: opts.max_streams as usize,
    }
}

fn h2_options(opts: &H2Opts, ctx: &BuildCtx) -> H2Options {
    let hosts = if opts.host.is_empty() {
        vec!["www.example.com".to_string()]
    } else {
        opts.host.clone()
    };
    H2Options {
        hosts,
        path: opts.path.clone(),
        windows: ctx.h2_windows,
    }
}

/// The ShadowTLS layer of `shadow-tls` plugin options; the node's `client-fingerprint` shapes
/// its handshake as it does a plain TLS node's.
pub(crate) fn shadow_tls_layer(
    opts: &ShadowTlsOpts,
    client_fingerprint: &str,
    ctx: &BuildCtx,
) -> Result<Layer, BuildError> {
    let node_tls = TlsOpts {
        enabled: true,
        server_name: opts.host.clone(),
        skip_cert_verify: opts.skip_cert_verify,
        fingerprint: opts.fingerprint.clone(),
        certificate: opts.certificate.clone(),
        private_key: opts.private_key.clone(),
        name_cert_verify: opts.name_cert_verify.clone(),
        client_fingerprint: client_fingerprint.to_string(),
        ..TlsOpts::default()
    };
    let layer = ShadowTlsLayer {
        password: opts.password.clone(),
        version: opts.version,
    };
    let spec = TlsSpec {
        sni: opts.host.clone(),
        alpn: opts.alpn.clone(),
    };
    Ok(Layer::ShadowTls(shadow_tls_client(
        &layer, &node_tls, spec, ctx,
    )?))
}

/// mihomo `vmess.StreamTLSConn` (`transport/vmess/tls.go:52-68`): ShadowTLS takes the place of
/// the node's TLS and keeps its name, certificate checks and fingerprint, but not ECH.
fn shadow_tls_client(
    layer: &ShadowTlsLayer,
    tls: &TlsOpts,
    spec: TlsSpec,
    ctx: &BuildCtx,
) -> Result<Arc<ShadowTlsClient>, BuildError> {
    let decoy = TlsOpts {
        enabled: true,
        reality: None,
        ech: None,
        shadow_tls: None,
        jls: None,
        ..tls.clone()
    };
    let client = ShadowTlsClient::new(
        ShadowTlsOptions {
            password: layer.password.clone(),
            version: layer.version,
            tls: tls_options(&decoy, spec, ctx, false)?,
        },
        ctx.trust.clone(),
    )
    .map_err(|err| BuildError::invalid(err.to_string()))?;
    Ok(Arc::new(client))
}

/// What secures a connection the node dials: its TLS, or ShadowTLS in TLS's place.
enum Secure {
    Tls(Box<TlsConnector>),
    ShadowTls(Arc<ShadowTlsClient>),
}

impl Secure {
    fn new(tls: &TlsOpts, spec: TlsSpec, ctx: &BuildCtx) -> Result<Secure, BuildError> {
        match &tls.shadow_tls {
            Some(layer) => shadow_tls_client(layer, tls, spec, ctx).map(Secure::ShadowTls),
            None => connector(tls, spec, ctx, true).map(|tls| Secure::Tls(Box::new(tls))),
        }
    }

    /// The node's TLS, or its stack with ShadowTLS beneath the other layers.
    fn place(
        secure: Option<Secure>,
        stack: TransportStack,
    ) -> (Option<Box<TlsConnector>>, TransportStack) {
        match secure {
            Some(Secure::Tls(tls)) => (Some(tls), stack),
            Some(Secure::ShadowTls(client)) => (None, stack.under(Layer::ShadowTls(client))),
            None => (None, stack),
        }
    }

    fn wrap(self, raw: DialFn, sni: String, required_alpn: Option<&'static str>) -> DialFn {
        match self {
            Secure::Tls(tls) => tls_dial(raw, Arc::new(*tls), sni, required_alpn),
            Secure::ShadowTls(client) => shadow_tls_dial(raw, client, sni),
        }
    }
}

/// mihomo checks a node's security modes when it builds the node (`adapter/outbound/vless.go:536-555`,
/// `:770-788` for xhttp's download side).
fn check_security(tls: &TlsOpts, tls_on: bool, download: bool) -> Result<(), BuildError> {
    let mut modes = Vec::new();
    if tls.shadow_tls.is_some() {
        modes.push("ShadowTLS");
    }
    if tls.jls.is_some() {
        modes.push("JLS");
    }
    if tls
        .reality
        .as_ref()
        .is_some_and(|r| !r.public_key.is_empty())
    {
        modes.push("REALITY");
    }
    let side = if download {
        "xhttp download-settings"
    } else {
        ""
    };
    if modes.len() > 1 {
        let sep = if download { " " } else { "" };
        return Err(BuildError::invalid(format!(
            "{side}{sep}security modes are mutually exclusive: {}",
            modes.join(", ")
        )));
    }
    if !tls_on && let Some(mode) = modes.first() {
        let sep = if download { ": " } else { "" };
        return Err(BuildError::invalid(format!(
            "{side}{sep}{mode} requires TLS"
        )));
    }
    Ok(())
}

pub(crate) fn jls_layer(
    opts: &concord_config::proxy::JlsPlugin,
    fingerprint: &str,
    ctx: &BuildCtx,
) -> Result<Layer, BuildError> {
    let tls = TlsOpts {
        enabled: true,
        server_name: opts.host.clone(),
        alpn: opts.alpn.clone(),
        alpn_set: true,
        client_fingerprint: fingerprint.to_string(),
        jls: Some(opts.auth.clone()),
        ..TlsOpts::default()
    };
    let spec = TlsSpec {
        sni: opts.host.clone(),
        alpn: opts.alpn.clone(),
    };
    Ok(Layer::Tls(Arc::new(connector(&tls, spec, ctx, false)?)))
}

fn transport_names(
    transport: &Transport,
    tls: &TlsOpts,
    server: &str,
    plain_sni: &str,
    trojan: bool,
) -> (String, Vec<String>, String) {
    let alpn_given = tls.alpn_set || !tls.alpn.is_empty();
    match transport {
        Transport::Ws(ws) => {
            let sni = if !tls.server_name.is_empty() || trojan {
                plain_sni.to_string()
            } else {
                host_header(ws).map_or_else(|| server.to_string(), str::to_string)
            };
            let alpn = if trojan
                && alpn_given
                && tls.shadow_tls.is_none()
                && tls.jls.is_none()
                && !has_client_fingerprint(&tls.client_fingerprint)
            {
                tls.alpn.clone()
            } else {
                WS_ALPN.map(str::to_string).to_vec()
            };
            let host = if trojan {
                plain_sni.to_string()
            } else {
                server.to_string()
            };
            (sni, alpn, host)
        }
        Transport::Grpc(_) | Transport::H2(_) => (
            plain_sni.to_string(),
            vec!["h2".to_string()],
            server.to_string(),
        ),
        _ => {
            let alpn = if (trojan || tls.jls.is_some()) && !alpn_given {
                vec!["h2".to_string(), "http/1.1".to_string()]
            } else {
                tls.alpn.clone()
            };
            (plain_sni.to_string(), alpn, server.to_string())
        }
    }
}

pub(crate) fn build_link(spec: LinkSpec<'_>, ctx: &BuildCtx) -> Result<Link, BuildError> {
    let LinkSpec {
        def,
        server,
        port,
        tls,
        transport,
        flavor,
    } = spec;
    let trojan = flavor == Flavor::Trojan;
    let tls_on = tls.enabled || trojan;
    let egress = Egress::new(&def.name, &def.common);
    let server_addr = Address::new(server, port);
    check_security(tls, tls_on, false)?;

    let reality = tls
        .reality
        .as_ref()
        .is_some_and(|r| !r.public_key.is_empty());
    let mut node_tls;
    let tls = if reality && matches!(transport, Transport::Ws(_)) {
        node_tls = tls.clone();
        node_tls.reality = None;
        &node_tls
    } else {
        tls
    };

    let plain_sni = if tls.server_name.is_empty() {
        server.to_string()
    } else {
        tls.server_name.clone()
    };
    let (sni, alpn, transport_host) = transport_names(transport, tls, server, &plain_sni, trojan);

    let secure_for = |alpn: Vec<String>, sni: &str| -> Result<Option<Secure>, BuildError> {
        if !tls_on {
            return Ok(None);
        }
        let spec = TlsSpec {
            sni: sni.to_string(),
            alpn,
        };
        let mut tls = tls.clone();
        tls.enabled = true;
        Secure::new(&tls, spec, ctx).map(Some)
    };

    let layer = match transport {
        Transport::Tcp => None,
        Transport::Ws(ws) => Some(Layer::Ws(WsOptions {
            random_host: flavor == Flavor::Vless && !tls_on,
            ..ws_options(ws)
        })),
        Transport::Http(http) => Some(Layer::Http(http_obfs_options(http))),
        Transport::H2(h2) => Some(Layer::H2(h2_options(h2, ctx))),
        Transport::Grpc(grpc) => {
            let secure = secure_for(alpn.clone(), &sni)?;
            let target = (&egress, &server_addr, ctx);
            let authority = if tls.server_name.is_empty() && !trojan {
                format!("{server}:{port}")
            } else {
                plain_sni.clone()
            };
            let alpn_req = (!reality).then_some("h2");
            let layer = grpc_layer(grpc, authority, secure, &sni, alpn_req, target);
            Some(layer)
        }
        Transport::Xhttp(xhttp) => {
            let layer = xhttp_layer(xhttp, tls, &egress, (server, port), ctx)?;
            Some(layer)
        }
    };
    let stack = TransportStack::new(layer.into_iter().collect(), ctx.tasks.clone());

    let secure = if matches!(transport, Transport::Grpc(_) | Transport::Xhttp(_)) {
        None
    } else {
        secure_for(alpn, &sni)?
    };
    let (tls, stack) = Secure::place(secure, stack);
    let link = Link {
        egress,
        server: server_addr,
        tls,
        sni_fallback: sni,
        stack,
        transport_host,
    };
    Ok(link)
}

pub(crate) fn simple_link(
    def: &ProxyDef,
    server: &str,
    port: u16,
    tls: &TlsOpts,
    ctx: &BuildCtx,
) -> Result<Link, BuildError> {
    let sni = if tls.server_name.is_empty() {
        server.to_string()
    } else {
        tls.server_name.clone()
    };
    check_security(tls, tls.enabled, false)?;
    let secured = if tls.enabled {
        let spec = TlsSpec {
            sni: sni.clone(),
            alpn: if tls.jls.is_some() && !tls.alpn_set {
                vec!["h2".into(), "http/1.1".into()]
            } else {
                tls.alpn.clone()
            },
        };
        Some(Secure::new(tls, spec, ctx)?)
    } else {
        None
    };
    let stack = TransportStack::new(Vec::new(), ctx.tasks.clone());
    let (secured, stack) = Secure::place(secured, stack);
    Ok(Link {
        tls: secured,
        sni_fallback: sni,
        stack,
        ..Link::plain(def, server, port, &ctx.tasks)
    })
}

fn grpc_layer(
    grpc: &GrpcOpts,
    authority: String,
    secure: Option<Secure>,
    sni: &str,
    required_alpn: Option<&'static str>,
    (egress, server, ctx): (&Egress, &Address, &BuildCtx),
) -> Layer {
    let raw = dial_server(egress.clone(), server.clone());
    let dial = match secure {
        Some(secure) => secure.wrap(raw, sni.to_string(), required_alpn),
        None => raw,
    };
    Layer::Grpc(GunClient::with_windows(
        grpc_options(grpc, authority),
        dial,
        ctx.tasks.clone(),
        ctx.h2_windows,
    ))
}

/// A fresh connection to `server` for a client that dials from inside its own pool.
fn dial_server(egress: Egress, server: Address) -> DialFn {
    Arc::new(move || {
        let (egress, server) = (egress.clone(), server.clone());
        Box::pin(async move {
            let dialing = pool_chain(egress.name())?;
            let scope = current_dial_scope().unwrap_or_default();
            let cx = scope.cx()?;
            POOL_DIALS.scope(dialing, egress.dial(&cx, &server)).await
        })
    })
}

fn pool_chain(node: &Arc<str>) -> io::Result<Vec<Arc<str>>> {
    if pool_dialing(node) {
        return Err(concord_common::CoreError::DialerLoop(node.to_string()).into());
    }
    let mut chain = POOL_DIALS.try_with(Clone::clone).unwrap_or_default();
    chain.push(node.clone());
    Ok(chain)
}

fn request_host(explicit: &str, server_name: &str, server: &str) -> String {
    if !explicit.is_empty() {
        return explicit.to_string();
    }
    let host = if server_name.is_empty() {
        server
    } else {
        server_name
    };
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn xhttp_reuse(reuse: &XhttpReuse) -> concord_transport::XhttpReuse {
    concord_transport::XhttpReuse {
        max_concurrency: reuse.max_concurrency.clone(),
        max_connections: reuse.max_connections.clone(),
        c_max_reuse_times: reuse.c_max_reuse_times.clone(),
        h_max_request_times: reuse.h_max_request_times.clone(),
        h_max_reusable_secs: reuse.h_max_reusable_secs.clone(),
    }
}

fn headers(map: &indexmap::IndexMap<String, String>) -> Vec<(String, String)> {
    map.iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// A dial function for one side of an xhttp client and whether it speaks HTTP/1.1.
fn xhttp_dial(
    egress: &Egress,
    tls: &TlsOpts,
    (server, port): (&str, u16),
    ctx: &BuildCtx,
    period: i64,
) -> Result<(XhttpDial, bool), BuildError> {
    if tls.alpn.len() == 1 && tls.alpn.first().is_some_and(|alpn| alpn == "h3") {
        return Ok((
            XhttpDial::Quic(xhttp_quic::dial(egress, tls, (server, port), ctx, period)?),
            false,
        ));
    }
    let http1 = tls.alpn.len() == 1 && tls.alpn.first().is_some_and(|alpn| alpn == "http/1.1");
    let raw = dial_server(egress.clone(), Address::new(server, port));
    if !tls.enabled {
        return Ok((XhttpDial::Tcp(raw), http1));
    }
    let sni = if tls.server_name.is_empty() {
        server.to_string()
    } else {
        tls.server_name.clone()
    };
    let wire = if http1 { "http/1.1" } else { "h2" };
    let spec = TlsSpec {
        sni: sni.clone(),
        alpn: vec![wire.to_string()],
    };
    if let Some(layer) = &tls.shadow_tls {
        let client = shadow_tls_client(layer, tls, spec, ctx)?;
        return Ok((XhttpDial::Tcp(shadow_tls_dial(raw, client, sni)), http1));
    }
    let connector = Arc::new(connector(tls, spec, ctx, true)?);
    let reality = tls
        .reality
        .as_ref()
        .is_some_and(|r| !r.public_key.is_empty());
    Ok((
        XhttpDial::Tcp(tls_dial(
            raw,
            connector,
            sni,
            (!http1 && !reality).then_some("h2"),
        )),
        http1,
    ))
}

fn reuse_keep_alive(reuse: &Option<XhttpReuse>) -> i64 {
    reuse
        .as_ref()
        .map_or(0, |reuse| i64::from(reuse.h_keep_alive_period))
}

fn xhttp_download_tls(tls: &TlsOpts, ds: &XhttpDownloadOpts) -> TlsOpts {
    let mut side = tls.clone();
    if let Some(enabled) = ds.tls {
        side.enabled = enabled;
    }
    if let Some(alpn) = &ds.alpn {
        side.alpn = alpn.clone();
    }
    if let Some(value) = ds.skip_cert_verify {
        side.skip_cert_verify = value;
    }
    if let Some(value) = &ds.name_cert_verify {
        side.name_cert_verify = value.clone();
    }
    if let Some(value) = &ds.fingerprint {
        side.fingerprint = value.clone();
    }
    if let Some(value) = &ds.certificate {
        side.certificate = value.clone();
    }
    if let Some(value) = &ds.private_key {
        side.private_key = value.clone();
    }
    if let Some(value) = &ds.server_name {
        side.server_name = value.clone();
    }
    if let Some(value) = &ds.client_fingerprint {
        side.client_fingerprint = value.clone();
    }
    if let Some(reality) = &ds.reality {
        side.reality = Some(reality.clone());
    }
    if let Some(jls) = &ds.jls {
        side.jls = (!jls.username.is_empty()).then(|| jls.clone());
    }
    if let Some(ech) = &ds.ech {
        side.ech = Some(ech.clone());
    }
    if let Some(shadow_tls) = &ds.shadow_tls {
        side.shadow_tls = shadow_tls.clone();
    }
    side
}

fn xhttp_layer(
    opts: &XhttpOpts,
    tls: &TlsOpts,
    egress: &Egress,
    (server, port): (&str, u16),
    ctx: &BuildCtx,
) -> Result<Layer, BuildError> {
    let (dial, http1) = xhttp_dial(
        egress,
        tls,
        (server, port),
        ctx,
        reuse_keep_alive(&opts.reuse),
    )?;
    let has_reality = tls
        .reality
        .as_ref()
        .is_some_and(|reality| !reality.public_key.is_empty());
    let download = opts
        .download
        .as_deref()
        .map(|ds| {
            let side = xhttp_download_tls(tls, ds);
            check_security(&side, side.enabled, true)?;
            let host = ds.server.as_deref().unwrap_or(server);
            let reuse = ds.reuse.clone().or_else(|| opts.reuse.clone());
            let (dial, http1) = xhttp_dial(
                egress,
                &side,
                (host, ds.port.unwrap_or(port)),
                ctx,
                reuse_keep_alive(&reuse),
            )?;
            let explicit = ds.host.as_deref().unwrap_or(&opts.host);
            Ok::<_, BuildError>(XhttpDownload {
                host: request_host(explicit, &side.server_name, host),
                path: ds.path.clone().unwrap_or_else(|| opts.path.clone()),
                headers: headers(ds.headers.as_ref().unwrap_or(&opts.headers)),
                keep_alive_period: reuse_keep_alive(&reuse),
                reuse: reuse.as_ref().map(xhttp_reuse),
                http1,
                dial,
            })
        })
        .transpose()?;
    let options = XhttpOptions {
        host: request_host(&opts.host, &tls.server_name, server),
        path: opts.path.clone(),
        mode: opts.mode.clone(),
        headers: headers(&opts.headers),
        no_grpc_header: opts.no_grpc_header,
        x_padding_bytes: opts.x_padding_bytes.clone(),
        x_padding_obfs_mode: opts.x_padding_obfs_mode,
        x_padding_key: opts.x_padding_key.clone(),
        x_padding_header: opts.x_padding_header.clone(),
        x_padding_placement: opts.x_padding_placement.clone(),
        x_padding_method: opts.x_padding_method.clone(),
        uplink_http_method: opts.uplink_http_method.clone(),
        session_placement: opts.session_placement.clone(),
        session_key: opts.session_key.clone(),
        session_table: opts.session_table.clone(),
        session_length: opts.session_length.clone(),
        seq_placement: opts.seq_placement.clone(),
        seq_key: opts.seq_key.clone(),
        uplink_data_placement: opts.uplink_data_placement.clone(),
        uplink_data_key: opts.uplink_data_key.clone(),
        uplink_chunk_size: opts.uplink_chunk_size.clone(),
        sc_max_each_post_bytes: opts.sc_max_each_post_bytes.clone(),
        sc_min_posts_interval_ms: opts.sc_min_posts_interval_ms.clone(),
        reuse: opts.reuse.as_ref().map(xhttp_reuse),
        keep_alive_period: reuse_keep_alive(&opts.reuse),
        http1,
        has_reality,
    };
    let client =
        XhttpClient::with_windows(options, dial, download, ctx.tasks.clone(), ctx.h2_windows)
            .map_err(|err| BuildError::invalid(err.to_string()))?;
    Ok(Layer::Xhttp(client))
}

#[cfg(test)]
mod reset_tests;

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::{
        Address, BoxStream, CoreError, DialCx, Initiator, NodeDialer, Outbound, PacketSession,
    };
    use concord_config::proxy::{ProxyDef, ProxyKind};
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use concord_tls::TrustStore;
    use concord_transport::Layer;
    use serde_json::{Value, json};
    use tokio::sync::Barrier;

    use super::{Flavor, LinkSpec, build_link};
    use crate::node::Link;
    use crate::testing::test_env_with;
    use crate::{BuildCtx, build_outbound};

    fn build(extra: Value) -> Result<(), String> {
        let node = json!({
            "name": "n", "type": "vless", "server": "127.0.0.1", "port": 443,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "reality-opts": {"public-key": "SHbG8EvyDdqrc-BMXJTMtSwVPS7mVZGHN0SjL1yYa1I"}
        });
        build_node(node, extra)
    }

    fn def_of(mut node: Value, extra: Value) -> Result<ProxyDef, String> {
        if let (Some(node), Some(extra)) = (node.as_object_mut(), extra.as_object()) {
            node.extend(extra.clone());
        }
        let Some(map) = node.as_object() else {
            return Err("not an object".into());
        };
        let Ok(ProxyParse::Ok(def)) = parse_proxy(map, &Capabilities::full()) else {
            return Err("does not parse".into());
        };
        Ok(*def)
    }

    fn build_node(node: Value, extra: Value) -> Result<(), String> {
        let def = def_of(node, extra)?;
        let ctx = BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        build_outbound(&def, &ctx)
            .map(drop)
            .map_err(|err| err.to_string())
    }

    fn vmess_link(extra: Value) -> Link {
        let node = json!({"name": "n", "type": "vmess", "server": "127.0.0.1", "port": 443,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "cipher": "auto", "tls": true,
            "shadow-tls-opts": {"password": "p", "version": 3}});
        let def = def_of(node, extra).unwrap();
        let ProxyKind::Vmess(opts) = &def.kind else {
            panic!("not vmess");
        };
        let spec = LinkSpec {
            def: &def,
            server: &opts.server,
            port: opts.port,
            tls: &opts.tls,
            transport: &opts.transport,
            flavor: Flavor::Vmess,
        };
        build_link(
            spec,
            &BuildCtx::new(
                TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            ),
        )
        .unwrap()
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback h2c server")]
    async fn h2_without_tls_speaks_http2_in_the_clear() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(io).await.unwrap();
            let (request, respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move { while conn.accept().await.is_some() {} });
            let (head, mut body) = request.into_parts();
            let data = body.data().await.unwrap().unwrap();
            drop(respond);
            (head.method, head.uri, data)
        });
        let outbound = crate::testing::outbound(&json!({"name": "n", "type": "vless",
            "server": "127.0.0.1", "port": port, "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "network": "h2", "h2-opts": {"host": ["h.test"], "path": "/p"}}));
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);

        let mut stream = outbound
            .connect(&cx, &Address::new("a.test", 80))
            .await
            .unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.flush().await.unwrap();

        let (method, uri, data) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server saw the request")
            .unwrap();
        assert_eq!(method, http::Method::PUT);
        assert_eq!(uri.scheme_str(), Some("https"));
        assert_eq!(uri.authority().map(|a| a.as_str()), Some("h.test"));
        assert_eq!(uri.path(), "/p");
        assert!(!data.is_empty());
    }

    #[test]
    fn shadow_tls_takes_the_place_of_tls_under_the_transport() {
        let layers = |link: &Link| {
            assert!(link.tls.is_none());
            link.stack
                .layers()
                .iter()
                .map(|layer| match layer {
                    Layer::ShadowTls(_) => "shadow-tls",
                    Layer::Ws(_) => "ws",
                    Layer::H2(_) => "h2",
                    Layer::Grpc(_) => "grpc",
                    _ => "other",
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(layers(&vmess_link(json!({}))), ["shadow-tls"]);
        assert_eq!(
            layers(&vmess_link(json!({"network": "ws"}))),
            ["shadow-tls", "ws"]
        );
        assert_eq!(
            layers(&vmess_link(json!({"network": "h2"}))),
            ["shadow-tls", "h2"]
        );
        let grpc = vmess_link(json!({"network": "grpc"}));
        assert_eq!(layers(&grpc), ["grpc"]);
    }

    #[test]
    fn shadow_tls_is_refused_where_mihomo_refuses_it() {
        let shadow = json!({"shadow-tls-opts": {"password": "p", "version": 3}});
        let err = build(merge(
            shadow.clone(),
            json!({"tls": true, "client-fingerprint": "chrome"}),
        ))
        .unwrap_err();
        assert!(
            err.contains("mutually exclusive: ShadowTLS, REALITY"),
            "{err}"
        );

        let vmess = json!({"name": "n", "type": "vmess", "server": "127.0.0.1", "port": 443,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "cipher": "auto"});
        let err = build_node(vmess.clone(), shadow.clone()).unwrap_err();
        assert!(err.contains("ShadowTLS requires TLS"), "{err}");
        build_node(vmess, merge(shadow.clone(), json!({"tls": true}))).unwrap();

        let xhttp = |download: Value| {
            let vless = json!({"name": "n", "type": "vless", "server": "127.0.0.1", "port": 443,
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "tls": true, "network": "xhttp",
                "xhttp-opts": {"path": "/x", "download-settings": download}});
            build_node(vless, json!({}))
        };
        let err = xhttp(json!({"tls": false, "shadow-tls-opts": {"password": "p"}})).unwrap_err();
        assert!(
            err.contains("xhttp download-settings: ShadowTLS requires TLS"),
            "{err}"
        );
        let err = xhttp(
            json!({"shadow-tls-opts": {"password": "p"}, "client-fingerprint": "chrome",
            "reality-opts": {"public-key": "SHbG8EvyDdqrc-BMXJTMtSwVPS7mVZGHN0SjL1yYa1I"}}),
        )
        .unwrap_err();
        assert!(
            err.contains("xhttp download-settings security modes are mutually exclusive"),
            "{err}"
        );
        xhttp(json!({"shadow-tls-opts": {"password": "p", "version": 2}})).unwrap();
    }

    fn merge(mut base: Value, more: Value) -> Value {
        if let (Some(base), Some(more)) = (base.as_object_mut(), more.as_object()) {
            base.extend(more.clone());
        }
        base
    }

    #[test]
    fn reality_without_tls_is_refused_as_mihomo_does() {
        let err = build(json!({"tls": false})).unwrap_err();
        assert!(err.contains("REALITY requires TLS"), "{err}");
    }

    #[test]
    fn reality_runs_over_xhttp() {
        build(json!({
            "tls": true, "client-fingerprint": "chrome",
            "network": "xhttp", "xhttp-opts": {"path": "/x"}
        }))
        .unwrap();
    }

    /// The `dialer-proxy` `hop`: it holds `wait` dials until all are in flight and
    /// fails them, or with no `wait` dials back through `back`.
    struct Hop {
        wait: Option<Barrier>,
        back: OnceLock<Arc<dyn Outbound>>,
    }

    #[async_trait]
    impl NodeDialer for Hop {
        async fn dial_via(
            &self,
            _name: &str,
            cx: &DialCx<'_>,
            dst: &Address,
        ) -> io::Result<BoxStream> {
            if let Some(wait) = &self.wait {
                wait.wait().await;
                return Err(io::Error::other("hop down"));
            }
            let back = self.back.get().ok_or_else(|| io::Error::other("no node"))?;
            back.connect(cx, dst).await
        }

        async fn associate_via(
            &self,
            name: &str,
            _cx: &DialCx<'_>,
            _hint: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            Err(CoreError::UnknownNode(name.to_string()).into())
        }
    }

    fn pooled(network: Value) -> Arc<dyn Outbound> {
        let mut node = json!({
            "name": "pooled", "type": "vless", "server": "127.0.0.1", "port": 443,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "dialer-proxy": "hop"
        });
        if let (Some(node), Some(network)) = (node.as_object_mut(), network.as_object()) {
            node.extend(network.clone());
        }
        let map = node.as_object().unwrap();
        let Ok(ProxyParse::Ok(def)) = parse_proxy(map, &Capabilities::full()) else {
            panic!("does not parse");
        };
        build_outbound(
            &def,
            &BuildCtx::new(
                TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            ),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn pool_dials_through_a_dialer_proxy_run_side_by_side() {
        const DIALS: usize = 32;
        let hop = Arc::new(Hop {
            wait: Some(Barrier::new(DIALS)),
            back: OnceLock::new(),
        });
        let env = test_env_with(hop);
        // XHTTP without reuse dials a connection per logical connection.
        let outbound = pooled(json!({"network": "xhttp", "xhttp-opts": {"path": "/x"}}));
        let dials: Vec<_> = (0..DIALS)
            .map(|_| {
                let (outbound, env) = (outbound.clone(), env.clone());
                tokio::spawn(async move {
                    let cx = DialCx::new(&env, Initiator::Direct, None);
                    outbound
                        .connect(&cx, &Address::new("127.0.0.1", 9))
                        .await
                        .map(drop)
                })
            })
            .collect();
        for dial in dials {
            let err = tokio::time::timeout(Duration::from_secs(5), dial)
                .await
                .expect("dials did not run side by side")
                .unwrap()
                .unwrap_err();
            assert!(err.to_string().contains("hop down"), "{err}");
        }
    }

    struct NextHop {
        node: Arc<dyn Outbound>,
        peer: OnceLock<tokio::io::DuplexStream>,
    }

    #[async_trait]
    impl NodeDialer for NextHop {
        async fn dial_via(
            &self,
            name: &str,
            cx: &DialCx<'_>,
            dst: &Address,
        ) -> io::Result<BoxStream> {
            if name == "hop" {
                return self.node.connect(cx, dst).await;
            }
            assert_eq!(name, "end");
            let err = cx.enter(&self.node.info().name).err().expect("a loop");
            assert!(matches!(
                CoreError::of(&err),
                Some(CoreError::DialerLoop(_))
            ));
            let (stream, peer) = tokio::io::duplex(4096);
            self.peer.set(peer).unwrap();
            Ok(Box::new(stream))
        }

        async fn associate_via(
            &self,
            _: &str,
            _: &DialCx<'_>,
            _: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            unreachable!()
        }
    }

    async fn dial_same_name(network: &str) {
        let first = pooled(json!({"network": network}));
        let next = Arc::new(NextHop {
            node: pooled(json!({"network": network, "dialer-proxy": "end"})),
            peer: OnceLock::new(),
        });
        let env = test_env_with(next.clone());
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let target = Address::new("127.0.0.1", 9);
        let _stream = first.connect(&cx, &target).await.unwrap();
        assert!(next.peer.get().is_some());
    }

    #[tokio::test]
    async fn same_name_dialer_proxy_nodes_connect_over_tcp() {
        dial_same_name("tcp").await;
    }

    #[tokio::test]
    async fn same_name_dialer_proxy_nodes_connect_through_two_pools() {
        dial_same_name("grpc").await;
    }

    /// Gun holds its connection's lock across the dial, so the loop must fail before
    /// it reaches the pool again.
    #[tokio::test]
    async fn a_dialer_proxy_loop_through_the_pool_fails() {
        for network in [
            json!({"network": "xhttp", "xhttp-opts": {"path": "/x"}}),
            json!({"network": "grpc", "grpc-opts": {"grpc-service-name": "x"}}),
        ] {
            let hop = Arc::new(Hop {
                wait: None,
                back: OnceLock::new(),
            });
            let env = test_env_with(hop.clone());
            let outbound = pooled(network.clone());
            let _ = hop.back.set(outbound.clone());
            let cx = DialCx::new(&env, Initiator::Direct, None);
            let err = tokio::time::timeout(
                Duration::from_secs(5),
                outbound.connect(&cx, &Address::new("127.0.0.1", 9)),
            )
            .await
            .unwrap_or_else(|_| panic!("{network}: the loop did not end"))
            .map(drop)
            .unwrap_err();
            assert!(
                matches!(CoreError::of(&err), Some(CoreError::DialerLoop(name)) if name == "pooled"),
                "{network}: {err}"
            );
        }
    }

    struct SplitHop {
        upload_port: u16,
        upload_on_mesh: Arc<std::sync::atomic::AtomicBool>,
        mesh_dials: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl NodeDialer for SplitHop {
        async fn dial_via(
            &self,
            _name: &str,
            cx: &DialCx<'_>,
            dst: &Address,
        ) -> io::Result<BoxStream> {
            use concord_common::mesh::TAILSCALE;
            use std::sync::atomic::Ordering;

            if dst.port() == self.upload_port && self.upload_on_mesh.load(Ordering::Acquire) {
                cx.admits(TAILSCALE)?;
                self.mesh_dials.fetch_add(1, Ordering::SeqCst);
            }
            let stream = cx
                .env
                .sockets
                .connect_tcp(([127, 0, 0, 1], dst.port()).into(), &Default::default())
                .await?;
            Ok(Box::new(stream))
        }

        async fn associate_via(
            &self,
            name: &str,
            _cx: &DialCx<'_>,
            _hint: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            Err(CoreError::UnknownNode(name.to_string()).into())
        }
    }

    async fn spawn_xhttp_peer(http1: bool) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        use bytes::Bytes;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let posts = Arc::new(AtomicUsize::new(0));
        let posts_srv = posts.clone();
        tokio::spawn(async move {
            while let Ok((mut io, _)) = listener.accept().await {
                let posts = posts_srv.clone();
                tokio::spawn(async move {
                    if http1 {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        loop {
                            let head_end = loop {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos + 4;
                                }
                                match io.read(&mut tmp).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            };
                            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                            let is_post = head.starts_with("POST ");
                            let content_len: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            buf.drain(..head_end);
                            while buf.len() < content_len {
                                match io.read(&mut tmp).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            }
                            buf.drain(..content_len);
                            if is_post {
                                posts.fetch_add(1, Ordering::SeqCst);
                                if io
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                                    )
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            } else {
                                let _ = io
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                                    )
                                    .await;
                                std::future::pending::<()>().await;
                            }
                        }
                    } else {
                        let Ok(mut conn) =
                            h2::server::Builder::new().handshake::<_, Bytes>(io).await
                        else {
                            return;
                        };
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let posts = posts.clone();
                            tokio::spawn(async move {
                                let is_post = req.method() == http::Method::POST;
                                let mut body = req.into_body();
                                if is_post {
                                    while let Some(Ok(chunk)) = body.data().await {
                                        let _ = body.flow_control().release_capacity(chunk.len());
                                    }
                                    posts.fetch_add(1, Ordering::SeqCst);
                                    let _ = respond.send_response(
                                        http::Response::builder().status(200).body(()).unwrap(),
                                        true,
                                    );
                                } else {
                                    let Ok(_send) = respond.send_response(
                                        http::Response::builder().status(200).body(()).unwrap(),
                                        false,
                                    ) else {
                                        return;
                                    };
                                    std::future::pending::<()>().await;
                                }
                            });
                        }
                    }
                });
            }
        });
        (port, posts)
    }

    fn packet_up_vless(up_port: u16, dl_port: u16, http1: bool, reuse: bool) -> Arc<dyn Outbound> {
        let mut xhttp_opts = json!({
            "path": "/x",
            "mode": "packet-up",
            "sc-min-posts-interval-ms": "1",
            "download-settings": {
                "server": "127.0.0.1",
                "port": dl_port,
                "path": "/x"
            }
        });
        if reuse {
            xhttp_opts["reuse-settings"] = json!({"max-concurrency": "4"});
        }
        let mut node = json!({
            "name": "xhttp-pu",
            "type": "vless",
            "server": "127.0.0.1",
            "port": up_port,
            "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
            "tls": false,
            "network": "xhttp",
            "dialer-proxy": "hop",
            "xhttp-opts": xhttp_opts
        });
        if http1 {
            node["alpn"] = json!(["http/1.1"]);
        }
        let Ok(ProxyParse::Ok(def)) = parse_proxy(node.as_object().unwrap(), &Capabilities::full())
        else {
            panic!("xhttp packet-up node did not parse");
        };
        build_outbound(
            &def,
            &BuildCtx::new(
                TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            ),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn xhttp_packet_up_late_upload_to_tailscale_fails_for_barred_flow() {
        use concord_common::mesh::TAILSCALE;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        for http1 in [true, false] {
            let (dl_port, _dl_posts) = spawn_xhttp_peer(http1).await;
            let (up_port, up_posts) = spawn_xhttp_peer(http1).await;
            let upload_on_mesh = Arc::new(AtomicBool::new(false));
            let mesh_dials = Arc::new(AtomicUsize::new(0));
            let hop = Arc::new(SplitHop {
                upload_port: up_port,
                upload_on_mesh: upload_on_mesh.clone(),
                mesh_dials: mesh_dials.clone(),
            });
            let env = test_env_with(hop);
            let outbound = packet_up_vless(up_port, dl_port, http1, false);

            let barred = DialCx::new(&env, Initiator::Direct, None).barring(TAILSCALE);
            let mut stream = outbound
                .connect(&barred, &Address::new("10.0.0.1", 80))
                .await
                .unwrap();

            // Switch upload egress onto TAILSCALE only after connect() has returned.
            upload_on_mesh.store(true, Ordering::Release);
            stream.write_all(b"secret").await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(5), stream.shutdown())
                .await
                .expect("packet-up shutdown timed out")
                .unwrap_err();
            assert!(
                matches!(CoreError::of(&err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
                "http1={http1}: expected BarredNode(TAILSCALE), got {err}"
            );
            assert_eq!(mesh_dials.load(Ordering::SeqCst), 0, "http1={http1}");
            assert_eq!(up_posts.load(Ordering::SeqCst), 0, "http1={http1}");
        }
    }

    #[tokio::test]
    async fn xhttp_packet_up_barred_flow_refuses_warmed_mesh_upload_carrier() {
        use concord_common::mesh::TAILSCALE;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        for http1 in [true, false] {
            let (dl_port, _dl_posts) = spawn_xhttp_peer(http1).await;
            let (up_port, up_posts) = spawn_xhttp_peer(http1).await;
            let upload_on_mesh = Arc::new(AtomicBool::new(true));
            let mesh_dials = Arc::new(AtomicUsize::new(0));
            let hop = Arc::new(SplitHop {
                upload_port: up_port,
                upload_on_mesh: upload_on_mesh.clone(),
                mesh_dials: mesh_dials.clone(),
            });
            let env = test_env_with(hop);
            let outbound = packet_up_vless(up_port, dl_port, http1, true);

            let unbarred = DialCx::new(&env, Initiator::Direct, None);
            let mut warm = outbound
                .connect(&unbarred, &Address::new("10.0.0.1", 80))
                .await
                .unwrap();
            warm.write_all(b"warm").await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), warm.shutdown())
                .await
                .expect("warm packet-up shutdown timed out")
                .unwrap();
            drop(warm);
            let posts_after_warm = up_posts.load(Ordering::SeqCst);
            let dials_after_warm = mesh_dials.load(Ordering::SeqCst);
            assert!(posts_after_warm >= 1, "http1={http1}");
            assert!(dials_after_warm >= 1, "http1={http1}");

            let barred = DialCx::new(&env, Initiator::Direct, None).barring(TAILSCALE);
            let mut stream = outbound
                .connect(&barred, &Address::new("10.0.0.1", 80))
                .await
                .unwrap();
            stream.write_all(b"blocked").await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(5), stream.shutdown())
                .await
                .expect("barred packet-up shutdown timed out")
                .unwrap_err();
            assert!(
                matches!(CoreError::of(&err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
                "http1={http1}: expected BarredNode(TAILSCALE), got {err}"
            );
            assert_eq!(
                up_posts.load(Ordering::SeqCst),
                posts_after_warm,
                "http1={http1}: barred flow sent POST on warmed mesh upload carrier"
            );
            assert_eq!(
                mesh_dials.load(Ordering::SeqCst),
                dials_after_warm,
                "http1={http1}: barred flow dialed mesh upload"
            );
        }
    }

    #[tokio::test]
    async fn smux_over_xhttp_packet_up_barred_flow_bypasses_warmed_carrier_when_upload_switches_to_tailscale()
     {
        use concord_common::mesh::TAILSCALE;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct CountingHop {
            upload_port: u16,
            upload_on_mesh: Arc<AtomicBool>,
            download_on_mesh: Arc<AtomicBool>,
            dl_dials: Arc<AtomicUsize>,
            mesh_dials: Arc<AtomicUsize>,
            barred_rejects: Arc<AtomicUsize>,
            rejected: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl NodeDialer for CountingHop {
            async fn dial_via(
                &self,
                _name: &str,
                cx: &DialCx<'_>,
                dst: &Address,
            ) -> io::Result<BoxStream> {
                let is_upload = dst.port() == self.upload_port;
                let on_mesh = if is_upload {
                    self.upload_on_mesh.load(Ordering::Acquire)
                } else {
                    self.download_on_mesh.load(Ordering::Acquire)
                };
                if on_mesh {
                    if let Err(err) = cx.admits(TAILSCALE) {
                        self.barred_rejects.fetch_add(1, Ordering::SeqCst);
                        self.rejected.notify_waiters();
                        return Err(err);
                    }
                    self.mesh_dials.fetch_add(1, Ordering::SeqCst);
                }
                if !is_upload {
                    self.dl_dials.fetch_add(1, Ordering::SeqCst);
                }
                let stream = cx
                    .env
                    .sockets
                    .connect_tcp(([127, 0, 0, 1], dst.port()).into(), &Default::default())
                    .await?;
                Ok(Box::new(stream))
            }

            async fn associate_via(
                &self,
                name: &str,
                _cx: &DialCx<'_>,
                _hint: &Address,
            ) -> io::Result<Arc<dyn PacketSession>> {
                Err(CoreError::UnknownNode(name.to_string()).into())
            }
        }

        for http1 in [true, false] {
            let (dl_port, _dl_posts) = spawn_xhttp_peer(http1).await;
            let (up_port, up_posts) = spawn_xhttp_peer(http1).await;
            let upload_on_mesh = Arc::new(AtomicBool::new(false));
            let download_on_mesh = Arc::new(AtomicBool::new(false));
            let dl_dials = Arc::new(AtomicUsize::new(0));
            let mesh_dials = Arc::new(AtomicUsize::new(0));
            let barred_rejects = Arc::new(AtomicUsize::new(0));
            let rejected = Arc::new(tokio::sync::Notify::new());
            let hop = Arc::new(CountingHop {
                upload_port: up_port,
                upload_on_mesh: upload_on_mesh.clone(),
                download_on_mesh: download_on_mesh.clone(),
                dl_dials: dl_dials.clone(),
                mesh_dials: mesh_dials.clone(),
                barred_rejects: barred_rejects.clone(),
                rejected: rejected.clone(),
            });
            let env = test_env_with(hop);

            let mut node = json!({
                "name": "smux-xhttp-pu",
                "type": "vless",
                "server": "127.0.0.1",
                "port": up_port,
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
                "tls": false,
                "network": "xhttp",
                "dialer-proxy": "hop",
                "smux": { "enabled": true, "protocol": "smux" },
                "xhttp-opts": {
                    "path": "/x",
                    "mode": "packet-up",
                    "sc-min-posts-interval-ms": "1",
                    "reuse-settings": { "max-concurrency": "4" },
                    "download-settings": {
                        "server": "127.0.0.1",
                        "port": dl_port,
                        "path": "/x"
                    }
                }
            });
            if http1 {
                node["alpn"] = json!(["http/1.1"]);
            }
            let Ok(ProxyParse::Ok(def)) =
                parse_proxy(node.as_object().unwrap(), &Capabilities::full())
            else {
                panic!("smux xhttp packet-up node did not parse");
            };
            let outbound = build_outbound(
                &def,
                &BuildCtx::new(
                    TrustStore::new(b"", Vec::new()),
                    crate::testing::test_tasks(),
                ),
            )
            .unwrap();

            // Warm an ordinary flow through smux -> XHTTP packet-up while both sides are DIRECT.
            let ordinary = DialCx::new(&env, Initiator::Direct, None);
            let mut warm = outbound
                .connect(&ordinary, &Address::new("10.0.0.1", 80))
                .await
                .unwrap();
            warm.write_all(b"warm-ordinary").await.unwrap();
            warm.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while up_posts.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("warm ordinary upload POST did not arrive");
            let posts_after_warm = up_posts.load(Ordering::SeqCst);
            assert_eq!(dl_dials.load(Ordering::SeqCst), 1, "http1={http1}");

            // Switch lower upload egress onto TAILSCALE while the warmed smux session stays live.
            upload_on_mesh.store(true, Ordering::Release);

            // A barred flow must bypass the warmed smux + XHTTP pools, dial its own download,
            // and fail before any upload POST reaches the TAILSCALE peer.
            let barred = DialCx::new(&env, Initiator::Direct, None).barring(TAILSCALE);
            let mut barred_stream = outbound
                .connect(&barred, &Address::new("10.0.0.2", 80))
                .await
                .unwrap();
            assert_eq!(
                dl_dials.load(Ordering::SeqCst),
                2,
                "http1={http1}: barred flow reused warmed smux session instead of bypassing pool"
            );
            let wait_reject = rejected.notified();
            let _ = barred_stream.write_all(b"barred-secret").await;
            tokio::time::timeout(Duration::from_secs(5), wait_reject)
                .await
                .expect("barred packet-up upload did not hit TAILSCALE bar");
            assert!(barred_rejects.load(Ordering::SeqCst) >= 1, "http1={http1}");
            let _ = barred_stream.write_all(b"trigger-err").await;
            let _ = barred_stream.shutdown().await;
            let mut buf = [0u8; 8];
            let read_res =
                tokio::time::timeout(Duration::from_secs(5), barred_stream.read(&mut buf))
                    .await
                    .expect("barred smux stream did not terminate after upload BarredNode");
            assert!(
                read_res.is_err() || matches!(read_res, Ok(0)),
                "http1={http1}: expected barred smux stream to fail/close, got {read_res:?}"
            );
            drop(barred_stream);
            assert_eq!(
                mesh_dials.load(Ordering::SeqCst),
                0,
                "http1={http1}: barred flow dialed TAILSCALE upload"
            );
            assert_eq!(
                up_posts.load(Ordering::SeqCst),
                posts_after_warm,
                "http1={http1}: barred flow sent POST to TAILSCALE upload"
            );

            // Switching download onto TAILSCALE too fails connect() immediately with BarredNode.
            download_on_mesh.store(true, Ordering::Release);
            let err = outbound
                .connect(&barred, &Address::new("10.0.0.3", 80))
                .await
                .err()
                .unwrap();
            assert!(
                matches!(CoreError::of(&err), Some(CoreError::BarredNode(n)) if n == TAILSCALE),
                "http1={http1}: expected BarredNode(TAILSCALE), got {err}"
            );
            assert_eq!(mesh_dials.load(Ordering::SeqCst), 0, "http1={http1}");
            assert_eq!(
                up_posts.load(Ordering::SeqCst),
                posts_after_warm,
                "http1={http1}"
            );
            drop(warm);
        }
    }
}

#[cfg(test)]
mod jls_tests {
    use crate::{BuildCtx, build_outbound};
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use concord_tls::TrustStore;
    use serde_json::json;

    #[test]
    fn jls_security_modes_use_the_shared_validation_for_both_sides() {
        use concord_config::proxy::{JlsOpts, RealityOpts, ShadowTlsLayer, TlsOpts};
        let auth = JlsOpts {
            username: "name".into(),
            password: "secret".into(),
        };
        for download in [false, true] {
            let mut tls = TlsOpts {
                jls: Some(auth.clone()),
                ..Default::default()
            };
            let err = super::check_security(&tls, false, download)
                .err()
                .unwrap()
                .to_string();
            assert!(err.ends_with("JLS requires TLS"), "{err}");
            tls.shadow_tls = Some(ShadowTlsLayer {
                password: "pw".into(),
                version: 3,
            });
            let err = super::check_security(&tls, true, download)
                .err()
                .unwrap()
                .to_string();
            assert!(
                err.ends_with("security modes are mutually exclusive: ShadowTLS, JLS"),
                "{err}"
            );
            tls.shadow_tls = None;
            tls.reality = Some(RealityOpts {
                public_key: "A".repeat(43),
                ..Default::default()
            });
            let err = super::check_security(&tls, true, download)
                .err()
                .unwrap()
                .to_string();
            assert!(
                err.ends_with("security modes are mutually exclusive: JLS, REALITY"),
                "{err}"
            );
            if download {
                assert!(err.starts_with("xhttp download-settings "));
            }
        }
    }

    #[test]
    fn jls_nodes_build_for_all_six_tcp_entries() {
        for kind in ["vmess", "vless", "trojan", "anytls", "ss", "snell"] {
            let mut value = json!({"name": "jls", "type": kind, "server": "cover.test", "port": 443,
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "cipher": "aes-128-gcm", "password": "pw",
                "psk": "psk", "version": 4, "tls": true, "client-fingerprint": "chrome"});
            let auth = json!({"username": "name", "password": "secret", "host": "cover.test", "mode": "jls"});
            match kind {
                "ss" => {
                    value["plugin"] = json!("jls");
                    value["plugin-opts"] = auth;
                }
                "snell" => value["obfs-opts"] = auth,
                _ => value["jls-opts"] = auth,
            }
            let ProxyParse::Ok(def) =
                parse_proxy(value.as_object().unwrap(), &Capabilities::full()).unwrap()
            else {
                panic!("quarantined {kind}");
            };
            assert!(
                build_outbound(
                    &def,
                    &BuildCtx::new(TrustStore::new(b"", vec![]), crate::testing::test_tasks())
                )
                .is_ok(),
                "{kind}"
            );
        }
    }
}

#[cfg(test)]
mod ws_reality_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use concord_common::{Address, DialCx, Initiator};
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use concord_tls::TrustStore;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::{BuildCtx, build_outbound};

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn parse(value: serde_json::Value) -> Box<concord_config::proxy::ProxyDef> {
        let ProxyParse::Ok(def) =
            parse_proxy(value.as_object().unwrap(), &Capabilities::full()).unwrap()
        else {
            panic!("quarantined: {value}");
        };
        def
    }

    #[allow(clippy::disallowed_methods, reason = "loopback test server")]
    async fn plain_ws_tls_server() -> (u16, String, tokio::task::JoinHandle<String>) {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = made.cert.pem();
        let cert = rustls::pki_types::CertificateDer::from(made.cert.der().to_vec());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = [0u8; 512];
            let n = tls.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            let key = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| value.trim().to_string())
                })
                .unwrap_or_default();
            let accept = {
                use base64::Engine;
                use sha1::{Digest, Sha1};
                let mut hash = Sha1::new();
                hash.update(key.as_bytes());
                hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                base64::engine::general_purpose::STANDARD.encode(hash.finalize())
            };
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = tls.write_all(reply.as_bytes()).await;
            let _ = tls.flush().await;
            head
        });
        (port, cert_pem, task)
    }

    #[tokio::test]
    async fn ws_with_reality_builds_and_uses_verified_plain_tls() {
        for kind in ["vless", "vmess", "trojan"] {
            let (port, cert_pem, server) = plain_ws_tls_server().await;
            let def = parse(json!({
                "name": "ws-r", "type": kind, "server": "127.0.0.1", "port": port,
                "uuid": UUID, "cipher": "aes-128-gcm", "password": "pw",
                "tls": true, "servername": "localhost", "sni": "localhost",
                "network": "ws", "client-fingerprint": "chrome",
                "reality-opts": {"public-key": KEY},
            }));
            let trust = TrustStore::new(cert_pem.as_bytes(), Vec::new());
            let outbound =
                build_outbound(&def, &BuildCtx::new(trust, crate::testing::test_tasks())).unwrap();
            let env = crate::testing::test_env();
            let cx = DialCx::new(&env, Initiator::Direct, None);
            let stream = tokio::time::timeout(
                Duration::from_secs(5),
                outbound.connect(&cx, &Address::new("example.com", 80)),
            )
            .await
            .unwrap()
            .unwrap();
            drop(stream);
            let head = server.await.unwrap();
            assert!(
                head.to_ascii_lowercase().contains("upgrade: websocket"),
                "{kind}: {head}"
            );

            let (bad_port, _bad_cert, bad_server) = plain_ws_tls_server().await;
            let untrusted_def = parse(json!({
                "name": "ws-r", "type": kind, "server": "127.0.0.1", "port": bad_port,
                "uuid": UUID, "cipher": "aes-128-gcm", "password": "pw",
                "tls": true, "servername": "localhost", "sni": "localhost",
                "network": "ws", "client-fingerprint": "chrome",
                "reality-opts": {"public-key": KEY},
            }));
            let untrusted = build_outbound(
                &untrusted_def,
                &BuildCtx::new(
                    TrustStore::new(b"", Vec::new()),
                    crate::testing::test_tasks(),
                ),
            )
            .unwrap();
            let err = tokio::time::timeout(
                Duration::from_secs(5),
                untrusted.connect(&cx, &Address::new("example.com", 80)),
            )
            .await
            .unwrap()
            .err()
            .unwrap();
            assert!(
                err.to_string().to_ascii_lowercase().contains("cert"),
                "{kind}: expected certificate verification error, got {err}"
            );
            bad_server.abort();
        }
    }

    #[test]
    fn ws_with_reality_without_tls_or_with_shadow_tls_still_fails() {
        for kind in ["vless", "vmess"] {
            let def = parse(json!({
                "name": "ws-no-tls", "type": kind, "server": "127.0.0.1", "port": 443,
                "uuid": UUID, "cipher": "aes-128-gcm",
                "tls": false, "network": "ws",
                "reality-opts": {"public-key": KEY},
            }));
            let err = build_outbound(
                &def,
                &BuildCtx::new(
                    TrustStore::new(b"", Vec::new()),
                    crate::testing::test_tasks(),
                ),
            )
            .err()
            .unwrap()
            .to_string();
            assert_eq!(err, "REALITY requires TLS", "{kind}: {err}");
        }
        let conflict = parse(json!({
            "name": "ws-both", "type": "vless", "server": "127.0.0.1", "port": 443,
            "uuid": UUID, "tls": true, "network": "ws",
            "reality-opts": {"public-key": KEY},
            "shadow-tls-opts": {"password": "pw", "version": 3},
        }));
        let err = build_outbound(
            &conflict,
            &BuildCtx::new(
                TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            ),
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(
            err, "security modes are mutually exclusive: ShadowTLS, REALITY",
            "{err}"
        );
    }

    #[allow(clippy::disallowed_methods, reason = "loopback test server")]
    async fn capture_client_hello_alpn(extra: serde_json::Value) -> Vec<String> {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut hs = Vec::new();
            let mut need = 4usize;
            while hs.len() < need {
                let mut hdr = [0u8; 5];
                sock.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], 0x16, "expected TLS handshake record");
                let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
                let start = hs.len();
                hs.resize(start + len, 0);
                sock.read_exact(&mut hs[start..]).await.unwrap();
                if hs.len() >= 4 {
                    let msg_len =
                        (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
                    need = 4 + msg_len;
                }
            }
            assert_eq!(hs[0], 0x01, "expected ClientHello");
            let mut rest = &hs[4 + 2 + 32..];
            let sid_len = usize::from(rest[0]);
            rest = &rest[1 + sid_len..];
            let cs_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
            rest = &rest[2 + cs_len..];
            let comp_len = usize::from(rest[0]);
            rest = &rest[1 + comp_len..];
            let exts_len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
            let mut exts = &rest[2..2 + exts_len];
            while exts.len() >= 4 {
                let kind = u16::from_be_bytes([exts[0], exts[1]]);
                let len = usize::from(u16::from_be_bytes([exts[2], exts[3]]));
                let data = &exts[4..4 + len];
                exts = &exts[4 + len..];
                if kind == 0x0010 {
                    let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                    let mut list = &data[2..2 + list_len];
                    let mut protos = Vec::new();
                    while !list.is_empty() {
                        let plen = usize::from(list[0]);
                        protos.push(String::from_utf8(list[1..1 + plen].to_vec()).unwrap());
                        list = &list[1 + plen..];
                    }
                    return protos;
                }
            }
            Vec::new()
        });

        let mut node = json!({
            "name": "tw", "type": "trojan", "server": "127.0.0.1", "port": port,
            "password": "pw", "sni": "localhost", "network": "ws",
        });
        if let (Some(n), Some(e)) = (node.as_object_mut(), extra.as_object()) {
            n.extend(e.clone());
        }
        let def = parse(node);
        let outbound = build_outbound(
            &def,
            &BuildCtx::new(
                TrustStore::new(b"", Vec::new()),
                crate::testing::test_tasks(),
            ),
        )
        .unwrap();
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            outbound.connect(&cx, &Address::new("example.com", 80)),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn trojan_ws_client_hello_alpn_matches_mihomo() {
        for (label, extra, expected) in [
            (
                "fingerprint with custom alpn",
                json!({"client-fingerprint": "chrome", "alpn": ["h2", "http/1.1"]}),
                vec!["http/1.1"],
            ),
            (
                "fingerprint with empty alpn",
                json!({"client-fingerprint": "chrome", "alpn": []}),
                vec!["http/1.1"],
            ),
            (
                "deprecated fingerprint alias with custom alpn",
                json!({"client-fingerprint": "chrome_pq", "alpn": ["h2", "http/1.1"]}),
                vec!["http/1.1"],
            ),
            (
                "jls with custom alpn",
                json!({"jls-opts": {"username": "u", "password": "p"}, "alpn": ["h2", "http/1.1"]}),
                vec!["http/1.1"],
            ),
            (
                "shadow-tls with custom alpn",
                json!({"shadow-tls-opts": {"password": "p", "version": 3}, "alpn": ["h2", "http/1.1"]}),
                vec!["http/1.1"],
            ),
            (
                "no fingerprint keeps custom alpn",
                json!({"alpn": ["h2", "http/1.1"]}),
                vec!["h2", "http/1.1"],
            ),
            (
                "fingerprint none keeps custom alpn",
                json!({"client-fingerprint": "none", "alpn": ["h2", "http/1.1"]}),
                vec!["h2", "http/1.1"],
            ),
        ] {
            let actual = capture_client_hello_alpn(extra).await;
            assert_eq!(actual, expected, "{label}");
        }
    }
}
