use super::*;

pub(super) fn smux_opts(f: &mut Fields<'_>, caps: &Capabilities) -> R<Option<SmuxOpts>> {
    if f.raw("smux").is_some_and(|smux| !smux.is_object()) {
        f.ignore("smux", "it is not a map");
        return Ok(None);
    }
    let Some(mut s) = f.sub("smux")? else {
        return Ok(None);
    };
    let mut out = SmuxOpts {
        enabled: s.boolean("enabled")?,
        protocol: s.string("protocol")?,
        max_connections: s.loose("max-connections", 0)?,
        min_streams: s.loose("min-streams", 0)?,
        max_streams: s.loose("max-streams", 0)?,
        padding: s.boolean("padding")?,
        statistic: s.boolean("statistic")?,
        only_tcp: s.boolean("only-tcp")?,
        brutal: None,
    };
    if let Some(mut b) = s.sub("brutal-opts")? {
        out.brutal = Some(BrutalOpts {
            enabled: b.boolean("enabled")?,
            up: b.string("up")?,
            down: b.string("down")?,
        });
    }
    if out.enabled {
        if !caps.smux {
            return quarantine("option 'smux' is not implemented yet");
        }
        if !matches!(out.protocol.as_str(), "" | "smux" | "yamux" | "h2mux") {
            return Err(Fail::Hard(ConfigError::new(format!(
                "'smux.protocol': unknown smux protocol: {}",
                out.protocol
            ))));
        }
    }
    Ok(Some(out))
}

fn ws_opts(f: &mut Fields<'_>, upgrade: bool) -> R<WsOpts> {
    let mut out = WsOpts::default();
    if let Some(mut o) = f.sub("ws-opts")? {
        out.path = o.string("path")?;
        out.headers = headers(&mut o, "headers")?;
        out.max_early_data = o.loose("max-early-data", 0)?;
        out.early_data_header_name = o.string("early-data-header-name")?;
        out.v2ray_http_upgrade = o.boolean("v2ray-http-upgrade")?;
        out.v2ray_http_upgrade_fast_open = o.boolean("v2ray-http-upgrade-fast-open")?;
    }
    out.v2ray_http_upgrade |= upgrade;
    Ok(out)
}

fn reuse_settings(f: &mut Fields<'_>, key: &str) -> R<Option<XhttpReuse>> {
    let Some(mut r) = f.sub(key)? else {
        return Ok(None);
    };
    Ok(Some(XhttpReuse {
        max_concurrency: r.string("max-concurrency")?,
        max_connections: r.string("max-connections")?,
        c_max_reuse_times: r.string("c-max-reuse-times")?,
        h_max_request_times: r.string("h-max-request-times")?,
        h_max_reusable_secs: r.string("h-max-reusable-secs")?,
        h_keep_alive_period: r.loose("h-keep-alive-period", 0)?,
    }))
}

fn opt_text(f: &mut Fields<'_>, key: &str) -> R<Option<String>> {
    Ok(f.opt_string(key)?)
}

fn xhttp_download(mut d: Fields<'_>, caps: &Capabilities) -> R<XhttpDownload> {
    if restls_asked(&mut d)? {
        return quarantine("option 'download-settings.restls-opts' is not supported by this core");
    }
    d.ignore("tlsmirror-opts", "download settings do not use TLSMirror");
    let headers = if d.has("headers") {
        Some(headers(&mut d, "headers")?)
    } else {
        None
    };
    let alpn = if d.has("alpn") {
        Some(d.strings("alpn")?)
    } else {
        None
    };
    Ok(XhttpDownload {
        path: opt_text(&mut d, "path")?,
        host: opt_text(&mut d, "host")?,
        headers,
        reuse: reuse_settings(&mut d, "reuse-settings")?,
        server: opt_text(&mut d, "server")?,
        port: d.opt_u16("port")?,
        tls: d.opt_bool("tls")?,
        alpn,
        reality: reality_opts(&mut d)?,
        jls: d.sub("jls-opts")?.map(jls_auth).transpose()?,
        skip_cert_verify: d.opt_bool("skip-cert-verify")?,
        name_cert_verify: opt_text(&mut d, "name-cert-verify")?,
        fingerprint: opt_text(&mut d, "fingerprint")?,
        certificate: opt_text(&mut d, "certificate")?,
        private_key: opt_text(&mut d, "private-key")?,
        server_name: opt_text(&mut d, "servername")?,
        client_fingerprint: opt_text(&mut d, "client-fingerprint")?,
        ech: ech_opts(&mut d, caps)?,
        shadow_tls: shadow_tls_layer(&mut d)?,
    })
}

fn xhttp_opts(f: &mut Fields<'_>, caps: &Capabilities) -> R<XhttpOpts> {
    let Some(mut o) = f.sub("xhttp-opts")? else {
        return Ok(XhttpOpts::default());
    };
    let out = XhttpOpts {
        path: o.string("path")?,
        host: o.string("host")?,
        mode: o.string("mode")?,
        headers: headers(&mut o, "headers")?,
        no_grpc_header: o.boolean("no-grpc-header")?,
        x_padding_bytes: o.string("x-padding-bytes")?,
        x_padding_obfs_mode: o.boolean("x-padding-obfs-mode")?,
        x_padding_key: o.string("x-padding-key")?,
        x_padding_header: o.string("x-padding-header")?,
        x_padding_placement: o.string("x-padding-placement")?,
        x_padding_method: o.string("x-padding-method")?,
        uplink_http_method: o.string("uplink-http-method")?,
        session_placement: o.string("session-placement")?,
        session_key: o.string("session-key")?,
        session_table: o.string("session-table")?,
        session_length: o.string("session-length")?,
        seq_placement: o.string("seq-placement")?,
        seq_key: o.string("seq-key")?,
        uplink_data_placement: o.string("uplink-data-placement")?,
        uplink_data_key: o.string("uplink-data-key")?,
        uplink_chunk_size: o.string("uplink-chunk-size")?,
        sc_max_each_post_bytes: o.string("sc-max-each-post-bytes")?,
        sc_min_posts_interval_ms: o.string("sc-min-posts-interval-ms")?,
        reuse: reuse_settings(&mut o, "reuse-settings")?,
        download: match o.sub("download-settings")? {
            Some(d) => Some(Box::new(xhttp_download(d, caps)?)),
            None => None,
        },
    };
    Ok(out)
}

pub(super) fn transport(f: &mut Fields<'_>, network: &str, caps: &Capabilities) -> R<Transport> {
    // A shared template can carry options for inactive transports.
    for key in ["ws-opts", "h2-opts", "http-opts", "grpc-opts", "xhttp-opts"] {
        f.has(key);
    }
    let transport = network_transport(f, network, caps)?;
    f.ignore("ws-path", "it was removed. WebSocket uses ws-opts.path");
    f.ignore(
        "ws-headers",
        "it was removed. WebSocket uses ws-opts.headers",
    );
    Ok(transport)
}

fn network_transport(f: &mut Fields<'_>, network: &str, caps: &Capabilities) -> R<Transport> {
    let network = network.to_ascii_lowercase();
    // Older Xray profiles use splithttp for this same transport. Apply the
    // alias in the native parser so static and provider nodes agree on reload.
    let network = if network == "splithttp" { "xhttp".to_owned() } else { network };
    if T2_NETWORKS.contains(&network.as_str()) {
        return quarantine(format!("network '{network}' is not supported by this core"));
    }
    let known = T0_NETWORKS.contains(&network.as_str()) || T1_NETWORKS.contains(&network.as_str());
    if known && !caps.transports.contains(&network.as_str()) {
        return quarantine(format!("network '{network}' is not implemented yet"));
    }
    Ok(match network.as_str() {
        "ws" => Transport::Ws(ws_opts(f, false)?),
        "httpupgrade" => Transport::Ws(ws_opts(f, true)?),
        "grpc" => {
            let mut out = GrpcOpts::default();
            if let Some(mut o) = f.sub("grpc-opts")? {
                out.service_name = o.string("grpc-service-name")?;
                out.user_agent = o.string("grpc-user-agent")?;
                out.ping_interval = o.loose("ping-interval", 0)?;
                out.max_connections = o.loose("max-connections", 0)?;
                out.min_streams = o.loose("min-streams", 0)?;
                out.max_streams = o.loose("max-streams", 0)?;
            }
            Transport::Grpc(out)
        }
        "h2" => {
            let mut out = H2Opts::default();
            if let Some(mut o) = f.sub("h2-opts")? {
                out.host = o.strings("host")?;
                out.path = o.string("path")?;
            }
            Transport::H2(out)
        }
        "http" => {
            let mut out = HttpOpts::default();
            if let Some(mut o) = f.sub("http-opts")? {
                out.method = o.string("method")?;
                out.path = o.strings("path")?;
                out.headers = o.list_map("headers")?;
            }
            Transport::Http(out)
        }
        "xhttp" => Transport::Xhttp(Box::new(xhttp_opts(f, caps)?)),
        _ => Transport::Tcp,
    })
}

pub(super) fn shadow_tls_opts(mut o: Fields<'_>, node: &str) -> R<ShadowTlsOpts> {
    let host = o.req_string("host")?;
    let version = o.opt_u16("version")?.unwrap_or(2);
    let version = u8::try_from(version).unwrap_or(0);
    if !(1..=3).contains(&version) {
        return quarantine(format!("{node} shadow-tls version error: {version}"));
    }
    let alpn = if o.has("alpn") {
        o.strings("alpn")?
    } else {
        vec!["h2".into(), "http/1.1".into()]
    };
    let opts = ShadowTlsOpts {
        host,
        password: o.string("password")?,
        version,
        fingerprint: o.string("fingerprint")?,
        skip_cert_verify: o.boolean("skip-cert-verify")?,
        alpn,
        certificate: o.string("certificate")?,
        private_key: o.string("private-key")?,
        name_cert_verify: o.string("name-cert-verify")?,
    };
    o.finish()?;
    Ok(opts)
}
