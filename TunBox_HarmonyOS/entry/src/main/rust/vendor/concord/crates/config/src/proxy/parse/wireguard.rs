use super::*;

pub(super) fn parse_wireguard(f: &mut Fields<'_>) -> R<WireGuardOpts> {
    // workers selects a Go implementation detail, and allowed-ips belongs to each peer.
    f.has("workers");
    f.has("allowed-ips");
    let private_key = f.req_string("private-key")?;
    let mut out = WireGuardOpts {
        ip: f.string("ip")?,
        ipv6: f.string("ipv6")?,
        private_key,
        mtu: f.loose("mtu", 0)?,
        persistent_keepalive: f.loose("persistent-keepalive", 0)?,
        remote_dns_resolve: f.boolean("remote-dns-resolve")?,
        dns: f.strings("dns")?,
        refresh_server_ip_interval: f.loose("refresh-server-ip-interval", 0)?,
        ..WireGuardOpts::default()
    };
    if let Some(mut stack) = f.sub("ip-stack")? {
        out.ip_stack_congestion_controller = stack.string("congestion-controller")?;
    }
    if let Some(mut a) = f.sub("amnezia-wg-option")? {
        out.amnezia = Some(AmneziaWgOpts {
            version: a.u32("version")?,
            jc: a.loose("jc", 0)?,
            jmin: a.loose("jmin", 0)?,
            jmax: a.loose("jmax", 0)?,
            s1: a.loose("s1", 0)?,
            s2: a.loose("s2", 0)?,
            s3: a.loose("s3", 0)?,
            s4: a.loose("s4", 0)?,
            h: [
                a.string("h1")?,
                a.string("h2")?,
                a.string("h3")?,
                a.string("h4")?,
            ],
            i: [
                a.string("i1")?,
                a.string("i2")?,
                a.string("i3")?,
                a.string("i4")?,
                a.string("i5")?,
            ],
            j: [a.string("j1")?, a.string("j2")?, a.string("j3")?],
            itime: a.i64("itime")?,
            header_protection_key: a.string("header-protection-key")?,
            content_padding_addition: a.string("content-padding-addition")?,
            rekey_after_time: a.string("rekey-after-time")?,
            rekey_timeout: a.string("rekey-timeout")?,
            reject_after_time: a.string("reject-after-time")?,
            keepalive_timeout: a.string("keepalive-timeout")?,
            max_handshake_attempts: a.string("max-handshake-attempts")?,
            random_trailers: a.boolean("random-trailers")?,
            disable_cookies: a.boolean("disable-cookies")?,
        });
    }
    let reserved = f.u8_list("reserved")?;
    if let Some(Value::Array(peers)) = f.raw("peers") {
        for (index, peer) in peers.iter().enumerate() {
            let Value::Object(peer) = peer else {
                return Err(Fail::Hard(ConfigError::new(format!(
                    "'peers[{index}]' expected a map"
                ))));
            };
            let mut p = Fields::new(peer, &format!("peers[{index}]"), true);
            let allowed_ips = p.strings("allowed-ips")?;
            if allowed_ips.is_empty() {
                return Err(Fail::Hard(ConfigError::new(format!(
                    "missing allowed_ips for peer {index}"
                ))));
            }
            let own = p.u8_list("reserved")?;
            out.peers.push(WgPeer {
                server: p.string("server")?,
                port: p.u16("port")?,
                public_key: p.string("public-key")?,
                pre_shared_key: p.string("pre-shared-key")?,
                reserved: if own.is_empty() {
                    reserved.clone()
                } else {
                    own
                },
                allowed_ips,
            });
        }
    }
    if out.peers.is_empty() {
        let server = f.string("server")?;
        if server.is_empty() {
            return quarantine("wireguard: server or peers must be set");
        }
        out.peers.push(WgPeer {
            server,
            port: f.u16("port")?,
            public_key: f.string("public-key")?,
            pre_shared_key: f.string("pre-shared-key")?,
            reserved,
            allowed_ips: Vec::new(),
        });
    } else {
        for key in ["server", "port", "public-key", "pre-shared-key"] {
            f.has(key);
        }
    }
    Ok(out)
}
