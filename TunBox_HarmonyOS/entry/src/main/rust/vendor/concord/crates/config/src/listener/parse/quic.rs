use super::masquerade::masquerade;
use super::{R, client_auth, mux_option, server_tls, skip};
use crate::error::{ConfigError, Result};
use crate::lenient::Fields;
use crate::listener::{
    Hysteria2Obfs, Hysteria2RealmServer, Hysteria2Server, Hysteria2ServerRealm, MuxServer,
    ServerTls, TuicServer,
};
use crate::proxy::Hysteria2Realm;

const DEFAULT_MAX_REALMS: usize = 65_536;
const DEFAULT_MAX_REALMS_PER_IP: usize = 4;
const DEFAULT_REALM_NAME_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$";

/// A QUIC listener always serves TLS; with neither part named it signs its own
/// (`component/ca/keypair.go:25-33`).
pub(super) fn quic_tls(f: &mut Fields<'_>) -> R<ServerTls> {
    let certificate = f.string("certificate")?;
    let private_key = f.string("private-key")?;
    let (client_auth, client_auth_cert) = client_auth(f)?;
    if let Some(reason) = quic_ech_refusal(f)? {
        return skip(reason);
    }
    Ok(ServerTls {
        certificate,
        private_key,
        client_auth,
        client_auth_cert,
    })
}

pub(super) fn quic_ech_refusal(f: &mut Fields<'_>) -> Result<Option<&'static str>> {
    Ok((!f.string("ech-key")?.is_empty())
        .then_some("option 'ech-key' is not supported on QUIC listeners yet"))
}

pub(super) fn tuic_server(
    f: &mut Fields<'_>,
    tls: ServerTls,
    bbr_profile: String,
    mux: MuxServer,
) -> Result<TuicServer> {
    let users = f.string_map("users")?;
    for uuid in users.keys() {
        if let Err(err) = uuid::Uuid::parse_str(uuid) {
            return Err(ConfigError::new(format!(
                "invalid tuic user uuid {uuid:?}: {err}"
            )));
        }
    }
    Ok(TuicServer {
        tokens: f.strings("token")?,
        users,
        tls,
        alpn: f.strings("alpn")?,
        congestion: f.string("congestion-controller")?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile,
        max_idle_ms: f.loose("max-idle-time", 0)?,
        auth_timeout_ms: f.loose("authentication-timeout", 0)?,
        max_udp_relay_packet: f.loose("max-udp-relay-packet-size", 0)?,
        mux,
    })
}

/// `max-idle-time`, which mihomo reads but never applies, is not read.
pub(super) fn hysteria2_server(f: &mut Fields<'_>) -> R<Hysteria2Server> {
    let obfs = match f.string("obfs")?.as_str() {
        "" => Hysteria2Obfs::None,
        "salamander" => {
            let password = f.string("obfs-password")?;
            if password.is_empty() {
                return skip("missing obfs password");
            }
            Hysteria2Obfs::Salamander(password)
        }
        "gecko" => {
            let password = f.string("obfs-password")?;
            if password.is_empty() {
                return skip("missing obfs password");
            }
            Hysteria2Obfs::Gecko {
                password,
                min_packet_size: f.loose("obfs-min-packet-size", 0)?,
                max_packet_size: f.loose("obfs-max-packet-size", 0)?,
            }
        }
        other => return skip(format!("unknown obfs type: {other}")),
    };
    let realm = match f.sub("realm-opts")? {
        Some(mut r) => {
            if !r.boolean("enable")? {
                None
            } else {
                let server_url = r.string("server-url")?;
                let realm_id = r.string("realm-id")?;
                let stun_servers = r.strings("stun-servers")?;
                if server_url.is_empty() {
                    return skip("realm-opts: server-url is required");
                }
                if realm_id.is_empty() {
                    return skip("realm-opts: realm-id is required");
                }
                if stun_servers.is_empty() {
                    return skip("realm-opts: at least one stun-server is required");
                }
                Some(Box::new(Hysteria2ServerRealm {
                    realm: Hysteria2Realm {
                        enable: true,
                        server_url,
                        token: r.string("token")?,
                        realm_id,
                        stun_servers,
                        sni: r.string("sni")?,
                        skip_cert_verify: r.boolean("skip-cert-verify")?,
                        name_cert_verify: r.string("name-cert-verify")?,
                        fingerprint: r.string("fingerprint")?,
                        certificate: r.string("certificate")?,
                        private_key: r.string("private-key")?,
                        alpn: r.strings("alpn")?,
                    },
                    proxy: r.string("proxy")?,
                }))
            }
        }
        None => None,
    };
    let masquerade = masquerade(&f.string("masquerade")?)?;
    let tls = quic_tls(f)?;
    let mux = mux_option(f)?;
    Ok(Hysteria2Server {
        users: f.string_map("users")?,
        obfs,
        up: f.string("up")?,
        down: f.string("down")?,
        ignore_client_bandwidth: f.boolean("ignore-client-bandwidth")?,
        tls,
        alpn: f.strings("alpn")?,
        udp_mtu: f.loose("udp-mtu", 0)?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: f.string("bbr-profile")?,
        initial_stream_window: f.u64("initial-stream-receive-window")?,
        max_stream_window: f.u64("max-stream-receive-window")?,
        initial_conn_window: f.u64("initial-connection-receive-window")?,
        max_conn_window: f.u64("max-connection-receive-window")?,
        masquerade,
        mux,
        realm,
    })
}

pub(super) fn hysteria2_realm_server(f: &mut Fields<'_>) -> R<Hysteria2RealmServer> {
    f.require("token");
    let token = f.string("token")?;
    let max_realms = f.loose("max-realms", DEFAULT_MAX_REALMS)?;
    let max_realms_per_ip = f.loose("max-realms-per-ip", DEFAULT_MAX_REALMS_PER_IP)?;
    let trusted_proxy_header = f.string("trusted-proxy-header")?;
    let realm_name_pattern = match f.opt_string("realm-name-pattern")? {
        Some(pat) => pat,
        None => DEFAULT_REALM_NAME_PATTERN.to_owned(),
    };
    if let Err(err) = regex::Regex::new(&realm_name_pattern) {
        return skip(format!(
            "invalid realm name pattern {realm_name_pattern:?}: {err}"
        ));
    }
    let tls = server_tls(f)?;
    // mihomo reads `alpn` and its realm server never advertises it.
    f.strings("alpn")?;
    Ok(Hysteria2RealmServer {
        token,
        max_realms,
        max_realms_per_ip,
        trusted_proxy_header,
        realm_name_pattern,
        tls,
    })
}
