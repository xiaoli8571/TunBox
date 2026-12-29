mod gost_relay;
use self::gost_relay::gost_relay_opts;
mod ss;
use self::ss::parse_ss;
mod tls;
pub use self::tls::decode_ech_config;
use self::tls::{
    ech_opts, ignore_ws_reality, jls_auth, jls_opts, jls_plugin, plain_tls, reality_opts,
    shadow_tls_layer, tls_opts, tls_without_reality,
};
mod easytier;
mod masque;
mod naive;
mod transport;
use self::transport::{shadow_tls_opts, smux_opts, transport};
mod wireguard;
use self::wireguard::parse_wireguard;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use indexmap::IndexMap;
use serde_json::Value;

use super::types::*;
use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::Fields;

pub const T0_PROXY_TYPES: &[&str] = &[
    "direct",
    "reject",
    "ss",
    "vmess",
    "vless",
    "trojan",
    "hysteria2",
    "tuic",
    "anytls",
    "socks5",
    "http",
];
pub const T1_PROXY_TYPES: &[&str] = &[
    "wireguard",
    "masque",
    "openvpn",
    "hysteria",
    "ssr",
    "snell",
    "mieru",
    "ssh",
    "shadowquic",
    "dns",
    "rematch",
    "gost-relay",
    "naive",
    "easytier",
];
pub const T2_PROXY_TYPES: &[&str] = &["tailscale", "zerotier", "sudoku", "trusttunnel"];

const T0_NETWORKS: &[&str] = &["ws", "grpc", "h2", "http"];
const T1_NETWORKS: &[&str] = &["xhttp", "httpupgrade"];
const T2_NETWORKS: &[&str] = &["mkcp", "kcp", "mekya"];
const T0_SS_PLUGINS: &[&str] = &["obfs", "v2ray-plugin"];
const T1_SS_PLUGINS: &[&str] = &["shadow-tls", "jls", "gost-plugin"];
const T2_SS_PLUGINS: &[&str] = &["restls", "kcptun"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub proxy_types: Vec<&'static str>,
    pub transports: Vec<&'static str>,
    pub rule_types: Vec<&'static str>,
    pub ss_plugins: Vec<&'static str>,
    pub ech: bool,
    pub smux: bool,
}

impl Capabilities {
    pub fn full() -> Capabilities {
        Capabilities {
            proxy_types: T0_PROXY_TYPES
                .iter()
                .chain(T1_PROXY_TYPES)
                .copied()
                .collect(),
            transports: [T0_NETWORKS, T1_NETWORKS].concat(),
            rule_types: crate::rule::rule_type_names().collect(),
            ss_plugins: [T0_SS_PLUGINS, T1_SS_PLUGINS].concat(),
            ech: true,
            smux: true,
        }
    }

    pub fn tier0() -> Capabilities {
        Capabilities {
            proxy_types: T0_PROXY_TYPES.to_vec(),
            transports: T0_NETWORKS.to_vec(),
            rule_types: crate::rule::T0_RULE_TYPES.to_vec(),
            ss_plugins: T0_SS_PLUGINS.to_vec(),
            ech: false,
            smux: false,
        }
    }
}

impl Default for Capabilities {
    fn default() -> Self {
        Capabilities::full()
    }
}

enum Fail {
    Hard(ConfigError),
    Quarantine(String),
}

impl From<ConfigError> for Fail {
    fn from(err: ConfigError) -> Self {
        Fail::Hard(err)
    }
}

type R<T> = std::result::Result<T, Fail>;

/// mihomo builds no Restls layer while all three are empty (`RestlsOptions.Parse`).
fn restls_asked(f: &mut Fields<'_>) -> R<bool> {
    let Some(mut o) = f.sub("restls-opts")? else {
        return Ok(false);
    };
    for key in ["password", "version-hint", "restls-script"] {
        if !o.string(key)?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// mihomo builds no TLSMirror layer without a primary key (`TLSMirrorOptions.Build`).
fn tlsmirror_asked(f: &mut Fields<'_>) -> R<bool> {
    let Some(mut o) = f.sub("tlsmirror-opts")? else {
        return Ok(false);
    };
    Ok(!o.string("primary-key")?.is_empty())
}

fn quarantine<T>(reason: impl Into<String>) -> R<T> {
    Err(Fail::Quarantine(reason.into()))
}

pub fn parse_proxy(map: &Map, caps: &Capabilities) -> Result<ProxyParse> {
    let Some(Value::String(type_name)) = map.get("type") else {
        return Err(ConfigError::new("missing type"));
    };
    let mut f = Fields::tracked(map, true);
    f.require("name");
    let name = f.string("name")?;
    match parse_typed(&mut f, type_name, caps) {
        Ok((kind, common, smux)) => {
            // Provider overrides can set these even on protocols that do not read them.
            f.note_unknown(|key| {
                matches!(
                    key,
                    "type"
                        | "udp-over-tcp"
                        | "skip-cert-verify"
                        | "up"
                        | "down"
                        | "name-cert-verify"
                )
            });
            let ignored = f.take_ignored();
            f.finish()?;
            Ok(ProxyParse::Ok(Box::new(ProxyDef {
                name,
                common,
                kind,
                smux,
                ignored,
            })))
        }
        Err(Fail::Quarantine(reason)) => Ok(ProxyParse::Quarantined {
            name,
            kind: type_name.clone(),
            reason,
        }),
        Err(Fail::Hard(err)) => Err(err),
    }
}

fn parse_typed(
    f: &mut Fields<'_>,
    type_name: &str,
    caps: &Capabilities,
) -> R<(ProxyKind, CommonOpts, Option<SmuxOpts>)> {
    if T2_PROXY_TYPES.contains(&type_name) {
        return quarantine(if type_name == "tailscale" {
            "proxy type 'tailscale' is not supported; use 'mesh.tailscale' instead".into()
        } else {
            format!("proxy type '{type_name}' is not supported by this core")
        });
    }
    if !T0_PROXY_TYPES.contains(&type_name) && !T1_PROXY_TYPES.contains(&type_name) {
        return quarantine(format!("unknown proxy type '{type_name}'"));
    }
    if !caps.proxy_types.contains(&type_name) {
        return quarantine(format!("proxy type '{type_name}' is not implemented yet"));
    }
    if matches!(type_name, "vmess" | "vless" | "trojan" | "anytls") {
        if restls_asked(f)? {
            return quarantine("option 'restls-opts' is not supported by this core");
        }
    } else {
        f.ignore("shadow-tls-opts", "this type does not use ShadowTLS");
        f.ignore("jls-opts", "this type does not use JLS");
        f.ignore("restls-opts", "this type does not use Restls");
    }
    if type_name == "vmess" {
        if tlsmirror_asked(f)? {
            return quarantine("option 'tlsmirror-opts' is not supported by this core");
        }
    } else {
        f.ignore("tlsmirror-opts", "this type does not use TLSMirror");
    }
    let common = common_opts(f)?;
    let smux = smux_opts(f, caps)?;
    let kind = match type_name {
        "direct" => ProxyKind::Direct(DirectOpts),
        "reject" => ProxyKind::Reject(RejectOpts),
        "dns" => ProxyKind::Dns(DnsOpts),
        "rematch" => ProxyKind::Rematch(super::rematch::parse(f)?),
        "ss" => ProxyKind::Ss(parse_ss(f, caps)?),
        "vmess" => ProxyKind::Vmess(Box::new(parse_vmess(f, caps)?)),
        "vless" => ProxyKind::Vless(Box::new(parse_vless(f, caps)?)),
        "trojan" => ProxyKind::Trojan(Box::new(parse_trojan(f, caps)?)),
        "hysteria2" => ProxyKind::Hysteria2(Box::new(parse_hysteria2(f, caps)?)),
        "tuic" => ProxyKind::Tuic(Box::new(parse_tuic(f, caps)?)),
        "anytls" => ProxyKind::AnyTls(Box::new(parse_anytls(f, caps)?)),
        "socks5" => ProxyKind::Socks5(parse_socks5(f)?),
        "gost-relay" => ProxyKind::GostRelay(Box::new(gost_relay_opts(f)?)),
        "http" => ProxyKind::Http(parse_http(f)?),
        "wireguard" => ProxyKind::WireGuard(Box::new(parse_wireguard(f)?)),
        "masque" => ProxyKind::Masque(Box::new(masque::parse(f)?)),
        "openvpn" => ProxyKind::OpenVpn(Box::new(super::openvpn::parse(f)?)),
        "hysteria" => ProxyKind::Hysteria(Box::new(parse_hysteria(f, caps)?)),
        "ssr" => ProxyKind::Ssr(parse_ssr(f)?),
        "snell" => ProxyKind::Snell(parse_snell(f)?),
        "mieru" => ProxyKind::Mieru(parse_mieru(f)?),
        "ssh" => ProxyKind::Ssh(parse_ssh(f)?),
        "shadowquic" => ProxyKind::ShadowQuic(Box::new(parse_shadowquic(f)?)),
        "naive" => ProxyKind::Naive(Box::new(naive::parse(f, caps)?)),
        "easytier" => ProxyKind::EasyTier(Box::new(easytier::parse(f)?)),
        _ => return quarantine(format!("unknown proxy type '{type_name}'")),
    };
    Ok((kind, common, smux))
}

fn common_opts(f: &mut Fields<'_>) -> R<CommonOpts> {
    Ok(CommonOpts {
        tfo: f.boolean("tfo")?,
        mptcp: f.boolean("mptcp")?,
        interface_name: f.string("interface-name")?,
        routing_mark: f.mark("routing-mark")?,
        ip_version: IpVersionPref::parse(&f.string("ip-version")?),
        dialer_proxy: f.string("dialer-proxy")?,
        udp: f.boolean("udp")?,
    })
}

fn headers(f: &mut Fields<'_>, key: &str) -> R<IndexMap<String, String>> {
    Ok(f.string_map(key)?)
}

fn server_port(f: &mut Fields<'_>) -> R<(String, u16)> {
    Ok((f.req_string("server")?, f.req_u16("port")?))
}

struct PluginOpts(Map);

fn plugin_fields(map: &PluginOpts) -> Fields<'_> {
    Fields::new(&map.0, "plugin-opts", false)
}

fn packet_fields(f: &mut Fields<'_>) -> R<(bool, bool, String)> {
    Ok((
        f.boolean("packet-addr")?,
        f.boolean("xudp")?,
        f.string("packet-encoding")?,
    ))
}

fn parse_vmess(f: &mut Fields<'_>, caps: &Capabilities) -> R<VmessOpts> {
    let (server, port) = server_port(f)?;
    let uuid = f.req_string("uuid")?;
    let cipher = f.req_string("cipher")?;
    let mut tls = tls_opts(f, "servername", caps)?;
    tls.enabled = f.boolean("tls")?;
    let network = f.string("network")?;
    // Templates may keep these VMess options when a different network is selected.
    f.has("mekya-opts");
    f.has("mkcp-opts");
    let transport = transport(f, &network, caps)?;
    ignore_ws_reality(f, &tls, &transport);
    let (packet_addr, xudp, packet_encoding) = packet_fields(f)?;
    Ok(VmessOpts {
        server,
        port,
        uuid,
        alter_id: f.loose("alterid", 0)?,
        cipher,
        tls,
        transport,
        packet_addr,
        xudp,
        packet_encoding,
        global_padding: f.boolean("global-padding")?,
        authenticated_length: f.boolean("authenticated-length")?,
    })
}

fn parse_vless(f: &mut Fields<'_>, caps: &Capabilities) -> R<VlessOpts> {
    let (server, port) = server_port(f)?;
    let uuid = f.req_string("uuid")?;
    let mut tls = tls_opts(f, "servername", caps)?;
    tls.enabled = f.boolean("tls")?;
    let network = f.string("network")?;
    let transport = transport(f, &network, caps)?;
    ignore_ws_reality(f, &tls, &transport);
    let (packet_addr, xudp, packet_encoding) = packet_fields(f)?;
    Ok(VlessOpts {
        server,
        port,
        uuid,
        flow: f.string("flow")?,
        encryption: f.string("encryption")?,
        tls,
        transport,
        packet_addr,
        xudp,
        packet_encoding,
    })
}

fn parse_trojan(f: &mut Fields<'_>, caps: &Capabilities) -> R<TrojanOpts> {
    let (server, port) = server_port(f)?;
    let password = f.req_string("password")?;
    let mut tls = tls_opts(f, "sni", caps)?;
    tls.enabled = true;
    let network = f.string("network")?;
    // mihomo's trojan speaks only ws and grpc; any other network is plain TCP.
    let transport = match transport(f, &network, caps)? {
        Transport::H2(_) | Transport::Http(_) => Transport::Tcp,
        other => other,
    };
    ignore_ws_reality(f, &tls, &transport);
    let ss = match f.sub("ss-opts")? {
        Some(mut o) => Some(TrojanSsOpts {
            enabled: o.boolean("enabled")?,
            method: o.string("method")?,
            password: o.string("password")?,
        }),
        None => None,
    };
    Ok(TrojanOpts {
        server,
        port,
        password,
        tls,
        transport,
        ss,
    })
}

fn port_or_ports(f: &mut Fields<'_>, port: u16, ports_key: &str, what: &str) -> R<String> {
    let ports = f.string(ports_key)?;
    if port == 0 && ports.is_empty() {
        return Err(Fail::Hard(ConfigError::new(format!(
            "{what}: either 'port' or '{ports_key}' must be set"
        ))));
    }
    Ok(ports)
}

fn parse_hysteria2(f: &mut Fields<'_>, caps: &Capabilities) -> R<Hysteria2Opts> {
    let server = f.req_string("server")?;
    let port = f.u16("port")?;
    let ports = port_or_ports(f, port, "ports", "hysteria2")?;
    let mut tls = tls_without_reality(f, "sni", caps)?;
    tls.enabled = true;
    let realm = match f.sub("realm-opts")? {
        Some(mut r) => {
            let mut realm = Hysteria2Realm {
                enable: r.boolean("enable")?,
                server_url: r.string("server-url")?,
                token: r.string("token")?,
                realm_id: r.string("realm-id")?,
                stun_servers: r.strings("stun-servers")?,
                sni: r.string("sni")?,
                skip_cert_verify: r.boolean("skip-cert-verify")?,
                name_cert_verify: r.string("name-cert-verify")?,
                fingerprint: r.string("fingerprint")?,
                certificate: r.string("certificate")?,
                private_key: r.string("private-key")?,
                alpn: r.strings("alpn")?,
            };
            if realm.enable && realm.server_url.is_empty() {
                return Err(Fail::Hard(ConfigError::new(
                    "realm-opts: server-url is required",
                )));
            }
            if !realm.enable {
                realm.stun_servers.clear();
            }
            Some(realm)
        }
        None => None,
    };
    Ok(Hysteria2Opts {
        server,
        port,
        ports,
        hop_interval: f.string("hop-interval")?,
        up: f.string("up")?,
        down: f.string("down")?,
        password: f.string("password")?,
        obfs: f.string("obfs")?,
        obfs_password: f.string("obfs-password")?,
        obfs_min_packet_size: f.loose("obfs-min-packet-size", 0)?,
        obfs_max_packet_size: f.loose("obfs-max-packet-size", 0)?,
        tls,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: f.string("bbr-profile")?,
        udp_mtu: f.loose("udp-mtu", 0)?,
        handshake_timeout: f.loose("handshake-timeout", 0)?,
        realm,
        initial_stream_receive_window: f.u64("initial-stream-receive-window")?,
        max_stream_receive_window: f.u64("max-stream-receive-window")?,
        initial_connection_receive_window: f.u64("initial-connection-receive-window")?,
        max_connection_receive_window: f.u64("max-connection-receive-window")?,
    })
}

fn parse_tuic(f: &mut Fields<'_>, caps: &Capabilities) -> R<TuicOpts> {
    let (server, port) = server_port(f)?;
    let mut tls = tls_without_reality(f, "sni", caps)?;
    tls.enabled = true;
    f.boolean("reduce-rtt")?;
    let out = TuicOpts {
        server,
        port,
        token: f.string("token")?,
        uuid: f.string("uuid")?,
        password: f.string("password")?,
        ip: f.string("ip")?,
        heartbeat_interval: f.loose("heartbeat-interval", 0)?,
        tls,
        request_timeout: f.loose("request-timeout", 0)?,
        udp_relay_mode: f.string("udp-relay-mode")?,
        congestion_controller: f.string("congestion-controller")?,
        disable_sni: f.boolean("disable-sni")?,
        max_udp_relay_packet_size: f.loose("max-udp-relay-packet-size", 0)?,
        fast_open: f.boolean("fast-open")?,
        max_open_streams: f.loose("max-open-streams", 0)?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: f.string("bbr-profile")?,
        recv_window_conn: f.loose("recv-window-conn", 0)?,
        recv_window: f.loose("recv-window", 0)?,
        disable_mtu_discovery: f.boolean("disable-mtu-discovery")?,
        max_datagram_frame_size: f.loose("max-datagram-frame-size", 0)?,
        udp_over_stream: f.boolean("udp-over-stream")?,
        udp_over_stream_version: u8::try_from(f.u32("udp-over-stream-version")?).unwrap_or(0),
    };
    if out.token.is_empty() && (out.uuid.is_empty() || !f.has("password")) {
        return quarantine("tuic: either 'token' or both 'uuid' and 'password' must be set");
    }
    Ok(out)
}

fn parse_anytls(f: &mut Fields<'_>, caps: &Capabilities) -> R<AnyTlsOpts> {
    let (server, port) = server_port(f)?;
    let password = f.req_string("password")?;
    let mut tls = tls_without_reality(f, "sni", caps)?;
    tls.jls = jls_opts(f)?;
    tls.enabled = true;
    tls.shadow_tls = shadow_tls_layer(f)?.flatten();
    // mihomo reads these as int; a negative one acts as unset.
    let mut non_negative =
        |key: &str| -> R<u32> { Ok(u32::try_from(f.i64(key)?.max(0)).unwrap_or(u32::MAX)) };
    Ok(AnyTlsOpts {
        idle_session_check_interval: non_negative("idle-session-check-interval")?,
        idle_session_timeout: non_negative("idle-session-timeout")?,
        min_idle_session: non_negative("min-idle-session")?,
        server,
        port,
        password,
        tls,
        client_metadata: f.string("client-metadata")?,
        disable_reuse: f.boolean("disable-reuse")?,
    })
}

fn parse_socks5(f: &mut Fields<'_>) -> R<Socks5Opts> {
    let (server, port) = server_port(f)?;
    let tls = TlsOpts {
        server_name: String::new(),
        ..plain_tls(f)?
    };
    Ok(Socks5Opts {
        server,
        port,
        username: f.string("username")?,
        password: f.string("password")?,
        tls,
    })
}

fn parse_http(f: &mut Fields<'_>) -> R<HttpProxyOpts> {
    let (server, port) = server_port(f)?;
    let tls = plain_tls(f)?;
    Ok(HttpProxyOpts {
        server,
        port,
        username: f.string("username")?,
        password: f.string("password")?,
        tls,
        headers: headers(f, "headers")?,
    })
}

fn parse_hysteria(f: &mut Fields<'_>, caps: &Capabilities) -> R<HysteriaOpts> {
    let server = f.req_string("server")?;
    let port = f.u16("port")?;
    let ports = f.string("ports")?;
    if port == 0 && ports.is_empty() {
        return quarantine("hysteria: either 'port' or 'ports' must be set");
    }
    let mut tls = tls_without_reality(f, "sni", caps)?;
    tls.enabled = true;
    Ok(HysteriaOpts {
        server,
        port,
        ports,
        protocol: f.string("protocol")?,
        obfs_protocol: f.string("obfs-protocol")?,
        up: f.req_string("up")?,
        up_speed: f.loose("up-speed", 0)?,
        down: f.req_string("down")?,
        down_speed: f.loose("down-speed", 0)?,
        auth: f.string("auth")?,
        auth_str: f.string("auth-str")?,
        obfs: f.string("obfs")?,
        tls,
        recv_window_conn: f.loose("recv-window-conn", 0)?,
        recv_window: f.loose("recv-window", 0)?,
        disable_mtu_discovery: f.boolean("disable-mtu-discovery")?,
        fast_open: f.boolean("fast-open")?,
        hop_interval: f.loose("hop-interval", 0)?,
    })
}

fn parse_ssr(f: &mut Fields<'_>) -> R<SsrOpts> {
    let (server, port) = server_port(f)?;
    Ok(SsrOpts {
        server,
        port,
        password: f.req_string("password")?,
        cipher: f.req_string("cipher")?,
        obfs: f.req_string("obfs")?,
        obfs_param: f.string("obfs-param")?,
        protocol: f.req_string("protocol")?,
        protocol_param: f.string("protocol-param")?,
    })
}

fn parse_snell(f: &mut Fields<'_>) -> R<SnellOpts> {
    let (server, port) = server_port(f)?;
    let psk = f.req_string("psk")?;
    let mut out = SnellOpts {
        server,
        port,
        psk,
        version: f.u32("version")?,
        reuse: f.boolean("reuse")?,
        client_fingerprint: f.string("client-fingerprint")?,
        ..SnellOpts::default()
    };
    if out.version == 6 {
        out.mode = f.string("mode")?;
        out.userkey = f.string("userkey")?;
        if out.userkey.len() > 255 {
            return quarantine("snell userkey must be at most 255 bytes");
        }
    } else {
        f.ignore("userkey", "only snell version 6 reads it");
        f.ignore("mode", "only snell version 6 reads it");
    }
    if let Some(mut o) = f.sub("obfs-opts")? {
        out.obfs_mode = o.string("mode")?;
        if out.obfs_mode == "shadow-tls" {
            let node = format!("snell {}:{}", out.server, out.port);
            out.shadow_tls = Some(shadow_tls_opts(o, &node)?);
        } else if out.obfs_mode == "jls" {
            out.jls = Some(jls_plugin(o)?);
        } else {
            out.obfs_host = o
                .opt_string("host")?
                .unwrap_or_else(|| "bing.com".to_string());
        }
    }
    Ok(out)
}

fn parse_mieru(f: &mut Fields<'_>) -> R<MieruOpts> {
    let server = f.req_string("server")?;
    let port = f.u16("port")?;
    let port_range = port_or_ports(f, port, "port-range", "mieru")?;
    Ok(MieruOpts {
        server,
        port,
        port_range,
        transport: f.req_string("transport")?,
        username: f.req_string("username")?,
        password: f.req_string("password")?,
        multiplexing: f.string("multiplexing")?,
        handshake_mode: f.string("handshake-mode")?,
        traffic_pattern: f.string("traffic-pattern")?,
    })
}

fn parse_ssh(f: &mut Fields<'_>) -> R<SshOpts> {
    let (server, port) = server_port(f)?;
    Ok(SshOpts {
        server,
        port,
        username: f.req_string("username")?,
        password: f.string("password")?,
        private_key: f.string("private-key")?,
        private_key_passphrase: f.string("private-key-passphrase")?,
        host_key: f.strings("host-key")?,
        host_key_algorithms: f.strings("host-key-algorithms")?,
    })
}

fn parse_shadowquic(f: &mut Fields<'_>) -> R<ShadowQuicOpts> {
    let (server, port) = server_port(f)?;
    f.ignore_switch("zero-rtt", "this core does not resume JLS sessions");
    Ok(ShadowQuicOpts {
        server,
        port,
        username: f.string("username")?,
        password: f.string("password")?,
        sni: f.string("sni")?,
        alpn: f.strings("alpn")?,
        quic_versions: f.strings("quic-versions")?,
        udp_over_stream: f.boolean("udp-over-stream")?,
        keep_alive_interval: f.loose("keep-alive-interval", 0)?,
        congestion_controller: f.string("congestion-controller")?,
        up: f.string("up")?,
        down: f.string("down")?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: f.string("bbr-profile")?,
        recv_window_conn: f.loose("recv-window-conn", 0)?,
        recv_window: f.loose("recv-window", 0)?,
        disable_mtu_discovery: f.boolean("disable-mtu-discovery")?,
        max_datagram_frame_size: f.loose("max-datagram-frame-size", 0)?,
        max_open_streams: f.loose("max-open-streams", 0)?,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parse(value: Value) -> Result<ProxyParse> {
        match value {
            Value::Object(map) => parse_proxy(&map, &Capabilities::full()),
            _ => Err(ConfigError::new("not a map")),
        }
    }

    fn texts(def: &ProxyDef) -> Vec<String> {
        let ignored = def.ignored.iter().map(ToString::to_string);
        ignored.chain(crate::proxy::proxy_notes(def)).collect()
    }

    fn def(value: Value) -> ProxyDef {
        match parse(value) {
            Ok(ProxyParse::Ok(def)) => *def,
            other => panic!("expected a proxy, got {other:?}"),
        }
    }

    fn quarantined(value: Value) -> String {
        match parse(value) {
            Ok(ProxyParse::Quarantined { reason, .. }) => reason,
            other => panic!("expected quarantine, got {other:?}"),
        }
    }

    fn error(value: Value) -> String {
        parse(value).unwrap_err().to_string()
    }

    #[test]
    fn rematch_preserves_absent_and_empty_targets() {
        for (field, opts) in [
            (
                "target-rematch-name",
                RematchOpts {
                    target_rematch_name: Some(String::new()),
                    target_sub_rule: None,
                },
            ),
            (
                "target-sub-rule",
                RematchOpts {
                    target_rematch_name: None,
                    target_sub_rule: Some(String::new()),
                },
            ),
        ] {
            let mut value = json!({"name": "r", "type": "rematch"});
            value[field] = json!("");
            assert_eq!(def(value).kind, ProxyKind::Rematch(opts));
        }
        assert_eq!(
            error(json!({"name": "r", "type": "rematch"})),
            "rematch requires at least one of target-rematch-name or target-sub-rule"
        );
        let proxy = def(
            json!({"name":"r", "type":"rematch", "target-rematch-name":"Next", "target-sub-rule":"inner"}),
        );
        assert_eq!(
            proxy.kind,
            ProxyKind::Rematch(RematchOpts {
                target_rematch_name: Some("Next".into()),
                target_sub_rule: Some("inner".into())
            })
        );
    }

    #[test]
    fn supported_types_parse_with_weak_typing() {
        let p = def(
            json!({"name": "a", "type": "ss", "server": "x", "port": "8388", "cipher": "aes-128-gcm",
            "password": 123, "UDP": "true", "plugin": "obfs", "plugin-opts": {"mode": "tls"}}),
        );
        let ProxyKind::Ss(ss) = &p.kind else {
            panic!("not ss")
        };
        assert_eq!((ss.port, ss.password.as_str()), (8388, "123"));
        assert!(p.common.udp);
        assert_eq!(
            ss.plugin,
            Some(SsPlugin::Obfs {
                mode: "tls".into(),
                host: "bing.com".into()
            })
        );
        let p = def(
            json!({"name": "v", "type": "vmess", "server": "x", "port": 443, "uuid": "u", "cipher": "auto",
            "tls": true, "servername": "s", "network": "ws", "ws_opts": {"path": "/p", "headers": {"Host": "h"}},
            "alterId": 2}),
        );
        let ProxyKind::Vmess(v) = &p.kind else {
            panic!("not vmess")
        };
        assert_eq!(v.alter_id, 2);
        assert!(v.tls.enabled);
        assert!(
            matches!(&v.transport, Transport::Ws(ws) if ws.path == "/p" && ws.headers["Host"] == "h")
        );
    }

    #[test]
    fn a_routing_mark_is_read_as_the_low_32_bits_of_an_int() {
        for (mark, expected) in [
            (json!(2_147_483_648_u64), 0x8000_0000),
            (json!(-1), u32::MAX),
        ] {
            let node = def(json!({"name": "d", "type": "direct", "routing-mark": mark}));
            assert_eq!(node.common.routing_mark, expected);
        }
    }

    #[test]
    fn download_settings_with_a_tls_layer_this_core_lacks_set_the_node_aside() {
        let node = json!({"name": "e", "type": "vless", "server": "x", "port": 1, "uuid": "u", "network": "xhttp",
            "xhttp-opts": {"download-settings": {"restls-opts": {"password": "p"}}}});
        assert!(quarantined(node).contains("download-settings.restls-opts"));
    }

    #[test]
    fn download_settings_read_past_an_empty_restls_and_any_tlsmirror() {
        for (key, value) in [
            ("restls-opts", json!({})),
            (
                "restls-opts",
                json!({"password": "", "version-hint": "", "restls-script": ""}),
            ),
            ("tlsmirror-opts", json!({"primary-key": "k"})),
        ] {
            let node = json!({"name": "e", "type": "vless", "server": "x", "port": 1, "uuid": "u", "network": "xhttp",
                "xhttp-opts": {"download-settings": {key: value}}});
            def(node);
        }
    }

    #[test]
    fn an_empty_restls_or_tlsmirror_value_is_no_layer() {
        let vmess = json!({"name": "n", "type": "vmess", "server": "x", "port": 1, "uuid": "u", "cipher": "auto"});
        let restls_users = [
            vmess.clone(),
            json!({"name": "n", "type": "vless", "server": "x", "port": 1, "uuid": "u"}),
            json!({"name": "n", "type": "trojan", "server": "x", "port": 1, "password": "p"}),
            json!({"name": "n", "type": "anytls", "server": "x", "port": 1, "password": "p"}),
        ];
        for node in &restls_users {
            for value in [
                json!(null),
                json!({}),
                json!({"password": "", "version-hint": "", "restls-script": ""}),
            ] {
                let mut node = node.clone();
                node["restls-opts"] = value;
                def(node);
            }
        }
        for value in [
            json!({}),
            json!({"primary-key": "", "sequence-watermarking-enabled": true}),
        ] {
            let mut node = vmess.clone();
            node["tlsmirror-opts"] = value;
            def(node);
        }
    }

    #[test]
    fn a_type_that_has_no_restls_or_tlsmirror_reads_past_them() {
        for (node, key, value) in [
            (
                json!({"name": "n", "type": "ss", "server": "x", "port": 1, "cipher": "aes-128-gcm", "password": "p"}),
                "restls-opts",
                json!({"password": "p"}),
            ),
            (
                json!({"name": "n", "type": "trojan", "server": "x", "port": 1, "password": "p"}),
                "tlsmirror-opts",
                json!({"primary-key": "k"}),
            ),
        ] {
            let mut node = node;
            node[key] = value;
            let notes = texts(&def(node));
            assert!(notes.iter().any(|note| note.contains(key)), "{notes:?}");
        }
    }

    #[test]
    fn jls_download_settings_validate_credentials_and_keep_explicit_disable() {
        let mut node = json!({"name": "e", "type": "vless", "server": "x", "port": 1, "uuid": "u", "tls": true, "network": "xhttp",
            "jls-opts": {"username": "parent", "password": "parent"},
            "xhttp-opts": {"download-settings": {"jls-opts": {"password": "p"}}}});
        assert_eq!(
            error(node.clone()),
            "jls: username and password are required"
        );
        for (value, username) in [
            (json!({"username": "child", "password": "p"}), "child"),
            (json!({}), ""),
        ] {
            node["xhttp-opts"]["download-settings"]["jls-opts"] = value;
            let parsed = def(node.clone());
            let ProxyKind::Vless(opts) = &parsed.kind else {
                panic!("expected vless")
            };
            let Transport::Xhttp(xhttp) = &opts.transport else {
                panic!("expected xhttp")
            };
            let auth = xhttp.download.as_ref().unwrap().jls.as_ref().unwrap();
            assert_eq!(auth.username, username);
        }
    }

    #[test]
    fn missing_required_fields_are_hard_errors() {
        let message = error(json!({"name": "a", "type": "trojan", "server": "x"}));
        assert_eq!(message, "'' has unset fields: password, port");
        assert!(
            error(json!({"name": "a", "type": "vless", "server": "x", "port": 1})).contains("uuid")
        );
        assert_eq!(error(json!({"name": "a"})), "missing type");
        assert!(error(json!({"type": "direct"})).contains("name"));
        assert!(error(json!({"name": "a", "type": "hysteria2", "server": "x"})).contains("ports"));
        let message = error(
            json!({"name": "a", "type": "vless", "server": "x", "port": 1, "uuid": "u",
            "tls": true, "reality-opts": {"short-id": "ab"}}),
        );
        assert!(
            message.contains("reality-opts") && message.contains("public-key"),
            "{message}"
        );
        assert!(error(json!({"name": "a", "type": "ss", "server": "x", "port": "abc", "cipher": "c", "password": "p"}))
            .contains("port"));
    }

    #[test]
    fn a_negative_tuning_number_reads_as_unset_with_a_warning() {
        let tuic = def(
            json!({"name": "t", "type": "tuic", "server": "x", "port": 1, "token": "k",
                              "heartbeat-interval": -1, "cwnd": 4294967296_u64}),
        );
        let ProxyKind::Tuic(opts) = &tuic.kind else {
            panic!()
        };
        assert_eq!((opts.heartbeat_interval, opts.cwnd), (0, 0));
        assert_eq!(
            texts(&tuic),
            [
                "heartbeat-interval is ignored: -1 is out of range",
                "cwnd is ignored: 4294967296 is out of range"
            ]
        );
        let vmess = def(
            json!({"name": "v", "type": "vmess", "server": "x", "port": 1, "uuid": "u",
                               "cipher": "auto", "alterId": -1, "network": "grpc",
                               "grpc-opts": {"ping-interval": -5}, "smux": {"enabled": true, "max-streams": -1}}),
        );
        assert_eq!(
            texts(&vmess),
            [
                "smux.max-streams is ignored: -1 is out of range",
                "grpc-opts.ping-interval is ignored: -5 is out of range",
                "alterid is ignored: -1 is out of range"
            ]
        );
        let snell = json!({"name": "s", "type": "snell", "server": "x", "port": 1, "psk": "k", "version": -1});
        assert!(
            parse(snell).is_err(),
            "a version picks the protocol, so it is not read past"
        );
    }

    #[test]
    fn keys_a_type_does_not_have_are_ignored_with_a_warning() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        let cases = [
            (
                json!({"name": "a", "type": "vmess", "server": "x", "port": 1, "uuid": "u", "cipher": "auto", "smux": true}),
                vec!["smux is ignored: it is not a map"],
            ),
            (
                json!({"name": "b", "type": "hysteria2", "server": "x", "port": 1, "password": "p",
                       "reality-opts": {"public-key": key}}),
                vec!["reality-opts is ignored: this type does not use REALITY"],
            ),
            (
                json!({"name": "c", "type": "socks5", "server": "x", "port": 1, "alpn": ["h2"],
                       "ech-opts": {"enable": true, "config": "%"}}),
                vec![
                    "alpn is ignored: socks5 and http nodes dial plain TLS",
                    "ech-opts is ignored: socks5 and http nodes dial plain TLS",
                ],
            ),
        ];
        for (node, expected) in cases {
            let parsed = def(node);
            assert_eq!(texts(&parsed), expected);
        }
        let removed = [
            (
                json!({"name": "w", "type": "vmess", "server": "x", "port": 1, "uuid": "u", "cipher": "auto",
                       "network": "ws", "ws-path": "/p", "ws-headers": {"Host": "h"}}),
                vec![
                    "ws-path is ignored: it was removed. WebSocket uses ws-opts.path",
                    "ws-headers is ignored: it was removed. WebSocket uses ws-opts.headers",
                ],
            ),
            (
                json!({"name": "s", "type": "snell", "server": "x", "port": 1, "psk": "k", "version": 4,
                       "userkey": "u", "mode": "unshaped"}),
                vec![
                    "userkey is ignored: only snell version 6 reads it",
                    "mode is ignored: only snell version 6 reads it",
                ],
            ),
        ];
        for (node, expected) in removed {
            assert_eq!(texts(&def(node)), expected);
        }
        let reality_kept = def(
            json!({"name": "d", "type": "vless", "server": "x", "port": 1, "uuid": "u",
            "tls": true, "reality-opts": {"public-key": key}}),
        );
        assert!(texts(&reality_kept).is_empty());

        let ws_note = vec![
            "reality-opts is ignored: REALITY is not used over the ws network; using plain TLS",
        ];
        for node in [
            json!({"name": "w1", "type": "vless", "server": "x", "port": 1, "uuid": "u",
                   "tls": true, "network": "ws", "reality-opts": {"public-key": key}}),
            json!({"name": "w2", "type": "vmess", "server": "x", "port": 1, "uuid": "u",
                   "cipher": "auto", "tls": true, "network": "ws", "reality-opts": {"public-key": key}}),
            json!({"name": "w3", "type": "trojan", "server": "x", "port": 1, "password": "p",
                   "network": "ws", "reality-opts": {"public-key": key}}),
            json!({"name": "w4", "type": "vless", "server": "x", "port": 1, "uuid": "u",
                   "tls": true, "network": "ws", "ws-opts": {"v2ray-http-upgrade": true},
                   "reality-opts": {"public-key": key}}),
        ] {
            assert_eq!(texts(&def(node)), ws_note);
        }
        for node in [
            json!({"name": "w5", "type": "vless", "server": "x", "port": 1, "uuid": "u",
                   "tls": false, "network": "ws", "reality-opts": {"public-key": key}}),
            json!({"name": "w6", "type": "vless", "server": "x", "port": 1, "uuid": "u",
                   "tls": true, "network": "ws", "reality-opts": {"public-key": key},
                   "shadow-tls-opts": {"password": "pw", "version": 3}}),
        ] {
            assert!(texts(&def(node)).is_empty());
        }
    }

    #[test]
    fn unsupported_things_are_quarantined_not_rejected() {
        for kind in ["zerotier", "sudoku", "trusttunnel"] {
            let reason = quarantined(json!({"name": "n", "type": kind}));
            assert!(reason.contains(kind), "{reason}");
        }
        assert!(
            quarantined(json!({"name": "n", "type": "mystery"})).contains("unknown proxy type")
        );
        let base = json!({"name": "n", "type": "vmess", "server": "x", "port": 1, "uuid": "u", "cipher": "auto"});
        for (key, value) in [
            ("network", json!("mkcp")),
            ("network", json!("mekya")),
            ("network", json!("kcp")),
            ("restls-opts", json!({"version-hint": "tls13"})),
            ("tlsmirror-opts", json!({"primary-key": "k"})),
        ] {
            let mut proxy = base.clone();
            proxy[key] = value;
            quarantined(proxy);
        }
        for plugin in ["restls", "kcptun"] {
            quarantined(
                json!({"name": "n", "type": "ss", "server": "x", "port": 1, "cipher": "c", "password": "p", "plugin": plugin}),
            );
        }
    }

    #[test]
    fn capabilities_gate_tier_one_features() {
        let caps = Capabilities::tier0();
        let wg =
            json!({"name": "w", "type": "wireguard", "server": "x", "port": 1, "private-key": "k"});
        let Value::Object(map) = wg.clone() else {
            return;
        };
        assert!(matches!(
            parse_proxy(&map, &caps),
            Ok(ProxyParse::Quarantined { .. })
        ));
        assert!(matches!(parse(wg), Ok(ProxyParse::Ok(_))));
        let Value::Object(map) = json!({"name": "n", "type": "ss", "server": "x", "port": 1, "cipher": "c", "password": "p",
            "smux": {"enabled": true}})
        else {
            return;
        };
        assert!(matches!(
            parse_proxy(&map, &caps),
            Ok(ProxyParse::Quarantined { .. })
        ));
        assert!(matches!(
            parse_proxy(&map, &Capabilities::full()),
            Ok(ProxyParse::Ok(_))
        ));
    }

    #[test]
    fn reality_keys_are_validated() {
        let key = "A".repeat(43);
        let ok = json!({"name": "r", "type": "vless", "server": "x", "port": 1, "uuid": "u", "tls": true,
            "reality-opts": {"public-key": key, "short-id": "0123abcd"}});
        let ProxyKind::Vless(v) = def(ok).kind else {
            panic!("not vless")
        };
        assert_eq!(
            v.tls.reality.map(|r| r.short_id),
            Some("0123abcd".to_string())
        );
        assert!(
            error(
                json!({"name": "r", "type": "vless", "server": "x", "port": 1, "uuid": "u",
            "reality-opts": {"public-key": "short"}})
            )
            .contains("public key")
        );
        assert!(
            error(
                json!({"name": "r", "type": "vless", "server": "x", "port": 1, "uuid": "u",
            "reality-opts": {"public-key": key, "short-id": "xyz"}})
            )
            .contains("short ID")
        );
    }

    #[test]
    fn a_go_stack_choice_takes_any_value_without_an_effect_or_a_warning() {
        let wireguard = json!({"name": "w", "type": "wireguard", "server": "x", "port": 51820,
            "private-key": "k", "public-key": "p", "ip": "10.0.0.2"});
        let masque = json!({"name": "m", "type": "masque", "server": "x", "port": 443,
            "private-key": "k", "public-key": "p", "ip": "10.0.0.2"});
        let openvpn = json!({"name": "o", "type": "openvpn", "server": "x", "port": 1194,
            "ca": "c", "username": "u"});
        let values = [
            json!("gvisor"),
            json!("bogus"),
            json!(1),
            json!([1]),
            json!({}),
        ];
        for (base, key) in [
            (&wireguard, "ip-stack"),
            (&wireguard, "workers"),
            (&masque, "ip-stack"),
            (&openvpn, "ip-stack"),
        ] {
            let without = def(base.clone());
            for value in &values {
                let mut node = base.clone();
                node[key] = if key == "ip-stack" {
                    json!({"mode": value})
                } else {
                    value.clone()
                };
                let with = def(node);
                assert!(with.ignored.is_empty(), "{key}: {value}");
                assert_eq!(with.kind, without.kind, "{key}: {value}");
            }
        }
    }

    #[test]
    fn amnezia_wg_options_keep_their_numbers_and_texts() {
        let ProxyKind::WireGuard(w) = def(
            json!({"name": "w", "type": "wireguard", "server": "x", "port": 51820,
            "private-key": "k", "public-key": "p", "ip": "10.0.0.2",
            "amnezia-wg-option": {"version": 3, "jc": 4, "s1": 30, "h1": 1234567,
            "h2": "100-200", "i1": "<r 8>", "header-protection-key": "a2V5",
            "random-trailers": true, "rekey-timeout": "5-10"}}),
        )
        .kind
        else {
            panic!()
        };
        let a = w.amnezia.unwrap();
        assert_eq!((a.version, a.jc, a.s1), (3, 4, 30));
        assert_eq!((a.h[0].as_str(), a.h[1].as_str()), ("1234567", "100-200"));
        assert_eq!(a.i[0], "<r 8>");
        assert_eq!(a.header_protection_key, "a2V5");
        assert!(a.random_trailers && !a.disable_cookies);
        assert_eq!(a.rekey_timeout, "5-10");
    }

    #[test]
    fn wireguard_and_hysteria_shapes() {
        let ProxyKind::WireGuard(w) = def(
            json!({"name": "w", "type": "wireguard", "server": "x", "port": 51820,
            "private-key": "k", "public-key": "p", "ip": "10.0.0.2", "reserved": [1, 2, 3]}),
        )
        .kind
        else {
            panic!()
        };
        assert_eq!(w.peers.len(), 1);
        assert_eq!(w.peers[0].reserved, [1, 2, 3]);
        let ProxyKind::Hysteria(h) = def(
            json!({"name": "h", "type": "hysteria", "server": "x", "ports": "1000-2000",
            "up": "10", "down": "20"}),
        )
        .kind
        else {
            panic!()
        };
        assert_eq!(h.ports, "1000-2000");
        assert!(
            error(json!({"name": "h", "type": "hysteria", "server": "x", "port": 1}))
                .contains("down, up")
        );
    }

    #[test]
    fn wireguard_reserved_and_allowed_ips_follow_mihomo() {
        let wg = |extra: serde_json::Value| {
            let mut node = json!({"name": "w", "type": "wireguard", "server": "x", "port": 1,
                "private-key": "k", "public-key": "p", "ip": "10.0.0.2"});
            node.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            node
        };
        let ProxyKind::WireGuard(w) = def(wg(
            json!({"reserved": "U4An", "allowed-ips": ["10.0.0.0/8"]}),
        ))
        .kind
        else {
            panic!()
        };
        assert_eq!(w.peers[0].reserved, [0x53, 0x80, 0x27]);
        assert!(w.peers[0].allowed_ips.is_empty());

        let ProxyKind::WireGuard(w) = def(wg(json!({"reserved": [1, 2, 3], "peers": [
            {"server": "a", "port": 1, "public-key": "p", "allowed-ips": ["0.0.0.0/0"]},
            {"server": "b", "port": 1, "public-key": "p", "allowed-ips": ["0.0.0.0/0"],
             "reserved": [4, 5, 6]},
        ]})))
        .kind
        else {
            panic!()
        };
        assert_eq!(w.peers[0].reserved, [1, 2, 3]);
        assert_eq!(w.peers[1].reserved, [4, 5, 6]);

        assert!(
            error(wg(
                json!({"peers": [{"server": "a", "port": 1, "public-key": "p"}]})
            ))
            .contains("missing allowed_ips for peer 0")
        );
    }

    #[test]
    fn an_empty_alpn_is_told_apart_from_none() {
        let tls = |extra: serde_json::Value| {
            let mut node = json!({"name": "t", "type": "trojan", "server": "x", "port": 1,
                "password": "p"});
            node.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let ProxyKind::Trojan(t) = def(node).kind else {
                panic!("not trojan")
            };
            t.tls
        };
        assert!(tls(json!({"alpn": []})).alpn_set);
        assert!(!tls(json!({})).alpn_set);
    }

    #[test]
    fn shadow_tls_opts_are_read_on_the_types_mihomo_reads_them_on() {
        let layer = |password: &str, version| {
            Some(ShadowTlsLayer {
                password: password.to_string(),
                version,
            })
        };
        let opts = |kind: &str, extra: Value| {
            let mut node = json!({"name": "n", "type": kind, "server": "x", "port": 1, "uuid": "u",
                "cipher": "auto", "password": "p", "tls": true});
            node["shadow-tls-opts"] = extra;
            def(node)
        };
        let tls_of = |def: ProxyDef| match def.kind {
            ProxyKind::Vmess(o) => o.tls,
            ProxyKind::Vless(o) => o.tls,
            ProxyKind::Trojan(o) => o.tls,
            ProxyKind::AnyTls(o) => o.tls,
            _ => panic!("not a TLS node"),
        };
        for kind in ["vmess", "vless", "trojan", "anytls"] {
            let tls = tls_of(opts(kind, json!({"password": "s", "version": 3})));
            assert_eq!(tls.shadow_tls, layer("s", 3), "{kind}");
        }
        assert_eq!(
            tls_of(opts("vmess", json!({"password": "s"}))).shadow_tls,
            layer("s", 2)
        );
        assert_eq!(tls_of(opts("vmess", json!({}))).shadow_tls, None);
        assert!(
            quarantined(
                json!({"name": "n", "type": "trojan", "server": "x", "port": 1,
            "password": "p", "shadow-tls-opts": {"password": "s", "version": 4}})
            )
            .contains("unknown protocol version: 4")
        );

        let ss = def(
            json!({"name": "n", "type": "ss", "server": "x", "port": 1, "cipher": "aes-128-gcm",
            "password": "p", "shadow-tls-opts": {"password": "s", "version": 3}}),
        );
        assert_eq!(ss.ignored.len(), 1, "{:?}", ss.ignored);

        let xhttp = |ds: Value| {
            let node = def(
                json!({"name": "n", "type": "vless", "server": "x", "port": 1, "uuid": "u",
                "tls": true, "network": "xhttp", "xhttp-opts": {"download-settings": ds}}),
            );
            let ProxyKind::Vless(o) = node.kind else {
                panic!("not vless")
            };
            let Transport::Xhttp(x) = o.transport else {
                panic!("not xhttp")
            };
            x.download.map(|d| d.shadow_tls)
        };
        assert_eq!(xhttp(json!({})), Some(None));
        assert_eq!(xhttp(json!({"shadow-tls-opts": {}})), Some(Some(None)));
        assert_eq!(
            xhttp(json!({"shadow-tls-opts": {"password": "d", "version": 1}})),
            Some(Some(layer("d", 1)))
        );
    }

    #[test]
    fn what_mihomo_checks_only_when_dialing_sets_the_node_aside() {
        let cases = [
            (
                json!({"name": "t", "type": "tuic", "server": "x", "port": 1, "uuid": "6a4f3bc1-2c44-4a43-a5a3-3f1a2b0e6a11"}),
                "either 'token'",
            ),
            (
                json!({"name": "h", "type": "hysteria", "server": "x", "up": "10", "down": "50"}),
                "either 'port' or 'ports'",
            ),
            (
                json!({"name": "w", "type": "wireguard", "private-key": "k", "ip": "10.0.0.2"}),
                "server or peers",
            ),
            (
                json!({"name": "s", "type": "ss", "server": "x", "port": 1, "cipher": "aes-128-gcm", "password": "p",
                       "plugin": "shadow-tls", "plugin-opts": {"host": "a.test", "password": "x", "version": 0}}),
                "shadow-tls version error: 0",
            ),
        ];
        for (node, reason) in cases {
            let got = quarantined(node);
            assert!(got.contains(reason), "{got}");
        }
    }
    #[test]
    fn masque_options_preserve_the_warp_modes_and_reject_negative_timeouts() {
        let base = json!({"name":"warp","type":"masque","server":"peer.test","port":443,
            "private-key":"sec1","public-key":"spki","ip":"10.0.0.2","ipv6":"fd00::2",
            "uri":"https://cloudflareaccess.com/","sni":"warp.test","mtu":1280,
            "handshake-timeout":7,"skip-cert-verify":true,"remote-dns-resolve":true,
            "dns":["tcp://10.0.0.1"],"ip-stack":{"mode":"mips","congestion-controller":"reno"}});
        for mode in ["", "h2", "h3-l4proxy"] {
            let mut raw = base.clone();
            raw["network"] = json!(mode);
            let ProxyKind::Masque(opts) = def(raw).kind else {
                panic!("MASQUE was not parsed");
            };
            assert_eq!(opts.network, mode);
            assert_eq!(opts.handshake_timeout, 7);
            assert_eq!(opts.ip_stack_congestion_controller, "reno");
            assert_eq!(opts.dns, ["tcp://10.0.0.1"]);
            assert!(opts.skip_cert_verify);
        }
        let mut raw = base;
        raw["handshake-timeout"] = json!(-1);
        assert_eq!(
            parse(raw).unwrap_err().to_string(),
            "masque handshake timeout must be non-negative"
        );
    }
}

#[cfg(test)]
mod jls_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jls_options_parse_for_tls_protocols_ss_and_snell() {
        for kind in ["vmess", "vless", "trojan", "anytls"] {
            let node = json!({"name": "n", "type": kind, "server": "a.test", "port": 443,
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "password": "pw", "cipher": "auto", "tls": true,
                "jls-opts": {"username": "name", "password": "secret"}});
            let result = parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap();
            let ProxyParse::Ok(def) = result else {
                panic!("{kind}: {result:?}");
            };
            let tls = match &def.kind {
                ProxyKind::Vmess(o) => &o.tls,
                ProxyKind::Vless(o) => &o.tls,
                ProxyKind::Trojan(o) => &o.tls,
                ProxyKind::AnyTls(o) => &o.tls,
                _ => panic!("unexpected kind"),
            };
            assert_eq!(tls.jls.as_ref().unwrap().username, "name");
        }
        for kind in ["ss", "snell"] {
            let mut node = json!({"name": "n", "type": kind, "server": "a.test", "port": 443,
                "cipher": "aes-128-gcm", "password": "pw", "psk": "psk", "version": 4});
            let auth = json!({"host": "cover.test", "username": "name", "password": "secret", "mode": "jls"});
            if kind == "ss" {
                node["plugin"] = json!("jls");
                node["plugin-opts"] = auth;
            } else {
                node["obfs-opts"] = auth;
            }
            assert!(matches!(
                parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap(),
                ProxyParse::Ok(_)
            ));
        }
    }

    #[test]
    fn jls_opts_do_not_replace_a_quic_protocols_tls() {
        let node = json!({"name": "n", "type": "hysteria2", "server": "a.test", "port": 443,
            "password": "pw", "jls-opts": {"username": "name", "password": "secret"}});
        let ProxyParse::Ok(def) =
            parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap()
        else {
            panic!("quarantined");
        };
        let ProxyKind::Hysteria2(opts) = &def.kind else {
            panic!("wrong kind");
        };
        assert!(opts.tls.jls.is_none());
    }

    #[test]
    fn jls_empty_opts_disable_auth_but_partial_credentials_fail() {
        let mut node = json!({"name": "n", "type": "trojan", "server": "a.test", "port": 443, "password": "pw", "jls-opts": {}});
        assert!(matches!(
            parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap(),
            ProxyParse::Ok(_)
        ));
        node["jls-opts"] = json!({"username": "name"});
        assert!(parse_proxy(node.as_object().unwrap(), &Capabilities::full()).is_err());
    }

    #[test]
    fn ech_config_matches_go_std_encoding() {
        for config in ["AAAA\n", "AA\r\nAA\n", "AB=="] {
            let node = json!({"name": "n", "type": "trojan", "server": "a.test", "port": 443,
                "password": "pw", "ech-opts": {"enable": true, "config": config}});
            assert!(
                matches!(
                    parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap(),
                    ProxyParse::Ok(_)
                ),
                "{config:?}"
            );
        }
        assert_eq!(decode_ech_config("AA\r\nAA\n").unwrap(), [0, 0, 0]);
        assert_eq!(decode_ech_config("AB==").unwrap(), [0]);
        for config in ["AAAA ", "AA", "%%%="] {
            let node = json!({"name": "n", "type": "trojan", "server": "a.test", "port": 443,
                "password": "pw", "ech-opts": {"enable": true, "config": config}});
            assert!(
                parse_proxy(node.as_object().unwrap(), &Capabilities::full()).is_err(),
                "{config:?}"
            );
        }
    }
}
