//! Protocol Parameter Table registry (Phase 2, dependency of `uri_node_parser`).
//!
//! 1:1 port of `entry/src/main/ets/commons/subscription/ProtocolParamTable.ets`
//! plus `NodeUsability.incompleteReason` helper from `NodeUsability.ets`.

use indexmap::IndexMap;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct ParamSpec {
    pub key: &'static str,
    pub value_type: &'static str,
    pub required: bool,
    pub sensitive: bool,
    pub mihomo_field: &'static str,
    pub aliases: &'static [&'static str],
    pub source: &'static str,
    pub transport: &'static str,
    pub required_when: &'static str,
}

#[derive(Debug, Clone)]
pub struct ProtocolParamTable {
    pub protocol: &'static str,
    pub title: &'static str,
    pub specs: Vec<ParamSpec>,
}

impl ProtocolParamTable {
    pub fn spec_of(&self, key: &str) -> Option<&ParamSpec> {
        self.specs.iter().find(|s| s.key == key)
    }

    pub fn sensitive_keys(&self) -> Vec<String> {
        self.specs
            .iter()
            .filter(|s| s.sensitive)
            .map(|s| s.key.to_string())
            .collect()
    }
}

fn spec(
    key: &'static str,
    mihomo_field: &'static str,
    aliases: &'static [&'static str],
    flags: &'static str,
    source: &'static str,
    transport: &'static str,
    required_when: &'static str,
) -> ParamSpec {
    let value_type = if flags.contains('B') {
        "bool"
    } else if flags.contains('I') {
        "int"
    } else if flags.contains('P') {
        "port"
    } else if flags.contains('L') {
        "list"
    } else if flags.contains('E') {
        "enum"
    } else {
        "string"
    };
    ParamSpec {
        key,
        value_type,
        required: flags.contains('R'),
        sensitive: flags.contains('S'),
        mihomo_field,
        aliases,
        source,
        transport,
        required_when,
    }
}

fn push_structural(
    specs: &mut Vec<ParamSpec>,
    name_aliases: &'static [&'static str],
    name_source: &'static str,
    server_aliases: &'static [&'static str],
    port_aliases: &'static [&'static str],
    addr_source: &'static str,
) {
    specs.push(spec("name", "name", name_aliases, "", name_source, "any", ""));
    specs.push(spec("server", "server", server_aliases, "R", addr_source, "any", ""));
    specs.push(spec("port", "port", port_aliases, "RP", addr_source, "any", ""));
}

fn push_transports(specs: &mut Vec<ParamSpec>) {
    specs.push(spec("network", "network", &["type", "network", "net"], "E", "query", "any", ""));
    specs.push(spec("ws-path", "ws-opts.path", &["path"], "", "query", "ws", ""));
    specs.push(spec("ws-host", "ws-opts.headers.Host", &["host"], "", "query", "ws", ""));
    specs.push(spec("ws-early-data", "ws-opts.max-early-data", &["ed"], "I", "query", "ws", ""));
    specs.push(spec("ws-early-data-header-name", "ws-opts.early-data-header-name", &["eh"], "", "query", "ws", ""));
    specs.push(spec("ws-early-data-fast-open", "ws-opts.v2ray-http-upgrade-fast-open", &["ed"], "B", "query", "httpupgrade", ""));
    specs.push(spec("grpc-service-name", "grpc-opts.grpc-service-name", &["serviceName", "servicename", "grpc-service-name"], "", "query", "grpc", ""));
    specs.push(spec("grpc-mode", "（mihomo 无对应字段）", &["mode"], "", "query", "grpc", ""));
    specs.push(spec("grpc-authority", "（mihomo 无对应字段）", &["authority"], "", "query", "grpc", ""));
    specs.push(spec("h2-host", "h2-opts.host", &["host"], "", "query", "h2", ""));
    specs.push(spec("h2-path", "h2-opts.path", &["path"], "", "query", "h2", ""));
    specs.push(spec("http-path", "http-opts.path", &["path"], "", "query", "http", ""));
    specs.push(spec("http-host", "http-opts.headers.Host", &["host"], "", "query", "http", ""));
    specs.push(spec("xhttp-path", "xhttp-opts.path", &["path"], "", "query", "xhttp", ""));
    specs.push(spec("xhttp-host", "xhttp-opts.host", &["host"], "", "query", "xhttp", ""));
    specs.push(spec("xhttp-mode", "xhttp-opts.mode", &["mode"], "", "query", "xhttp", ""));
    specs.push(spec("xhttp-extra", "（xhttp extra JSON）", &["extra"], "", "query", "xhttp", ""));
}

fn push_fingerprints(specs: &mut Vec<ParamSpec>, allow_utls: bool, allow_pin: bool) {
    if allow_utls {
        specs.push(spec("client-fingerprint", "client-fingerprint", &["fp", "client-fingerprint", "utls-fingerprint"], "", "query", "any", ""));
    }
    if allow_pin {
        specs.push(spec("fingerprint", "fingerprint", &["pcs", "pinSHA256", "fingerprint"], "", "query", "any", ""));
    }
}

fn push_extras(specs: &mut Vec<ParamSpec>, source: &'static str) {
    specs.push(spec("skip-cert-verify", "skip-cert-verify", &["allowInsecure", "allow-insecure", "allow_insecure", "insecure", "skip-cert-verify"], "B", source, "any", ""));
    specs.push(spec("alpn", "alpn", &["alpn"], "L", source, "any", ""));
    specs.push(spec("packet-encoding", "packet-encoding", &["packet-encoding", "packetencoding"], "", source, "any", ""));
    specs.push(spec("tfo", "tfo", &["tfo"], "B", source, "any", ""));
    specs.push(spec("mptcp", "mptcp", &["mptcp"], "B", source, "any", ""));
    specs.push(spec("smux", "smux", &["smux"], "", source, "any", ""));
    specs.push(spec("ip-version", "ip-version", &["ip-version", "ipversion"], "", source, "any", ""));
    specs.push(spec("dialer-proxy", "dialer-proxy", &["dialer-proxy", "dialerproxy"], "", source, "any", ""));
}

fn build_tables() -> IndexMap<&'static str, ProtocolParamTable> {
    let mut m = IndexMap::new();

    // vless
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("uuid", "uuid", &[], "RS", "authority", "any", ""));
        specs.push(spec("flow", "flow", &["flow"], "", "query", "any", ""));
        specs.push(spec("sni", "servername", &["sni", "peer"], "", "query", "any", ""));
        specs.push(spec("security", "tls", &["security"], "E", "query", "any", ""));
        specs.push(spec("reality-public-key", "reality-opts.public-key", &["pbk", "public-key", "reality-pbk"], "S", "query", "any", "security=reality"));
        specs.push(spec("reality-short-id", "reality-opts.short-id", &["sid", "short-id", "reality-sid"], "S", "query", "any", ""));
        specs.push(spec("reality-spider-x", "（mihomo 无对应字段）", &["spx"], "", "query", "any", ""));
        specs.push(spec("encryption", "（mihomo 无对应字段）", &["encryption"], "", "query", "any", ""));
        specs.push(spec("header-type", "（mihomo 无对应字段）", &["headerType"], "", "query", "any", ""));
        push_transports(&mut specs);
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("vless", ProtocolParamTable { protocol: "vless", title: "VLESS", specs });
    }

    // vmess
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["ps"], "body", &["add"], &["port"], "body");
        specs.push(spec("uuid", "uuid", &["id"], "RS", "body", "any", ""));
        specs.push(spec("alter-id", "alterId", &["aid"], "I", "body", "any", ""));
        specs.push(spec("cipher", "cipher", &["scy"], "", "body", "any", ""));
        specs.push(spec("tls", "tls", &["tls"], "B", "body", "any", ""));
        specs.push(spec("sni", "servername", &["sni"], "", "body", "any", ""));
        specs.push(spec("network", "network", &["net"], "E", "body", "any", ""));
        specs.push(spec("header-type", "（mihomo 无对应字段）", &["type"], "", "body", "any", ""));
        specs.push(spec("ws-path", "ws-opts.path", &["path"], "", "body", "ws", ""));
        specs.push(spec("ws-host", "ws-opts.headers.Host", &["host"], "", "body", "ws", ""));
        specs.push(spec("grpc-service-name", "grpc-opts.grpc-service-name", &["serviceName", "path"], "", "body", "grpc", ""));
        specs.push(spec("h2-host", "h2-opts.host", &["host"], "", "body", "h2", ""));
        specs.push(spec("h2-path", "h2-opts.path", &["path"], "", "body", "h2", ""));
        specs.push(spec("http-path", "http-opts.path", &["path"], "", "body", "http", ""));
        specs.push(spec("http-host", "http-opts.headers.Host", &["host"], "", "body", "http", ""));
        specs.push(spec("xhttp-path", "xhttp-opts.path", &["path"], "", "body", "xhttp", ""));
        specs.push(spec("xhttp-host", "xhttp-opts.host", &["host"], "", "body", "xhttp", ""));
        specs.push(spec("xhttp-mode", "xhttp-opts.mode", &["mode"], "", "body", "xhttp", ""));
        specs.push(spec("xhttp-extra", "（xhttp extra JSON）", &["extra"], "", "body", "xhttp", ""));
        push_fingerprints(&mut specs, false, true);
        push_extras(&mut specs, "body");
        m.insert("vmess", ProtocolParamTable { protocol: "vmess", title: "VMess", specs });
    }

    // trojan
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("password", "password", &[], "RS", "authority", "any", ""));
        specs.push(spec("sni", "servername", &["sni", "peer"], "", "query", "any", ""));
        push_transports(&mut specs);
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("trojan", ProtocolParamTable { protocol: "trojan", title: "Trojan", specs });
    }

    // ss
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("cipher", "cipher", &[], "R", "authority", "any", ""));
        specs.push(spec("password", "password", &[], "RS", "authority", "any", ""));
        specs.push(spec("plugin", "plugin", &["plugin"], "", "query", "any", ""));
        specs.push(spec("plugin-opts", "plugin-opts", &["plugin-opts"], "", "query", "any", ""));
        push_extras(&mut specs, "query");
        m.insert("ss", ProtocolParamTable { protocol: "ss", title: "Shadowsocks", specs });
    }

    // ssr
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["remarks"], "body", &["server"], &["port"], "body");
        specs.push(spec("cipher", "cipher", &[], "R", "body", "any", ""));
        specs.push(spec("password", "password", &[], "RS", "body", "any", ""));
        specs.push(spec("protocol", "protocol", &[], "R", "body", "any", ""));
        specs.push(spec("obfs", "obfs", &[], "R", "body", "any", ""));
        specs.push(spec("protocol-param", "protocol-param", &["protoparam"], "", "body", "any", ""));
        specs.push(spec("obfs-param", "obfs-param", &["obfsparam"], "", "body", "any", ""));
        push_extras(&mut specs, "query");
        m.insert("ssr", ProtocolParamTable { protocol: "ssr", title: "ShadowsocksR", specs });
    }

    // hysteria2
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("password", "password", &[], "RS", "authority", "any", ""));
        specs.push(spec("sni", "sni", &["sni", "peer"], "", "query", "any", ""));
        specs.push(spec("obfs", "obfs", &["obfs"], "", "query", "any", ""));
        specs.push(spec("obfs-password", "obfs-password", &["obfs-password", "obfs_password"], "S", "query", "any", ""));
        specs.push(spec("up", "up", &["up", "upmbps"], "", "query", "any", ""));
        specs.push(spec("down", "down", &["down", "downmbps"], "", "query", "any", ""));
        specs.push(spec("ports", "ports", &["ports"], "", "query", "any", ""));
        push_fingerprints(&mut specs, false, true);
        push_extras(&mut specs, "query");
        m.insert("hysteria2", ProtocolParamTable { protocol: "hysteria2", title: "Hysteria2", specs });
    }

    // hysteria
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("password", "password", &["auth", "auth_str", "auth-str"], "RS", "authority", "any", ""));
        specs.push(spec("sni", "sni", &["peer", "sni"], "", "query", "any", ""));
        specs.push(spec("obfs", "obfs", &["obfs"], "", "query", "any", ""));
        specs.push(spec("up", "up", &["up", "upmbps"], "", "query", "any", ""));
        specs.push(spec("down", "down", &["down", "downmbps"], "", "query", "any", ""));
        specs.push(spec("protocol", "protocol", &["protocol"], "", "query", "any", ""));
        specs.push(spec("recv-window", "recv-window", &["recv_window", "recv-window"], "I", "query", "any", ""));
        specs.push(spec("recv-window-conn", "recv-window-conn", &["recv_window_conn", "recv-window-conn"], "I", "query", "any", ""));
        specs.push(spec("disable-mtu-discovery", "disable-mtu-discovery", &["disable_mtu_discovery", "disable-mtu-discovery"], "B", "query", "any", ""));
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("hysteria", ProtocolParamTable { protocol: "hysteria", title: "Hysteria v1", specs });
    }

    // tuic
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("uuid", "uuid", &[], "S", "authority", "any", ""));
        specs.push(spec("password", "password", &[], "RS", "authority", "any", ""));
        specs.push(spec("sni", "sni", &["sni", "sni-host", "peer"], "", "query", "any", ""));
        specs.push(spec("congestion-controller", "congestion-controller", &["congestion_control", "congestion-controller", "cc"], "", "query", "any", ""));
        specs.push(spec("udp-relay-mode", "udp-relay-mode", &["udp_relay_mode", "udp-relay-mode"], "", "query", "any", ""));
        specs.push(spec("disable-sni", "disable-sni", &["disable_sni", "disable-sni"], "B", "query", "any", ""));
        specs.push(spec("reduce-rtt", "reduce-rtt", &["reduce_rtt", "reduce-rtt"], "B", "query", "any", ""));
        specs.push(spec("udp-over-stream", "udp-over-stream", &["udp_over_stream", "udp-over-stream"], "B", "query", "any", ""));
        specs.push(spec("max-udp-relay-packet-size", "max-udp-relay-packet-size", &["max_udp_relay_packet_size", "max-udp-relay-packet-size"], "I", "query", "any", ""));
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("tuic", ProtocolParamTable { protocol: "tuic", title: "TUIC", specs });
    }

    // anytls
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("password", "password", &[], "RS", "authority", "any", ""));
        specs.push(spec("sni", "sni", &["sni", "peer"], "", "query", "any", ""));
        specs.push(spec("idle-session-check-interval", "idle-session-check-interval", &["idle_session_check_interval", "idle-session-check-interval"], "I", "query", "any", ""));
        specs.push(spec("idle-session-timeout", "idle-session-timeout", &["idle_session_timeout", "idle-session-timeout"], "I", "query", "any", ""));
        specs.push(spec("min-idle-session", "min-idle-session", &["min_idle_session", "min-idle-session"], "I", "query", "any", ""));
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("anytls", ProtocolParamTable { protocol: "anytls", title: "AnyTLS", specs });
    }

    // snell
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("psk", "psk", &[], "RS", "authority", "any", ""));
        specs.push(spec("version", "version", &["version", "ver"], "", "query", "any", ""));
        specs.push(spec("obfs-mode", "obfs-opts.mode", &["obfs-mode", "obfsMode"], "", "query", "any", ""));
        specs.push(spec("obfs-host", "obfs-opts.host", &["obfs-host", "obfsHost"], "", "query", "any", ""));
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("snell", ProtocolParamTable { protocol: "snell", title: "Snell", specs });
    }

    // http
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("username", "username", &[], "", "authority", "any", ""));
        specs.push(spec("password", "password", &[], "S", "authority", "any", ""));
        specs.push(spec("sni", "sni", &["sni", "peer"], "", "query", "any", ""));
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("http", ProtocolParamTable { protocol: "http", title: "HTTP(S)", specs });
    }

    // socks
    {
        let mut specs = Vec::new();
        push_structural(&mut specs, &["name"], "fragment", &["server"], &["port"], "authority");
        specs.push(spec("username", "username", &[], "", "authority", "any", ""));
        specs.push(spec("password", "password", &[], "S", "authority", "any", ""));
        specs.push(spec("sni", "sni", &["sni", "peer"], "", "query", "any", ""));
        push_fingerprints(&mut specs, true, true);
        push_extras(&mut specs, "query");
        m.insert("socks", ProtocolParamTable { protocol: "socks", title: "SOCKS5", specs });
    }

    m
}

fn registry() -> &'static IndexMap<&'static str, ProtocolParamTable> {
    static TABLES: OnceLock<IndexMap<&'static str, ProtocolParamTable>> = OnceLock::new();
    TABLES.get_or_init(build_tables)
}

pub fn table_of(protocol: &str) -> Option<&'static ProtocolParamTable> {
    registry().get(protocol)
}

pub fn protocol_of_scheme(scheme: &str) -> &'static str {
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "ss" => "ss",
        "ssr" => "ssr",
        "hysteria" => "hysteria",
        "hysteria2" | "hy2" => "hysteria2",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "snell" => "snell",
        "http" | "https" => "http",
        "socks" | "socks5" => "socks",
        _ => "",
    }
}

pub fn resolve_alias(protocol: &str, network: &str, alias: &str) -> &'static str {
    let Some(table) = table_of(protocol) else {
        return "";
    };
    let wanted = alias.to_ascii_lowercase();
    let net_lower = network.to_ascii_lowercase();
    let mut any_match: &'static str = "";
    for s in &table.specs {
        let hit = s.aliases.iter().any(|a| a.to_ascii_lowercase() == wanted);
        if !hit {
            continue;
        }
        if s.transport == "any" {
            if any_match.is_empty() {
                any_match = s.key;
            }
            continue;
        }
        if s.transport == net_lower {
            return s.key;
        }
    }
    any_match
}

pub fn is_required(protocol: &str, key: &str, params: &IndexMap<String, String>) -> bool {
    let Some(table) = table_of(protocol) else {
        return false;
    };
    let Some(s) = table.spec_of(key) else {
        return false;
    };
    if s.required {
        return true;
    }
    if s.required_when.is_empty() {
        return false;
    }
    let Some((cond_key, cond_value)) = s.required_when.split_once('=') else {
        return false;
    };
    if cond_value.contains('=') {
        return false;
    }
    params.get(cond_key).is_some_and(|v| v == cond_value)
}

pub fn incomplete_reason(protocol: &str, missing: &[String]) -> String {
    format!("定义不完整：{protocol} 缺少必填参数 {}", missing.join("、"))
}
