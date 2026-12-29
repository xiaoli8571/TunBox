use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use indexmap::IndexMap;
use serde_json::Value;

mod jls;
mod masquerade;
mod mieru;
mod quic;
mod reality;
mod shadow_tls;
mod shadowquic;
mod snell;
mod unsupported;
mod xhttp;

use self::jls::jls;
use self::mieru::mieru_server;
use self::quic::{
    hysteria2_realm_server, hysteria2_server, quic_ech_refusal, quic_tls, tuic_server,
};
use self::reality::reality;
use self::shadow_tls::shadow_tls;
use self::shadowquic::shadowquic_server;
use self::snell::snell_server;
use super::tunnel::{bind_addr, parse_networks, parse_tunnel};
use super::*;
use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::{Fields, Ignored};
use crate::net::parse_port_ranges;
use crate::privileged_port;
use crate::report::{Cause, Kind, LoadReport, Notice, Platform, SubjectKind};

/// Every `type` mihomo's `listener/parse.go` knows. Those this core does not serve yet are
/// skipped with a warning rather than refused, since a listener left closed changes no route.
pub const LISTENER_TYPES: &[&str] = &[
    "socks",
    "http",
    "tproxy",
    "redir",
    "mixed",
    "tunnel",
    "tun",
    "shadowsocks",
    "snell",
    "vmess",
    "vless",
    "trojan",
    "hysteria2",
    "hysteria2-realm",
    "tuic",
    "shadowquic",
    "anytls",
    "mieru",
    "sudoku",
    "trusttunnel",
];

const UNSUPPORTED_TYPES: &[&str] = &["tun", "sudoku", "trusttunnel"];

/// Why a listener stays closed while the rest of the profile loads.
struct Skip(String);

enum Fail {
    Hard(ConfigError),
    Skip(Skip),
}

impl From<ConfigError> for Fail {
    fn from(err: ConfigError) -> Self {
        Fail::Hard(err)
    }
}

type R<T> = std::result::Result<T, Fail>;

fn skip<T>(reason: impl Into<String>) -> R<T> {
    Err(Fail::Skip(Skip(reason.into())))
}

/// The inbound keys of the general section, which keeps them as written.
pub fn from_general(
    general: &Map,
    platform: Platform,
    report: &mut LoadReport,
) -> Result<InboundDefs> {
    let listeners = match general.get("listeners") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(index, item)| match item {
                Value::Object(map) => Ok(map.clone()),
                _ => Err(ConfigError::new(format!(
                    "yaml: unmarshal errors: listeners[{index}]: cannot unmarshal into map[string]interface {{}}"
                ))),
            })
            .collect::<Result<Vec<Map>>>()?,
        Some(_) => {
            return Err(ConfigError::new(
                "yaml: unmarshal errors: cannot unmarshal into []map[string]interface {} (listeners)",
            ));
        }
    };
    let tunnels = match general.get("tunnels") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(_) => {
            return Err(ConfigError::new(
                "yaml: unmarshal errors: tunnels is not a list",
            ));
        }
    };
    let text = |key: &str| general.get(key).and_then(Value::as_str).unwrap_or_default();
    let mut defs = read(
        &listeners,
        tunnels,
        text("ss-config"),
        text("vmess-config"),
        platform,
        report,
    )?;
    if let Some(Value::Object(tuic)) = general.get("tuic-server") {
        let mut f = Fields::new(tuic, "tuic-server", true);
        match default_tuic(&mut f) {
            Ok(def) => defs.listeners.extend(def),
            Err(err) => {
                defs.skipped.push(SkippedListener::Default("tuic-server"));
                report.warn(Cause::ListenerSkipped, "tuic-server", err.to_string());
            }
        }
        let about = Some((SubjectKind::Listener, DEFAULT_TUIC));
        for note in f.take_ignored() {
            report.add(Notice::ignored(&note, note.key.clone(), about));
        }
    }
    for def in &mut defs.listeners {
        if let Some(key) = def.default_of
            && privileged_port::close_binds(&mut def.binds, platform)
        {
            report.add(privileged_port::inbound_notice(key, key));
        }
    }
    Ok(defs)
}

const DEFAULT_TUIC: &str = "DEFAULT-TUIC";

/// The top-level `tuic-server` (`config/config.go:334-347`), which has no client-auth,
/// `bbr-profile` or `mux-option`, and which mihomo opens as
/// `DEFAULT-TUIC` on every address of its comma-separated `listen`; one that fails is
/// logged and left closed (`listener/listener.go:352-394`).
fn default_tuic(f: &mut Fields<'_>) -> Result<Option<ListenerDef>> {
    if !f.boolean("enable")? {
        return Ok(None);
    }
    let listen = f.string("listen")?;
    let addrs = listen
        .split(',')
        .map(bind_addr)
        .collect::<Result<Vec<SocketAddr>>>()?;
    if let Some(reason) = quic_ech_refusal(f)? {
        return Err(ConfigError::new(reason));
    }
    let tls = ServerTls {
        certificate: f.string("certificate")?,
        private_key: f.string("private-key")?,
        client_auth: ClientAuth::None,
        client_auth_cert: String::new(),
    };
    let server = tuic_server(f, tls, String::new(), MuxServer::default())?;
    Ok(Some(ListenerDef {
        name: DEFAULT_TUIC.to_owned(),
        binds: Binds::Addrs(addrs),
        rule: None,
        proxy: None,
        routing_mark: 0,
        kind: ListenerKind::Tuic(server),
        default_of: Some("tuic-server"),
    }))
}

pub fn read(
    listeners: &[Map],
    tunnels: &[Value],
    ss_config: &str,
    vmess_config: &str,
    platform: Platform,
    report: &mut LoadReport,
) -> Result<InboundDefs> {
    let mut defs = InboundDefs::default();
    let mut names = HashSet::new();
    for (index, map) in listeners.iter().enumerate() {
        let path = format!("listeners[{index}]");
        let parsed = parse_listener(map, platform).map_err(|err| match err {
            Fail::Hard(err) => Fail::Hard(err.prefixed(&format!("listener {index}: "))),
            skip => skip,
        });
        match parsed {
            Ok((mut def, ignored)) => {
                if !names.insert(def.name.clone()) {
                    return Err(ConfigError::new(format!(
                        "listener {} is the duplicate name",
                        def.name
                    )));
                }
                let about = Some((SubjectKind::Listener, def.name.as_str()));
                for note in &ignored {
                    report.add(Notice::ignored(note, path.clone(), about));
                }
                if privileged_port::close_binds(&mut def.binds, platform) {
                    report.add(
                        privileged_port::inbound_notice(path, "port")
                            .subject(SubjectKind::Listener, def.name.clone()),
                    );
                }
                defs.listeners.push(def);
            }
            Err(Fail::Skip(Skip(reason))) => {
                let name = Fields::new(map, "", true).string("name")?;
                report.add(
                    Notice::new(Kind::Warn(Cause::ListenerSkipped), path, reason)
                        .subject(SubjectKind::Listener, name.clone()),
                );
                defs.skipped.push(SkippedListener::Named(name));
            }
            Err(Fail::Hard(err)) => return Err(err),
        }
    }
    let globals: [(&str, &str, &str, GlobalParse); 2] = [
        ("DEFAULT-SHADOWSOCKS", "ss-config", ss_config, global_ss),
        ("DEFAULT-VMESS", "vmess-config", vmess_config, global_vmess),
    ];
    for (name, key, text, kind) in globals {
        if text.is_empty() {
            continue;
        }
        match global_url(text) {
            Ok((user, secret, binds)) => defs.listeners.push(ListenerDef {
                name: name.to_owned(),
                binds,
                rule: None,
                proxy: None,
                routing_mark: 0,
                kind: kind(user, secret),
                default_of: Some(key),
            }),
            Err(err) => {
                defs.skipped.push(SkippedListener::Default(key));
                report.warn(Cause::ListenerSkipped, key, err.to_string());
            }
        }
    }
    for (index, value) in tunnels.iter().enumerate() {
        defs.tunnels
            .push(parse_tunnel(value).map_err(|err| err.prefixed(&format!("tunnel {index}: ")))?);
    }
    Ok(defs)
}

type GlobalParse = fn(String, String) -> ListenerKind;

fn global_ss(cipher: String, password: String) -> ListenerKind {
    ListenerKind::Shadowsocks(SsServer {
        cipher,
        password,
        users: IndexMap::new(),
        udp: true,
        simple_obfs: None,
        security: None,
        mux: MuxServer::default(),
    })
}

/// `listener.go:326-331` serves the URL's one user with `AlterID: 1`.
fn global_vmess(username: String, uuid: String) -> ListenerKind {
    ListenerKind::Vmess(VmessServer {
        users: vec![VmessUser {
            username,
            uuid,
            alter_id: 1,
        }],
        security: TcpSecurity::Plain,
        carriers: HttpCarriers::default(),
        mux: MuxServer::default(),
    })
}

/// `scheme://user:secret@host:port[,host:port...]`, read as mihomo's `mhurl` does
/// (`listener/shadowsocks/utils.go:51-63`): the scheme is not checked, and the user and
/// secret are percent-decoded, a malformed escape refused.
fn global_url(text: &str) -> Result<(String, String, Binds)> {
    let invalid = || ConfigError::new(format!("invalid listener url {text}"));
    let (_, rest) = text.split_once("://").ok_or_else(invalid)?;
    let (userinfo, hosts) = rest.rsplit_once('@').ok_or_else(invalid)?;
    let (user, secret) = userinfo.split_once(':').ok_or_else(invalid)?;
    let decode = |part: &str| unescape(part).ok_or_else(invalid);
    let (user, secret) = (decode(user)?, decode(secret)?);
    let addrs = hosts
        .trim_end_matches('/')
        .split(',')
        .map(bind_addr)
        .collect::<Result<Vec<SocketAddr>>>()
        .map_err(|_| invalid())?;
    Ok((user, secret, Binds::Addrs(addrs)))
}

fn unescape(part: &str) -> Option<String> {
    let bytes = part.as_bytes();
    let escapes_whole = bytes.iter().enumerate().all(|(at, byte)| {
        *byte != b'%'
            || bytes
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
    });
    if !escapes_whole {
        return None;
    }
    let decoded = percent_encoding::percent_decode_str(part)
        .decode_utf8()
        .ok()?;
    Some(decoded.into_owned())
}

fn parse_listener(map: &Map, platform: Platform) -> R<(ListenerDef, Vec<Ignored>)> {
    let Some(Value::String(type_name)) = map.get("type") else {
        return Err(ConfigError::new("missing type").into());
    };
    if !LISTENER_TYPES.contains(&type_name.as_str()) {
        return Err(ConfigError::new(format!("unsupport proxy type: {type_name}")).into());
    }
    let mut f = Fields::new(map, "", true).on(platform);
    f.require("name");
    f.unset()?;
    let name = f.string("name")?;
    let binds = base_binds(&mut f)?;
    let rule = f.opt_string("rule")?.filter(|rule| !rule.is_empty());
    let proxy = f.opt_string("proxy")?.filter(|proxy| !proxy.is_empty());
    let routing_mark = f.mark("routing-mark")?;
    if UNSUPPORTED_TYPES.contains(&type_name.as_str()) {
        return skip(format!(
            "listener type '{type_name}' is not supported by this core"
        ));
    }
    if let Some(key) = unsupported::blocked_option(&mut f) {
        return skip(format!("option '{key}' is not supported by this core"));
    }
    let kind = match type_name.as_str() {
        "http" => ListenerKind::Http(proxy_server(&mut f, false)?),
        "socks" => ListenerKind::Socks(proxy_server(&mut f, true)?),
        "mixed" => ListenerKind::Mixed(proxy_server(&mut f, true)?),
        "redir" => ListenerKind::Redir,
        "tproxy" => ListenerKind::TProxy {
            udp: f.opt_bool("udp")?.unwrap_or(true),
        },
        "tunnel" => tunnel_listener(&mut f)?,
        "shadowsocks" => ListenerKind::Shadowsocks(ss_server(&mut f)?),
        "snell" => ListenerKind::Snell(snell_server(&mut f)?),
        "vmess" => ListenerKind::Vmess(vmess_server(&mut f)?),
        "vless" => ListenerKind::Vless(vless_server(&mut f)?),
        "trojan" => ListenerKind::Trojan(trojan_server(&mut f)?),
        "hysteria2" => ListenerKind::Hysteria2(hysteria2_server(&mut f)?),
        "hysteria2-realm" => ListenerKind::Hysteria2Realm(hysteria2_realm_server(&mut f)?),
        "anytls" => ListenerKind::AnyTls(anytls_server(&mut f)?),
        "mieru" => ListenerKind::Mieru(mieru_server(&mut f, &binds)?),
        "shadowquic" => ListenerKind::ShadowQuic(Box::new(shadowquic_server(&mut f)?)),
        "tuic" => {
            let tls = quic_tls(&mut f)?;
            let bbr_profile = f.string("bbr-profile")?;
            let mux = mux_option(&mut f)?;
            ListenerKind::Tuic(tuic_server(&mut f, tls, bbr_profile, mux)?)
        }
        other => return skip(format!("listener type '{other}' is not implemented yet")),
    };
    let ignored = f.take_ignored();
    f.finish()?;
    Ok((
        ListenerDef {
            name,
            binds,
            rule,
            proxy,
            routing_mark,
            kind,
            default_of: None,
        },
        ignored,
    ))
}

/// `inbound/base.go:23-35`: an empty `listen` is `0.0.0.0`, anything else an IP literal.
fn base_binds(f: &mut Fields<'_>) -> Result<Binds> {
    let listen = f.string("listen")?;
    let ip = if listen.is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        listen
            .parse()
            .map_err(|_| ConfigError::new(format!("ParseAddr({listen:?}): unable to parse IP")))?
    };
    let ports = parse_port_ranges(&f.string("port")?)?;
    Ok(Binds::Ports { ip, ports })
}

type SecurityMode<T> = (&'static str, Option<R<T>>);

/// `securityModes` (`sing_vmess/server.go:138-163`), in diagnostic order.
fn tcp_security(f: &mut Fields<'_>) -> R<TcpSecurity> {
    let tls = server_tls(f)?;
    let reality = reality(f)?.map(|mode| mode.map(|r| TcpSecurity::Wrapped(Security::Reality(r))));
    let [shadow, jls] = user_security_modes(f)?.map(tcp_wrap);
    choose_tcp_security(tls, [("reality-config", reality), shadow, jls])
}

fn choose_tcp_security(
    tls: Option<TcpTls>,
    modes: impl IntoIterator<Item = SecurityMode<TcpSecurity>>,
) -> R<TcpSecurity> {
    let certificate = ("certificate", tls.map(|tls| Ok(TcpSecurity::Tls(tls))));
    select_security(std::iter::once(certificate).chain(modes))
        .map(|security| security.unwrap_or(TcpSecurity::Plain))
}

fn non_reality_security(f: &mut Fields<'_>) -> R<Option<UserSecurity>> {
    select_security(user_security_modes(f)?)
}

fn tcp_wrap((key, mode): SecurityMode<UserSecurity>) -> SecurityMode<TcpSecurity> {
    (
        key,
        mode.map(|mode| mode.map(|wrap| TcpSecurity::Wrapped(Security::WithUser(wrap)))),
    )
}

fn user_security_modes(f: &mut Fields<'_>) -> R<[SecurityMode<UserSecurity>; 2]> {
    let jls = jls(f)?.map(|mode| mode.map(UserSecurity::Jls));
    let shadow = shadow_tls(f)?.map(|mode| mode.map(UserSecurity::ShadowTls));
    Ok([("shadow-tls", shadow), ("jls-config", jls)])
}

fn select_security<T>(modes: impl IntoIterator<Item = SecurityMode<T>>) -> R<Option<T>> {
    let mut modes = modes
        .into_iter()
        .filter_map(|(key, mode)| mode.map(|mode| (key, mode)));
    let Some((key, mode)) = modes.next() else {
        return Ok(None);
    };
    if let Some(second) = modes.next() {
        let keys = std::iter::once(key)
            .chain(std::iter::once(second.0))
            .chain(modes.map(|(key, _)| key))
            .map(|key| key.trim_end_matches("-config"))
            .collect::<Vec<_>>();
        return Err(ConfigError::new(format!(
            "security modes are mutually exclusive: {}",
            keys.join(", ")
        ))
        .into());
    }
    mode.map(Some)
}

fn server_tls(f: &mut Fields<'_>) -> R<Option<TcpTls>> {
    let certificate = f.string("certificate")?;
    let private_key = f.string("private-key")?;
    let (client_auth, client_auth_cert) = client_auth(f)?;
    let ech_key = f.string("ech-key")?;
    if certificate.is_empty() || private_key.is_empty() {
        if client_auth != ClientAuth::None {
            return skip("client-auth requires certificate");
        }
        if !ech_key.is_empty() {
            return skip("ech-key requires certificate");
        }
        if !certificate.is_empty() || !private_key.is_empty() {
            let why = "TLS needs both certificate and private-key; served without TLS";
            if f.raw("client-auth-type").is_none_or(|v| v == "") {
                f.note_skipped("certificate", why);
            } else {
                f.warn_skipped(Cause::ListenerWithoutTls, "certificate", why);
            }
        }
        return Ok(None);
    }
    Ok(Some(TcpTls {
        tls: ServerTls {
            certificate,
            private_key,
            client_auth,
            client_auth_cert,
        },
        ech_key,
    }))
}

fn client_auth(f: &mut Fields<'_>) -> Result<(ClientAuth, String)> {
    let kind = f.string("client-auth-type")?;
    let client_auth_cert = f.string("client-auth-cert")?;
    let mut client_auth = match kind.as_str() {
        "request" => ClientAuth::Request,
        "require-any" => ClientAuth::RequireAny,
        "verify-if-given" => ClientAuth::VerifyIfGiven,
        "require-and-verify" => ClientAuth::RequireAndVerify,
        _ => ClientAuth::None,
    };
    if client_auth == ClientAuth::None && !client_auth_cert.is_empty() {
        client_auth = ClientAuth::RequireAndVerify;
    }
    Ok((client_auth, client_auth_cert))
}

fn carriers(f: &mut Fields<'_>) -> Result<HttpCarriers> {
    let some = |text: String| (!text.is_empty()).then_some(text);
    Ok(HttpCarriers {
        ws_path: some(f.string("ws-path")?),
        grpc_service_name: some(f.string("grpc-service-name")?),
        xhttp: None,
    })
}

/// Brutal needs Linux's tcp-brutal module: mihomo fails to build such a listener elsewhere
/// (sing-mux `server.go:39-41`).
fn mux_option(f: &mut Fields<'_>) -> R<MuxServer> {
    let Some(mut mux) = f.sub("mux-option")? else {
        return Ok(MuxServer::default());
    };
    let padding = mux.boolean("padding")?;
    let brutal = match mux.sub("brutal")? {
        Some(mut brutal) => {
            let enabled = brutal.boolean("enabled")?;
            let rates = MuxBrutal {
                up: brutal.string("up")?,
                down: brutal.string("down")?,
            };
            enabled.then_some(rates)
        }
        None => None,
    };
    if brutal.is_some() && !f.platform().linux_kernel() {
        return skip("TCP Brutal is only supported on Linux");
    }
    Ok(MuxServer { padding, brutal })
}

fn proxy_server(f: &mut Fields<'_>, has_udp: bool) -> R<ProxyServer> {
    let users = match f.raw("users") {
        None | Some(Value::Null) => ProxyUsers::Global,
        Some(_) => {
            let pairs = user_list(f, "users", |u| {
                Ok((u.req_string("username")?, u.req_string("password")?))
            })?;
            if pairs.is_empty() {
                ProxyUsers::Open
            } else {
                ProxyUsers::Own(pairs)
            }
        }
    };
    let udp = has_udp && f.opt_bool("udp")?.unwrap_or(true);
    let tls = server_tls(f)?;
    if reality(f)?.is_some() {
        if tls.is_some() {
            return Err(ConfigError::new("certificate is unavailable in reality").into());
        }
        return skip("option 'reality-config' is not served yet");
    }
    if tls.is_some() {
        return skip("TLS on an HTTP or SOCKS listener is not served yet");
    }
    Ok(ProxyServer { users, udp })
}

/// Each item of a list of maps. A field without `omitempty` in mihomo's struct is required,
/// so `read` takes it with `req_string`.
fn user_list<T>(
    f: &mut Fields<'_>,
    key: &str,
    mut read: impl FnMut(&mut Fields<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let items = match f.raw(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(ConfigError::new(format!("'{key}' expected type 'slice'"))),
    };
    let mut users = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Value::Object(map) = item else {
            return Err(ConfigError::new(format!("'{key}[{index}]' expected a map")));
        };
        let mut u = Fields::new(map, &format!("{key}[{index}]"), true);
        let user = read(&mut u)?;
        u.finish()?;
        users.push(user);
    }
    Ok(users)
}

fn tunnel_listener(f: &mut Fields<'_>) -> R<ListenerKind> {
    f.require("network");
    f.require("target");
    let networks = f.strings("network")?;
    let target = f.string("target")?;
    let mut known = Vec::new();
    for name in &networks {
        if matches!(name.as_str(), "tcp" | "udp") {
            known.push(name.as_str());
        } else {
            f.note_skipped("network", &format!("unknown network type {name}"));
        }
    }
    Ok(ListenerKind::Tunnel {
        networks: parse_networks(known.into_iter())?,
        target,
    })
}

fn ss_server(f: &mut Fields<'_>) -> R<SsServer> {
    f.require("cipher");
    let cipher = f.string("cipher")?;
    let password = f.string("password")?;
    let users = f.string_map("users")?;
    if password.is_empty() && users.is_empty() {
        return Err(ConfigError::new("shadowsocks: missing password").into());
    }
    let udp = f.opt_bool("udp")?.unwrap_or(true);
    let simple_obfs = match f.sub("simple-obfs")? {
        Some(mut obfs) => {
            let enable = obfs.boolean("enable")?;
            let mode = obfs.string("mode")?;
            obfs.finish()?;
            if enable {
                match mode.as_str() {
                    "http" => Some(SimpleObfsMode::Http),
                    "tls" => Some(SimpleObfsMode::Tls),
                    other => return skip(format!("unsupported simple obfs mode: {other}")),
                }
            } else {
                None
            }
        }
        None => None,
    };
    let security = non_reality_security(f)?;
    let mux = mux_option(f)?;
    Ok(SsServer {
        cipher,
        password,
        users,
        udp,
        simple_obfs,
        security,
        mux,
    })
}

fn vmess_server(f: &mut Fields<'_>) -> R<VmessServer> {
    f.require("users");
    let users = user_list(f, "users", |u| {
        Ok((
            u.string("username")?,
            u.req_string("uuid")?,
            u.string("alterId")?,
        ))
    })?
    .into_iter()
    .map(|(username, uuid, alter)| {
        let alter_id = if alter.is_empty() {
            0
        } else {
            alter
                .parse()
                .map_err(|_| ConfigError::new(format!("invalid alterId {alter}")))?
        };
        Ok(VmessUser {
            username,
            uuid,
            alter_id,
        })
    })
    .collect::<Result<Vec<_>>>()?;
    let security = tcp_security(f)?;
    let mux = mux_option(f)?;
    Ok(VmessServer {
        users,
        security,
        carriers: carriers(f)?,
        mux,
    })
}

fn vless_server(f: &mut Fields<'_>) -> R<VlessServer> {
    f.require("users");
    let users = user_list(f, "users", |u| {
        Ok(VlessUser {
            username: u.string("username")?,
            uuid: u.req_string("uuid")?,
            flow: u.string("flow")?,
        })
    })?;
    let decryption = f.string("decryption")?;
    let decryption = (!decryption.is_empty() && decryption != "none").then_some(decryption);
    let xhttp = xhttp::xhttp(f)?;
    let security = tcp_security(f)?;
    if matches!(security, TcpSecurity::Plain)
        && decryption.is_none()
        && !f.boolean("allow-insecure")?
    {
        return skip(
            "disallow using Vless without any certificates/shadow-tls/res-tls/jls/reality/decryption/allow-insecure config",
        );
    }
    let mux = mux_option(f)?;
    let mut carriers = carriers(f)?;
    carriers.xhttp = xhttp;
    Ok(VlessServer {
        users,
        decryption,
        security,
        carriers,
        mux,
    })
}

fn trojan_server(f: &mut Fields<'_>) -> R<TrojanServer> {
    f.require("users");
    let users = user_list(f, "users", |u| {
        Ok(TrojanUser {
            username: u.string("username")?,
            password: u.req_string("password")?,
        })
    })?;
    let ss = match f.sub("ss-option")? {
        Some(mut ss) => {
            let enabled = ss.boolean("enabled")?;
            let method = ss.string("method")?;
            let password = ss.string("password")?;
            ss.finish()?;
            if enabled {
                if password.is_empty() {
                    return skip("empty password");
                }
                Some(TrojanSsServer { method, password })
            } else {
                None
            }
        }
        None => None,
    };
    let security = tcp_security(f)?;
    if matches!(security, TcpSecurity::Plain) && ss.is_none() && !f.boolean("allow-insecure")? {
        return skip(
            "disallow using Trojan without any certificates/shadow-tls/res-tls/jls/reality/ss/allow-insecure config",
        );
    }
    let mux = mux_option(f)?;
    Ok(TrojanServer {
        users,
        security,
        ss,
        carriers: carriers(f)?,
        mux,
    })
}

/// AnyTLS does not parse `reality-config` or `mux-option` (`listener/inbound/anytls.go:12-25`).
fn anytls_server(f: &mut Fields<'_>) -> R<AnyTlsServer> {
    let users = f.string_map("users")?;
    let padding_scheme = f.string("padding-scheme")?;
    let tls = server_tls(f)?;
    let security = choose_tcp_security(tls, user_security_modes(f)?.map(tcp_wrap))?;
    if matches!(security, TcpSecurity::Plain) && !f.boolean("allow-insecure")? {
        return skip(
            "disallow using AnyTLS without certificates/shadow-tls/res-tls/jls/allow-insecure config",
        );
    }
    Ok(AnyTlsServer {
        users,
        padding_scheme,
        security,
    })
}
