//! URI Subscription Node Parser (Phase 2).
//!
//! 1:1 port of `entry/src/main/ets/commons/subscription/UriNodeParser.ets`.

use crate::protocol_param_table::{incomplete_reason, is_required, protocol_of_scheme, resolve_alias, table_of};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use base64::{Engine as _, alphabet, engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig}};
const LINK_B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UnusableLedgerEntry {
    pub subscription_id: String,
    pub source: String,
    pub protocol: String,
    pub name: String,
    pub server: String,
    pub port: i32,
    pub category: String,
    pub excluded: bool,
    pub missing: Vec<String>,
    pub reason: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UriParseOutcome {
    pub ok: bool,
    pub protocol: String,
    pub name: String,
    pub server: String,
    pub port: i32,
    pub port_raw: String,
    pub network: String,
    pub tls: bool,
    pub params: IndexMap<String, String>,
    pub unknown_params: IndexMap<String, String>,
    pub sensitive_keys: Vec<String>,
    pub raw_uri: String,
    pub reason: String,
    pub missing: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unusable_record: Option<UnusableLedgerEntry>,
}

fn make_error(
    raw_uri: &str,
    protocol: &str,
    reason: impl Into<String>,
    missing: Vec<String>,
    unusable_record: Option<UnusableLedgerEntry>,
) -> UriParseOutcome {
    UriParseOutcome {
        ok: false,
        protocol: protocol.to_string(),
        name: String::new(),
        server: String::new(),
        port: 0,
        port_raw: String::new(),
        network: "tcp".to_string(),
        tls: false,
        params: IndexMap::new(),
        unknown_params: IndexMap::new(),
        sensitive_keys: Vec::new(),
        raw_uri: raw_uri.to_string(),
        reason: reason.into(),
        missing,
        unusable_record,
    }
}

/// Match JS `parseInt(twoCharHex, 16)` semantics used in `UriNodeParser.percentDecode`.
fn js_parse_hex_pair(b1: u8, b2: u8) -> Option<u8> {
    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    // JS parseInt(str, 16) trims leading ASCII whitespace and parses longest hex prefix,
    // including single-digit prefix like "%A " -> 0xA, or "+5" / "-5".
    // Replicate exact JS parseInt(input.substring(i+1, i+3), 16):
    if let (Some(h1), Some(h2)) = (hex_val(b1), hex_val(b2)) {
        return Some((h1 << 4) | h2);
    }
    let s_bytes = [b1, b2];
    let s = std::str::from_utf8(&s_bytes).ok()?;
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r)
    } else {
        (false, trimmed)
    };
    let mut val: i32 = 0;
    let mut any = false;
    for b in rest.bytes() {
        if let Some(d) = hex_val(b) {
            val = val * 16 + (d as i32);
            any = true;
        } else {
            break;
        }
    }
    if !any {
        return None;
    }
    let signed = if neg { -val } else { val };
    Some((signed & 0xff) as u8)
}

/// Exact UTF-8 decoder matching `UriNodeParser.utf8Decode`.
pub fn utf8_decode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i] as u32;
        let (mut cp, mut len) = if b < 0x80 {
            (b, 1usize)
        } else if (b & 0xe0) == 0xc0 {
            (b & 0x1f, 2usize)
        } else if (b & 0xf0) == 0xe0 {
            (b & 0x0f, 3usize)
        } else if (b & 0xf8) == 0xf0 {
            (b & 0x07, 4usize)
        } else {
            (0xfffd, 1usize)
        };
        if i + len > bytes.len() {
            cp = 0xfffd;
            len = bytes.len() - i;
        }
        for k in 1..len {
            let cb = bytes[i + k] as u32;
            if (cb & 0xc0) != 0x80 {
                cp = 0xfffd;
                len = k;
                break;
            }
            cp = (cp << 6) | (cb & 0x3f);
        }
        if let Some(c) = char::from_u32(cp) {
            out.push(c);
        } else {
            out.push('\u{FFFD}');
        }
        i += len;
    }
    out
}

pub fn percent_decode(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut pending: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '%' && i + 2 < chars.len() && chars[i + 1].is_ascii() && chars[i + 2].is_ascii() {
            if let Some(v) = js_parse_hex_pair(chars[i + 1] as u8, chars[i + 2] as u8) {
                pending.push(v);
                i += 3;
                continue;
            }
        }
        if !pending.is_empty() {
            out.push_str(&utf8_decode(&pending));
            pending.clear();
        }
        out.push(ch);
        i += 1;
    }
    if !pending.is_empty() {
        out.push_str(&utf8_decode(&pending));
    }
    out
}

pub fn is_base64_text(input: &str) -> bool {
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return false;
    }
    let mut core = input;
    let mut pad = 0usize;
    while let Some(stripped) = core.strip_suffix('=') {
        core = stripped;
        pad += 1;
    }
    if core.is_empty() || pad > 2 {
        return false;
    }
    core.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

pub fn base64_decode(input: &str) -> String {
    // Preserve the editor's permissive input: URL alphabet, ignored separators,
    // misplaced padding and an incomplete final sextet. Do not tighten imports.
    let mut symbols: Vec<u8> = input.bytes().filter_map(|b| match b {
        b'-' => Some(b'+'),
        b'_' => Some(b'/'),
        b'+' | b'/' => Some(b),
        _ if b.is_ascii_alphanumeric() => Some(b),
        _ => None,
    }).collect();
    if symbols.len() % 4 == 1 {
        symbols.pop();
    }
    let Ok(bytes) = LINK_B64.decode(&symbols) else { return String::new() };
    String::from_utf8(bytes).unwrap_or_else(|e| utf8_decode(e.as_bytes()))
}

pub fn split_fragment(body: &str) -> (String, String) {
    match body.find('#') {
        None => (body.to_string(), String::new()),
        Some(hash) => (body[..hash].to_string(), percent_decode(&body[hash + 1..])),
    }
}

pub fn split_query(body: &str) -> (String, String) {
    match body.find('?') {
        None => (body.to_string(), String::new()),
        Some(q) => (body[..q].to_string(), body[q + 1..].to_string()),
    }
}

pub fn parse_query_map(query: &str) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    if query.is_empty() {
        return out;
    }
    for kv in query.split('&') {
        if kv.is_empty() {
            continue;
        }
        let (key, raw_value) = match kv.find('=') {
            None => (kv, ""),
            Some(eq) => (&kv[..eq], &kv[eq + 1..]),
        };
        if key.is_empty() {
            continue;
        }
        if !out.contains_key(key) {
            out.insert(key.to_string(), percent_decode(raw_value));
        }
    }
    out
}

pub fn split_authority(authority: &str) -> Option<(String, String, String)> {
    let (user_info, host_part) = match authority.rfind('@') {
        None => ("", authority),
        Some(at) => (&authority[..at], &authority[at + 1..]),
    };
    if let Some(rest) = host_part.strip_prefix('[') {
        let close = rest.find(']')?;
        let after_bracket = &rest[close + 1..];
        let port = after_bracket.strip_prefix(':')?;
        return Some((
            user_info.to_string(),
            rest[..close].to_string(),
            port.to_string(),
        ));
    }
    let colon = host_part.rfind(':')?;
    Some((
        user_info.to_string(),
        host_part[..colon].to_string(),
        host_part[colon + 1..].to_string(),
    ))
}

pub fn port_number(port_raw: &str) -> i32 {
    let mut digits = String::new();
    for ch in port_raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else {
            break;
        }
    }
    if digits.is_empty() {
        return 0;
    }
    digits.parse::<i32>().unwrap_or(0)
}

fn set_if_present(params: &mut IndexMap<String, String>, key: &str, value: &str) {
    if value.is_empty() {
        return;
    }
    if !params.contains_key(key) {
        params.insert(key.to_string(), value.to_string());
    }
}

pub fn map_query_params(
    protocol: &str,
    network: &str,
    raw: &IndexMap<String, String>,
    params: &mut IndexMap<String, String>,
    unknown: &mut IndexMap<String, String>,
) {
    for (key, value) in raw {
        let canonical = resolve_alias(protocol, network, key);
        if canonical.is_empty() {
            if !value.is_empty() && !unknown.contains_key(key) {
                unknown.insert(key.clone(), value.clone());
            }
            continue;
        }
        if value.is_empty() {
            continue;
        }
        if !params.contains_key(canonical) {
            params.insert(canonical.to_string(), value.clone());
        }
    }
}

pub fn split_port_hopping(raw_port_text: &str) -> (String, String) {
    let raw = raw_port_text.trim().trim_end_matches('/');
    if raw.is_empty() {
        return (String::new(), String::new());
    }
    if !raw.contains(',') && !raw.contains('-') {
        let is_digits_1_5 = (1..=5).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_digit());
        return (
            if is_digits_1_5 {
                raw.to_string()
            } else {
                String::new()
            },
            String::new(),
        );
    }
    if !raw.bytes().all(|b| b.is_ascii_digit() || b == b',' || b == b'-') {
        return (String::new(), String::new());
    }
    // Find first 1..=5 digit run
    let bytes = raw.as_bytes();
    let mut start = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            start = Some(idx);
            break;
        }
    }
    let Some(s) = start else {
        return (String::new(), String::new());
    };
    let mut end = s;
    while end < bytes.len() && end - s < 5 && bytes[end].is_ascii_digit() {
        end += 1;
    }
    let first = &raw[s..end];
    let first_port = first.parse::<i32>().unwrap_or(0);
    if first_port <= 0 || first_port >= 65536 {
        return (String::new(), String::new());
    }
    (first.to_string(), raw.to_string())
}

fn is_valid_early_data_digits(val: &str) -> bool {
    (1..=6).contains(&val.len()) && val.bytes().all(|b| b.is_ascii_digit())
}

pub fn normalize_early_data(network: &str, params: &mut IndexMap<String, String>) {
    if (network == "ws" || network == "httpupgrade") && params.contains_key("ws-path") {
        let raw_path = params.get("ws-path").cloned().unwrap_or_default();
        if let Some(qmark) = raw_path.find('?') {
            let base = &raw_path[..qmark];
            let query = &raw_path[qmark + 1..];
            let mut kept: Vec<&str> = Vec::new();
            let mut extracted_ed: Option<String> = None;
            let mut extracted_eh: Option<String> = None;
            let mut changed = false;
            for part in query.split('&') {
                if part.is_empty() {
                    continue;
                }
                if let Some((k, v)) = part.split_once('=') {
                    if k == "ed" && is_valid_early_data_digits(v) {
                        if extracted_ed.is_none() {
                            extracted_ed = Some(v.to_string());
                        }
                        changed = true;
                        continue;
                    }
                    if k == "eh" && !v.is_empty() {
                        if extracted_eh.is_none() {
                            extracted_eh = Some(percent_decode(v));
                        }
                        changed = true;
                        continue;
                    }
                }
                kept.push(part);
            }
            if changed {
                let clean = if kept.is_empty() {
                    base.to_string()
                } else {
                    format!("{base}?{}", kept.join("&"))
                };
                params.insert("ws-path".to_string(), clean);
                if let Some(ed_val) = extracted_ed {
                    if network == "ws" {
                        if !params.contains_key("ws-early-data") {
                            params.insert("ws-early-data".to_string(), ed_val);
                        }
                    } else if !params.contains_key("ws-early-data-fast-open") {
                        params.insert("ws-early-data-fast-open".to_string(), ed_val);
                    }
                }
                if let Some(eh_val) = extracted_eh {
                    if !params.contains_key("ws-early-data-header-name") {
                        params.insert("ws-early-data-header-name".to_string(), eh_val);
                    }
                }
            }
        }
    }
    if let Some(fast) = params.get("ws-early-data-fast-open").cloned() {
        if !fast.is_empty() {
            if is_valid_early_data_digits(&fast) {
                params.insert("ws-early-data-fast-open".to_string(), "true".to_string());
            } else {
                params.shift_remove("ws-early-data-fast-open");
            }
        }
    }
    let Some(ed) = params.get("ws-early-data").cloned() else {
        return;
    };
    if ed.is_empty() {
        return;
    }
    if !is_valid_early_data_digits(&ed) {
        params.shift_remove("ws-early-data");
        return;
    }
    if network == "ws" && !params.contains_key("ws-early-data-header-name") {
        params.insert(
            "ws-early-data-header-name".to_string(),
            "Sec-WebSocket-Protocol".to_string(),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn finish(
    subscription_id: &str,
    protocol: &str,
    raw_uri: &str,
    name: &str,
    server: &str,
    port_raw: &str,
    network: &str,
    tls: bool,
    params: IndexMap<String, String>,
    unknown: IndexMap<String, String>,
) -> UriParseOutcome {
    let Some(table) = table_of(protocol) else {
        return make_error(raw_uri, protocol, format!("未知协议: {protocol}"), Vec::new(), None);
    };
    let mut missing = Vec::new();
    for s in &table.specs {
        if !is_required(protocol, s.key, &params) {
            continue;
        }
        let present = params.get(s.key).is_some_and(|v| !v.is_empty());
        if !present {
            missing.push(s.key.to_string());
        }
    }
    if !missing.is_empty() {
        let port = port_number(port_raw);
        let display_name = if !name.is_empty() { name } else { server };
        let rec = UnusableLedgerEntry {
            subscription_id: subscription_id.to_string(),
            source: "uri".to_string(),
            protocol: protocol.to_string(),
            name: display_name.to_string(),
            server: server.to_string(),
            port,
            category: "incomplete".to_string(),
            excluded: true,
            missing: missing.clone(),
            reason: incomplete_reason(protocol, &missing),
            detail: "定义不完整：解析层没能取到必填参数（我们的问题，需换订阅源或反馈）。该节点不会进入内核代理表，也不会参与测速。".to_string(),
        };
        let reason = format!(
            "缺少必填参数（{}）—— 整条节点不可用，绝不半条",
            missing.join("、")
        );
        return make_error(raw_uri, protocol, reason, missing, Some(rec));
    }
    UriParseOutcome {
        ok: true,
        protocol: protocol.to_string(),
        name: if !name.is_empty() {
            name.to_string()
        } else {
            server.to_string()
        },
        server: server.to_string(),
        port: port_number(port_raw),
        port_raw: port_raw.to_string(),
        network: network.to_string(),
        tls,
        params,
        unknown_params: unknown,
        sensitive_keys: table.sensitive_keys(),
        raw_uri: raw_uri.to_string(),
        reason: String::new(),
        missing: Vec::new(),
        unusable_record: None,
    }
}

fn json_field(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> String {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
                    format!("{}", f as i64)
                } else {
                    format!("{f}")
                }
            } else {
                n.to_string()
            }
        }
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn parse_vmess(sub_id: &str, raw: &str, body: &str) -> UriParseOutcome {
    let json_text = base64_decode(body);
    if json_text.is_empty() {
        return make_error(raw, "vmess", "vmess 载荷不是合法的 base64", Vec::new(), None);
    }
    let parsed: serde_json::Value = match serde_json::from_str(&json_text) {
        Ok(v) => v,
        Err(_) => return make_error(raw, "vmess", "vmess 载荷不是合法的 JSON", Vec::new(), None),
    };
    let Some(obj) = parsed.as_object() else {
        return make_error(raw, "vmess", "vmess 载荷不是合法的 JSON", Vec::new(), None);
    };
    let mut params = IndexMap::new();
    let mut unknown = IndexMap::new();
    let mut network = json_field(obj, "net").to_ascii_lowercase();
    if network == "splithttp" {
        network = "xhttp".to_string();
    }
    let body_keys = [
        "ps",
        "add",
        "port",
        "id",
        "aid",
        "scy",
        "tls",
        "sni",
        "net",
        "alpn",
        "path",
        "host",
        "serviceName",
        "type",
        "mode",
        "extra",
        "fp",
        "pcs",
    ];
    for key in body_keys {
        let mut value = json_field(obj, key);
        if value.is_empty() {
            continue;
        }
        if key == "net" && value.eq_ignore_ascii_case("splithttp") {
            value = "xhttp".to_string();
        }
        let canonical = resolve_alias("vmess", &network, key);
        if canonical.is_empty() {
            if !unknown.contains_key(key) {
                unknown.insert(key.to_string(), value);
            }
            continue;
        }
        set_if_present(&mut params, canonical, &value);
    }
    if !params.contains_key("network") && !network.is_empty() {
        params.insert("network".to_string(), network.clone());
    }
    let server = json_field(obj, "add");
    let port_raw = json_field(obj, "port");
    let name = json_field(obj, "ps");
    let tls = json_field(obj, "tls").eq_ignore_ascii_case("tls");
    let eff_net = if !network.is_empty() {
        network.as_str()
    } else {
        "tcp"
    };
    normalize_early_data(eff_net, &mut params);
    finish(sub_id, "vmess", raw, &name, &server, &port_raw, eff_net, tls, params, unknown)
}

fn parse_ssr(sub_id: &str, raw: &str, body: &str) -> UriParseOutcome {
    let decoded = base64_decode(body);
    if decoded.is_empty() {
        return make_error(raw, "ssr", "ssr 载荷不是合法的 base64", Vec::new(), None);
    }
    let parts: Vec<&str> = decoded.split("/?").collect();
    let segments: Vec<&str> = parts[0].split(':').collect();
    if segments.len() < 6 {
        return make_error(
            raw,
            "ssr",
            "ssr 载荷字段数不足（应含 host:port:protocol:method:obfs:password）",
            Vec::new(),
            None,
        );
    }
    let tail = segments.len() - 5;
    let mut params = IndexMap::new();
    let mut unknown = IndexMap::new();
    set_if_present(&mut params, "server", &segments[..tail].join(":"));
    set_if_present(&mut params, "port", segments[tail]);
    set_if_present(&mut params, "protocol", segments[tail + 1]);
    set_if_present(&mut params, "cipher", segments[tail + 2]);
    set_if_present(&mut params, "obfs", segments[tail + 3]);
    set_if_present(&mut params, "password", segments[tail + 4]);
    let mut name = String::new();
    if parts.len() > 1 {
        for kv in parts[1].split('&') {
            let Some(eq) = kv.find('=') else {
                continue;
            };
            let key = &kv[..eq];
            let raw_value = &kv[eq + 1..];
            let mut value = if is_base64_text(raw_value) {
                base64_decode(raw_value)
            } else {
                String::new()
            };
            if value.is_empty() {
                value = percent_decode(raw_value);
            }
            if key == "remarks" {
                name = value;
            } else if key == "protoparam" {
                set_if_present(&mut params, "protocol-param", &value);
            } else if key == "obfsparam" {
                set_if_present(&mut params, "obfs-param", &value);
            } else if !value.is_empty() {
                unknown.insert(key.to_string(), value);
            }
        }
    }
    set_if_present(&mut params, "name", &name);
    let server = params.get("server").cloned().unwrap_or_default();
    let port_raw = params.get("port").cloned().unwrap_or_default();
    finish(sub_id, "ssr", raw, &name, &server, &port_raw, "tcp", false, params, unknown)
}

fn parse_ss(sub_id: &str, raw: &str, body: &str) -> UriParseOutcome {
    let (without_frag, name) = split_fragment(body);
    let (authority, query_str) = split_query(&without_frag);
    let mut params = IndexMap::new();
    let mut unknown = IndexMap::new();
    let raw_query = parse_query_map(&query_str);
    map_query_params("ss", "tcp", &raw_query, &mut params, &mut unknown);

    let (user_info, server, port_raw) = if let Some(at) = authority.rfind('@') {
        let ui = authority[..at].to_string();
        let Some((_, srv, pr)) = split_authority(&authority) else {
            return make_error(raw, "ss", "ss 地址格式不对（应为 host:port）", Vec::new(), None);
        };
        (ui, srv, pr)
    } else {
        let decoded = base64_decode(&authority);
        let Some(at2) = decoded.rfind('@') else {
            return make_error(
                raw,
                "ss",
                "ss 载荷不是合法的 base64(method:password@host:port)",
                Vec::new(),
                None,
            );
        };
        let ui = decoded[..at2].to_string();
        let host_part = &decoded[at2 + 1..];
        let Some(colon) = host_part.rfind(':') else {
            return make_error(raw, "ss", "ss 载荷里的地址格式不对", Vec::new(), None);
        };
        (
            ui,
            host_part[..colon].to_string(),
            host_part[colon + 1..].to_string(),
        )
    };
    let user_raw = base64_decode(&user_info);
    let Some(colon2) = user_raw.find(':') else {
        return make_error(
            raw,
            "ss",
            "ss 的 userinfo 不是合法的 base64(method:password)",
            Vec::new(),
            None,
        );
    };
    set_if_present(&mut params, "cipher", &user_raw[..colon2]);
    set_if_present(&mut params, "password", &user_raw[colon2 + 1..]);
    set_if_present(&mut params, "server", &server);
    set_if_present(&mut params, "port", &port_raw);
    set_if_present(&mut params, "name", &name);
    finish(sub_id, "ss", raw, &name, &server, &port_raw, "tcp", false, params, unknown)
}

fn parse_authority_form(sub_id: &str, raw: &str, protocol: &str, body: &str, scheme: &str) -> UriParseOutcome {
    let (without_frag, name) = split_fragment(body);
    let (authority, query_str) = split_query(&without_frag);
    let Some((raw_user, server, port_raw)) = split_authority(&authority) else {
        return make_error(
            raw,
            protocol,
            "地址格式不对（应为 [凭据@]host:port）",
            Vec::new(),
            None,
        );
    };
    let user_info = percent_decode(&raw_user);
    let raw_query = parse_query_map(&query_str);

    let type_raw = raw_query
        .get("type")
        .or_else(|| raw_query.get("network"))
        .or_else(|| raw_query.get("net"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let mut network = if !type_raw.is_empty() {
        type_raw.to_ascii_lowercase()
    } else {
        "tcp".to_string()
    };
    if network == "splithttp" {
        network = "xhttp".to_string();
    }

    let mut params = IndexMap::new();
    let mut unknown = IndexMap::new();
    map_query_params(protocol, &network, &raw_query, &mut params, &mut unknown);
    if params
        .get("network")
        .is_some_and(|v| v.eq_ignore_ascii_case("splithttp"))
    {
        params.insert("network".to_string(), "xhttp".to_string());
    }

    let mut effective_port_raw = port_raw.clone();
    if protocol == "hysteria2" {
        let (first, hopping_raw) = split_port_hopping(&port_raw);
        if !hopping_raw.is_empty() {
            effective_port_raw = first;
            set_if_present(&mut params, "ports", &hopping_raw);
        }
    }

    normalize_early_data(&network, &mut params);

    let tls = if protocol == "vless" {
        let sec = params.get("security").map(|s| s.as_str()).unwrap_or("");
        sec == "tls" || sec == "reality"
    } else if matches!(protocol, "trojan" | "tuic" | "anytls" | "snell" | "hysteria2") {
        true
    } else if protocol == "http" {
        scheme == "https"
    } else {
        false
    };

    if protocol == "vless" {
        set_if_present(&mut params, "uuid", &user_info);
    } else if protocol == "tuic" {
        if let Some(colon) = user_info.find(':') {
            set_if_present(&mut params, "uuid", &user_info[..colon]);
            set_if_present(&mut params, "password", &user_info[colon + 1..]);
        } else {
            set_if_present(&mut params, "password", &user_info);
        }
    } else if protocol == "http" || protocol == "socks" {
        if let Some(colon) = user_info.find(':') {
            set_if_present(&mut params, "username", &user_info[..colon]);
            set_if_present(&mut params, "password", &user_info[colon + 1..]);
        } else {
            set_if_present(&mut params, "username", &user_info);
        }
    } else if protocol == "snell" {
        set_if_present(&mut params, "psk", &user_info);
    } else {
        set_if_present(&mut params, "password", &user_info);
    }

    set_if_present(&mut params, "server", &server);
    set_if_present(&mut params, "port", &effective_port_raw);
    set_if_present(&mut params, "name", &name);
    finish(
        sub_id,
        protocol,
        raw,
        &name,
        &server,
        &effective_port_raw,
        &network,
        tls,
        params,
        unknown,
    )
}

pub fn parse(uri: &str, subscription_id: &str) -> UriParseOutcome {
    let raw = uri.trim();
    if raw.is_empty() {
        return make_error(raw, "", "URI 为空", Vec::new(), None);
    }
    let Some(sep) = raw.find("://") else {
        return make_error(raw, "", "URI 缺少协议头（形如 vless://…）", Vec::new(), None);
    };
    if sep == 0 {
        return make_error(raw, "", "URI 缺少协议头（形如 vless://…）", Vec::new(), None);
    }
    let scheme = raw[..sep].to_ascii_lowercase();
    let protocol = protocol_of_scheme(&scheme);
    if protocol.is_empty() {
        return make_error(raw, "", format!("不支持的协议: {scheme}"), Vec::new(), None);
    }
    let body = &raw[sep + 3..];
    match protocol {
        "vmess" => parse_vmess(subscription_id, raw, body),
        "ssr" => parse_ssr(subscription_id, raw, body),
        "ss" => parse_ss(subscription_id, raw, body),
        _ => parse_authority_form(subscription_id, raw, protocol, body, &scheme),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn legacy_base64_variants_and_incomplete_tail() {
        for input in ["SGVsbG8=", "SGVsbG8", "SGVs bG8=", "SGVs=bG8", "SGVsbG9="] {
            assert_eq!(super::base64_decode(input), "Hello");
        }
        assert_eq!(super::base64_decode("SGVsa"), "Hel");
        assert_eq!(super::base64_decode("8J-agA"), "🚀");
        assert_eq!(super::base64_decode("8J+agA=="), "🚀");
    }

    use super::*;

    #[test]
    fn vless_reality_required_and_valid() {
        let missing_pbk = parse("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&sni=example.com#HK", "sub1");
        assert!(!missing_pbk.ok);
        assert_eq!(missing_pbk.missing, vec!["reality-public-key".to_string()]);
        assert!(missing_pbk.unusable_record.is_some());

        let valid = parse("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&pbk=PUBKEY&sid=abcd&sni=example.com&fp=chrome#%F0%9F%87%AD%F0%9F%87%B0%20HK", "sub1");
        assert!(valid.ok);
        assert_eq!(valid.protocol, "vless");
        assert_eq!(valid.name, "🇭🇰 HK");
        assert!(valid.tls);
        assert_eq!(valid.params.get("reality-public-key").map(String::as_str), Some("PUBKEY"));
        assert_eq!(valid.params.get("reality-short-id").map(String::as_str), Some("abcd"));
        assert_eq!(valid.params.get("client-fingerprint").map(String::as_str), Some("chrome"));
    }

    #[test]
    fn hysteria2_port_hopping_and_ws_early_data() {
        let hy2 = parse("hy2://secret@host.example:1000-2000/?sni=sni.example&insecure=1#HY2", "");
        assert!(hy2.ok);
        assert_eq!(hy2.port, 1000);
        assert_eq!(hy2.port_raw, "1000");
        assert_eq!(hy2.params.get("ports").map(String::as_str), Some("1000-2000"));

        let ws = parse("trojan://pw@host:443?type=ws&path=/ws&ed=2048#WS", "");
        assert!(ws.ok);
        assert_eq!(ws.params.get("ws-early-data").map(String::as_str), Some("2048"));
        assert_eq!(
            ws.params.get("ws-early-data-header-name").map(String::as_str),
            Some("Sec-WebSocket-Protocol")
        );

        let embedded = parse(
            "vless://11111111-1111-1111-1111-111111111111@edge.example:443?encryption=none&security=tls&type=ws&host=app.example&path=%2Fvl-path%3Ffoo%3D1%26ed%3D2048#VL-ED",
            "",
        );
        assert!(embedded.ok);
        assert_eq!(embedded.params.get("ws-path").map(String::as_str), Some("/vl-path?foo=1"));
        assert_eq!(embedded.params.get("ws-early-data").map(String::as_str), Some("2048"));
        assert_eq!(
            embedded.params.get("ws-early-data-header-name").map(String::as_str),
            Some("Sec-WebSocket-Protocol")
        );

        let tr_embedded = parse(
            "trojan://pw@edge.example:443?security=tls&sni=app.example&type=ws&host=app.example&path=%2Ftr-path%3Fed%3D2048#TR-ED",
            "",
        );
        assert!(tr_embedded.ok);
        assert_eq!(tr_embedded.params.get("ws-path").map(String::as_str), Some("/tr-path"));
        assert_eq!(tr_embedded.params.get("ws-host").map(String::as_str), Some("app.example"));
        assert_eq!(tr_embedded.params.get("ws-early-data").map(String::as_str), Some("2048"));
        assert_eq!(
            tr_embedded.params.get("ws-early-data-header-name").map(String::as_str),
            Some("Sec-WebSocket-Protocol")
        );
    }
}
