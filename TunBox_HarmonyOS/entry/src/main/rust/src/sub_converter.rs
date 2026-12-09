//! V2Ray / Share-Link Subscription Converter (`SubConverter`).
//!
//! Faithful 1:1 Rust port of `entry/src/main/ets/commons/tunbox/SubConverter.ets`
//! (which itself is a line-by-line port of mihomo `common/convert/ConvertsV2Ray`).
//!
//! Supported URI schemes (matching `SubConverter.ets` / mihomo `ConvertsV2Ray`):
//! - `hysteria`
//! - `hysteria2`, `hy2`, `hysteria2+realm`, `hy2+realm`
//! - `tuic` (v4 token & v5 uuid:password)
//! - `trojan` (plain, ws, grpc; recognizes `allowInsecure`, `insecure`, `skip-cert-verify`)
//! - `vless` (tcp, http, h2, ws, httpupgrade, grpc, xhttp + xmux/downloadSettings, reality-opts)
//! - `vmess` (V2RayN base64 JSON & Xray VMessAEAD share links)
//! - `ss` (plain userinfo, padded/unpadded base64 userinfo, whole-base64, 2022 partial fallback,
//!   `obfs` and `v2ray-plugin`, `udp-over-tcp`/`uot`)
//! - `ssr`
//! - `socks`, `socks5`, `socks5h`, `http`, `https`
//! - `anytls`
//! - `mierus` (expanded to `type: mieru` nodes)
//!
//! All other schemes (e.g. `wireguard`, `snell`, `unknown`) are ignored and counted in `skipped`,
//! matching `SubConverter.ets` and mihomo's `ConvertsV2Ray` switch statement.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use std::collections::HashMap;

// ════════════════════════════════════════════════════════════════════════════
// 1. Constants
// ════════════════════════════════════════════════════════════════════════════

/// sing-shadowsocks `shadowstream.List` (for `verify_method`).
const SS_STREAM_METHODS: &[&str] = &[
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "chacha20",
];

/// sing-shadowsocks `shadowaead.List`.
const SS_AEAD_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "chacha8-ietf-poly1305",
    "xchacha8-ietf-poly1305",
    "rabbit128-poly1305",
    "aes-128-ccm",
    "aes-192-ccm",
    "aes-256-ccm",
    "aes-128-gcm-siv",
    "aes-256-gcm-siv",
    "aegis-128l",
    "aegis-256",
    "aez-384",
    "deoxys-ii-256-128",
    "lea-128-gcm",
    "lea-192-gcm",
    "lea-256-gcm",
    "ascon128",
    "ascon128a",
];

/// sing-shadowsocks `shadowaead_2022.List` (passwords must be non-empty valid padded base64).
const SS_2022_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "2022-blake3-chacha8-poly1305",
    "2022-blake3-aes-128-ccm",
    "2022-blake3-aes-256-ccm",
];

/// Deterministic WebSocket handshake User-Agent subset (identical to `SubConverter.ets`).
const WS_USER_AGENTS: [&str; 8] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.110 Safari/537.36",
    "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Safari/537.36",
    "Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/63.0.3239.132 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_6) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/69.0.3497.100 Safari/537.36",
    "Mozilla/5.0 (Linux; Android 7.0; SM-G570M) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.80 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/56.0.2924.87 Safari/537.36",
    "Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.81 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.67 Safari/537.36",
];

const PLUGIN_OBFS: &str = "obfs";
const PLUGIN_V2RAY: &str = "v2ray-plugin";

const ERR_FORMAT_INVALID: &str = "convert v2ray subscribe error: format invalid";

const YAML_RESERVED: &[&str] = &[
    "true", "True", "TRUE", "false", "False", "FALSE", "yes", "Yes", "YES", "no", "No", "NO", "on",
    "On", "ON", "off", "Off", "OFF", "null", "Null", "NULL", "~",
];

// ════════════════════════════════════════════════════════════════════════════
// 2. Public API Types & Functions
// ════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SubConvertOutcome {
    pub yaml: String,
    pub count: usize,
    pub skipped: usize,
    pub error: String,
}

/// Convert a v2ray / share-link subscription body (plain URI lines or whole-body base64)
/// into a mihomo `proxies:` YAML block.
pub fn convert(text: &str) -> SubConvertOutcome {
    let (proxies, skipped) = convert_v2ray(text);
    if proxies.is_empty() {
        return SubConvertOutcome {
            yaml: String::new(),
            count: 0,
            skipped,
            error: ERR_FORMAT_INVALID.to_string(),
        };
    }
    SubConvertOutcome {
        yaml: emit_proxies(&proxies),
        count: proxies.len(),
        skipped,
        error: String::new(),
    }
}

/// Convert a subscription body and render the proxy maps as a JSON array
/// (equivalent to Go's `json.Marshal([]map[string]any)` for parity verification).
pub fn convert_to_json(text: &str) -> String {
    let (proxies, _) = convert_v2ray(text);
    let mut out = String::from("[");
    for (idx, proxy) in proxies.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_of(proxy, &mut out);
    }
    out.push(']');
    out
}

/// Count how many valid proxy nodes can be converted from the subscription body.
pub fn count(text: &str) -> usize {
    convert_v2ray(text).0.len()
}

// ════════════════════════════════════════════════════════════════════════════
// 3. Bytes / UTF-8 / Base64 (Go `encoding/base64` quantum-partial semantics)
// ════════════════════════════════════════════════════════════════════════════

struct B64Out {
    bytes: Vec<u8>,
    ok: bool,
}

fn decode_utf8(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn b64_lookup(b: u8, url_safe: bool) -> i32 {
    match b {
        b'A'..=b'Z' => i32::from(b - b'A'),
        b'a'..=b'z' => i32::from(b - b'a') + 26,
        b'0'..=b'9' => i32::from(b - b'0') + 52,
        b'+' if !url_safe => 62,
        b'/' if !url_safe => 63,
        b'-' if url_safe => 62,
        b'_' if url_safe => 63,
        _ => -1,
    }
}

fn b64_rest_empty(bytes: &[u8], from: usize) -> bool {
    match bytes.get(from..) {
        Some(rest) => rest.iter().all(|&c| c == b'\r' || c == b'\n'),
        None => true,
    }
}

/// Exact equivalent of Go `base64.(Raw)StdEncoding.DecodeString` / `(Raw)URLEncoding.DecodeString`:
/// - Advances in 4-character quanta, retaining previously decoded complete quanta even on error
///   (required by the `ss` 2022 partial-decode fallback).
/// - Padded mode requires `=` padding; raw mode rejects `=`.
/// - Both modes ignore `\r` and `\n`.
fn go_b64(s: &str, url_safe: bool, raw: bool) -> B64Out {
    let mut res = B64Out {
        bytes: Vec::with_capacity((s.len() / 4).saturating_mul(3)),
        ok: false,
    };
    let src = s.as_bytes();
    let len = src.len();
    let mut i = 0usize;

    loop {
        let mut quad = [0i32; 4];
        let mut quad_len = 0usize;
        let mut pads = 0usize;
        let mut ended = false;

        while quad_len < 4 {
            if i >= len {
                ended = true;
                break;
            }
            let ch = src[i];
            i += 1;
            if ch == b'\r' || ch == b'\n' {
                continue;
            }
            if ch == b'=' {
                if raw {
                    return res;
                }
                quad[quad_len] = -1;
                quad_len += 1;
                pads += 1;
                continue;
            }
            if pads > 0 {
                return res;
            }
            let v = b64_lookup(ch, url_safe);
            if v < 0 {
                return res;
            }
            quad[quad_len] = v;
            quad_len += 1;
        }

        if quad_len == 0 {
            res.ok = true;
            return res;
        }

        if quad_len == 4 {
            if pads == 0 {
                res.bytes.push((((quad[0] << 2) | (quad[1] >> 4)) & 0xff) as u8);
                res.bytes.push((((quad[1] << 4) | (quad[2] >> 2)) & 0xff) as u8);
                res.bytes.push((((quad[2] << 6) | quad[3]) & 0xff) as u8);
            } else if pads == 1 && quad[3] == -1 {
                res.bytes.push((((quad[0] << 2) | (quad[1] >> 4)) & 0xff) as u8);
                res.bytes.push((((quad[1] << 4) | (quad[2] >> 2)) & 0xff) as u8);
                if !b64_rest_empty(src, i) {
                    return res;
                }
                res.ok = true;
                return res;
            } else if pads == 2 && quad[2] == -1 && quad[3] == -1 {
                res.bytes.push((((quad[0] << 2) | (quad[1] >> 4)) & 0xff) as u8);
                if !b64_rest_empty(src, i) {
                    return res;
                }
                res.ok = true;
                return res;
            } else {
                return res;
            }
            if ended {
                res.ok = true;
                return res;
            }
            continue;
        }

        // Trailing < 4 chars
        if raw {
            if quad_len == 2 {
                res.bytes.push((((quad[0] << 2) | (quad[1] >> 4)) & 0xff) as u8);
            } else if quad_len == 3 {
                res.bytes.push((((quad[0] << 2) | (quad[1] >> 4)) & 0xff) as u8);
                res.bytes.push((((quad[1] << 4) | (quad[2] >> 2)) & 0xff) as u8);
            } else {
                return res;
            }
            res.ok = true;
            return res;
        }
        return res;
    }
}

/// `DecodeBase64`: try raw(std), then padded(std), otherwise return plain text.
fn decode_base64_or_plain(text: &str) -> String {
    let first = go_b64(text, false, true);
    if first.ok {
        return decode_utf8(&first.bytes);
    }
    let second = go_b64(text, false, false);
    if second.ok {
        return decode_utf8(&second.bytes);
    }
    text.to_string()
}

/// `tryDecodeBase64`: try raw(std), then padded(std); returns `None` on failure.
fn try_decode_base64(text: &str) -> Option<B64Out> {
    let first = go_b64(text, false, true);
    if first.ok {
        return Some(first);
    }
    let second = go_b64(text, false, false);
    if second.ok {
        return Some(second);
    }
    None
}

/// `TryDecodeBase64`: if length is a multiple of 4 try padded std/url, else raw std/url.
fn try_decode_base64_padded_first(text: &str) -> Option<B64Out> {
    if text.len().is_multiple_of(4) {
        let a = go_b64(text, false, false);
        if a.ok {
            return Some(a);
        }
        let b = go_b64(text, true, false);
        if b.ok {
            return Some(b);
        }
    } else {
        let a = go_b64(text, false, true);
        if a.ok {
            return Some(a);
        }
        let b = go_b64(text, true, true);
        if b.ok {
            return Some(b);
        }
    }
    None
}

fn url_safe(data: &str) -> String {
    data.replace('+', "-").replace('/', "_")
}

fn decode_url_safe(data: &str) -> String {
    if data.is_empty() {
        return String::new();
    }
    let r = go_b64(data, true, true);
    if !r.ok {
        return String::new();
    }
    decode_utf8(&r.bytes)
}

// ════════════════════════════════════════════════════════════════════════════
// 4. Percent Encoding / Decoding (Go `net/url` subset)
// ════════════════════════════════════════════════════════════════════════════

fn hex_val(b: u8) -> i32 {
    match b {
        b'0'..=b'9' => i32::from(b - b'0'),
        b'a'..=b'f' => i32::from(b - b'a') + 10,
        b'A'..=b'F' => i32::from(b - b'A') + 10,
        _ => -1,
    }
}

fn has_bad_escape(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return true;
            }
            if hex_val(bytes[i + 1]) < 0 || hex_val(bytes[i + 2]) < 0 {
                return true;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    false
}

fn pct_decode(s: &str, plus_as_space: bool) -> String {
    if !s.contains('%') && (!plus_as_space || !s.contains('+')) {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1]);
            let lo = hex_val(bytes[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        if plus_as_space && c == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    decode_utf8(&out)
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

fn push_hex2(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push(HEX[((b >> 4) & 0x0f) as usize] as char);
    out.push(HEX[(b & 0x0f) as usize] as char);
}

fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if is_unreserved(b) {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            push_hex2(&mut out, b);
        }
    }
    out
}

/// Go `(*url.Userinfo).String()` escaping: preserves unreserved plus `$ & + , ; =`.
fn escape_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if is_unreserved(b) || matches!(b, b'$' | b'&' | b'+' | b',' | b';' | b'=') {
            out.push(b as char);
        } else {
            out.push('%');
            push_hex2(&mut out, b);
        }
    }
    out
}

// ════════════════════════════════════════════════════════════════════════════
// 5. URL & Query Parser (Go `net/url` order: fragment -> scheme -> query -> authority/path)
// ════════════════════════════════════════════════════════════════════════════

struct GoQuery {
    values: IndexMap<String, Vec<String>>,
}

impl GoQuery {
    fn new(raw: &str) -> Self {
        let mut values: IndexMap<String, Vec<String>> = IndexMap::new();
        if raw.is_empty() {
            return Self { values };
        }
        for part in raw.split('&') {
            if part.is_empty() || part.contains(';') {
                continue;
            }
            let (raw_key, raw_val) = match part.find('=') {
                Some(eq) => (&part[..eq], &part[eq + 1..]),
                None => (part, ""),
            };
            if has_bad_escape(raw_key) || has_bad_escape(raw_val) {
                continue;
            }
            let key = pct_decode(raw_key, true);
            let val = pct_decode(raw_val, true);
            values.entry(key).or_default().push(val);
        }
        Self { values }
    }

    fn get(&self, key: &str) -> &str {
        self.values
            .get(key)
            .and_then(|list| list.first())
            .map(String::as_str)
            .unwrap_or("")
    }

    fn all(&self, key: &str) -> Vec<String> {
        self.values.get(key).cloned().unwrap_or_default()
    }

    fn del(&mut self, key: &str) {
        self.values.shift_remove(key);
    }

    fn encode(&self) -> String {
        let mut keys: Vec<&String> = self.values.keys().collect();
        keys.sort();
        let mut pairs: Vec<String> = Vec::new();
        for k in keys {
            if let Some(list) = self.values.get(k) {
                let ek = query_escape(k);
                for v in list {
                    pairs.push(format!("{}={}", ek, query_escape(v)));
                }
            }
        }
        pairs.join("&")
    }
}

struct GoUrl {
    ok: bool,
    raw: String,
    scheme: String,
    host: String,
    path: String,
    raw_query: String,
    fragment: String,
    has_user: bool,
    username: String,
    has_password: bool,
    password: String,
}

impl GoUrl {
    fn hostname(&self) -> &str {
        if self.host.is_empty() {
            return "";
        }
        if self.host.starts_with('[') {
            return match self.host.find(']') {
                Some(close) => &self.host[1..close],
                None => "",
            };
        }
        match self.host.rfind(':') {
            Some(colon) => &self.host[..colon],
            None => &self.host,
        }
    }

    fn port(&self) -> &str {
        if self.host.is_empty() {
            return "";
        }
        if self.host.starts_with('[') {
            return match self.host.find(']') {
                Some(close) => self.host[close + 1..].strip_prefix(':').unwrap_or(""),
                None => "",
            };
        }
        match self.host.rfind(':') {
            Some(colon) => &self.host[colon + 1..],
            None => "",
        }
    }

    fn query(&self) -> GoQuery {
        GoQuery::new(&self.raw_query)
    }

    fn user_string(&self) -> String {
        if !self.has_user {
            return String::new();
        }
        let user = escape_userinfo(&self.username);
        if !self.has_password {
            return user;
        }
        format!("{}:{}", user, escape_userinfo(&self.password))
    }
}

fn is_scheme_char(b: u8, first: bool) -> bool {
    if b.is_ascii_alphabetic() {
        return true;
    }
    if first {
        return false;
    }
    b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
}

fn valid_optional_port(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    match s.strip_prefix(':') {
        Some(rest) => rest.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

fn parse_host_valid(host: &str) -> bool {
    if host.is_empty() {
        return true;
    }
    if host.starts_with('[') {
        let Some(close) = host.rfind(']') else {
            return false;
        };
        return valid_optional_port(&host[close + 1..]);
    }
    if let Some(colon) = host.rfind(':') {
        if host[..colon].contains('%') {
            return false;
        }
        if !valid_optional_port(&host[colon..]) {
            return false;
        }
    }
    true
}

fn parse_go_url(raw_input: &str) -> GoUrl {
    let mut u = GoUrl {
        ok: true,
        raw: raw_input.to_string(),
        scheme: String::new(),
        host: String::new(),
        path: String::new(),
        raw_query: String::new(),
        fragment: String::new(),
        has_user: false,
        username: String::new(),
        has_password: false,
        password: String::new(),
    };
    let mut rest = raw_input;

    // 1) fragment
    if let Some(hash) = rest.find('#') {
        let raw_fragment = &rest[hash + 1..];
        if has_bad_escape(raw_fragment) {
            u.ok = false;
            return u;
        }
        u.fragment = pct_decode(raw_fragment, false);
        rest = &rest[..hash];
    }

    // 2) scheme
    let mut colon: Option<usize> = None;
    for (i, &b) in rest.as_bytes().iter().enumerate() {
        if b == b':' {
            colon = Some(i);
            break;
        }
        if !is_scheme_char(b, i == 0) {
            break;
        }
    }
    if let Some(c) = colon {
        if c > 0 {
            u.scheme = rest[..c].to_ascii_lowercase();
            rest = &rest[c + 1..];
        }
    }

    // 3) query
    if let Some(qmark) = rest.find('?') {
        u.raw_query = rest[qmark + 1..].to_string();
        rest = &rest[..qmark];
    }

    // 4) authority + path
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let mut authority = after_slashes;
        let mut path_part = "";
        let first_slash = authority.find('/');
        let last_at = authority.rfind('@');

        // Handle unencoded '/' inside userinfo (e.g. trojan passwords containing '/'):
        // when '@' appears after the first '/', split at '@' first and look for path after it.
        if matches!((last_at, first_slash), (Some(la), Some(fs)) if la > fs) {
            if let Some(la) = last_at {
                let userinfo_raw = &authority[..la];
                let tail = &authority[la + 1..];
                if let Some(ts) = tail.find('/') {
                    path_part = &tail[ts..];
                    authority = &tail[..ts];
                } else {
                    authority = tail;
                }
                if has_bad_escape(userinfo_raw) {
                    u.ok = false;
                    return u;
                }
                u.host = authority.to_string();
                u.has_user = true;
                if let Some(up0) = userinfo_raw.find(':') {
                    u.username = pct_decode(&userinfo_raw[..up0], false);
                    u.password = pct_decode(&userinfo_raw[up0 + 1..], false);
                    u.has_password = true;
                } else {
                    u.username = pct_decode(userinfo_raw, false);
                }
            }
        } else {
            if let Some(slash) = authority.find('/') {
                path_part = &authority[slash..];
                authority = &authority[..slash];
            }
            if let Some(at) = authority.rfind('@') {
                let userinfo = &authority[..at];
                u.host = authority[at + 1..].to_string();
                u.has_user = true;
                if has_bad_escape(userinfo) {
                    u.ok = false;
                    return u;
                }
                if let Some(up) = userinfo.find(':') {
                    u.username = pct_decode(&userinfo[..up], false);
                    u.password = pct_decode(&userinfo[up + 1..], false);
                    u.has_password = true;
                } else {
                    u.username = pct_decode(userinfo, false);
                }
            } else {
                u.host = authority.to_string();
            }
        }

        if !parse_host_valid(&u.host) {
            u.ok = false;
            return u;
        }
        if has_bad_escape(path_part) {
            u.ok = false;
            return u;
        }
        u.path = pct_decode(path_part, false);
    } else {
        // Opaque branch
        u.path = pct_decode(rest, false);
    }
    u
}

// ════════════════════════════════════════════════════════════════════════════
// 6. YAML Value Model + Safe Serializer + JSON Renderer
// ════════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq)]
enum YamlValue {
    Str(String),
    /// Port string: rendered bare in YAML when all ASCII digits, rendered as JSON string in JSON.
    Port(String),
    Num(f64),
    Bool(bool),
    Null,
    List(Vec<YamlValue>),
    Map(IndexMap<String, YamlValue>),
}

impl YamlValue {
    fn str<S: Into<String>>(v: S) -> Self {
        Self::Str(v.into())
    }

    fn port<S: Into<String>>(v: S) -> Self {
        Self::Port(v.into())
    }

    fn num(v: f64) -> Self {
        Self::Num(v)
    }

    fn bool(v: bool) -> Self {
        Self::Bool(v)
    }

    fn nul() -> Self {
        Self::Null
    }

    fn list(items: Vec<YamlValue>) -> Self {
        Self::List(items)
    }

    fn map(fields: IndexMap<String, YamlValue>) -> Self {
        Self::Map(fields)
    }
}

fn str_list(parts: &[String]) -> YamlValue {
    YamlValue::list(parts.iter().cloned().map(YamlValue::Str).collect())
}

fn str_list_split(s: &str, sep: char) -> YamlValue {
    YamlValue::list(s.split(sep).map(YamlValue::str).collect())
}

fn is_all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_plain_safe(s: &str) -> bool {
    if s.is_empty() || YAML_RESERVED.contains(&s) || s.ends_with(' ') {
        return false;
    }
    let Some(first_ch) = s.chars().next() else {
        return false;
    };
    let first = first_ch as u32;
    let first_ok = (0x30..=0x39).contains(&first)
        || (0x41..=0x5a).contains(&first)
        || (0x61..=0x7a).contains(&first)
        || first >= 0x80
        || first == 0x2f
        || first == 0x2e;
    if !first_ok {
        return false;
    }
    for ch in s.chars() {
        let code = ch as u32;
        let ok = (0x30..=0x39).contains(&code)
            || (0x41..=0x5a).contains(&code)
            || (0x61..=0x7a).contains(&code)
            || code >= 0x80
            || matches!(
                code,
                0x5f | 0x2d | 0x2e | 0x40 | 0x2f | 0x3d | 0x2b | 0x3a | 0x2c | 0x20
            );
        if !ok {
            return false;
        }
    }
    true
}

/// Equivalent to:
/// `^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`
/// `|| ^0[xX][0-9a-fA-F]+$`
/// `|| ^0[oO][0-7]+$`
/// `|| ^\d{4}-\d{2}-\d{2}`
fn looks_numeric(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return false;
    }
    // 1) Decimal / float / scientific notation
    let decimal_match = {
        let mut i = 0usize;
        if b[i] == b'+' || b[i] == b'-' {
            i += 1;
        }
        let mut valid_mantissa = false;
        if i < b.len() && b[i].is_ascii_digit() {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i < b.len() && b[i] == b'.' {
                i += 1;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
            }
            valid_mantissa = true;
        } else if i < b.len() && b[i] == b'.' {
            i += 1;
            let d_start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i > d_start {
                valid_mantissa = true;
            }
        }
        if valid_mantissa {
            let mut exp_ok = true;
            if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
                i += 1;
                if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                    i += 1;
                }
                let e_start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                if i == e_start {
                    exp_ok = false;
                }
            }
            exp_ok && i == b.len()
        } else {
            false
        }
    };
    if decimal_match {
        return true;
    }
    // 2) Hex literal
    if b.len() >= 3
        && b[0] == b'0'
        && (b[1] == b'x' || b[1] == b'X')
        && b[2..].iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    // 3) Octal literal
    if b.len() >= 3
        && b[0] == b'0'
        && (b[1] == b'o' || b[1] == b'O')
        && b[2..].iter().all(|c| (b'0'..=b'7').contains(c))
    {
        return true;
    }
    // 4) Date prefix YYYY-MM-DD
    if b.len() >= 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    false
}

fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 => {
                out.push_str("\\x");
                push_hex2(&mut out, code as u8);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn format_num(n: f64) -> String {
    if !n.is_finite() || n == 0.0 {
        return "0".to_string();
    }
    if n.fract() == 0.0 && n.abs() < 1e15 {
        return (n as i64).to_string();
    }
    n.to_string()
}

fn yaml_scalar(v: &YamlValue) -> String {
    match v {
        YamlValue::Null => "null".to_string(),
        YamlValue::Num(n) => format_num(*n),
        YamlValue::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        YamlValue::Port(s) => {
            if is_all_digits(s) {
                return s.clone();
            }
            if looks_numeric(s) {
                return yaml_quote(s);
            }
            if is_plain_safe(s) {
                s.clone()
            } else {
                yaml_quote(s)
            }
        }
        YamlValue::Str(s) => {
            if looks_numeric(s) {
                return yaml_quote(s);
            }
            if is_plain_safe(s) {
                s.clone()
            } else {
                yaml_quote(s)
            }
        }
        YamlValue::List(_) | YamlValue::Map(_) => String::new(),
    }
}

fn emit_entry(lines: &mut Vec<String>, indent: &str, key: &str, v: &YamlValue) {
    let key_text = if is_plain_safe(key) {
        key.to_string()
    } else {
        yaml_quote(key)
    };
    match v {
        YamlValue::Map(fields) => {
            if fields.is_empty() {
                lines.push(format!("{}{}: {{}}", indent, key_text));
                return;
            }
            lines.push(format!("{}{}:", indent, key_text));
            let child_indent = format!("{}  ", indent);
            emit_map_block(lines, &child_indent, fields);
        }
        YamlValue::List(items) => {
            if items.is_empty() {
                lines.push(format!("{}{}: []", indent, key_text));
                return;
            }
            let mut values = Vec::with_capacity(items.len());
            let mut all_scalar = true;
            for item in items {
                if matches!(item, YamlValue::Map(_) | YamlValue::List(_)) {
                    all_scalar = false;
                    break;
                }
                values.push(yaml_scalar(item));
            }
            if all_scalar {
                lines.push(format!("{}{}: [{}]", indent, key_text, values.join(", ")));
                return;
            }
            lines.push(format!("{}{}:", indent, key_text));
            let child_indent = format!("{}  ", indent);
            for item in items {
                emit_list_item(lines, &child_indent, item);
            }
        }
        _ => {
            lines.push(format!("{}{}: {}", indent, key_text, yaml_scalar(v)));
        }
    }
}

fn emit_map_block(lines: &mut Vec<String>, indent: &str, fields: &IndexMap<String, YamlValue>) {
    for (k, v) in fields {
        emit_entry(lines, indent, k, v);
    }
}

fn emit_list_item(lines: &mut Vec<String>, indent: &str, v: &YamlValue) {
    let YamlValue::Map(fields) = v else {
        lines.push(format!("{}- {}", indent, yaml_scalar(v)));
        return;
    };
    if fields.is_empty() {
        lines.push(format!("{}- {{}}", indent));
        return;
    }
    let child_indent = format!("{}  ", indent);
    let mut sub: Vec<String> = Vec::new();
    for (k, child) in fields {
        emit_entry(&mut sub, &child_indent, k, child);
    }
    if let Some(first_line) = sub.first() {
        let trimmed = first_line.strip_prefix(&child_indent).unwrap_or(first_line);
        lines.push(format!("{}- {}", indent, trimmed));
        for line in sub.iter().skip(1) {
            lines.push(line.clone());
        }
    }
}

fn emit_proxies(proxies: &[YamlValue]) -> String {
    let mut lines = Vec::with_capacity(proxies.len() * 8 + 1);
    lines.push("proxies:".to_string());
    for p in proxies {
        emit_list_item(&mut lines, "  ", p);
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn write_json_escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 => {
                out.push_str("\\u00");
                push_hex2(out, code as u8);
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
}

fn write_json_of(v: &YamlValue, out: &mut String) {
    match v {
        YamlValue::Null => out.push_str("null"),
        YamlValue::Num(n) => out.push_str(&format_num(*n)),
        YamlValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        YamlValue::Str(s) | YamlValue::Port(s) => write_json_escape(s, out),
        YamlValue::List(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_of(item, out);
            }
            out.push(']');
        }
        YamlValue::Map(fields) => {
            out.push('{');
            for (idx, (k, child)) in fields.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_escape(k, out);
                out.push(':');
                write_json_of(child, out);
            }
            out.push('}');
        }
    }
}

// ════════════════════════════════════════════════════════════════════════════
// 7. Helper Utilities (Go standard library semantics)
// ════════════════════════════════════════════════════════════════════════════

fn parse_bool_go(s: &str) -> bool {
    matches!(s, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

fn atoi_go(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let start = if bytes[0] == b'+' || bytes[0] == b'-' {
        1
    } else {
        0
    };
    if start >= bytes.len() || !bytes[start..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.parse::<i64>().ok()
}

fn pad2(n: usize) -> String {
    if n < 10 {
        format!("0{}", n)
    } else {
        n.to_string()
    }
}

/// Go `uniqueName`: first occurrence uses original name, subsequent get `-01`, `-02`, ...
fn unique_name(names: &mut HashMap<String, usize>, name: &str) -> String {
    match names.get_mut(name) {
        None => {
            names.insert(name.to_string(), 0);
            name.to_string()
        }
        Some(index) => {
            *index += 1;
            let next = *index;
            format!("{}-{}", name, pad2(next))
        }
    }
}

fn js_to_i32(x: f64) -> i32 {
    if !x.is_finite() || x == 0.0 {
        return 0;
    }
    let int = x.trunc().rem_euclid(4294967296.0);
    if int >= 2147483648.0 {
        (int - 4294967296.0) as i32
    } else {
        int as i32
    }
}

/// Deterministic User-Agent selection matching `SubConverter.ets`'s JS hash semantics exactly.
fn rand_user_agent(seed: &str) -> &'static str {
    let mut hash: f64 = 2166136261.0;
    for code_unit in seed.encode_utf16() {
        let xored = js_to_i32(hash) ^ i32::from(code_unit);
        hash = f64::from(js_to_i32(f64::from(xored) * 16777619.0));
    }
    let idx = ((hash.abs() as u64) % (WS_USER_AGENTS.len() as u64)) as usize;
    WS_USER_AGENTS[idx]
}

/// Go `strings.TrimRight(s, " \r")` (strips spaces and CR only, keeps tabs).
fn trim_right_space_cr(s: &str) -> &str {
    s.trim_end_matches([' ', '\r'])
}

fn verify_method(cipher: &str, password: &str) -> bool {
    if matches!(cipher, "none" | "plain" | "dummy") {
        return true;
    }
    if SS_STREAM_METHODS.contains(&cipher) || SS_AEAD_METHODS.contains(&cipher) {
        return true;
    }
    if SS_2022_METHODS.contains(&cipher) {
        if password.is_empty() {
            return false;
        }
        for k in password.split(':') {
            if !go_b64(k, false, false).ok {
                return false;
            }
        }
        return true;
    }
    false
}

/// Split hysteria2 multi-port host (`host:443,8443-8445`) into `(single_port_line, ports)`.
fn split_hysteria2_ports(line: &str) -> (String, String) {
    let Some(idx) = line.find("://") else {
        return (line.to_string(), String::new());
    };
    let head = &line[..idx + 3];
    let rest = &line[idx + 3..];
    let (mut auth, tail) = match rest.find(['/', '?', '#']) {
        Some(cut) => (&rest[..cut], &rest[cut..]),
        None => (rest, ""),
    };
    let mut userinfo = "";
    if let Some(at) = auth.rfind('@') {
        userinfo = &auth[..at + 1];
        auth = &auth[at + 1..];
    }
    if auth.contains(']') {
        return (line.to_string(), String::new());
    }
    let Some(colon) = auth.rfind(':') else {
        return (line.to_string(), String::new());
    };
    let host = &auth[..colon];
    let ports = &auth[colon + 1..];
    if !ports.contains(',') && !ports.contains('-') {
        return (line.to_string(), String::new());
    }
    let first = match ports.find([',', '-']) {
        Some(i) => &ports[..i],
        None => ports,
    };
    if first.is_empty() {
        return (line.to_string(), String::new());
    }
    (
        format!("{}{}{}:{}{}", head, userinfo, host, first, tail),
        ports.to_string(),
    )
}

fn build_realm_opts(server_url: &str, token: &str, realm_id: &str, stun: &[String]) -> YamlValue {
    let mut opts = IndexMap::new();
    opts.insert("enable".to_string(), YamlValue::bool(true));
    opts.insert("server-url".to_string(), YamlValue::str(server_url));
    if !token.is_empty() {
        opts.insert("token".to_string(), YamlValue::str(token));
    }
    if !realm_id.is_empty() {
        opts.insert("realm-id".to_string(), YamlValue::str(realm_id));
    }
    if !stun.is_empty() {
        opts.insert("stun-servers".to_string(), str_list(stun));
    }
    YamlValue::map(opts)
}

// ════════════════════════════════════════════════════════════════════════════
// 8. Shared VLESS / VMess Share-Link Handler (`v.go` `handleVShareLink`)
// ════════════════════════════════════════════════════════════════════════════

fn json_to_yaml(v: &JsonValue) -> YamlValue {
    match v {
        JsonValue::Null => YamlValue::nul(),
        JsonValue::Bool(b) => YamlValue::bool(*b),
        JsonValue::Number(n) => YamlValue::num(n.as_f64().unwrap_or(0.0)),
        JsonValue::String(s) => YamlValue::str(s.clone()),
        JsonValue::Array(arr) => YamlValue::list(arr.iter().map(json_to_yaml).collect()),
        JsonValue::Object(map) => {
            let mut fields = IndexMap::with_capacity(map.len());
            for (k, child) in map {
                fields.insert(k.clone(), json_to_yaml(child));
            }
            YamlValue::map(fields)
        }
    }
}

fn json_to_yaml_opt(v: Option<&JsonValue>) -> YamlValue {
    match v {
        Some(val) => json_to_yaml(val),
        None => YamlValue::nul(),
    }
}

fn json_port_opt(v: Option<&JsonValue>) -> YamlValue {
    match v {
        Some(JsonValue::Number(n)) => YamlValue::num(n.as_f64().unwrap_or(0.0).floor()),
        Some(JsonValue::String(s)) => YamlValue::port(s.clone()),
        _ => YamlValue::nul(),
    }
}

fn reuse_put_num_str(
    xmux: &JsonValue,
    reuse: &mut IndexMap<String, YamlValue>,
    src: &str,
    dst: &str,
) {
    match xmux.get(src) {
        Some(JsonValue::String(s)) if !s.is_empty() => {
            reuse.insert(dst.to_string(), YamlValue::str(s.clone()));
        }
        Some(JsonValue::Number(n)) => {
            if let Some(f) = n.as_f64() {
                reuse.insert(dst.to_string(), YamlValue::str(format_num(f.floor())));
            }
        }
        _ => {}
    }
}

fn xmux_to_reuse(xmux: &JsonValue) -> IndexMap<String, YamlValue> {
    let mut reuse = IndexMap::new();
    reuse_put_num_str(xmux, &mut reuse, "maxConnections", "max-connections");
    reuse_put_num_str(xmux, &mut reuse, "maxConcurrency", "max-concurrency");
    reuse_put_num_str(xmux, &mut reuse, "cMaxReuseTimes", "c-max-reuse-times");
    reuse_put_num_str(xmux, &mut reuse, "hMaxRequestTimes", "h-max-request-times");
    reuse_put_num_str(xmux, &mut reuse, "hMaxReusableSecs", "h-max-reusable-secs");
    if let Some(JsonValue::Number(n)) = xmux.get("hKeepAlivePeriod") {
        if let Some(f) = n.as_f64() {
            reuse.insert(
                "h-keep-alive-period".to_string(),
                YamlValue::num(f.floor()),
            );
        }
    }
    reuse
}

fn parse_xhttp_extra(extra: &JsonValue, opts: &mut IndexMap<String, YamlValue>) {
    if let Some(JsonValue::Object(headers)) = extra.get("headers") {
        if !headers.is_empty() {
            let mut copy = IndexMap::with_capacity(headers.len());
            for (k, v) in headers {
                copy.insert(k.clone(), json_to_yaml(v));
            }
            opts.insert("headers".to_string(), YamlValue::map(copy));
        }
    }

    if let Some(JsonValue::Bool(true)) = extra.get("noGRPCHeader") {
        opts.insert("no-grpc-header".to_string(), YamlValue::bool(true));
    }

    match extra.get("xPaddingBytes") {
        Some(JsonValue::String(s)) if !s.is_empty() => {
            opts.insert("x-padding-bytes".to_string(), YamlValue::str(s.clone()));
        }
        Some(JsonValue::Number(n)) => {
            if let Some(f) = n.as_f64() {
                opts.insert(
                    "x-padding-bytes".to_string(),
                    YamlValue::str(format_num(f.floor())),
                );
            }
        }
        _ => {}
    }

    if let Some(JsonValue::Bool(b)) = extra.get("xPaddingObfsMode") {
        opts.insert("x-padding-obfs-mode".to_string(), YamlValue::bool(*b));
    }

    const PAD_PAIRS: &[(&str, &str)] = &[
        ("xPaddingKey", "x-padding-key"),
        ("xPaddingHeader", "x-padding-header"),
        ("xPaddingPlacement", "x-padding-placement"),
        ("xPaddingMethod", "x-padding-method"),
        ("uplinkHTTPMethod", "uplink-http-method"),
        ("sessionIDTable", "session-table"),
        ("seqPlacement", "seq-placement"),
        ("seqKey", "seq-key"),
        ("uplinkDataPlacement", "uplink-data-placement"),
        ("uplinkDataKey", "uplink-data-key"),
    ];
    for &(src, dst) in PAD_PAIRS {
        if let Some(JsonValue::String(s)) = extra.get(src) {
            if !s.is_empty() {
                opts.insert(dst.to_string(), YamlValue::str(s.clone()));
            }
        }
    }

    match extra.get("sessionIDPlacement") {
        Some(JsonValue::String(s)) if !s.is_empty() => {
            opts.insert("session-placement".to_string(), YamlValue::str(s.clone()));
        }
        _ => {
            if let Some(JsonValue::String(s)) = extra.get("sessionPlacement") {
                if !s.is_empty() {
                    opts.insert("session-placement".to_string(), YamlValue::str(s.clone()));
                }
            }
        }
    }

    match extra.get("sessionIDKey") {
        Some(JsonValue::String(s)) if !s.is_empty() => {
            opts.insert("session-key".to_string(), YamlValue::str(s.clone()));
        }
        _ => {
            if let Some(JsonValue::String(s)) = extra.get("sessionKey") {
                if !s.is_empty() {
                    opts.insert("session-key".to_string(), YamlValue::str(s.clone()));
                }
            }
        }
    }

    if !opts.contains_key("session-table") {
        if let Some(JsonValue::String(s)) = extra.get("sessionTable") {
            if !s.is_empty() {
                opts.insert("session-table".to_string(), YamlValue::str(s.clone()));
            }
        }
    }

    let session_length = match extra.get("sessionIDLength") {
        Some(JsonValue::String(s)) if !s.is_empty() => extra.get("sessionIDLength"),
        Some(JsonValue::Number(_)) => extra.get("sessionIDLength"),
        _ => extra.get("sessionLength"),
    };
    match session_length {
        Some(JsonValue::String(s)) if !s.is_empty() => {
            opts.insert("session-length".to_string(), YamlValue::str(s.clone()));
        }
        Some(JsonValue::Number(n)) => {
            if let Some(f) = n.as_f64() {
                opts.insert(
                    "session-length".to_string(),
                    YamlValue::str(format_num(f.floor())),
                );
            }
        }
        _ => {}
    }

    match extra.get("uplinkChunkSize") {
        Some(JsonValue::Number(n)) => {
            if let Some(f) = n.as_f64() {
                opts.insert("uplink-chunk-size".to_string(), YamlValue::num(f.floor()));
            }
        }
        Some(JsonValue::String(s)) if !s.is_empty() => {
            opts.insert("uplink-chunk-size".to_string(), YamlValue::str(s.clone()));
        }
        _ => {}
    }

    match extra.get("scMaxEachPostBytes") {
        Some(JsonValue::Number(n)) => {
            if let Some(f) = n.as_f64() {
                opts.insert(
                    "sc-max-each-post-bytes".to_string(),
                    YamlValue::num(f.floor()),
                );
            }
        }
        Some(JsonValue::String(s)) if !s.is_empty() => {
            opts.insert(
                "sc-max-each-post-bytes".to_string(),
                YamlValue::str(s.clone()),
            );
        }
        _ => {}
    }

    match extra.get("scMinPostsIntervalMs") {
        Some(JsonValue::Number(n)) => {
            if let Some(f) = n.as_f64() {
                opts.insert(
                    "sc-min-posts-interval-ms".to_string(),
                    YamlValue::num(f.floor()),
                );
            }
        }
        Some(JsonValue::String(s)) if !s.is_empty() => {
            opts.insert(
                "sc-min-posts-interval-ms".to_string(),
                YamlValue::str(s.clone()),
            );
        }
        _ => {}
    }

    if let Some(xmux) = extra.get("xmux") {
        if let Some(obj) = xmux.as_object() {
            if !obj.is_empty() {
                let reuse = xmux_to_reuse(xmux);
                if !reuse.is_empty() {
                    opts.insert("reuse-settings".to_string(), YamlValue::map(reuse));
                }
            }
        }
    }

    if let Some(ds_any) = extra.get("downloadSettings") {
        if ds_any.is_object() {
            let mut ds = IndexMap::new();
            if let Some(JsonValue::String(addr)) = ds_any.get("address") {
                if !addr.is_empty() {
                    ds.insert("server".to_string(), YamlValue::str(addr.clone()));
                }
            }
            if let Some(JsonValue::Number(port)) = ds_any.get("port") {
                if let Some(f) = port.as_f64() {
                    ds.insert("port".to_string(), YamlValue::num(f.floor()));
                }
            }
            let sec = match ds_any.get("security") {
                Some(JsonValue::String(s)) => s.to_lowercase(),
                _ => String::new(),
            };
            if sec == "tls" || sec == "reality" {
                ds.insert("tls".to_string(), YamlValue::bool(true));
                if let Some(tls_any) = ds_any.get("tlsSettings") {
                    if tls_any.is_object() {
                        if let Some(JsonValue::String(sn)) = tls_any.get("serverName") {
                            if !sn.is_empty() {
                                ds.insert("servername".to_string(), YamlValue::str(sn.clone()));
                            }
                        }
                        if let Some(JsonValue::String(fp)) = tls_any.get("fingerprint") {
                            if !fp.is_empty() {
                                ds.insert(
                                    "client-fingerprint".to_string(),
                                    YamlValue::str(fp.clone()),
                                );
                            }
                        }
                        if let Some(JsonValue::Array(alpn_arr)) = tls_any.get("alpn") {
                            if !alpn_arr.is_empty() {
                                let alpn_list: Vec<YamlValue> = alpn_arr
                                    .iter()
                                    .filter_map(|a| a.as_str().map(YamlValue::str))
                                    .collect();
                                if !alpn_list.is_empty() {
                                    ds.insert("alpn".to_string(), YamlValue::list(alpn_list));
                                }
                            }
                        }
                        if let Some(JsonValue::Bool(true)) = tls_any.get("allowInsecure") {
                            ds.insert("skip-cert-verify".to_string(), YamlValue::bool(true));
                        }
                    }
                }
                if sec == "reality" {
                    if let Some(reality_any) = ds_any.get("realitySettings") {
                        if reality_any.is_object() {
                            if !ds.contains_key("servername") {
                                if let Some(JsonValue::String(rsn)) = reality_any.get("serverName") {
                                    if !rsn.is_empty() {
                                        ds.insert(
                                            "servername".to_string(),
                                            YamlValue::str(rsn.clone()),
                                        );
                                    }
                                }
                            }
                            if !ds.contains_key("client-fingerprint") {
                                if let Some(JsonValue::String(rfp)) = reality_any.get("fingerprint") {
                                    if !rfp.is_empty() {
                                        ds.insert(
                                            "client-fingerprint".to_string(),
                                            YamlValue::str(rfp.clone()),
                                        );
                                    }
                                }
                            }
                            let mut reality_opts = IndexMap::new();
                            if let Some(JsonValue::String(pk)) = reality_any.get("publicKey") {
                                if !pk.is_empty() {
                                    reality_opts
                                        .insert("public-key".to_string(), YamlValue::str(pk.clone()));
                                }
                            }
                            if let Some(JsonValue::String(sid)) = reality_any.get("shortId") {
                                if !sid.is_empty() {
                                    reality_opts
                                        .insert("short-id".to_string(), YamlValue::str(sid.clone()));
                                }
                            }
                            if !reality_opts.is_empty() {
                                ds.insert(
                                    "reality-opts".to_string(),
                                    YamlValue::map(reality_opts),
                                );
                            }
                        }
                    }
                }
            }

            if let Some(xhttp_any) = ds_any.get("xhttpSettings") {
                if xhttp_any.is_object() {
                    if let Some(JsonValue::String(path)) = xhttp_any.get("path") {
                        if !path.is_empty() {
                            ds.insert("path".to_string(), YamlValue::str(path.clone()));
                        }
                    }
                    if let Some(JsonValue::String(host)) = xhttp_any.get("host") {
                        if !host.is_empty() {
                            ds.insert("host".to_string(), YamlValue::str(host.clone()));
                        }
                    }
                    if let Some(JsonValue::Object(headers_any)) = xhttp_any.get("headers") {
                        if !headers_any.is_empty() {
                            let mut copy = IndexMap::with_capacity(headers_any.len());
                            for (k, v) in headers_any {
                                copy.insert(k.clone(), json_to_yaml(v));
                            }
                            ds.insert("headers".to_string(), YamlValue::map(copy));
                        }
                    }
                    if let Some(ds_extra) = xhttp_any.get("extra") {
                        if ds_extra.is_object() {
                            if let Some(xmux_inner) = ds_extra.get("xmux") {
                                if let Some(obj) = xmux_inner.as_object() {
                                    if !obj.is_empty() {
                                        let reuse = xmux_to_reuse(xmux_inner);
                                        if !reuse.is_empty() {
                                            ds.insert(
                                                "reuse-settings".to_string(),
                                                YamlValue::map(reuse),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if !ds.is_empty() {
                opts.insert("download-settings".to_string(), YamlValue::map(ds));
            }
        }
    }
}

fn split_ws_path_early_data(
    raw_path: &str,
    network: &str,
    ws_opts: &mut IndexMap<String, YamlValue>,
) -> String {
    if !raw_path.contains('?') {
        return raw_path.to_string();
    }
    let path_url = parse_go_url(raw_path);
    if !path_url.ok {
        return raw_path.to_string();
    }
    let mut pq = path_url.query();
    let early_data = pq.get("ed").to_string();
    let early_data_header = pq.get("eh").to_string();
    let mut changed = false;

    if !early_data.is_empty() {
        if let Some(med) = atoi_go(&early_data) {
            if network == "ws" {
                ws_opts.insert("max-early-data".to_string(), YamlValue::num(med as f64));
                ws_opts.insert(
                    "early-data-header-name".to_string(),
                    YamlValue::str("Sec-WebSocket-Protocol"),
                );
            } else {
                ws_opts.insert(
                    "v2ray-http-upgrade-fast-open".to_string(),
                    YamlValue::bool(true),
                );
            }
            pq.del("ed");
            changed = true;
        }
    }
    if !early_data_header.is_empty() {
        ws_opts.insert(
            "early-data-header-name".to_string(),
            YamlValue::str(early_data_header),
        );
        pq.del("eh");
        changed = true;
    }

    if !changed {
        return raw_path.to_string();
    }
    let encoded = pq.encode();
    if encoded.is_empty() {
        path_url.path
    } else {
        format!("{}?{}", path_url.path, encoded)
    }
}

fn handle_v_share_link(
    names: &mut HashMap<String, usize>,
    u: &GoUrl,
    scheme: &str,
    proxy: &mut IndexMap<String, YamlValue>,
) -> bool {
    let query = u.query();
    // Consume unique name before host/port validation (matches Go behavior).
    proxy.insert(
        "name".to_string(),
        YamlValue::str(unique_name(names, &u.fragment)),
    );
    let hostname = u.hostname();
    if hostname.is_empty() {
        return false;
    }
    let port = u.port();
    if port.is_empty() {
        return false;
    }
    proxy.insert("type".to_string(), YamlValue::str(scheme));
    proxy.insert("server".to_string(), YamlValue::str(hostname));
    proxy.insert("port".to_string(), YamlValue::port(port));
    proxy.insert("uuid".to_string(), YamlValue::str(&u.username));
    proxy.insert("udp".to_string(), YamlValue::bool(true));

    let tls = query.get("security").to_lowercase();
    if tls.ends_with("tls") || tls == "reality" {
        proxy.insert("tls".to_string(), YamlValue::bool(true));
        let fingerprint = query.get("fp");
        proxy.insert(
            "client-fingerprint".to_string(),
            YamlValue::str(if fingerprint.is_empty() {
                "chrome"
            } else {
                fingerprint
            }),
        );
        let alpn = query.get("alpn");
        if !alpn.is_empty() {
            proxy.insert("alpn".to_string(), str_list_split(alpn, ','));
        }
        let pcs = query.get("pcs");
        if !pcs.is_empty() {
            proxy.insert("fingerprint".to_string(), YamlValue::str(pcs));
        }
    }

    let sni = query.get("sni");
    if !sni.is_empty() {
        proxy.insert("servername".to_string(), YamlValue::str(sni));
    }

    let reality_public_key = query.get("pbk");
    if !reality_public_key.is_empty() {
        let mut reality_opts = IndexMap::new();
        reality_opts.insert(
            "public-key".to_string(),
            YamlValue::str(reality_public_key),
        );
        reality_opts.insert("short-id".to_string(), YamlValue::str(query.get("sid")));
        let mlkem = query.get("support-x25519mlkem768");
        if !mlkem.is_empty() {
            if matches!(mlkem, "1" | "t" | "T" | "true" | "TRUE" | "True") {
                reality_opts.insert("support-x25519mlkem768".to_string(), YamlValue::bool(true));
            } else if matches!(mlkem, "0" | "f" | "F" | "false" | "FALSE" | "False") {
                reality_opts.insert(
                    "support-x25519mlkem768".to_string(),
                    YamlValue::bool(false),
                );
            }
        }
        proxy.insert("reality-opts".to_string(), YamlValue::map(reality_opts));
    }

    match query.get("packetEncoding") {
        "packet" => {
            proxy.insert("packet-addr".to_string(), YamlValue::bool(true));
        }
        "none" => {}
        _ => {
            proxy.insert("xudp".to_string(), YamlValue::bool(true));
        }
    }

    let mut network = query.get("type").to_lowercase();
    if network.is_empty() {
        network = "tcp".to_string();
    }
    let fake_type = query.get("headerType").to_lowercase();
    if network == "tcp" && fake_type == "http" {
        network = "http".to_string();
    } else if network == "http" {
        network = "h2".to_string();
    }
    proxy.insert("network".to_string(), YamlValue::str(network.clone()));

    match network.as_str() {
        "http" => {
            let mut headers = IndexMap::new();
            let mut http_opts = IndexMap::new();
            http_opts.insert("path".to_string(), YamlValue::list(vec![YamlValue::str("/")]));
            let host = query.get("host");
            if !host.is_empty() {
                headers.insert(
                    "Host".to_string(),
                    YamlValue::list(vec![YamlValue::str(host)]),
                );
            }
            let method = query.get("method");
            if !method.is_empty() {
                http_opts.insert("method".to_string(), YamlValue::str(method));
            }
            let path = query.get("path");
            if !path.is_empty() {
                http_opts.insert(
                    "path".to_string(),
                    YamlValue::list(vec![YamlValue::str(path)]),
                );
            }
            http_opts.insert("headers".to_string(), YamlValue::map(headers));
            proxy.insert("http-opts".to_string(), YamlValue::map(http_opts));
        }
        "h2" => {
            let mut h2_opts = IndexMap::new();
            h2_opts.insert("path".to_string(), YamlValue::str("/"));
            let path = query.get("path");
            if !path.is_empty() {
                h2_opts.insert("path".to_string(), YamlValue::str(path));
            }
            let host = query.get("host");
            if !host.is_empty() {
                h2_opts.insert(
                    "host".to_string(),
                    YamlValue::list(vec![YamlValue::str(host)]),
                );
            }
            proxy.insert("h2-opts".to_string(), YamlValue::map(h2_opts));
        }
        "ws" | "httpupgrade" => {
            let mut headers = IndexMap::new();
            let mut ws_opts = IndexMap::new();
            headers.insert(
                "User-Agent".to_string(),
                YamlValue::str(rand_user_agent(&format!("{}{}", u.raw, scheme))),
            );
            headers.insert("Host".to_string(), YamlValue::str(query.get("host")));
            let raw_path = query.get("path");
            ws_opts.insert("path".to_string(), YamlValue::str(raw_path));
            ws_opts.insert("headers".to_string(), YamlValue::map(headers));
            let clean_path = split_ws_path_early_data(raw_path, &network, &mut ws_opts);
            ws_opts.insert("path".to_string(), YamlValue::str(clean_path));

            let early_data = query.get("ed");
            if !early_data.is_empty() {
                let Some(med) = atoi_go(early_data) else {
                    return false;
                };
                if network == "ws" {
                    ws_opts.insert("max-early-data".to_string(), YamlValue::num(med as f64));
                    ws_opts.insert(
                        "early-data-header-name".to_string(),
                        YamlValue::str("Sec-WebSocket-Protocol"),
                    );
                } else {
                    ws_opts.insert(
                        "v2ray-http-upgrade-fast-open".to_string(),
                        YamlValue::bool(true),
                    );
                }
            }
            let early_data_header = query.get("eh");
            if !early_data_header.is_empty() {
                ws_opts.insert(
                    "early-data-header-name".to_string(),
                    YamlValue::str(early_data_header),
                );
            }
            proxy.insert("ws-opts".to_string(), YamlValue::map(ws_opts));
        }
        "grpc" => {
            let mut grpc_opts = IndexMap::new();
            grpc_opts.insert(
                "grpc-service-name".to_string(),
                YamlValue::str(query.get("serviceName")),
            );
            proxy.insert("grpc-opts".to_string(), YamlValue::map(grpc_opts));
        }
        "xhttp" | "splithttp" => {
            proxy.insert("network".to_string(), YamlValue::str("xhttp"));
            let mut xhttp_opts = IndexMap::new();
            let path = query.get("path");
            if !path.is_empty() {
                xhttp_opts.insert("path".to_string(), YamlValue::str(path));
            }
            let host = query.get("host");
            if !host.is_empty() {
                xhttp_opts.insert("host".to_string(), YamlValue::str(host));
            }
            let mode = query.get("mode");
            if !mode.is_empty() {
                xhttp_opts.insert("mode".to_string(), YamlValue::str(mode));
            }
            let extra = query.get("extra");
            if !extra.is_empty() {
                if let Ok(parsed) = serde_json::from_str::<JsonValue>(extra) {
                    if parsed.is_object() {
                        parse_xhttp_extra(&parsed, &mut xhttp_opts);
                    }
                }
            }
            proxy.insert("xhttp-opts".to_string(), YamlValue::map(xhttp_opts));
        }
        _ => {}
    }

    true
}

// ════════════════════════════════════════════════════════════════════════════
// 9. Per-Scheme Converters (`converter.go` switch branches)
// ════════════════════════════════════════════════════════════════════════════

fn branch_hysteria(
    line: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let u = parse_go_url(line);
    if !u.ok {
        return;
    }
    let query = u.query();
    let name = unique_name(names, &u.fragment);
    let mut m = IndexMap::new();
    m.insert("name".to_string(), YamlValue::str(name));
    m.insert("type".to_string(), YamlValue::str(scheme));
    m.insert("server".to_string(), YamlValue::str(u.hostname()));
    m.insert("port".to_string(), YamlValue::port(u.port()));
    m.insert("sni".to_string(), YamlValue::str(query.get("peer")));
    m.insert("obfs".to_string(), YamlValue::str(query.get("obfs")));
    let alpn = query.get("alpn");
    if !alpn.is_empty() {
        m.insert("alpn".to_string(), str_list_split(alpn, ','));
    }
    m.insert("auth_str".to_string(), YamlValue::str(query.get("auth")));
    m.insert(
        "protocol".to_string(),
        YamlValue::str(query.get("protocol")),
    );
    let mut up = query.get("up");
    let mut down = query.get("down");
    if up.is_empty() {
        up = query.get("upmbps");
    }
    if down.is_empty() {
        down = query.get("downmbps");
    }
    m.insert("down".to_string(), YamlValue::str(down));
    m.insert("up".to_string(), YamlValue::str(up));
    m.insert(
        "skip-cert-verify".to_string(),
        YamlValue::bool(parse_bool_go(query.get("insecure"))),
    );
    proxies.push(YamlValue::map(m));
}

fn branch_hysteria2(
    line: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let realm_mode = scheme.ends_with("+realm");
    let (split_line, split_ports) = split_hysteria2_ports(line);
    let u = parse_go_url(&split_line);
    if !u.ok {
        return;
    }
    let query = u.query();
    let name = unique_name(names, &u.fragment);
    let mut m = IndexMap::new();
    m.insert("name".to_string(), YamlValue::str(name));
    m.insert("type".to_string(), YamlValue::str("hysteria2"));
    m.insert("server".to_string(), YamlValue::str(u.hostname()));
    let port = u.port();
    m.insert(
        "port".to_string(),
        YamlValue::port(if port.is_empty() { "443" } else { port }),
    );
    if !split_ports.is_empty() {
        m.insert("ports".to_string(), YamlValue::port(split_ports));
    }
    m.insert("obfs".to_string(), YamlValue::str(query.get("obfs")));
    m.insert(
        "obfs-password".to_string(),
        YamlValue::str(query.get("obfs-password")),
    );
    m.insert("sni".to_string(), YamlValue::str(query.get("sni")));
    m.insert(
        "skip-cert-verify".to_string(),
        YamlValue::bool(parse_bool_go(query.get("insecure"))),
    );
    let alpn = query.get("alpn");
    if !alpn.is_empty() {
        m.insert("alpn".to_string(), str_list_split(alpn, ','));
    }
    m.insert(
        "fingerprint".to_string(),
        YamlValue::str(query.get("pinSHA256")),
    );
    m.insert("down".to_string(), YamlValue::str(query.get("down")));
    m.insert("up".to_string(), YamlValue::str(query.get("up")));
    if realm_mode {
        let token = if u.has_password {
            format!("{}:{}", u.username, u.password)
        } else {
            u.username.clone()
        };
        let realm_id = u.path.strip_prefix('/').unwrap_or(&u.path);
        let stun = query.all("stun");
        m.insert(
            "realm-opts".to_string(),
            build_realm_opts(&format!("https://{}", u.host), &token, realm_id, &stun),
        );
        let auth = query.get("auth");
        if !auth.is_empty() {
            m.insert("password".to_string(), YamlValue::str(auth));
        }
    } else {
        let auth = u.user_string();
        if !auth.is_empty() {
            m.insert("password".to_string(), YamlValue::str(auth));
        }
    }
    proxies.push(YamlValue::map(m));
}

fn looks_like_uuid(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() == 32 {
        return trimmed.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if trimmed.len() == 36 {
        let b = trimmed.as_bytes();
        return b[8] == b'-'
            && b[13] == b'-'
            && b[18] == b'-'
            && b[23] == b'-'
            && b.iter()
                .enumerate()
                .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit());
    }
    false
}

fn branch_tuic(
    line: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let u = parse_go_url(line);
    if !u.ok {
        return;
    }
    let query = u.query();
    let mut m = IndexMap::new();
    m.insert(
        "name".to_string(),
        YamlValue::str(unique_name(names, &u.fragment)),
    );
    m.insert("type".to_string(), YamlValue::str(scheme));
    m.insert("server".to_string(), YamlValue::str(u.hostname()));
    m.insert("port".to_string(), YamlValue::port(u.port()));
    m.insert("udp".to_string(), YamlValue::bool(true));
    if u.has_password {
        m.insert("uuid".to_string(), YamlValue::str(&u.username));
        m.insert("password".to_string(), YamlValue::str(&u.password));
    } else if looks_like_uuid(&u.username) {
        // TUIC v5 allows an empty password (`tuic://<uuid>@host:port?...`).
        m.insert("uuid".to_string(), YamlValue::str(&u.username));
        m.insert("password".to_string(), YamlValue::str(""));
    } else {
        m.insert("token".to_string(), YamlValue::str(&u.username));
    }
    let cc = query.get("congestion_control");
    if !cc.is_empty() {
        m.insert("congestion-controller".to_string(), YamlValue::str(cc));
    }
    let alpn = query.get("alpn");
    if !alpn.is_empty() {
        m.insert("alpn".to_string(), str_list_split(alpn, ','));
    }
    let sni = query.get("sni");
    if !sni.is_empty() {
        m.insert("sni".to_string(), YamlValue::str(sni));
    }
    if query.get("disable_sni") == "1" {
        m.insert("disable-sni".to_string(), YamlValue::bool(true));
    }
    if query.get("reduce_rtt") == "1" || parse_bool_go(query.get("reduce_rtt")) {
        m.insert("reduce-rtt".to_string(), YamlValue::bool(true));
    }
    let skip_cert = parse_bool_go(query.get("allow_insecure"))
        || parse_bool_go(query.get("allowInsecure"))
        || parse_bool_go(query.get("insecure"))
        || parse_bool_go(query.get("skip-cert-verify"));
    if skip_cert {
        m.insert("skip-cert-verify".to_string(), YamlValue::bool(true));
    }
    let fp = query.get("fingerprint");
    let pcs = query.get("pcs");
    let cert_fp = if !fp.is_empty() { fp } else { pcs };
    if !cert_fp.is_empty() {
        m.insert("fingerprint".to_string(), YamlValue::str(cert_fp));
    }
    let udp_relay_mode = query.get("udp_relay_mode");
    if !udp_relay_mode.is_empty() {
        m.insert(
            "udp-relay-mode".to_string(),
            YamlValue::str(udp_relay_mode),
        );
    }
    proxies.push(YamlValue::map(m));
}

fn branch_trojan(
    line: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let u = parse_go_url(line);
    if !u.ok {
        return;
    }
    let query = u.query();
    let mut m = IndexMap::new();
    m.insert(
        "name".to_string(),
        YamlValue::str(unique_name(names, &u.fragment)),
    );
    m.insert("type".to_string(), YamlValue::str(scheme));
    m.insert("server".to_string(), YamlValue::str(u.hostname()));
    m.insert("port".to_string(), YamlValue::port(u.port()));
    m.insert("password".to_string(), YamlValue::str(&u.username));
    m.insert("udp".to_string(), YamlValue::bool(true));

    // Recognize all three common skip-cert query keys (matching SubConverter.ets).
    let skip_cert = parse_bool_go(query.get("allowInsecure"))
        || parse_bool_go(query.get("insecure"))
        || parse_bool_go(query.get("skip-cert-verify"));
    m.insert("skip-cert-verify".to_string(), YamlValue::bool(skip_cert));

    let sni = query.get("sni");
    if !sni.is_empty() {
        m.insert("sni".to_string(), YamlValue::str(sni));
    }
    let alpn = query.get("alpn");
    if !alpn.is_empty() {
        m.insert("alpn".to_string(), str_list_split(alpn, ','));
    }
    let network = query.get("type").to_lowercase();
    if !network.is_empty() {
        m.insert("network".to_string(), YamlValue::str(network.clone()));
    }
    if network == "ws" {
        let mut headers = IndexMap::new();
        let mut ws_opts = IndexMap::new();
        headers.insert(
            "User-Agent".to_string(),
            YamlValue::str(rand_user_agent(&format!("{}{}", u.raw, scheme))),
        );
        let ws_host = query.get("host");
        if sni.is_empty() && !ws_host.is_empty() {
            headers.insert("Host".to_string(), YamlValue::str(ws_host));
        }
        let raw_path = query.get("path");
        ws_opts.insert("path".to_string(), YamlValue::str(raw_path));
        ws_opts.insert("headers".to_string(), YamlValue::map(headers));
        let clean_path = split_ws_path_early_data(raw_path, "ws", &mut ws_opts);
        ws_opts.insert("path".to_string(), YamlValue::str(clean_path));

        let early_data = query.get("ed");
        if !early_data.is_empty() {
            if let Some(med) = atoi_go(early_data) {
                ws_opts.insert("max-early-data".to_string(), YamlValue::num(med as f64));
                ws_opts.insert(
                    "early-data-header-name".to_string(),
                    YamlValue::str("Sec-WebSocket-Protocol"),
                );
            }
        }
        let early_data_header = query.get("eh");
        if !early_data_header.is_empty() {
            ws_opts.insert(
                "early-data-header-name".to_string(),
                YamlValue::str(early_data_header),
            );
        }
        m.insert("ws-opts".to_string(), YamlValue::map(ws_opts));
    } else if network == "grpc" {
        let mut grpc_opts = IndexMap::new();
        grpc_opts.insert(
            "grpc-service-name".to_string(),
            YamlValue::str(query.get("serviceName")),
        );
        m.insert("grpc-opts".to_string(), YamlValue::map(grpc_opts));
    }
    let fingerprint = query.get("fp");
    m.insert(
        "client-fingerprint".to_string(),
        YamlValue::str(if fingerprint.is_empty() {
            "chrome"
        } else {
            fingerprint
        }),
    );
    let pcs = query.get("pcs");
    if !pcs.is_empty() {
        m.insert("fingerprint".to_string(), YamlValue::str(pcs));
    }
    proxies.push(YamlValue::map(m));
}

fn branch_vless(
    line: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let mut u = parse_go_url(line);
    if !u.ok {
        return;
    }
    if let Some(decoded_host) = try_decode_base64(&u.host) {
        u.host = decode_utf8(&decoded_host.bytes);
    }
    let query = u.query();
    let mut m = IndexMap::new();
    if !handle_v_share_link(names, &u, scheme, &mut m) {
        return;
    }
    let flow = query.get("flow");
    if !flow.is_empty() {
        m.insert("flow".to_string(), YamlValue::str(flow.to_lowercase()));
    }
    let encryption = query.get("encryption");
    if !encryption.is_empty() {
        m.insert("encryption".to_string(), YamlValue::str(encryption));
    }
    proxies.push(YamlValue::map(m));
}

fn branch_vmess(
    line: &str,
    body: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let Some(dc_buf) = try_decode_base64(body) else {
        // Xray VMessAEAD share link
        let u = parse_go_url(line);
        if !u.ok {
            return;
        }
        let query = u.query();
        let mut m = IndexMap::new();
        if !handle_v_share_link(names, &u, scheme, &mut m) {
            return;
        }
        m.insert("alterId".to_string(), YamlValue::num(0.0));
        m.insert("cipher".to_string(), YamlValue::str("auto"));
        let encryption = query.get("encryption");
        if !encryption.is_empty() {
            m.insert("cipher".to_string(), YamlValue::str(encryption));
        }
        proxies.push(YamlValue::map(m));
        return;
    };

    // V2RayN-style base64 JSON
    let Ok(root) = serde_json::from_str::<JsonValue>(&decode_utf8(&dc_buf.bytes)) else {
        return;
    };
    let Some(values) = root.as_object() else {
        return;
    };
    let Some(JsonValue::String(ps)) = values.get("ps") else {
        return;
    };
    let name = unique_name(names, ps);
    let mut m = IndexMap::new();
    m.insert("name".to_string(), YamlValue::str(name));
    m.insert("type".to_string(), YamlValue::str(scheme));
    m.insert("server".to_string(), json_to_yaml_opt(values.get("add")));
    m.insert("port".to_string(), json_port_opt(values.get("port")));
    m.insert("uuid".to_string(), json_to_yaml_opt(values.get("id")));
    m.insert(
        "alterId".to_string(),
        match values.get("aid") {
            Some(aid) => json_to_yaml(aid),
            None => YamlValue::num(0.0),
        },
    );
    m.insert("udp".to_string(), YamlValue::bool(true));
    m.insert("xudp".to_string(), YamlValue::bool(true));
    m.insert("tls".to_string(), YamlValue::bool(false));
    m.insert("skip-cert-verify".to_string(), YamlValue::bool(false));

    m.insert("cipher".to_string(), YamlValue::str("auto"));
    if let Some(JsonValue::String(scy)) = values.get("scy") {
        if !scy.is_empty() {
            m.insert("cipher".to_string(), YamlValue::str(scy.clone()));
        }
    }
    if let Some(JsonValue::String(sni)) = values.get("sni") {
        if !sni.is_empty() {
            m.insert("servername".to_string(), YamlValue::str(sni.clone()));
        }
    }

    let mut network = String::new();
    if let Some(JsonValue::String(net)) = values.get("net") {
        network = net.to_lowercase();
        if network == "splithttp" {
            network = "xhttp".to_string();
        } else if let Some(JsonValue::String(type_field)) = values.get("type") {
            if type_field == "http" {
                network = "http".to_string();
            } else if network == "http" {
                network = "h2".to_string();
            }
        } else if network == "http" {
            network = "h2".to_string();
        }
        m.insert("network".to_string(), YamlValue::str(network.clone()));
    }

    if let Some(JsonValue::String(tls_field)) = values.get("tls") {
        let tls = tls_field.to_lowercase();
        if tls.ends_with("tls") {
            m.insert("tls".to_string(), YamlValue::bool(true));
        }
        if let Some(JsonValue::String(alpn)) = values.get("alpn") {
            m.insert("alpn".to_string(), str_list_split(alpn, ','));
        }
    }

    match network.as_str() {
        "http" => {
            let mut headers = IndexMap::new();
            let mut http_opts = IndexMap::new();
            if let Some(JsonValue::String(host)) = values.get("host") {
                if !host.is_empty() {
                    headers.insert(
                        "Host".to_string(),
                        YamlValue::list(vec![YamlValue::str(host.clone())]),
                    );
                }
            }
            http_opts.insert("path".to_string(), YamlValue::list(vec![YamlValue::str("/")]));
            if let Some(JsonValue::String(path)) = values.get("path") {
                if !path.is_empty() {
                    http_opts.insert(
                        "path".to_string(),
                        YamlValue::list(vec![YamlValue::str(path.clone())]),
                    );
                }
            }
            http_opts.insert("headers".to_string(), YamlValue::map(headers));
            m.insert("http-opts".to_string(), YamlValue::map(http_opts));
        }
        "h2" => {
            let mut h2_opts = IndexMap::new();
            h2_opts.insert("path".to_string(), YamlValue::str("/"));
            if let Some(JsonValue::String(path)) = values.get("path") {
                if !path.is_empty() {
                    h2_opts.insert("path".to_string(), YamlValue::str(path.clone()));
                }
            }
            if let Some(JsonValue::String(host)) = values.get("host") {
                if !host.is_empty() {
                    h2_opts.insert(
                        "host".to_string(),
                        YamlValue::list(vec![YamlValue::str(host.clone())]),
                    );
                }
            }
            m.insert("h2-opts".to_string(), YamlValue::map(h2_opts));
        }
        "ws" | "httpupgrade" => {
            let mut headers = IndexMap::new();
            let mut ws_opts = IndexMap::new();
            ws_opts.insert("path".to_string(), YamlValue::str("/"));
            if let Some(JsonValue::String(host)) = values.get("host") {
                if !host.is_empty() {
                    headers.insert("Host".to_string(), YamlValue::str(host.clone()));
                }
            }
            if let Some(JsonValue::String(path_raw)) = values.get("path") {
                if !path_raw.is_empty() {
                    let mut path = path_raw.clone();
                    let path_url = parse_go_url(&path);
                    let mut pq = path_url.query();
                    let early_data = pq.get("ed").to_string();
                    if !early_data.is_empty() {
                        if let Some(med) = atoi_go(&early_data) {
                            if network == "ws" {
                                ws_opts.insert(
                                    "max-early-data".to_string(),
                                    YamlValue::num(med as f64),
                                );
                                ws_opts.insert(
                                    "early-data-header-name".to_string(),
                                    YamlValue::str("Sec-WebSocket-Protocol"),
                                );
                            } else {
                                ws_opts.insert(
                                    "v2ray-http-upgrade-fast-open".to_string(),
                                    YamlValue::bool(true),
                                );
                            }
                            pq.del("ed");
                            let encoded = pq.encode();
                            path = if encoded.is_empty() {
                                path_url.path.clone()
                            } else {
                                format!("{}?{}", path_url.path, encoded)
                            };
                        }
                    }
                    let early_data_header = pq.get("eh").to_string();
                    if !early_data_header.is_empty() {
                        ws_opts.insert(
                            "early-data-header-name".to_string(),
                            YamlValue::str(early_data_header),
                        );
                    }
                    ws_opts.insert("path".to_string(), YamlValue::str(path));
                }
            }
            ws_opts.insert("headers".to_string(), YamlValue::map(headers));
            m.insert("ws-opts".to_string(), YamlValue::map(ws_opts));
        }
        "grpc" => {
            let mut grpc_opts = IndexMap::new();
            grpc_opts.insert(
                "grpc-service-name".to_string(),
                json_to_yaml_opt(values.get("path")),
            );
            m.insert("grpc-opts".to_string(), YamlValue::map(grpc_opts));
        }
        "xhttp" => {
            let mut xhttp_opts = IndexMap::new();
            if let Some(JsonValue::String(path)) = values.get("path") {
                if !path.is_empty() {
                    xhttp_opts.insert("path".to_string(), YamlValue::str(path.clone()));
                }
            }
            if let Some(JsonValue::String(host)) = values.get("host") {
                if !host.is_empty() {
                    xhttp_opts.insert("host".to_string(), YamlValue::str(host.clone()));
                }
            }
            if let Some(JsonValue::String(mode)) = values.get("mode") {
                if !mode.is_empty() {
                    xhttp_opts.insert("mode".to_string(), YamlValue::str(mode.clone()));
                }
            } else if let Some(JsonValue::String(type_field)) = values.get("type") {
                let lower = type_field.to_lowercase();
                if matches!(lower.as_str(), "auto" | "packet-up" | "stream-up" | "stream-one") {
                    xhttp_opts.insert("mode".to_string(), YamlValue::str(lower));
                }
            }
            if let Some(extra_val) = values.get("extra") {
                if extra_val.is_object() {
                    parse_xhttp_extra(extra_val, &mut xhttp_opts);
                } else if let Some(extra_str) = extra_val.as_str() {
                    if !extra_str.is_empty() {
                        if let Ok(parsed) = serde_json::from_str::<JsonValue>(extra_str) {
                            if parsed.is_object() {
                                parse_xhttp_extra(&parsed, &mut xhttp_opts);
                            }
                        }
                    }
                }
            }
            m.insert("xhttp-opts".to_string(), YamlValue::map(xhttp_opts));
        }
        _ => {}
    }

    proxies.push(YamlValue::map(m));
}

fn branch_ss(
    line: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let mut u = parse_go_url(line);
    if !u.ok {
        return;
    }
    let name = unique_name(names, &u.fragment);

    if u.port().is_empty() {
        let dc_buf = go_b64(&u.host, false, true);
        if !dc_buf.ok {
            return;
        }
        u = parse_go_url(&format!("ss://{}", decode_utf8(&dc_buf.bytes)));
        if !u.ok {
            return;
        }
    }

    let cipher_raw = u.username.clone();
    let mut cipher;
    let mut password;
    if u.has_password {
        cipher = cipher_raw;
        password = u.password.clone();
    } else {
        let first = go_b64(&cipher_raw, true, true);
        let bytes = if first.ok {
            first.bytes
        } else {
            go_b64(&cipher_raw, false, false).bytes
        };
        let decoded = decode_utf8(&bytes);
        let Some(idx) = decoded.find(':') else {
            return;
        };
        cipher = decoded[..idx].to_string();
        password = decoded[idx + 1..].to_string();
        if !verify_method(&cipher, &password) {
            let fallback = go_b64(&cipher_raw, false, true);
            let decoded_raw = decode_utf8(&fallback.bytes);
            if let Some(idx_raw) = decoded_raw.find(':') {
                cipher = decoded_raw[..idx_raw].to_string();
                password = decoded_raw[idx_raw + 1..].to_string();
            } else {
                cipher = decoded_raw;
                password = String::new();
            }
        }
    }

    let mut m = IndexMap::new();
    m.insert("name".to_string(), YamlValue::str(name));
    m.insert("type".to_string(), YamlValue::str(scheme));
    m.insert("server".to_string(), YamlValue::str(u.hostname()));
    m.insert("port".to_string(), YamlValue::port(u.port()));
    m.insert("cipher".to_string(), YamlValue::str(cipher));
    m.insert("password".to_string(), YamlValue::str(password));

    let query = u.query();
    m.insert("udp".to_string(), YamlValue::bool(true));
    if query.get("udp-over-tcp") == "true" || query.get("uot") == "1" {
        m.insert("udp-over-tcp".to_string(), YamlValue::bool(true));
    }
    let plugin = query.get("plugin");
    if plugin.contains(';') {
        let plugin_info = GoQuery::new(&format!("pluginName={}", plugin.replace(';', "&")));
        let plugin_name = plugin_info.get("pluginName");
        if plugin_name.contains(PLUGIN_OBFS) {
            m.insert("plugin".to_string(), YamlValue::str("obfs"));
            let mut opts = IndexMap::new();
            opts.insert("mode".to_string(), YamlValue::str(plugin_info.get("obfs")));
            opts.insert(
                "host".to_string(),
                YamlValue::str(plugin_info.get("obfs-host")),
            );
            m.insert("plugin-opts".to_string(), YamlValue::map(opts));
        } else if plugin_name.contains(PLUGIN_V2RAY) {
            let mut mode = plugin_info.get("mode");
            if mode.is_empty() {
                mode = plugin_info.get("obfs");
            }
            let mut host = plugin_info.get("host");
            if host.is_empty() {
                host = plugin_info.get("obfs-host");
            }
            m.insert("plugin".to_string(), YamlValue::str("v2ray-plugin"));
            let mut opts = IndexMap::new();
            opts.insert("mode".to_string(), YamlValue::str(mode));
            opts.insert("host".to_string(), YamlValue::str(host));
            opts.insert("path".to_string(), YamlValue::str(plugin_info.get("path")));
            opts.insert("tls".to_string(), YamlValue::bool(plugin.contains("tls")));
            m.insert("plugin-opts".to_string(), YamlValue::map(opts));
        }
    }
    proxies.push(YamlValue::map(m));
}

fn branch_ssr(
    body: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let Some(dc_buf) = try_decode_base64_padded_first(body) else {
        return;
    };
    let decoded = decode_utf8(&dc_buf.bytes);
    let Some(cut) = decoded.find("/?") else {
        return;
    };
    let before = &decoded[..cut];
    let after = &decoded[cut + 2..];
    let before_arr: Vec<&str> = before.split(':').collect();
    let [host, port, protocol, method, obfs, pass_b64] = before_arr.as_slice() else {
        return;
    };
    let password = decode_url_safe(&url_safe(pass_b64));

    let query = GoQuery::new(&url_safe(after));
    let remarks = decode_url_safe(query.get("remarks"));
    let name = unique_name(names, &remarks);
    let obfs_param = decode_url_safe(query.get("obfsparam"));
    let protocol_param = decode_url_safe(query.get("protoparam"));

    let mut m = IndexMap::new();
    m.insert("name".to_string(), YamlValue::str(name));
    m.insert("type".to_string(), YamlValue::str(scheme));
    m.insert("server".to_string(), YamlValue::str(*host));
    m.insert("port".to_string(), YamlValue::port(*port));
    m.insert("cipher".to_string(), YamlValue::str(*method));
    m.insert("password".to_string(), YamlValue::str(password));
    m.insert("obfs".to_string(), YamlValue::str(*obfs));
    m.insert("protocol".to_string(), YamlValue::str(*protocol));
    m.insert("udp".to_string(), YamlValue::bool(true));
    if !obfs_param.is_empty() {
        m.insert("obfs-param".to_string(), YamlValue::str(obfs_param));
    }
    if !protocol_param.is_empty() {
        m.insert(
            "protocol-param".to_string(),
            YamlValue::str(protocol_param),
        );
    }
    proxies.push(YamlValue::map(m));
}

fn branch_socks(
    line: &str,
    scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let u = parse_go_url(line);
    if !u.ok {
        return;
    }
    let server = u.hostname();
    if server.is_empty() {
        return;
    }
    let port_str = u.port();
    if port_str.is_empty() {
        return;
    }
    let remarks = if u.fragment.is_empty() {
        format!("{}:{}", server, port_str)
    } else {
        u.fragment.clone()
    };
    let name = unique_name(names, &remarks);
    let encode_str = u.user_string();
    let mut username = String::new();
    let mut password = String::new();
    if !encode_str.is_empty() {
        let decode_str = decode_base64_or_plain(&encode_str);
        let split_str: Vec<&str> = decode_str.split(':').collect();
        match split_str.as_slice() {
            [u_part, p_part] => {
                username = (*u_part).to_string();
                password = (*p_part).to_string();
            }
            [u_part, ..] => {
                username = (*u_part).to_string();
            }
            [] => {}
        }
    }
    let mut m = IndexMap::new();
    m.insert("name".to_string(), YamlValue::str(name));
    let proxy_type = match scheme {
        "socks" | "socks5" | "socks5h" => "socks5",
        "http" | "https" => "http",
        other => other,
    };
    m.insert("type".to_string(), YamlValue::str(proxy_type));
    m.insert("server".to_string(), YamlValue::str(server));
    m.insert("port".to_string(), YamlValue::port(port_str));
    m.insert("username".to_string(), YamlValue::str(username));
    m.insert("password".to_string(), YamlValue::str(password));
    m.insert("skip-cert-verify".to_string(), YamlValue::bool(true));
    if scheme == "https" {
        m.insert("tls".to_string(), YamlValue::bool(true));
    }
    proxies.push(YamlValue::map(m));
}

fn branch_anytls(
    line: &str,
    _scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let u = parse_go_url(line);
    if !u.ok {
        return;
    }
    let username = u.username.clone();
    let password = if u.has_password {
        u.password.clone()
    } else {
        username.clone()
    };
    let query = u.query();
    let server = u.hostname();
    if server.is_empty() {
        return;
    }
    let port_str = u.port();
    if port_str.is_empty() {
        return;
    }
    let sni = query.get("sni");
    let insecure_bool = query.get("insecure") == "1";
    let fingerprint = query.get("hpkp");

    let remarks = if u.fragment.is_empty() {
        format!("{}:{}", server, port_str)
    } else {
        u.fragment.clone()
    };
    let name = unique_name(names, &remarks);
    let mut m = IndexMap::new();
    m.insert("name".to_string(), YamlValue::str(name));
    m.insert("type".to_string(), YamlValue::str("anytls"));
    m.insert("server".to_string(), YamlValue::str(server));
    m.insert("port".to_string(), YamlValue::port(port_str));
    m.insert("username".to_string(), YamlValue::str(username));
    m.insert("password".to_string(), YamlValue::str(password));
    m.insert("sni".to_string(), YamlValue::str(sni));
    m.insert("fingerprint".to_string(), YamlValue::str(fingerprint));
    m.insert(
        "skip-cert-verify".to_string(),
        YamlValue::bool(insecure_bool),
    );
    m.insert("udp".to_string(), YamlValue::bool(true));
    proxies.push(YamlValue::map(m));
}

fn branch_mierus(
    line: &str,
    _scheme: &str,
    names: &mut HashMap<String, usize>,
    proxies: &mut Vec<YamlValue>,
) {
    let u = parse_go_url(line);
    if !u.ok {
        return;
    }
    let query = u.query();
    let server = u.hostname();
    if server.is_empty() {
        return;
    }
    let username = &u.username;
    let password = if u.has_password {
        u.password.as_str()
    } else {
        ""
    };

    let base_name = if !u.fragment.is_empty() {
        u.fragment.as_str()
    } else {
        let prof = query.get("profile");
        if !prof.is_empty() {
            prof
        } else {
            server
        }
    };
    let multiplexing = query.get("multiplexing");
    let handshake_mode = query.get("handshake-mode");
    let traffic_pattern = query.get("traffic-pattern");

    let port_list = query.all("port");
    let protocol_list = query.all("protocol");
    if port_list.is_empty() || port_list.len() != protocol_list.len() {
        return;
    }
    for (port, protocol) in port_list.iter().zip(protocol_list.iter()) {
        let name = unique_name(names, &format!("{}:{}/{}", base_name, port, protocol));
        let mut m = IndexMap::new();
        m.insert("name".to_string(), YamlValue::str(name));
        m.insert("type".to_string(), YamlValue::str("mieru"));
        m.insert("server".to_string(), YamlValue::str(server));
        m.insert("transport".to_string(), YamlValue::str(protocol.as_str()));
        m.insert("udp".to_string(), YamlValue::bool(true));
        m.insert("username".to_string(), YamlValue::str(username));
        m.insert("password".to_string(), YamlValue::str(password));
        if port.contains('-') {
            m.insert("port-range".to_string(), YamlValue::port(port.as_str()));
        } else {
            let Some(port_num) = atoi_go(port) else {
                continue;
            };
            m.insert("port".to_string(), YamlValue::num(port_num as f64));
        }
        if !multiplexing.is_empty() {
            m.insert("multiplexing".to_string(), YamlValue::str(multiplexing));
        }
        if !handshake_mode.is_empty() {
            m.insert("handshake-mode".to_string(), YamlValue::str(handshake_mode));
        }
        if !traffic_pattern.is_empty() {
            m.insert(
                "traffic-pattern".to_string(),
                YamlValue::str(traffic_pattern),
            );
        }
        proxies.push(YamlValue::map(m));
    }
}

// ════════════════════════════════════════════════════════════════════════════
// 10. Main Loop (`ConvertsV2Ray`)
// ════════════════════════════════════════════════════════════════════════════

fn convert_v2ray(text: &str) -> (Vec<YamlValue>, usize) {
    let data = decode_base64_or_plain(text);
    let mut proxies: Vec<YamlValue> = Vec::new();
    let mut names: HashMap<String, usize> = HashMap::new();
    let mut skipped: usize = 0;

    for raw in data.split('\n') {
        let line = trim_right_space_cr(raw);
        if line.is_empty() {
            continue;
        }
        let Some(cut) = line.find("://") else {
            skipped += 1;
            continue;
        };
        let scheme = line[..cut].to_lowercase();
        let body = &line[cut + 3..];
        let before = proxies.len();

        match scheme.as_str() {
            "hysteria" => branch_hysteria(line, &scheme, &mut names, &mut proxies),
            "hysteria2" | "hy2" | "hysteria2+realm" | "hy2+realm" => {
                branch_hysteria2(line, &scheme, &mut names, &mut proxies)
            }
            "tuic" => branch_tuic(line, &scheme, &mut names, &mut proxies),
            "trojan" => branch_trojan(line, &scheme, &mut names, &mut proxies),
            "vless" => branch_vless(line, &scheme, &mut names, &mut proxies),
            "vmess" => branch_vmess(line, body, &scheme, &mut names, &mut proxies),
            "ss" => branch_ss(line, &scheme, &mut names, &mut proxies),
            "ssr" => branch_ssr(body, &scheme, &mut names, &mut proxies),
            "socks" | "socks5" | "socks5h" | "http" | "https" => {
                branch_socks(line, &scheme, &mut names, &mut proxies)
            }
            "anytls" => branch_anytls(line, &scheme, &mut names, &mut proxies),
            "mierus" => branch_mierus(line, &scheme, &mut names, &mut proxies),
            _ => {}
        }

        if proxies.len() == before {
            skipped += 1;
        }
    }

    (proxies, skipped)
}

// ════════════════════════════════════════════════════════════════════════════
// 11. Unit Tests
// ════════════════════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use base64::Engine;

    fn parse_json_array(text: &str) -> Vec<JsonValue> {
        let json_str = convert_to_json(text);
        serde_json::from_str::<Vec<JsonValue>>(&json_str).expect("valid JSON array")
    }

    #[test]
    fn empty_blank_junk_and_oversized_inputs() {
        let empty = convert("");
        assert_eq!(empty.count, 0);
        assert_eq!(empty.skipped, 0);
        assert_eq!(empty.yaml, "");
        assert_eq!(empty.error, ERR_FORMAT_INVALID);

        let blank = convert("   \n\n  \r\n");
        assert_eq!(blank.count, 0);
        assert_eq!(blank.error, ERR_FORMAT_INVALID);

        let junk = convert("hello world\nnot-a-link\nss://!!!");
        assert_eq!(junk.count, 0);
        assert_eq!(junk.skipped, 3);
        assert_eq!(junk.error, ERR_FORMAT_INVALID);
        assert_eq!(convert_to_json("hello world"), "[]");
        assert_eq!(count("hello world"), 0);

        // Unsupported schemes (wireguard, snell, unknown) are ignored and counted as skipped.
        let unsupported = convert(
            "wireguard://privkey@1.2.3.4:51820?publickey=pub#WG\n\
             snell://psk@1.2.3.4:443?version=4#SN\n\
             unknown://a.b:1#U",
        );
        assert_eq!(unsupported.count, 0);
        assert_eq!(unsupported.skipped, 3);
        assert_eq!(unsupported.error, ERR_FORMAT_INVALID);

        // Very long single line must not panic.
        let long_line = "a".repeat(200_000);
        let res = convert(&long_line);
        assert_eq!(res.count, 0);
        assert_eq!(res.skipped, 1);
        assert_eq!(res.error, ERR_FORMAT_INVALID);
    }

    #[test]
    fn outcome_serializes_camel_case() {
        let out = convert("trojan://pw@t.example.com:443#T");
        let v = serde_json::to_value(&out).expect("serialize outcome");
        assert_eq!(v["count"], 1);
        assert_eq!(v["skipped"], 0);
        assert_eq!(v["error"], "");
        assert!(v["yaml"].as_str().unwrap().starts_with("proxies:\n  - name: T\n"));
    }

    #[test]
    fn ss_variants_and_2022_partial_fallback() {
        // Plain userinfo
        let plain = parse_json_array("ss://aes-256-gcm:pw123456@5.6.7.8:8388#SS-Plain");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0]["type"], "ss");
        assert_eq!(plain[0]["cipher"], "aes-256-gcm");
        assert_eq!(plain[0]["password"], "pw123456");
        assert_eq!(plain[0]["server"], "5.6.7.8");
        assert_eq!(plain[0]["port"], "8388");
        assert_eq!(plain[0]["udp"], true);

        // Base64 padded & unpadded userinfo
        let pad = parse_json_array("ss://YWVzLTI1Ni1nY206cHcxMjM0NTY=@1.2.3.4:8388#SS-B64");
        assert_eq!(pad[0]["cipher"], "aes-256-gcm");
        assert_eq!(pad[0]["password"], "pw123456");

        let nopad = parse_json_array("ss://YWVzLTEyOC1nY206cGFzcw@5.6.7.8:8388#SS-B64NP");
        assert_eq!(nopad[0]["cipher"], "aes-128-gcm");
        assert_eq!(nopad[0]["password"], "pass");

        // Whole-body base64
        let whole = parse_json_array(
            "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdzlAOS45LjkuOTo4NDQz#SS-Whole",
        );
        assert_eq!(whole[0]["server"], "9.9.9.9");
        assert_eq!(whole[0]["port"], "8443");
        assert_eq!(whole[0]["cipher"], "chacha20-ietf-poly1305");
        assert_eq!(whole[0]["password"], "pw9");

        // SS-2022 valid whole-body base64
        let ss2022 = parse_json_array(
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206WVdKalpHVm1aMmhwYW10c2JXNXZjQT09QDkuOS45Ljk6ODQ0Mw#SS-2022",
        );
        assert_eq!(ss2022[0]["cipher"], "2022-blake3-aes-128-gcm");
        assert_eq!(ss2022[0]["password"], "YWJjZGVmZ2hpamtsbW5vcA==");

        // SS-2022 invalid non-base64 password triggers Go quantum partial-decode fallback
        let partial = parse_json_array(
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206cGxhaW5wdw==@a.example.com:8388#ss-partial",
        );
        assert_eq!(partial[0]["cipher"], "2022-blake3-aes-128-gcm");
        assert_eq!(partial[0]["password"], "plainp");

        // Plugin obfs + udp-over-tcp
        let obfs = parse_json_array(
            "ss://YWVzLTEyOC1nY206cHc=@h1.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com&udp-over-tcp=true#SS-Obfs",
        );
        assert_eq!(obfs[0]["plugin"], "obfs");
        assert_eq!(obfs[0]["plugin-opts"]["mode"], "http");
        assert_eq!(obfs[0]["plugin-opts"]["host"], "bing.com");
        assert_eq!(obfs[0]["udp-over-tcp"], true);

        // Plugin v2ray-plugin
        let v2p = parse_json_array(
            "ss://YWVzLTEyOC1nY206cHc=@h2.example.com:8389?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bhost%3Dcdn.example.com%3Bpath%3D%2Fws%3Btls#SS-V2P",
        );
        assert_eq!(v2p[0]["plugin"], "v2ray-plugin");
        assert_eq!(v2p[0]["plugin-opts"]["mode"], "websocket");
        assert_eq!(v2p[0]["plugin-opts"]["host"], "cdn.example.com");
        assert_eq!(v2p[0]["plugin-opts"]["path"], "/ws");
        assert_eq!(v2p[0]["plugin-opts"]["tls"], true);
    }

    #[test]
    fn ssr_conversion() {
        let ssr = parse_json_array(
            "ssr://c3NyLmV4YW1wbGUuY29tOjgzODg6YXV0aF9hZXMxMjhfbWQ1OmFlcy0yNTYtY2ZiOnRsczEuMl90aWNrZXRfYXV0aDpjM055Y0dGemN3Lz9vYmZzcGFyYW09YjJKbWN5NWxlR0Z0Y0d4bExtTnZiUSZwcm90b3BhcmFtPU16STZZV0pqJnJlbWFya3M9VTFOU0lPaUtndWVDdVEmZ3JvdXA9WjNKdw",
        );
        assert_eq!(ssr.len(), 1);
        assert_eq!(ssr[0]["type"], "ssr");
        assert_eq!(ssr[0]["name"], "SSR 节点");
        assert_eq!(ssr[0]["server"], "ssr.example.com");
        assert_eq!(ssr[0]["port"], "8388");
        assert_eq!(ssr[0]["cipher"], "aes-256-cfb");
        assert_eq!(ssr[0]["protocol"], "auth_aes128_md5");
        assert_eq!(ssr[0]["obfs"], "tls1.2_ticket_auth");
        assert_eq!(ssr[0]["obfs-param"], "obfs.example.com");
        assert_eq!(ssr[0]["protocol-param"], "32:abc");
        assert_eq!(ssr[0]["password"], "ssrpass");
        assert_eq!(ssr[0]["udp"], true);
    }

    #[test]
    fn vmess_json_and_aead_variants() {
        // V2RayN JSON ws + tls + sni + alpn + ed=2048
        let vm_ws = parse_json_array(
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0tV1MiLCJhZGQiOiJ2MS5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItNDMzMy04NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjAiLCJuZXQiOiJ3cyIsInR5cGUiOiJub25lIiwiaG9zdCI6ImNkbi5leGFtcGxlLmNvbSIsInBhdGgiOiIvd3M/ZWQ9MjA0OCIsInRscyI6InRscyIsInNuaSI6InNuaS5leGFtcGxlLmNvbSIsImFscG4iOiJoMixodHRwLzEuMSIsInNjeSI6ImF1dG8ifQ==",
        );
        assert_eq!(vm_ws[0]["type"], "vmess");
        assert_eq!(vm_ws[0]["name"], "VM-WS");
        assert_eq!(vm_ws[0]["port"], "443");
        assert_eq!(vm_ws[0]["alterId"], "0");
        assert_eq!(vm_ws[0]["tls"], true);
        assert_eq!(vm_ws[0]["alpn"], serde_json::json!(["h2", "http/1.1"]));
        assert_eq!(vm_ws[0]["ws-opts"]["path"], "/ws");
        assert_eq!(vm_ws[0]["ws-opts"]["max-early-data"], 2048);
        assert_eq!(
            vm_ws[0]["ws-opts"]["early-data-header-name"],
            "Sec-WebSocket-Protocol"
        );
        assert_eq!(vm_ws[0]["ws-opts"]["headers"]["Host"], "cdn.example.com");

        // V2RayN JSON net=http -> h2, numeric port, missing aid defaults to 0
        let vm_h2 = parse_json_array(
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0tSDIiLCJhZGQiOiJ2Mi5leGFtcGxlLmNvbSIsInBvcnQiOjg0NDMsImlkIjoiYWFhYWFhYWEtYmJiYi00Y2NjLThkZGQtZWVlZWVlZWVlZWVlIiwibmV0IjoiaHR0cCIsInR5cGUiOiJub25lIiwiaG9zdCI6ImgyLmV4YW1wbGUuY29tIiwicGF0aCI6Ii9oMiIsInRscyI6InRscyIsInNjeSI6ImFlcy0xMjgtZ2NtIn0=",
        );
        assert_eq!(vm_h2[0]["network"], "h2");
        assert_eq!(vm_h2[0]["port"], 8443);
        assert_eq!(vm_h2[0]["alterId"], 0);
        assert_eq!(vm_h2[0]["h2-opts"]["path"], "/h2");
        assert_eq!(
            vm_h2[0]["h2-opts"]["host"],
            serde_json::json!(["h2.example.com"])
        );

        // V2RayN JSON httpupgrade + ed
        let vm_hu = parse_json_array(
            "vmess://eyJ2IjoiMiIsInBzIjoiVk0tSFUiLCJhZGQiOiJ2NC5leGFtcGxlLmNvbSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItNDMzMy04NDQ0LTU1NTU1NTU1NTU1NSIsIm5ldCI6Imh0dHB1cGdyYWRlIiwiaG9zdCI6Imh1LmV4YW1wbGUuY29tIiwicGF0aCI6Ii9odT9lZD0xMDI0IiwidGxzIjoidGxzIiwiYWxwbiI6ImgyIn0=",
        );
        assert_eq!(vm_hu[0]["network"], "httpupgrade");
        assert_eq!(vm_hu[0]["ws-opts"]["path"], "/hu");
        assert_eq!(vm_hu[0]["ws-opts"]["v2ray-http-upgrade-fast-open"], true);

        // V2RayN JSON missing ps -> dropped
        let no_ps = convert(
            "vmess://eyJ2IjoiMiIsImFkZCI6IngiLCJwb3J0IjoiMSIsImlkIjoiMTExMTExMTEtMjIyMi00MzMzLTg0NDQtNTU1NTU1NTU1NTU1In0=",
        );
        assert_eq!(no_ps.count, 0);
        assert_eq!(no_ps.skipped, 1);

        // VMess AEAD share link
        let aead = parse_json_array(
            "vmess://11111111-2222-4333-8444-555555555555@aead.example.com:443?encryption=auto&security=tls&sni=s.example.com&type=grpc&serviceName=gs&fp=chrome#VM-AEAD",
        );
        assert_eq!(aead[0]["alterId"], 0);
        assert_eq!(aead[0]["cipher"], "auto");
        assert_eq!(aead[0]["network"], "grpc");
        assert_eq!(aead[0]["grpc-opts"]["grpc-service-name"], "gs");
    }

    #[test]
    fn vless_reality_xhttp_xmux_download_settings_and_grpc() {
        // Reality + ws + ed + mlkem
        let vl_r = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@r.example.com:443?encryption=none&security=reality&sni=sni.example.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=ab12&support-x25519mlkem768=true&type=ws&host=hh.example.com&path=%2Fws&ed=2048#VL-R",
        );
        assert_eq!(vl_r[0]["type"], "vless");
        assert_eq!(vl_r[0]["tls"], true);
        assert_eq!(vl_r[0]["client-fingerprint"], "chrome");
        assert_eq!(
            vl_r[0]["reality-opts"]["public-key"],
            "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"
        );
        assert_eq!(vl_r[0]["reality-opts"]["short-id"], "ab12");
        assert_eq!(vl_r[0]["reality-opts"]["support-x25519mlkem768"], true);
        assert_eq!(vl_r[0]["ws-opts"]["max-early-data"], 2048);
        assert!(vl_r[0]["ws-opts"]["headers"]["User-Agent"]
            .as_str()
            .unwrap()
            .starts_with("Mozilla/5.0"));

        // xhttp + xmux + downloadSettings
        let extra = r#"{"headers":{"X-Test":"1"},"noGRPCHeader":true,"xPaddingBytes":"100-1000","xPaddingObfsMode":false,"sessionIDLength":32,"uplinkChunkSize":8192,"xmux":{"maxConnections":4,"hKeepAlivePeriod":30},"downloadSettings":{"address":"dl.example.com","port":8443,"security":"reality","tlsSettings":{"serverName":"dl.sni","fingerprint":"firefox","alpn":["h2"],"allowInsecure":true},"realitySettings":{"publicKey":"dlpk","shortId":"dlsid"},"xhttpSettings":{"path":"/dl","host":"dl.host","extra":{"xmux":{"maxConcurrency":"8"}}}}}"#;
        let line = format!(
            "vless://11111111-2222-4333-8444-555555555555@x.example.com:443?security=tls&type=xhttp&path=%2Fx&host=x.example.com&mode=packet-up&extra={}#VL-X",
            query_escape(extra)
        );
        let vl_x = parse_json_array(&line);
        let xopts = &vl_x[0]["xhttp-opts"];
        assert_eq!(vl_x[0]["network"], "xhttp");
        assert_eq!(xopts["mode"], "packet-up");
        assert_eq!(xopts["no-grpc-header"], true);
        assert_eq!(xopts["x-padding-bytes"], "100-1000");
        assert_eq!(xopts["x-padding-obfs-mode"], false);
        assert_eq!(xopts["session-length"], "32");
        assert_eq!(xopts["uplink-chunk-size"], 8192);
        assert_eq!(xopts["headers"]["X-Test"], "1");
        assert_eq!(xopts["reuse-settings"]["max-connections"], "4");
        assert_eq!(xopts["reuse-settings"]["h-keep-alive-period"], 30);
        let ds = &xopts["download-settings"];
        assert_eq!(ds["server"], "dl.example.com");
        assert_eq!(ds["port"], 8443);
        assert_eq!(ds["tls"], true);
        assert_eq!(ds["servername"], "dl.sni");
        assert_eq!(ds["client-fingerprint"], "firefox");
        assert_eq!(ds["alpn"], serde_json::json!(["h2"]));
        assert_eq!(ds["skip-cert-verify"], true);
        assert_eq!(ds["reality-opts"]["public-key"], "dlpk");
        assert_eq!(ds["reality-opts"]["short-id"], "dlsid");
        assert_eq!(ds["path"], "/dl");
        assert_eq!(ds["host"], "dl.host");
        assert_eq!(ds["reuse-settings"]["max-concurrency"], "8");

        // splithttp alias + string ranges + realitySettings.serverName/fingerprint
        let extra2 = r#"{"xPaddingBytes":256,"sessionTable":"Base62","sessionLength":"16-24","uplinkChunkSize":"2048-4096","scMaxEachPostBytes":"100000-1000000","scMinPostsIntervalMs":"20-50","downloadSettings":{"address":"dl2.example.com","port":8443,"security":"reality","realitySettings":{"serverName":"dl2.sni","fingerprint":"safari","publicKey":"dlpk2","shortId":"abcd"}}}"#;
        let line2 = format!(
            "vless://11111111-2222-4333-8444-555555555555@x.example.com:443?security=tls&type=splithttp&path=%2Fsh&host=sh.example.com&mode=stream-up&extra={}#VL-SH",
            query_escape(extra2)
        );
        let vl_sh = parse_json_array(&line2);
        assert_eq!(vl_sh[0]["network"], "xhttp");
        let sh_opts = &vl_sh[0]["xhttp-opts"];
        assert_eq!(sh_opts["x-padding-bytes"], "256");
        assert_eq!(sh_opts["session-table"], "Base62");
        assert_eq!(sh_opts["session-length"], "16-24");
        assert_eq!(sh_opts["uplink-chunk-size"], "2048-4096");
        assert_eq!(sh_opts["sc-max-each-post-bytes"], "100000-1000000");
        assert_eq!(sh_opts["sc-min-posts-interval-ms"], "20-50");
        assert_eq!(sh_opts["download-settings"]["servername"], "dl2.sni");
        assert_eq!(sh_opts["download-settings"]["client-fingerprint"], "safari");

        // VMess JSON with net=splithttp -> network=xhttp + xhttp-opts
        let vm_json = r#"{"v":"2","ps":"VM-SH","add":"vm.example.com","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"splithttp","type":"packet-up","host":"cdn.example.com","path":"/vmxh","tls":"tls","sni":"cdn.example.com"}"#;
        let vm_b64 = base64::engine::general_purpose::STANDARD.encode(vm_json.as_bytes());
        let vm_sh = parse_json_array(&format!("vmess://{vm_b64}"));
        assert_eq!(vm_sh[0]["network"], "xhttp");
        assert_eq!(vm_sh[0]["xhttp-opts"]["path"], "/vmxh");
        assert_eq!(vm_sh[0]["xhttp-opts"]["host"], "cdn.example.com");
        assert_eq!(vm_sh[0]["xhttp-opts"]["mode"], "packet-up");

        // grpc + flow lowercasing + packetEncoding=packet
        let vl_g = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@g.example.com:443?security=tls&flow=XTLS-RPRX-VISION&type=grpc&serviceName=gsvc&alpn=h2&packetEncoding=packet#VL-G",
        );
        assert_eq!(vl_g[0]["flow"], "xtls-rprx-vision");
        assert_eq!(vl_g[0]["packet-addr"], true);
        assert!(vl_g[0].get("xudp").is_none());
        assert_eq!(vl_g[0]["grpc-opts"]["grpc-service-name"], "gsvc");
    }

    #[test]
    fn trojan_hysteria_hysteria2_tuic_anytls_mierus_socks_http() {
        // Trojan with unencoded '/' in password + insecure=1
        let tj = parse_json_array(
            "trojan://mOP7HYb9Kkm3/E%2Bbj2HJjw@18.182.64.110:8888?insecure=1&sni=s.example.com#TJ-Slash",
        );
        assert_eq!(tj.len(), 1);
        assert_eq!(tj[0]["password"], "mOP7HYb9Kkm3/E+bj2HJjw");
        assert_eq!(tj[0]["server"], "18.182.64.110");
        assert_eq!(tj[0]["port"], "8888");
        assert_eq!(tj[0]["skip-cert-verify"], true);

        // Hysteria v1
        let hy = parse_json_array(
            "hysteria://hy.example.com:443?peer=p.example.com&obfs=xplus&alpn=h2,http%2F1.1&auth=abc&protocol=udp&up=100&down=200&insecure=1#HY",
        );
        assert_eq!(hy[0]["sni"], "p.example.com");
        assert_eq!(hy[0]["auth_str"], "abc");
        assert_eq!(hy[0]["alpn"], serde_json::json!(["h2", "http/1.1"]));
        assert_eq!(hy[0]["skip-cert-verify"], true);

        // Hysteria2 port hopping + default 443 + realm
        let hy2_ports = parse_json_array("hy2://authpw@h3.example.com:443,8443-8445/?sni=s.example.com#HY2-P");
        assert_eq!(hy2_ports[0]["type"], "hysteria2");
        assert_eq!(hy2_ports[0]["port"], "443");
        assert_eq!(hy2_ports[0]["ports"], "443,8443-8445");

        let hy2_realm = parse_json_array(
            "hysteria2+realm://realm-token@r.example.com:443/realm-1?stun=stun1.example.com&stun=stun2.example.com&auth=pw&sni=s.example.com#HY2-R",
        );
        assert_eq!(hy2_realm[0]["password"], "pw");
        assert_eq!(hy2_realm[0]["realm-opts"]["enable"], true);
        assert_eq!(
            hy2_realm[0]["realm-opts"]["server-url"],
            "https://r.example.com:443"
        );
        assert_eq!(hy2_realm[0]["realm-opts"]["realm-id"], "realm-1");
        assert_eq!(hy2_realm[0]["realm-opts"]["token"], "realm-token");
        assert_eq!(
            hy2_realm[0]["realm-opts"]["stun-servers"],
            serde_json::json!(["stun1.example.com", "stun2.example.com"])
        );

        // TUIC v5 & v4
        let tu5 = parse_json_array(
            "tuic://11111111-2222-4333-8444-555555555555:tpass@tu.example.com:443?congestion_control=bbr&alpn=h3&sni=s.example.com&disable_sni=1&udp_relay_mode=native#TU5",
        );
        assert_eq!(tu5[0]["uuid"], "11111111-2222-4333-8444-555555555555");
        assert_eq!(tu5[0]["password"], "tpass");
        assert_eq!(tu5[0]["congestion-controller"], "bbr");
        assert_eq!(tu5[0]["disable-sni"], true);
        assert_eq!(tu5[0]["udp-relay-mode"], "native");

        let tu4 = parse_json_array("tuic://tokentoken@tu2.example.com:443?sni=s.example.com#TU4");
        assert_eq!(tu4[0]["token"], "tokentoken");
        assert!(tu4[0].get("uuid").is_none());

        // AnyTLS with & without password
        let at1 = parse_json_array(
            "anytls://atuser:atpass@at.example.com:443?sni=s.example.com&insecure=1&hpkp=deadbeef#AT",
        );
        assert_eq!(at1[0]["username"], "atuser");
        assert_eq!(at1[0]["password"], "atpass");
        assert_eq!(at1[0]["fingerprint"], "deadbeef");
        assert_eq!(at1[0]["skip-cert-verify"], true);

        let at2 = parse_json_array("anytls://onlyuser@at2.example.com:8443#AT2");
        assert_eq!(at2[0]["username"], "onlyuser");
        assert_eq!(at2[0]["password"], "onlyuser");

        // Mierus multi-port & port-range
        let mi = parse_json_array(
            "mierus://muser:mpass@m.example.com?port=2090&protocol=TCP&port=9999&protocol=UDP&port=2090-2099&protocol=TCP#M",
        );
        assert_eq!(mi.len(), 3);
        assert_eq!(mi[0]["type"], "mieru");
        assert_eq!(mi[0]["name"], "M:2090/TCP");
        assert_eq!(mi[0]["port"], 2090);
        assert_eq!(mi[1]["name"], "M:9999/UDP");
        assert_eq!(mi[1]["port"], 9999);
        assert_eq!(mi[2]["name"], "M:2090-2099/TCP");
        assert_eq!(mi[2]["port-range"], "2090-2099");

        // Socks5 / HTTP / HTTPS
        let sh = parse_json_array(
            "socks5://c3U6c3A=@sk.example.com:1080#SK\n\
             socks5h://sk2.example.com:1080#SK2\n\
             http://hu:hp@ht.example.com:8080#HT\n\
             https://hts.example.com:443#HTS\n\
             http://noport.example.com#HT-NP",
        );
        assert_eq!(sh.len(), 4);
        assert_eq!(sh[0]["type"], "socks5");
        assert_eq!(sh[0]["username"], "su");
        assert_eq!(sh[0]["password"], "sp");
        assert_eq!(sh[1]["type"], "socks5");
        assert_eq!(sh[2]["type"], "http");
        assert_eq!(sh[3]["type"], "http");
        assert_eq!(sh[3]["tls"], true);
    }

    #[test]
    fn duplicate_names_unicode_emoji_and_base64_bundles() {
        // Duplicate names with CJK + Emoji
        let dup_input = [
            "trojan://pw@d1.example.com:443#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001",
            "trojan://pw@d2.example.com:443#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001",
            "trojan://pw@d3.example.com:443#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF%2001",
        ]
        .join("\n");
        let dups = parse_json_array(&dup_input);
        let names: Vec<&str> = dups
            .iter()
            .map(|n| n["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["🇭🇰 香港 01", "🇭🇰 香港 01-01", "🇭🇰 香港 01-02"]);

        // Failed vless line still consumes name counter before host/port validation
        let consumed = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@noport.example.com#Same\n\
             vless://11111111-2222-4333-8444-555555555555@ok.example.com:443#Same",
        );
        assert_eq!(consumed.len(), 1);
        assert_eq!(consumed[0]["name"], "Same-01");

        // Whole-body padded & raw base64 bundles
        let raw_bundle = "ss://YWVzLTI1Ni1nY206cHcx@1.1.1.1:8388#N1\r\n\r\ntrojan://pw2@2.2.2.2:443#N2\r\n";
        let b64_pad = STANDARD.encode(raw_bundle);
        let b64_raw = STANDARD_NO_PAD.encode(raw_bundle);
        assert_eq!(count(&b64_pad), 2);
        assert_eq!(count(&b64_raw), 2);
        assert_eq!(convert(&b64_pad).yaml, convert(&b64_raw).yaml);
    }

    #[test]
    fn yaml_formatting_and_quoting_contract() {
        let out = convert(
            "ss://aes-256-gcm:pw@1.2.3.4:8388#节点 A\n\
             trojan://pw@t.example.com:443#a: b \"c\" \\d\n\
             trojan://pw@t.example.com:443#12345\n\
             hysteria2://pw@h.example.com:443?alpn=h3,h2#true",
        );
        assert_eq!(out.count, 4);
        assert_eq!(out.skipped, 0);
        assert_eq!(out.error, "");
        assert!(out.yaml.starts_with("proxies:\n  - name: 节点 A\n"));
        assert!(out.yaml.contains("\n    type: ss\n"));
        assert!(out.yaml.contains("\n    port: 8388\n"));
        assert!(out.yaml.contains("  - name: \"a: b \\\"c\\\" \\\\d\"\n"));
        assert!(out.yaml.contains("  - name: \"12345\"\n"));
        assert!(out.yaml.contains("  - name: \"true\"\n"));
        assert!(out.yaml.contains("    alpn: [h3, h2]\n"));
        assert!(out.yaml.ends_with('\n'));
        assert!(!out.yaml.contains('\t'));
    }

    #[test]
    fn bad_port_and_bad_escape_are_rejected() {
        let out = convert(
            "trojan://pw@a.example.com:abc#badport\n\
             trojan://pw@a.example.com:443#a%b\n\
             trojan://pw@ok.example.com:443#good",
        );
        assert_eq!(out.count, 1);
        assert_eq!(out.skipped, 2);
        let parsed = parse_json_array(
            "trojan://pw@a.example.com:abc#badport\n\
             trojan://pw@a.example.com:443#a%b\n\
             trojan://pw@ok.example.com:443#good",
        );
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0]["name"], "good");
    }

    #[test]
    fn vless_and_trojan_ws_path_embedded_early_data() {
        let vl = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@edge.example.com:443?encryption=none&security=tls&sni=app.example.com&type=ws&host=app.example.com&path=%2Fvl-path%3Fed%3D2048#VL-ED",
        );
        assert_eq!(vl.len(), 1);
        assert_eq!(vl[0]["ws-opts"]["path"], "/vl-path");
        assert_eq!(vl[0]["ws-opts"]["max-early-data"], 2048);
        assert_eq!(vl[0]["ws-opts"]["early-data-header-name"], "Sec-WebSocket-Protocol");
        assert_eq!(vl[0]["ws-opts"]["headers"]["Host"], "app.example.com");

        let vl_keep = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@edge.example.com:443?security=tls&type=ws&host=app.example.com&path=%2Fvl%3Ffoo%3Dbar%26ed%3D1024%26eh%3DX-ED#VL-KEEP",
        );
        assert_eq!(vl_keep.len(), 1);
        assert_eq!(vl_keep[0]["ws-opts"]["path"], "/vl?foo=bar");
        assert_eq!(vl_keep[0]["ws-opts"]["max-early-data"], 1024);
        assert_eq!(vl_keep[0]["ws-opts"]["early-data-header-name"], "X-ED");

        let tj = parse_json_array(
            "trojan://secret@edge.example.com:443?security=tls&sni=app.example.com&type=ws&host=app.example.com&path=%2Ftr-path%3Fed%3D2048#TJ-ED",
        );
        assert_eq!(tj.len(), 1);
        assert_eq!(tj[0]["ws-opts"]["path"], "/tr-path");
        assert_eq!(tj[0]["ws-opts"]["max-early-data"], 2048);
        assert_eq!(tj[0]["ws-opts"]["early-data-header-name"], "Sec-WebSocket-Protocol");

        let tj_no_sni = parse_json_array(
            "trojan://secret@edge.example.com:443?type=ws&host=front.example.com&path=%2Ftr%3Fed%3D2048#TJ-HOST",
        );
        assert_eq!(tj_no_sni.len(), 1);
        assert_eq!(tj_no_sni[0]["ws-opts"]["path"], "/tr");
        assert_eq!(tj_no_sni[0]["ws-opts"]["headers"]["Host"], "front.example.com");
        assert_eq!(tj_no_sni[0]["ws-opts"]["max-early-data"], 2048);

        let vl_bad_ed = parse_json_array(
            "vless://11111111-2222-4333-8444-555555555555@edge.example.com:443?security=tls&type=ws&path=%2Fvl%3Fed%3Dabc#VL-BAD",
        );
        assert_eq!(vl_bad_ed.len(), 1);
        assert_eq!(vl_bad_ed[0]["ws-opts"]["path"], "/vl?ed=abc");
        assert!(vl_bad_ed[0]["ws-opts"].get("max-early-data").is_none());
    }
}
