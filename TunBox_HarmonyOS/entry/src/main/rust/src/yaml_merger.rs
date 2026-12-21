//! Subscription YAML Merge Engine.
//!
//! 1:1 production port of `entry/src/main/ets/commons/services/YamlMerger.ets`
//! (originally ported from upstream `subscription_yaml_merger.dart` & `bounded_yaml.dart`).
//!
//! Covers:
//! - Top-level section extraction / indentation normalization / section removal
//! - DNS `proxy-server-nameserver` and `nameserver-policy` extraction
//! - `proxies` item splitting (flow-map, standard block, and bare-hyphen block `-`)
//! - YAML block scalars (`|` / `>` with indent and chomping indicators)
//! - File-scoped anchors (`&anchor`), chained aliases (`*alias`) with cycle & depth guards,
//!   and merge keys (`<<`) including nested flow-map containers
//! - Structured protocol parsing (`ss`, `ssr`, `vless`, `vmess`, `trojan`, `hysteria2`, `anytls`)
//!   and safe relay passthrough for additional mihomo protocols
//! - Verbatim `rawTemplate` construction with key deduplication (top-level and nested maps)
//! - Cross-subscription fingerprint deduplication, previous-YAML name preservation,
//!   unique name suffixing (` (2)`, ` (3)`...), size/count limits, and `dialer-proxy`
//!   dependency & cycle resolution.

use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::fmt;
use std::sync::OnceLock;

/// Merge & parse resource limits (aligned with upstream `SubscriptionYamlMerger` / `MergeLimits`).
pub const MAX_MERGED_PROXY_NODES: usize = 10000;
pub const MAX_MERGE_SOURCES: usize = 1000;
pub const MAX_PROXY_FIELD_LENGTH: usize = 64 * 1024;
pub const MAX_PROXY_ITEM_BYTES: usize = 128 * 1024;
pub const MAX_MERGED_OUTPUT_BYTES: usize = 20 * 1024 * 1024;

const MAX_ALIAS_DEPTH: usize = 8;
const MAX_MERGE_DEPTH: usize = 8;
const MAX_DECODE_DEPTH: usize = 8;
const RAW_TEMPLATE_MAX_NEST_DEPTH: usize = 4;
const DIALER_PROXY_KEY: &str = "dialer-proxy";

const RELAY_TYPES: &[&str] = &[
    "tuic",
    "hysteria",
    "http",
    "socks5",
    "snell",
    "anytls",
    "naive",
    "shadowtls",
    "shadow-tls",
    "ssh",
    "mieru",
    "wireguard",
];

const STRUCTURED_TYPES: &[&str] = &[
    "ss",
    "ssr",
    "vless",
    "vmess",
    "trojan",
    "hysteria2",
    "anytls",
];

const ALPN_TYPES: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "hysteria2",
    "hysteria",
    "tuic",
    "anytls",
];

const RELAY_CREDENTIAL_TYPES: &[&str] = &[
    "tuic", "hysteria", "http", "socks5", "naive", "anytls",
];

const RELAY_BANDWIDTH_TYPES: &[&str] = &["hysteria"];

const SUPPORTED_KEYS: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "cipher",
    "password",
    "protocol",
    "protocol-param",
    "protocol_param",
    "obfs",
    "obfs-param",
    "obfs_param",
    "uuid",
    "alterId",
    "alter-id",
    "udp",
    "network",
    "tls",
    "servername",
    "sni",
    "skip-cert-verify",
    "flow",
    "client-fingerprint",
    "reality-opts",
    "ws-opts",
    "grpc-opts",
    "up",
    "down",
    "upmbps",
    "downmbps",
    "alpn",
    "obfs-password",
    "fingerprint",
    "ws-path",
    "ws-host",
    "ws-headers",
];

const RAW_TEMPLATE_STRIP_KEYS: &[&str] = &[
    "name",
    "uuid",
    "password",
    "protocol-param",
    "protocol_param",
    "obfs-param",
    "obfs_param",
    "obfs-password",
];

const TOP_LEVEL_KEYS: &[&str] = &[
    "proxies",
    "proxy-groups",
    "proxy-providers",
    "rules",
    "rule-providers",
    "sub-rules",
    "dns",
    "hosts",
    "tun",
    "sniffer",
    "experimental",
    "profile",
    "authentication",
    "listeners",
    "interface-name",
    "geox-url",
    "geodata-mode",
    "geodata-loader",
    "geosite-matcher",
    "external-controller",
    "external-controller-cors",
    "external-controller-tls",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "mixed-port",
    "mixed-port-range",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "allow-lan",
    "bind-address",
    "mode",
    "log-level",
    "ipv6",
    "disable-ipv6",
    "secret",
    "unified-delay",
    "tcp-concurrent",
    "udp-timeout",
    "global-client-fingerprint",
    "find-process-mode",
    "keep-alive-interval",
    "keep-alive-idle",
    "routing-mark",
    "cfw-latency-url",
    "cfw-bypass",
    "etag-support",
    "iptables",
];

/// Single merged proxy node holding whitelisted structured fields, extra mihomo options,
/// and optional verbatim flow-map template.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct MergedProxy {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub server: String,
    pub port: i32,
    pub cipher: String,
    pub password: String,
    pub protocol: String,
    pub protocol_param: String,
    pub obfs: String,
    pub obfs_param: String,
    pub uuid: String,
    pub alter_id: i32,
    pub udp: bool,
    pub network: String,
    pub tls: bool,
    pub servername: String,
    pub skip_cert_verify: bool,
    pub flow: String,
    pub client_fingerprint: String,
    pub cert_fingerprint: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub ws_path: String,
    pub ws_host: String,
    pub grpc_service_name: String,
    pub hy_up: String,
    pub hy_down: String,
    pub alpn_list: String,
    pub extra_opts: String,
    pub raw_template: String,
}

impl Default for MergedProxy {
    fn default() -> Self {
        Self {
            name: String::new(),
            proxy_type: "ss".to_string(),
            server: String::new(),
            port: 0,
            cipher: String::new(),
            password: String::new(),
            protocol: String::new(),
            protocol_param: String::new(),
            obfs: String::new(),
            obfs_param: String::new(),
            uuid: String::new(),
            alter_id: 0,
            udp: false,
            network: String::new(),
            tls: false,
            servername: String::new(),
            skip_cert_verify: false,
            flow: String::new(),
            client_fingerprint: String::new(),
            cert_fingerprint: String::new(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            ws_path: String::new(),
            ws_host: String::new(),
            grpc_service_name: String::new(),
            hy_up: String::new(),
            hy_down: String::new(),
            alpn_list: String::new(),
            extra_opts: String::new(),
            raw_template: String::new(),
        }
    }
}

/// Diagnostic skip/limit/dialer counters collected during a merge run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MergeStats {
    pub skipped_unsupported: usize,
    pub skipped_types: IndexMap<String, usize>,
    pub skipped_limit: usize,
    pub skipped_limit_reasons: IndexMap<String, usize>,
    pub skipped_dialer_reasons: IndexMap<String, usize>,
}

/// Output of `merge`: deduplicated proxy list plus merge diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MergeOutput {
    pub proxies: Vec<MergedProxy>,
    pub stats: MergeStats,
}

/// Output of `parse_all_proxies`: single-pass parse without cross-thread `LAST_ANCHORS`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ParseAllProxiesOutput {
    pub total_groups: usize,
    pub proxies: Vec<MergedProxy>,
    pub stats: MergeStats,
}

/// Error returned by YAML parsing / merging operations.
///
/// - `Merge`: global limit or fatal merge error (aborts the merge).
/// - `Node`: single-node format, required-field, or per-node limit error (skipped during merge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlError {
    Merge(String),
    Node(String),
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            YamlError::Merge(msg) | YamlError::Node(msg) => write!(f, "{}", msg),
        }
    }
}

impl std::error::Error for YamlError {}

// Thread-local anchor cache populated by `proxy_item_groups` so callers that invoke
// `proxy_item_groups(yaml)` followed by standalone `parse_proxy_item(&group)` preserve
// file-scoped anchor/alias resolution without global mutable state across threads.
thread_local! {
    static LAST_ANCHORS: RefCell<IndexMap<String, String>> = RefCell::new(IndexMap::new());
}

// ────────────────────────── Compiled Regex Helpers ──────────────────────────

fn re_top_level_key() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*:").ok())
        .as_ref()
}

fn re_strip_anchor() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^&[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}[ \t]*").ok())
        .as_ref()
}

fn re_strip_tag() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^!{1,2}[A-Za-z0-9_:-]*[ \t]*").ok())
        .as_ref()
}

fn re_alias_prefix() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\*([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})").ok())
        .as_ref()
}

/// Anchor definition regex rewritten without lookahead (`regex` crate does not support `(?=...)`).
/// Captures the anchor name in group 1; callers advance `from` to `group1.end()` so the
/// trailing delimiter remains available for the next anchor scan.
fn re_anchor_def() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:^|[ \t\r\n,\{\[\(\-])&([A-Za-z0-9_][A-Za-z0-9_.-]{0,63})(?:[ \t\r\n,\}\]]|$)",
        )
        .ok()
    })
    .as_ref()
}

fn re_peek_type() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:^|[ \t\r\n,\{-])type[ \t\r\n]*:[ \t\r\n]*["']?([A-Za-z][A-Za-z0-9._-]{0,31})"#).ok()
    })
    .as_ref()
}

fn re_header_host() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[Hh][Oo][Ss][Tt][ \t\r\n]*[:=][ \t\r\n]*(.+)$").ok())
        .as_ref()
}

// ────────────────────────── Utility Helpers ──────────────────────────

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Count leading whitespace characters (mirrors `line.length - line.trimStart().length`
/// safely without relying on UTF-16 code units or byte slicing).
fn leading_ws_count(line: &str) -> usize {
    let trimmed = line.trim_start();
    line.chars().count().saturating_sub(trimmed.chars().count())
}

/// Return the slice of `s` starting after `skip_chars` Unicode scalar values.
fn slice_chars_from(s: &str, skip_chars: usize) -> &str {
    if skip_chars == 0 {
        return s;
    }
    match s.char_indices().nth(skip_chars) {
        Some((byte_idx, _)) => &s[byte_idx..],
        None => "",
    }
}

/// Strip leading `-` followed by one or more whitespace characters (matches `/^-\s+/`).
fn strip_leading_dash_ws(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('-') {
        let trimmed = rest.trim_start();
        if trimmed.len() < rest.len() {
            return trimmed;
        }
    }
    s
}

fn is_ascii_digits(s: &str, min_len: usize, max_len: usize) -> bool {
    let len = s.len();
    len >= min_len && len <= max_len && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_yaml_number(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    if bytes[i] == b'-' {
        i += 1;
        if i >= bytes.len() {
            return false;
        }
    }
    let int_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == int_start {
        return false;
    }
    if i < bytes.len() {
        if bytes[i] != b'.' {
            return false;
        }
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start || i != bytes.len() {
            return false;
        }
    }
    true
}

fn is_emit_extra_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 25 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_safe_flow_container_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '_' | ' '
                | '\t'
                | '.'
                | ','
                | ':'
                | '/'
                | '='
                | '-'
                | '+'
                | '"'
                | '\''
                | '('
                | ')'
                | ';'
                | '%'
                | '<'
                | '>'
                | '!'
                | '@'
                | '^'
                | '&'
                | '*'
                | '?'
                | '~'
        )
}

fn relay_credential_slot(key: &str) -> Option<&'static str> {
    match key {
        "password" => Some("password"),
        "uuid" => Some("uuid"),
        "auth-str" | "auth_str" | "auth" => Some("password"),
        "up" | "upmbps" => Some("up"),
        "down" | "downmbps" => Some("down"),
        "protocol" => Some("protocol"),
        _ => None,
    }
}

fn note_skipped_type(stats: &mut MergeStats, type_text: &str) {
    stats.skipped_unsupported += 1;
    let trimmed = type_text.trim();
    let key = if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    };
    if let Some(count) = stats.skipped_types.get_mut(&key) {
        *count += 1;
    } else if stats.skipped_types.len() < 12 {
        stats.skipped_types.insert(key, 1);
    }
}

fn note_limit_skip(stats: &mut MergeStats, reason: &str) {
    stats.skipped_limit += 1;
    let text = truncate_chars(reason, 80);
    if text.is_empty() {
        return;
    }
    if let Some(count) = stats.skipped_limit_reasons.get_mut(&text) {
        *count += 1;
    } else if stats.skipped_limit_reasons.len() < 12 {
        stats.skipped_limit_reasons.insert(text, 1);
    }
}

fn note_dialer_reason(stats: &mut MergeStats, reason: &str) {
    let text = truncate_chars(reason, 80);
    if text.is_empty() {
        return;
    }
    if let Some(count) = stats.skipped_dialer_reasons.get_mut(&text) {
        *count += 1;
    } else if stats.skipped_dialer_reasons.len() < 12 {
        stats.skipped_dialer_reasons.insert(text, 1);
    }
}

fn json_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

// ────────────────────────── Section & Sequence Helpers ──────────────────────────

/// Read `name` fields of sequence items in a top-level section without interpreting proxy protocols.
pub fn sequence_item_names(yaml: &str, section: &str) -> Vec<String> {
    let mut out = Vec::new();
    let anchors = collect_anchors_from_yaml(yaml);
    let lines = normalized_section_lines(yaml, section);
    for (i, line) in lines.iter().enumerate() {
        if !line.starts_with("  -") {
            continue;
        }
        let first = line[3..].trim();
        if first.starts_with('{') {
            if let Some(end) = first.rfind('}') {
                if end >= 1 {
                    if let Ok(fields) = split_flow_map(&first[1..end]) {
                        for field in fields {
                            if let Some(colon) = find_unquoted_colon(&field) {
                                if decode_scalar(&field[..colon], &anchors).ok().as_deref()
                                    == Some("name")
                                {
                                    if let Ok(val) = decode_scalar(&field[colon + 1..], &anchors) {
                                        out.push(val);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            let mut fields: Vec<&str> = vec![first];
            let mut j = i + 1;
            while j < lines.len() && !lines[j].starts_with("  -") {
                if lines[j].starts_with("    ") && !lines[j].starts_with("     ") {
                    fields.push(lines[j].trim());
                }
                j += 1;
            }
            for field in fields {
                if let Some(colon) = find_unquoted_colon(field) {
                    if decode_scalar(&field[..colon], &anchors).ok().as_deref() == Some("name") {
                        if let Ok(val) = decode_scalar(&field[colon + 1..], &anchors) {
                            out.push(val);
                        }
                    }
                }
            }
        }
    }
    out
}

/// Extract a top-level YAML section and normalize its base indentation to 2 spaces.
pub fn extract_section(yaml: &str, section_name: &str) -> String {
    normalized_section_lines(yaml, section_name).join("\n")
}

// ────────────────────────── Subscription DNS Extraction ──────────────────────────

/// Extract up to 8 deduplicated upstream DNS servers from `dns.proxy-server-nameserver`.
pub fn extract_dns_proxy_servers(dns_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: IndexSet<String> = IndexSet::new();
    for raw in dns_scalar_values(dns_text, "proxy-server-nameserver") {
        let v = unquote_yaml_scalar(&raw);
        if v.is_empty() || v.len() > 512 || seen.contains(&v) {
            continue;
        }
        if out.len() >= 8 {
            break;
        }
        seen.insert(v.clone());
        out.push(v);
    }
    out
}

/// Extract up to 64 deduplicated `[suffix, upstream]` policy pairs from
/// `dns.nameserver-policy` and `dns.proxy-server-nameserver-policy`.
pub fn extract_dns_policy_pairs(dns_text: &str) -> Vec<[String; 2]> {
    let mut out = Vec::new();
    let mut seen: IndexSet<String> = IndexSet::new();
    let keys = ["nameserver-policy", "proxy-server-nameserver-policy"];
    for key in keys {
        for pair in dns_policy_entries(dns_text, key) {
            let suffix = unquote_yaml_scalar(&pair[0]).trim().to_string();
            let server = unquote_yaml_scalar(&pair[1]).trim().to_string();
            if suffix.is_empty()
                || suffix.len() > 253
                || server.is_empty()
                || server.len() > 512
            {
                continue;
            }
            let id = format!("{}\0{}", suffix, server);
            if seen.contains(&id) {
                continue;
            }
            if out.len() >= 64 {
                return out;
            }
            seen.insert(id);
            out.push([suffix, server]);
        }
    }
    out
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let v = raw.trim();
    if v.len() >= 2
        && ((v.starts_with('\'') && v.ends_with('\'')) || (v.starts_with('"') && v.ends_with('"')))
    {
        return v[1..v.len() - 1].to_string();
    }
    v.to_string()
}

fn indent_of(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ' || b == b'\t').count()
}

fn dns_key_index(lines: &[&str], key: &str) -> Option<usize> {
    let prefix = format!("{}:", key);
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let indent = indent_of(line);
        if indent < 2 {
            continue;
        }
        let text = &line[indent..];
        if !text.starts_with(&prefix) {
            continue;
        }
        let rest = &text[prefix.len()..];
        if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
            continue;
        }
        return Some(i);
    }
    None
}

fn match_close(text: &str, open_idx: usize) -> usize {
    let Some(slice) = text.get(open_idx..) else {
        return text.len();
    };
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    for (rel_idx, ch) in slice.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch == '[' || ch == '{' {
            depth += 1;
            continue;
        }
        if ch == ']' || ch == '}' {
            depth -= 1;
            if depth == 0 {
                return open_idx + rel_idx;
            }
        }
    }
    text.len()
}

fn split_flow(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    let mut start: usize = 0;
    for (idx, ch) in text.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch == '[' || ch == '{' {
            depth += 1;
            continue;
        }
        if ch == ']' || ch == '}' {
            depth -= 1;
            continue;
        }
        if ch == ',' && depth == 0 {
            let piece = text[start..idx].trim();
            if !piece.is_empty() {
                out.push(piece.to_string());
            }
            start = idx + 1;
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn split_map_entry(entry: &str) -> [String; 2] {
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    for (idx, ch) in entry.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch == '[' || ch == '{' {
            depth += 1;
            continue;
        }
        if ch == ']' || ch == '}' {
            depth -= 1;
            continue;
        }
        if ch == ':' && depth == 0 {
            return [
                entry[..idx].trim().to_string(),
                entry[idx + 1..].trim().to_string(),
            ];
        }
    }
    [entry.trim().to_string(), String::new()]
}

fn dns_scalar_values(dns_text: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lines: Vec<&str> = dns_text.split('\n').collect();
    let Some(idx) = dns_key_index(&lines, key) else {
        return out;
    };
    let line = lines[idx].strip_suffix('\r').unwrap_or(lines[idx]);
    let indent = indent_of(line);
    let rest = line[indent + key.len() + 1..].trim();
    if !rest.is_empty() {
        if rest.starts_with('[') {
            let close = match_close(rest, 0);
            for item in split_flow(&rest[1..close]) {
                out.push(item);
            }
            return out;
        }
        if !rest.starts_with('{') {
            out.push(rest.to_string());
        }
        return out;
    }
    for raw in &lines[idx + 1..] {
        let cur = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = cur.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cur_indent = indent_of(cur);
        if cur_indent <= indent {
            break;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "-" {
            out.push(String::new());
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("- ") {
            out.push(val.trim().to_string());
            continue;
        }
        break;
    }
    out
}

fn dns_policy_entries(dns_text: &str, key: &str) -> Vec<[String; 2]> {
    let mut out = Vec::new();
    let lines: Vec<&str> = dns_text.split('\n').collect();
    let Some(idx) = dns_key_index(&lines, key) else {
        return out;
    };
    let line = lines[idx].strip_suffix('\r').unwrap_or(lines[idx]);
    let indent = indent_of(line);
    let rest = line[indent + key.len() + 1..].trim();
    if rest.starts_with('{') {
        let close = match_close(rest, 0);
        for entry in split_flow(&rest[1..close]) {
            let pair = split_map_entry(&entry);
            if pair[0].is_empty() {
                continue;
            }
            push_policy_values(&mut out, &pair[0], &pair[1]);
        }
        return out;
    }
    let mut current_key = String::new();
    let mut key_indent: Option<usize> = None;
    for raw in &lines[idx + 1..] {
        let cur = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = cur.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cur_indent = indent_of(cur);
        if cur_indent <= indent {
            break;
        }
        let is_item = trimmed.starts_with("- ") || trimmed == "-";
        if !is_item {
            let expected = *key_indent.get_or_insert(cur_indent);
            if cur_indent == expected {
                let [k, v] = split_map_entry(trimmed);
                current_key = k;
                if !v.is_empty() {
                    push_policy_values(&mut out, &current_key, &v);
                }
                continue;
            }
            break;
        }
        if current_key.is_empty() {
            continue;
        }
        let val = if trimmed == "-" {
            ""
        } else {
            trimmed[2..].trim()
        };
        push_policy_values(&mut out, &current_key, val);
    }
    out
}

fn push_policy_values(out: &mut Vec<[String; 2]>, raw_key: &str, raw_value: &str) {
    let suffix = unquote_yaml_scalar(raw_key);
    if suffix.is_empty() {
        return;
    }
    let value = raw_value.trim();
    if value.is_empty() {
        return;
    }
    if value.starts_with('[') {
        let close = match_close(value, 0);
        for item in split_flow(&value[1..close]) {
            out.push([suffix.clone(), item]);
        }
        return;
    }
    let unquoted = unquote_yaml_scalar(value);
    if !unquoted.is_empty() {
        out.push([suffix, unquoted]);
    }
}

/// Remove a top-level YAML section, leaving all other lines untouched in original order.
pub fn remove_section(yaml: &str, section_name: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let mut in_section = false;
    let prefix = format!("{}:", section_name);
    for raw in yaml.split('\n') {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        if !line.starts_with(' ') && !line.starts_with('\t') {
            let trimmed = line.trim();
            if trimmed.starts_with(&prefix) {
                in_section = true;
                continue;
            }
            if in_section
                && !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && !trimmed.starts_with("- ")
            {
                in_section = false;
            }
        }
        if !in_section {
            out.push(line);
        }
    }
    out.join("\n")
}

fn top_level_key_of(trimmed: &str) -> String {
    re_top_level_key()
        .and_then(|re| re.captures(trimmed))
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default()
}

fn is_top_level_key_line(trimmed: &str) -> bool {
    if trimmed.starts_with("- ") || trimmed == "-" {
        return false;
    }
    if trimmed.starts_with("<<") || trimmed.starts_with("...") || trimmed.starts_with("---") {
        return false;
    }
    !top_level_key_of(trimmed).is_empty()
}

fn is_anchor_definition_line(trimmed: &str) -> bool {
    match trimmed.find(':') {
        Some(idx) if idx > 0 => trimmed[idx + 1..].trim().starts_with('&'),
        _ => false,
    }
}

fn section_lines(yaml: &str, section_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_section = false;
    let prefix = format!("{}:", section_name);
    for raw in yaml.split('\n') {
        let mut line = raw.strip_suffix('\r').unwrap_or(raw);
        line = line.strip_prefix('\u{FEFF}').unwrap_or(line);
        if !line.starts_with(' ') && !line.starts_with('\t') {
            let trimmed = line.trim();
            if trimmed.starts_with(&prefix) {
                in_section = true;
                continue;
            }
            if in_section && !trimmed.is_empty() && !trimmed.starts_with('#') {
                let sequence_item = trimmed.starts_with("- ") || trimmed == "-";
                if !sequence_item {
                    if !is_top_level_key_line(trimmed) {
                        continue;
                    }
                    let key = top_level_key_of(trimmed);
                    if key == "<<" || is_anchor_definition_line(trimmed) {
                        continue;
                    }
                    if TOP_LEVEL_KEYS.contains(&key.as_str()) {
                        break;
                    }
                    break;
                }
            }
        }
        if in_section {
            out.push(line.to_string());
        }
    }
    out
}

fn normalized_section_lines(yaml: &str, section_name: &str) -> Vec<String> {
    let section = section_lines(yaml, section_name);
    let mut min_indent: usize = 999;
    let mut list_indent: usize = 999;
    for line in &section {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_ws_count(line);
        if indent < min_indent {
            min_indent = indent;
        }
        if (trimmed.starts_with("- ") || trimmed == "-") && indent < list_indent {
            list_indent = indent;
        }
    }
    if list_indent != 999 {
        min_indent = list_indent;
    }
    if min_indent == 999 {
        min_indent = 0;
    }
    let mut out = Vec::new();
    for line in &section {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let indent = leading_ws_count(line);
        let delta = (indent as isize) - (min_indent as isize);
        let pad_len = (delta + 2).max(0) as usize;
        let mut normalized = String::with_capacity(pad_len + trimmed.len());
        for _ in 0..pad_len {
            normalized.push(' ');
        }
        normalized.push_str(trimmed);
        out.push(normalized);
    }
    out
}

fn is_bare_sequence_item(lines: &[String], idx: usize) -> bool {
    let line = &lines[idx];
    if !line.starts_with("  ") || line.starts_with("   ") || line.trim() != "-" {
        return false;
    }
    let base_indent = leading_ws_count(line);
    for next in &lines[idx + 1..] {
        if next.trim().is_empty() {
            continue;
        }
        return leading_ws_count(next) > base_indent;
    }
    false
}

fn proxy_item_groups_only(yaml: &str) -> Vec<Vec<String>> {
    let lines = normalized_section_lines(yaml, "proxies");
    let mut items: Vec<Vec<String>> = Vec::new();
    let mut current: Option<Vec<String>> = None;
    for (idx, line) in lines.iter().enumerate() {
        if line.starts_with("  - ") || is_bare_sequence_item(&lines, idx) {
            if let Some(prev) = current.take() {
                items.push(prev);
            }
            current = Some(vec![line.clone()]);
        } else if let Some(ref mut cur) = current {
            cur.push(line.clone());
        }
    }
    if let Some(prev) = current {
        items.push(prev);
    }
    items
}

/// Split the `proxies:` section into per-item line groups and cache file-scoped anchors
/// for subsequent `parse_proxy_item` calls on the same thread.
pub fn proxy_item_groups(yaml: &str) -> Vec<Vec<String>> {
    let anchors = collect_anchors_from_yaml(yaml);
    LAST_ANCHORS.with(|cell| {
        *cell.borrow_mut() = anchors;
    });
    proxy_item_groups_only(yaml)
}

// ────────────────────────── Flow / Quote Scanners ──────────────────────────

fn split_top_level(content: &str, separator: char) -> Result<Vec<String>, YamlError> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut brace_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut chars = content.chars().peekable();

    while let Some(ch) = chars.next() {
        if quote == Some('"') && escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            current.push(ch);
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                if q == '\'' && chars.peek() == Some(&'\'') {
                    if let Some(next_q) = chars.next() {
                        current.push(next_q);
                    }
                } else {
                    quote = None;
                }
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            current.push(ch);
        } else if ch == '{' {
            brace_depth += 1;
            current.push(ch);
        } else if ch == '}' {
            if brace_depth <= 0 {
                return Err(YamlError::Node(
                    "代理节点包含多余的右花括号".to_string(),
                ));
            }
            brace_depth -= 1;
            current.push(ch);
        } else if ch == '[' {
            bracket_depth += 1;
            current.push(ch);
        } else if ch == ']' {
            if bracket_depth <= 0 {
                return Err(YamlError::Node(
                    "代理节点包含多余的右方括号".to_string(),
                ));
            }
            bracket_depth -= 1;
            current.push(ch);
        } else if ch == separator && brace_depth == 0 && bracket_depth == 0 {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }

    if quote.is_some() || escaped || brace_depth != 0 || bracket_depth != 0 {
        return Err(YamlError::Node(
            "代理节点包含未闭合的 YAML 引号或集合".to_string(),
        ));
    }
    let tail = current.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    Ok(out)
}

fn split_flow_map(content: &str) -> Result<Vec<String>, YamlError> {
    split_top_level(content, ',')
}

fn find_unquoted_colon(value: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut brace_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut iter = value.char_indices().peekable();

    while let Some((idx, ch)) = iter.next() {
        if quote == Some('"') && escaped {
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                if q == '\'' && iter.peek().map(|&(_, c)| c) == Some('\'') {
                    let _ = iter.next();
                } else {
                    quote = None;
                }
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '{' {
            brace_depth += 1;
        } else if ch == '}' {
            brace_depth = (brace_depth - 1).max(0);
        } else if ch == '[' {
            bracket_depth += 1;
        } else if ch == ']' {
            bracket_depth = (bracket_depth - 1).max(0);
        } else if ch == ':' && brace_depth == 0 && bracket_depth == 0 {
            return Some(idx);
        }
    }
    None
}

fn matching_close(text: &str, open_index: usize) -> Option<usize> {
    let slice = text.get(open_index..)?;
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut iter = slice.char_indices().peekable();

    while let Some((rel_idx, ch)) = iter.next() {
        if quote == Some('"') && escaped {
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                if q == '\'' && iter.peek().map(|&(_, c)| c) == Some('\'') {
                    let _ = iter.next();
                } else {
                    quote = None;
                }
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '{' || ch == '[' {
            depth += 1;
        } else if ch == '}' || ch == ']' {
            depth -= 1;
            if depth <= 0 {
                return if depth == 0 {
                    Some(open_index + rel_idx)
                } else {
                    None
                };
            }
        }
    }
    None
}

fn quoted_close(text: &str, open_index: usize) -> Option<usize> {
    let slice = text.get(open_index..)?;
    let quote = slice.chars().next()?;
    let after_open = open_index + quote.len_utf8();
    let rest = text.get(after_open..)?;
    let mut escaped = false;
    let mut iter = rest.char_indices().peekable();

    while let Some((rel_idx, ch)) = iter.next() {
        if quote == '"' && escaped {
            escaped = false;
            continue;
        }
        if quote == '"' && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            if quote == '\'' && iter.peek().map(|&(_, c)| c) == Some('\'') {
                let _ = iter.next();
                continue;
            }
            return Some(after_open + rel_idx);
        }
    }
    None
}

// ────────────────────────── Anchors, Aliases & Merge Keys ──────────────────────────

fn strip_modifiers(input: &str) -> String {
    let mut value = input.trim().to_string();
    for _ in 0..4 {
        if value.is_empty() {
            break;
        }
        if value.starts_with('&') {
            value = match re_strip_anchor().and_then(|re| re.find(&value)) {
                Some(m) => value[m.end()..].trim().to_string(),
                None => String::new(),
            };
            continue;
        }
        if value.starts_with('!') {
            value = match re_strip_tag().and_then(|re| re.find(&value)) {
                Some(m) => value[m.end()..].trim().to_string(),
                None => String::new(),
            };
            continue;
        }
        break;
    }
    value
}

fn resolve_alias(raw: &str, anchors: &IndexMap<String, String>) -> String {
    let mut seen = IndexSet::new();
    resolve_alias_depth(raw, 0, &mut seen, anchors)
}

fn resolve_alias_depth(
    raw: &str,
    depth: usize,
    seen: &mut IndexSet<String>,
    anchors: &IndexMap<String, String>,
) -> String {
    let value = raw.trim();
    if !value.starts_with('*') {
        return raw.to_string();
    }
    let Some(name) = re_alias_prefix()
        .and_then(|re| re.captures(value))
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str())
    else {
        return String::new();
    };
    if depth >= MAX_ALIAS_DEPTH || seen.contains(name) {
        return String::new();
    }
    seen.insert(name.to_string());
    let Some(hit) = anchors.get(name) else {
        return String::new();
    };
    if hit.is_empty() {
        return String::new();
    }
    if hit.trim().starts_with('*') {
        return resolve_alias_depth(hit, depth + 1, seen, anchors);
    }
    hit.clone()
}

fn collect_anchors_from_yaml(yaml: &str) -> IndexMap<String, String> {
    let lines: Vec<String> = yaml
        .split('\n')
        .map(|raw| {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            line.strip_prefix('\u{FEFF}').unwrap_or(line).to_string()
        })
        .collect();
    collect_anchors(&lines)
}

fn collect_anchors(lines: &[String]) -> IndexMap<String, String> {
    let mut anchors: IndexMap<String, String> = IndexMap::new();
    let Some(re) = re_anchor_def() else {
        return anchors;
    };
    for (i, raw_line) in lines.iter().enumerate() {
        let text = raw_line.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let mut from = 0usize;
        while from < text.len() {
            let Some(chunk) = text.get(from..) else {
                break;
            };
            let Some(caps) = re.captures(chunk) else {
                break;
            };
            let Some(name_match) = caps.get(1) else {
                break;
            };
            let name = name_match.as_str();
            let start = from + name_match.end();
            let mut value = text.get(start..).unwrap_or("").trim().to_string();
            if value.starts_with('#') {
                value.clear();
            }
            if value.is_empty() {
                let seq_base = text.starts_with("- ") || text == "-";
                value = nested_value_of(lines, i, seq_base, 1);
            }
            if !value.is_empty() && value.len() <= 4096 && !anchors.contains_key(name) {
                anchors.insert(name.to_string(), value);
            }
            if start <= from {
                break;
            }
            from = start;
        }
    }
    anchors
}

fn nested_value_of(lines: &[String], index: usize, seq_base: bool, depth: usize) -> String {
    if index >= lines.len() || depth > 8 {
        return String::new();
    }
    let line = &lines[index];
    let lead = leading_ws_count(line);
    let base = if seq_base { lead } else { line_indent(line) };
    let mut children: Vec<usize> = Vec::new();
    let mut child_indent: Option<usize> = None;

    for (j, raw) in lines.iter().enumerate().skip(index + 1) {
        let t = raw.trim_start();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let indent = line_indent(raw);
        if indent <= base {
            break;
        }
        let expected = *child_indent.get_or_insert(indent);
        if indent == expected {
            children.push(j);
        }
    }
    if children.is_empty() {
        return String::new();
    }

    let first_text = lines[children[0]].trim();
    if first_text == "-" || first_text.starts_with("- ") {
        let mut items: Vec<String> = Vec::new();
        for j in children {
            let raw = lines[j].trim();
            let item = raw.strip_prefix("- ").map(str::trim).unwrap_or("");
            let mut value = strip_modifiers(item);
            if is_block_scalar_header(&value) {
                value = block_scalar_body(lines, j, &value);
            }
            if value.is_empty() {
                continue;
            }
            if let Some(colon) = find_unquoted_colon(&value) {
                if colon > 0
                    && !value.starts_with('{')
                    && !value.starts_with('[')
                    && !value.starts_with('"')
                    && !value.starts_with('\'')
                {
                    let k = value[..colon].trim();
                    let mut v = value[colon + 1..].trim().to_string();
                    if v.is_empty() {
                        v = nested_value_of(lines, j, true, depth + 1);
                    }
                    if k.is_empty() || v.is_empty() {
                        continue;
                    }
                    value = format!("{{{}: {}}}", k, v);
                }
            }
            items.push(value);
        }
        return if !items.is_empty() {
            format!("[{}]", items.join(", "))
        } else {
            String::new()
        };
    }

    let mut pairs: Vec<String> = Vec::new();
    for j in children {
        let t = lines[j].trim();
        let Some(colon) = find_unquoted_colon(t) else {
            continue;
        };
        if colon == 0 {
            continue;
        }
        let k = t[..colon].trim();
        let mut value = t[colon + 1..].trim().to_string();
        if value.is_empty() {
            value = nested_value_of(lines, j, false, depth + 1);
        } else if is_block_scalar_header(&value) {
            value = block_scalar_body(lines, j, &value);
        }
        value = strip_modifiers(&value);
        if k.is_empty() || value.is_empty() {
            continue;
        }
        pairs.push(format!("{}: {}", k, value));
    }
    if !pairs.is_empty() {
        format!("{{{}}}", pairs.join(", "))
    } else {
        String::new()
    }
}

fn flow_pairs(raw: &str, anchors: &IndexMap<String, String>) -> Vec<[String; 2]> {
    flow_pairs_depth(raw, 0, anchors)
}

fn flow_pairs_depth(
    raw: &str,
    depth: usize,
    anchors: &IndexMap<String, String>,
) -> Vec<[String; 2]> {
    let mut out: Vec<[String; 2]> = Vec::new();
    if depth > MAX_MERGE_DEPTH {
        return out;
    }
    let value = resolve_alias(raw.trim(), anchors);
    if value.is_empty() {
        return out;
    }
    if value.starts_with('[') {
        let Some(close) = matching_close(&value, 0) else {
            return out;
        };
        if let Ok(items) = split_top_level(&value[1..close], ',') {
            for item in items {
                out.extend(flow_pairs_depth(&item, depth + 1, anchors));
            }
        }
        return out;
    }
    if !value.starts_with('{') {
        return out;
    }
    let Some(close) = matching_close(&value, 0) else {
        return out;
    };
    let mut merges: Vec<String> = Vec::new();
    if let Ok(pairs) = split_top_level(&value[1..close], ',') {
        for pair in pairs {
            let Some(idx) = find_unquoted_colon(&pair) else {
                continue;
            };
            if idx == 0 {
                continue;
            }
            let key = pair[..idx].trim();
            if key.is_empty() {
                continue;
            }
            if key == "<<" {
                merges.push(pair[idx + 1..].trim().to_string());
                continue;
            }
            out.push([
                key.to_string(),
                resolve_alias(pair[idx + 1..].trim(), anchors),
            ]);
        }
    }
    let mut seen: IndexSet<String> = IndexSet::new();
    for pair in &out {
        seen.insert(pair[0].clone());
    }
    for merge_raw in merges {
        for inherited in flow_pairs_depth(&merge_raw, depth + 1, anchors) {
            if inherited[0].is_empty() || inherited[0] == "<<" || seen.contains(&inherited[0]) {
                continue;
            }
            seen.insert(inherited[0].clone());
            out.push(inherited);
        }
    }
    out
}

// ────────────────────────── Scalar Decoding & Escaping ──────────────────────────

fn parse_hex_slice(chars: &[char]) -> Option<u32> {
    let mut acc: u32 = 0;
    for &c in chars {
        let d = c.to_digit(16)?;
        acc = (acc << 4) | d;
    }
    Some(acc)
}

/// Unescape YAML 1.2 double-quoted scalar escape sequences (`\0 \a \b \t \n \v \f \r \e \" \/
/// \\ \N \_ \L \P \xXX \uXXXX \UXXXXXXXX`, plus escaped line breaks).
/// Unrecognized escapes are preserved verbatim.
pub fn unescape_double_quoted(inner: &str) -> String {
    if !inner.contains('\\') {
        return inner.to_string();
    }
    let chars: Vec<char> = inner.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0usize;

    while i < len {
        let ch = chars[i];
        if ch != '\\' {
            out.push(ch);
            i += 1;
            continue;
        }
        if i + 1 >= len {
            out.push(ch);
            i += 1;
            continue;
        }
        let esc = chars[i + 1];
        i += 2;
        match esc {
            '0' => out.push('\u{0000}'),
            'a' => out.push('\u{0007}'),
            'b' => out.push('\u{0008}'),
            't' => out.push('\u{0009}'),
            'n' => out.push('\u{000A}'),
            'v' => out.push('\u{000B}'),
            'f' => out.push('\u{000C}'),
            'r' => out.push('\u{000D}'),
            'e' => out.push('\u{001B}'),
            '"' => out.push('"'),
            '/' => out.push('/'),
            '\\' => out.push('\\'),
            'N' => out.push('\u{0085}'),
            '_' => out.push('\u{00A0}'),
            'L' => out.push('\u{2028}'),
            'P' => out.push('\u{2029}'),
            'x' => {
                if i + 2 <= len {
                    if let Some(cp) = parse_hex_slice(&chars[i..i + 2]) {
                        if let Some(decoded) = char::from_u32(cp) {
                            out.push(decoded);
                            i += 2;
                            continue;
                        }
                    }
                }
                out.push_str("\\x");
            }
            'u' => {
                if i + 4 <= len {
                    if let Some(cp) = parse_hex_slice(&chars[i..i + 4]) {
                        if (0xD800..=0xDBFF).contains(&cp)
                            && i + 10 <= len
                            && chars[i + 4] == '\\'
                            && chars[i + 5] == 'u'
                        {
                            if let Some(low) = parse_hex_slice(&chars[i + 6..i + 10]) {
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let combined =
                                        0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                    if let Some(decoded) = char::from_u32(combined) {
                                        out.push(decoded);
                                        i += 10;
                                        continue;
                                    }
                                }
                            }
                        }
                        if let Some(decoded) = char::from_u32(cp) {
                            out.push(decoded);
                            i += 4;
                            continue;
                        }
                    }
                }
                out.push_str("\\u");
            }
            'U' => {
                if i + 8 <= len {
                    if let Some(cp) = parse_hex_slice(&chars[i..i + 8]) {
                        if cp <= 0x10FFFF {
                            if let Some(decoded) = char::from_u32(cp) {
                                out.push(decoded);
                                i += 8;
                                continue;
                            }
                        }
                    }
                }
                out.push_str("\\U");
            }
            '\n' => {
                while i < len && (chars[i] == ' ' || chars[i] == '\t') {
                    i += 1;
                }
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

fn collapse_flow_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for ch in s.chars() {
        if ch == '\r' || ch == '\n' || ch == '\t' {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            in_ws = false;
            out.push(ch);
        }
    }
    out
}

fn decode_scalar(input: &str, anchors: &IndexMap<String, String>) -> Result<String, YamlError> {
    decode_scalar_depth(input, anchors, 0)
}

fn decode_scalar_depth(
    input: &str,
    anchors: &IndexMap<String, String>,
    depth: usize,
) -> Result<String, YamlError> {
    if depth > MAX_DECODE_DEPTH {
        return Ok(String::new());
    }
    let mut value = strip_modifiers(input);
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.starts_with('*') {
        let target = resolve_alias(&value, anchors);
        if target.is_empty() {
            return Ok(String::new());
        }
        return decode_scalar_depth(&target, anchors, depth + 1);
    }
    if value.starts_with('|') || value.starts_with('>') {
        let rest = &value[1..];
        if rest
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'+' || b == b'-')
        {
            return Ok(String::new());
        }
        let stripped = rest
            .trim_start_matches(|c: char| c.is_ascii_digit() || c == '+' || c == '-')
            .trim();
        if stripped.is_empty() {
            return Ok(String::new());
        }
        value = stripped.to_string();
    }
    if value.starts_with('[') || value.starts_with('{') {
        let close = matching_close(&value, 0).ok_or_else(|| {
            YamlError::Node("代理节点包含未闭合的 YAML 集合".to_string())
        })?;
        return Ok(collapse_flow_whitespace(&value[..=close]));
    }
    if value.contains('\n') || value.contains('\r') {
        return Err(YamlError::Node(
            "代理节点包含不受支持的 YAML 标量".to_string(),
        ));
    }
    if value.starts_with('"') || value.starts_with('\'') {
        let is_single = value.starts_with('\'');
        let close = quoted_close(&value, 0).ok_or_else(|| {
            YamlError::Node("代理节点包含未闭合的 YAML 引号".to_string())
        })?;
        let inner = &value[1..close];
        if is_single {
            return Ok(inner.replace("''", "'"));
        }
        return Ok(unescape_double_quoted(inner));
    }
    if let Some(comment_idx) = value.find(" #") {
        value = value[..comment_idx].trim().to_string();
    }
    if value.is_empty()
        || value == "~"
        || value == "null"
        || value == "Null"
        || value == "NULL"
    {
        return Ok(String::new());
    }
    Ok(value)
}

// ────────────────────────── Restricted Flow-Map & Nested Options ──────────────────────────

fn parse_restricted_flow_map(
    input: &str,
    allowed_keys: &[&str],
    anchors: &IndexMap<String, String>,
) -> Result<IndexMap<String, String>, YamlError> {
    let resolved = if input.trim().starts_with('*') {
        resolve_alias(input.trim(), anchors)
    } else {
        input.trim().to_string()
    };
    let value = resolved.trim();
    if !value.starts_with('{') || !value.ends_with('}') {
        return Err(YamlError::Node(
            "代理节点嵌套字段必须使用合法 flow-map".to_string(),
        ));
    }
    let mut result = IndexMap::new();
    apply_restricted_pairs(
        &value[1..value.len() - 1],
        allowed_keys,
        &mut result,
        false,
        0,
        anchors,
    )?;
    Ok(result)
}

fn apply_restricted_pairs(
    inner: &str,
    allowed_keys: &[&str],
    result: &mut IndexMap<String, String>,
    fill_only: bool,
    depth: usize,
    anchors: &IndexMap<String, String>,
) -> Result<(), YamlError> {
    if depth > MAX_MERGE_DEPTH {
        return Ok(());
    }
    let mut merges: Vec<String> = Vec::new();
    for pair in split_flow_map(inner)? {
        let Some(idx) = find_unquoted_colon(&pair) else {
            if fill_only {
                continue;
            }
            return Err(YamlError::Node(
                "代理节点嵌套 flow-map 字段格式无效".to_string(),
            ));
        };
        if idx == 0 {
            if fill_only {
                continue;
            }
            return Err(YamlError::Node(
                "代理节点嵌套 flow-map 字段格式无效".to_string(),
            ));
        }
        let key = decode_scalar(&pair[..idx], anchors)?;
        if key == "<<" {
            merges.push(pair[idx + 1..].trim().to_string());
            continue;
        }
        if !allowed_keys.contains(&key.as_str()) {
            continue;
        }
        if result.contains_key(&key) {
            if fill_only {
                continue;
            }
            return Err(YamlError::Node(format!(
                "代理节点包含重复嵌套字段：{}",
                key
            )));
        }
        result.insert(key, pair[idx + 1..].trim().to_string());
    }
    for merge_raw in merges {
        for target in merge_target_maps(&merge_raw, depth, anchors) {
            if let Some(close) = matching_close(&target, 0) {
                apply_restricted_pairs(
                    &target[1..close],
                    allowed_keys,
                    result,
                    true,
                    depth + 1,
                    anchors,
                )?;
            }
        }
    }
    Ok(())
}

fn merge_target_maps(
    raw: &str,
    depth: usize,
    anchors: &IndexMap<String, String>,
) -> Vec<String> {
    let mut out = Vec::new();
    if depth > MAX_MERGE_DEPTH {
        return out;
    }
    let value = raw.trim();
    if value.is_empty() {
        return out;
    }
    if value.starts_with('[') {
        let Some(close) = matching_close(value, 0) else {
            return out;
        };
        if let Ok(items) = split_top_level(&value[1..close], ',') {
            for item in items {
                out.extend(merge_target_maps(&item, depth + 1, anchors));
            }
        }
        return out;
    }
    if value.starts_with('*') {
        let mut seen = IndexSet::new();
        let resolved = resolve_alias_depth(value, 0, &mut seen, anchors);
        if resolved.is_empty() {
            return out;
        }
        out.extend(merge_target_maps(&resolved, depth + 1, anchors));
        return out;
    }
    if value.starts_with('{') {
        out.push(value.to_string());
    }
    out
}

// ────────────────────────── Block Scalars & Block Bodies ──────────────────────────

fn line_indent(line: &str) -> usize {
    let trimmed = line.trim_start();
    let lead = leading_ws_count(line);
    if trimmed.starts_with("- ") {
        lead + 2
    } else {
        lead
    }
}

fn is_block_scalar_header(raw: &str) -> bool {
    let v = raw.trim();
    if !v.starts_with('|') && !v.starts_with('>') {
        return false;
    }
    let head = v.split('#').next().unwrap_or(v).trim();
    if !head.starts_with('|') && !head.starts_with('>') {
        return false;
    }
    let rest = &head.as_bytes()[1..];
    match rest {
        [] => true,
        [b] => (b'1'..=b'9').contains(b) || *b == b'+' || *b == b'-',
        [a, b] => {
            ((b'1'..=b'9').contains(a) && (*b == b'+' || *b == b'-'))
                || ((*a == b'+' || *a == b'-') && (b'1'..=b'9').contains(b))
        }
        _ => false,
    }
}

fn block_scalar_body(lines: &[String], header_index: usize, header: &str) -> String {
    if header_index >= lines.len() {
        return String::new();
    }
    let header_line = &lines[header_index];
    let header_trimmed = header_line.trim_start();
    let lead = leading_ws_count(header_line);
    let parent_indent = if header_trimmed.starts_with("- ") {
        lead + 2
    } else {
        lead
    };
    let head = header.split('#').next().unwrap_or(header).trim();
    let style = head.chars().next().unwrap_or('|');
    let explicit_indent = head
        .chars()
        .find(|c| ('1'..='9').contains(c))
        .map(|c| (c as usize) - ('0' as usize));

    let mut body: Vec<&str> = Vec::new();
    for raw in lines.iter().skip(header_index + 1) {
        let t = raw.trim_start();
        if t.is_empty() {
            body.push("");
            continue;
        }
        let indent = leading_ws_count(raw);
        if indent <= parent_indent {
            break;
        }
        body.push(raw.as_str());
    }
    let mut last = body.len();
    while last > 0 && body[last - 1].trim().is_empty() {
        last -= 1;
    }
    let meaningful = &body[..last];
    if meaningful.is_empty() {
        return String::new();
    }

    let content_indent = match explicit_indent {
        Some(ei) => parent_indent + ei,
        None => {
            let mut detected = None;
            for raw in meaningful {
                let t = raw.trim_start();
                if t.is_empty() {
                    continue;
                }
                detected = Some(leading_ws_count(raw));
                break;
            }
            match detected {
                Some(ci) => ci,
                None => return String::new(),
            }
        }
    };
    if content_indent <= parent_indent {
        return String::new();
    }

    let mut content: Vec<String> = Vec::with_capacity(meaningful.len());
    for raw in meaningful {
        if raw.trim_start().is_empty() {
            content.push(String::new());
            continue;
        }
        let indent = leading_ws_count(raw);
        let cut = indent.min(content_indent);
        content.push(slice_chars_from(raw, cut).to_string());
    }

    let value = if style == '|' {
        content.join("\n")
    } else {
        let mut folded = String::new();
        let mut pending = 0usize;
        for line in &content {
            if line.is_empty() {
                pending += 1;
                continue;
            }
            if folded.is_empty() {
                folded.push_str(line);
                pending = 0;
                continue;
            }
            if pending > 0 {
                for _ in 0..pending {
                    folded.push('\n');
                }
            } else {
                folded.push(' ');
            }
            folded.push_str(line);
            pending = 0;
        }
        folded
    };

    value
        .trim_end_matches([' ', '\t'])
        .trim_end_matches(['\r', '\n'])
        .to_string()
}

fn extract_block_body(
    item_lines: &[String],
    key: &str,
    anchors: &IndexMap<String, String>,
) -> Vec<String> {
    for (i, raw_line) in item_lines.iter().enumerate() {
        let t = strip_leading_dash_ws(raw_line.trim());
        let Some(idx) = find_unquoted_colon(t) else {
            continue;
        };
        if idx == 0 {
            continue;
        }
        let Ok(k) = decode_scalar(t[..idx].trim(), anchors) else {
            continue;
        };
        if k != key {
            continue;
        }
        if !t[idx + 1..].trim().is_empty() {
            return Vec::new();
        }
        let base = line_indent(raw_line);
        let mut body = Vec::new();
        for raw in &item_lines[i + 1..] {
            if raw.trim().is_empty() {
                continue;
            }
            if line_indent(raw) <= base {
                break;
            }
            body.push(raw.clone());
        }
        return body;
    }
    Vec::new()
}

fn parse_simple_block(
    body_lines: &[String],
    allowed: &[&str],
    anchors: &IndexMap<String, String>,
) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    for raw in body_lines {
        let t = strip_leading_dash_ws(raw.trim());
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some(idx) = find_unquoted_colon(t) else {
            continue;
        };
        if idx == 0 {
            continue;
        }
        let Ok(k) = decode_scalar(t[..idx].trim(), anchors) else {
            continue;
        };
        if !allowed.contains(&k.as_str()) || out.contains_key(&k) {
            continue;
        }
        let raw_val = t[idx + 1..].trim();
        if raw_val.is_empty() {
            continue;
        }
        if let Ok(decoded) = decode_scalar(raw_val, anchors) {
            out.insert(k, decoded);
        }
    }
    out
}

fn parse_ws_block(
    body_lines: &[String],
    anchors: &IndexMap<String, String>,
) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    let mut headers_indent: Option<usize> = None;
    for raw in body_lines {
        let t = strip_leading_dash_ws(raw.trim());
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some(idx) = find_unquoted_colon(t) else {
            continue;
        };
        if idx == 0 {
            continue;
        }
        let Ok(k) = decode_scalar(t[..idx].trim(), anchors) else {
            continue;
        };
        let indent = line_indent(raw);
        let raw_val = t[idx + 1..].trim();
        if k == "path" {
            if !raw_val.is_empty() && !out.contains_key("path") {
                if let Ok(decoded) = decode_scalar(raw_val, anchors) {
                    out.insert("path".to_string(), decoded);
                }
            }
            headers_indent = None;
        } else if k == "headers" {
            if raw_val.starts_with('{') || raw_val.starts_with('*') {
                if let Ok(h) = parse_restricted_flow_map(raw_val, &["Host", "host"], anchors) {
                    if let Some(hv) = h.get("Host").or_else(|| h.get("host")) {
                        if !out.contains_key("Host") {
                            if let Ok(decoded) = decode_scalar(hv, anchors) {
                                out.insert("Host".to_string(), decoded);
                            }
                        }
                    }
                }
                headers_indent = None;
            } else {
                headers_indent = Some(indent);
            }
        } else if k == "Host" || k == "host" {
            if !raw_val.is_empty() && !out.contains_key("Host") {
                if let Ok(decoded) = decode_scalar(raw_val, anchors) {
                    out.insert("Host".to_string(), decoded);
                }
            }
        } else if let Some(hi) = headers_indent {
            if indent <= hi {
                headers_indent = None;
            }
        }
    }
    out
}

fn extract_header_host(value: &str, anchors: &IndexMap<String, String>) -> String {
    let v = value.trim();
    if v.is_empty() {
        return String::new();
    }
    if v.starts_with('{') || v.starts_with('*') {
        if let Ok(h) = parse_restricted_flow_map(v, &["Host", "host"], anchors) {
            if let Some(hv) = h.get("Host").or_else(|| h.get("host")) {
                return decode_scalar(hv, anchors).unwrap_or_default();
            }
        }
        return String::new();
    }
    if let Some(m) = re_header_host()
        .and_then(|re| re.captures(v))
        .and_then(|caps| caps.get(1))
    {
        return decode_scalar(m.as_str().trim(), anchors).unwrap_or_default();
    }
    String::new()
}

fn parse_nested_options(
    fields: &IndexMap<String, String>,
    p: &mut MergedProxy,
    item_lines: &[String],
    extras: &mut Vec<[String; 2]>,
    anchors: &IndexMap<String, String>,
) {
    let ws_extra_keys = [
        "max-early-data",
        "early-data-header-name",
        "v2ray-http-upgrade",
        "v2ray-http-upgrade-fast-open",
    ];
    let push_ws_extra = |extras: &mut Vec<[String; 2]>, k: &str, v: &str| {
        let value = v.trim();
        if value.is_empty() || value.len() > 512 || value.contains('\n') || value.contains('\r') {
            return;
        }
        let full_key = format!("ws-opts.{}", k);
        if extras.iter().any(|pair| pair[0] == full_key) {
            return;
        }
        extras.push([full_key, value.to_string()]);
    };

    // Top-level WS aliases (lowest priority; overridden by explicit ws-opts)
    if let Some(alias_path) = fields.get("ws-path") {
        if !alias_path.is_empty() {
            p.ws_path = alias_path.clone();
        }
    }
    if let Some(alias_host) = fields.get("ws-host") {
        if !alias_host.is_empty() {
            p.ws_host = alias_host.clone();
        }
    }
    if p.ws_host.is_empty() {
        if let Some(alias_headers) = fields.get("ws-headers") {
            if !alias_headers.is_empty() {
                p.ws_host = extract_header_host(alias_headers, anchors);
            }
        }
    }

    // reality-opts: flow-map first, fallback to block style
    if let Some(reality_flow) = fields.get("reality-opts") {
        if !reality_flow.trim().is_empty() {
            if let Ok(reality) =
                parse_restricted_flow_map(reality_flow, &["public-key", "short-id"], anchors)
            {
                if let Some(pk) = reality.get("public-key") {
                    if let Ok(decoded) = decode_scalar(pk, anchors) {
                        p.reality_public_key = decoded;
                    }
                }
                if let Some(sid) = reality.get("short-id") {
                    if let Ok(decoded) = decode_scalar(sid, anchors) {
                        p.reality_short_id = decoded;
                    }
                }
            }
        }
    }
    if p.reality_public_key.is_empty() && p.reality_short_id.is_empty() {
        let reality_block = extract_block_body(item_lines, "reality-opts", anchors);
        if !reality_block.is_empty() {
            let m = parse_simple_block(&reality_block, &["public-key", "short-id"], anchors);
            if let Some(pk) = m.get("public-key") {
                if !pk.is_empty() {
                    p.reality_public_key = pk.clone();
                }
            }
            if let Some(sid) = m.get("short-id") {
                if !sid.is_empty() {
                    p.reality_short_id = sid.clone();
                }
            }
        }
    }

    // ws-opts: flow-map first, fallback to block style
    if let Some(ws_flow) = fields.get("ws-opts") {
        if !ws_flow.trim().is_empty() {
            let ws_allowed = [
                "path",
                "headers",
                "max-early-data",
                "early-data-header-name",
                "v2ray-http-upgrade",
                "v2ray-http-upgrade-fast-open",
            ];
            if let Ok(ws) = parse_restricted_flow_map(ws_flow, &ws_allowed, anchors) {
                if let Some(path_v) = ws.get("path") {
                    if !path_v.is_empty() {
                        if let Ok(decoded) = decode_scalar(path_v, anchors) {
                            p.ws_path = decoded;
                        }
                    }
                }
                if let Some(headers_raw) = ws.get("headers") {
                    if let Ok(headers) =
                        parse_restricted_flow_map(headers_raw, &["Host", "host"], anchors)
                    {
                        if let Some(host_v) = headers.get("Host").or_else(|| headers.get("host")) {
                            if !host_v.is_empty() {
                                if let Ok(decoded) = decode_scalar(host_v, anchors) {
                                    p.ws_host = decoded;
                                }
                            }
                        }
                    }
                }
                for ek in ws_extra_keys {
                    if let Some(ev) = ws.get(ek) {
                        push_ws_extra(extras, ek, ev);
                    }
                }
            }
        }
    }
    let ws_block = extract_block_body(item_lines, "ws-opts", anchors);
    if !ws_block.is_empty() {
        if p.ws_path.is_empty() && p.ws_host.is_empty() {
            let ws = parse_ws_block(&ws_block, anchors);
            if let Some(bp) = ws.get("path") {
                if !bp.is_empty() {
                    p.ws_path = bp.clone();
                }
            }
            if let Some(bh) = ws.get("Host") {
                if !bh.is_empty() {
                    p.ws_host = bh.clone();
                }
            }
        }
        let ws_extra = parse_simple_block(&ws_block, &ws_extra_keys, anchors);
        for ek in ws_extra_keys {
            if let Some(ev) = ws_extra.get(ek) {
                push_ws_extra(extras, ek, ev);
            }
        }
    }

    // grpc-opts: flow-map first, fallback to block style
    if let Some(grpc_flow) = fields.get("grpc-opts") {
        if !grpc_flow.trim().is_empty() {
            if let Ok(grpc) =
                parse_restricted_flow_map(grpc_flow, &["grpc-service-name"], anchors)
            {
                if let Some(g) = grpc.get("grpc-service-name") {
                    if !g.is_empty() {
                        if let Ok(decoded) = decode_scalar(g, anchors) {
                            p.grpc_service_name = decoded;
                        }
                    }
                }
            }
        }
    }
    if p.grpc_service_name.is_empty() {
        let grpc_block = extract_block_body(item_lines, "grpc-opts", anchors);
        if !grpc_block.is_empty() {
            let m = parse_simple_block(&grpc_block, &["grpc-service-name"], anchors);
            if let Some(g) = m.get("grpc-service-name") {
                if !g.is_empty() {
                    p.grpc_service_name = g.clone();
                }
            }
        }
    }
}

fn parse_boolean(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes"
    )
}

fn validate_node_text(
    value: &str,
    field_name: &str,
    stats: &mut MergeStats,
) -> Result<(), YamlError> {
    if value.len() > MAX_PROXY_FIELD_LENGTH {
        let reason = format!("订阅字段 {} 长度超过上限 (64KB)，已跳过该节点", field_name);
        note_limit_skip(stats, &reason);
        return Err(YamlError::Node(reason));
    }
    for ch in value.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            return Err(YamlError::Node(format!(
                "代理节点字段 {} 包含控制字符",
                field_name
            )));
        }
    }
    Ok(())
}

// ────────────────────────── Protocol Classification & Extra Options ──────────────────────────

/// Whether the protocol has dedicated structured slots in `MergedProxy`
/// (must use whitelisted structured parsing instead of generic relay passthrough).
pub fn has_structured_slots(proxy_type: &str) -> bool {
    let normalized = proxy_type.trim().to_ascii_lowercase();
    STRUCTURED_TYPES.contains(&normalized.as_str())
}

/// Whether the protocol type is allowed as a safe relay passthrough type
/// (explicit list plus any valid lowercase mihomo protocol identifier `^[a-z][a-z0-9-]{0,31}$`).
pub fn is_relay_type(proxy_type: &str) -> bool {
    let normalized = proxy_type.trim().to_ascii_lowercase();
    if RELAY_TYPES.contains(&normalized.as_str()) {
        return true;
    }
    let bytes = normalized.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Whether the protocol supports the `alpn` key.
pub fn supports_alpn(proxy_type: &str) -> bool {
    let normalized = proxy_type.trim().to_ascii_lowercase();
    ALPN_TYPES.contains(&normalized.as_str())
}

/// Whether the protocol uses `sni` instead of `servername` for TLS SNI.
pub fn uses_sni_key(proxy_type: &str) -> bool {
    matches!(
        proxy_type.trim().to_ascii_lowercase().as_str(),
        "hysteria2" | "hysteria" | "tuic" | "anytls"
    )
}

fn peek_type(text: &str) -> String {
    re_peek_type()
        .and_then(|re| re.captures(text))
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Whether an extra option key is a safe mihomo key (`^[a-z][a-z0-9_-]{0,63}$`,
/// rejecting prototype-pollution reserved names).
pub fn is_safe_extra_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return false;
    }
    key != "__proto__" && key != "prototype" && key != "constructor"
}

fn capture_extra_opt(
    key: &str,
    raw_value: &str,
    anchors: &IndexMap<String, String>,
) -> Option<String> {
    if !is_safe_extra_key(key) {
        return None;
    }
    let raw = raw_value.trim();
    if raw.is_empty()
        || raw.len() > 8192
        || raw.contains('\n')
        || raw.contains('\r')
        || raw.contains('#')
    {
        return None;
    }
    if raw.starts_with('{') || raw.starts_with('[') {
        let mut depth: i32 = 0;
        for c in raw.chars() {
            if c == '{' || c == '[' {
                depth += 1;
            } else if c == '}' || c == ']' {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            } else if !is_safe_flow_container_char(c) {
                return None;
            }
        }
        return if depth == 0 {
            Some(raw.to_string())
        } else {
            None
        };
    }
    decode_scalar(raw, anchors).ok()
}

/// Deserialize `extra_opts` JSON array (`[[key, value], ...]`) into key/value pairs;
/// malformed JSON returns an empty Vec.
pub fn parse_extra_opts(extra_opts: &str) -> Vec<[String; 2]> {
    let mut out = Vec::new();
    if extra_opts.is_empty() {
        return out;
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(extra_opts) else {
        return out;
    };
    if let Some(arr) = parsed.as_array() {
        for item in arr {
            if let Some(pair) = item.as_array() {
                if pair.len() == 2 {
                    if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                        out.push([k.to_string(), v.to_string()]);
                    }
                }
            }
        }
    }
    out
}

/// Read the `dialer-proxy` target node name from `p.extra_opts` (empty string if unset).
pub fn dialer_proxy_target(p: &MergedProxy) -> String {
    for [k, v] in parse_extra_opts(&p.extra_opts) {
        if k == DIALER_PROXY_KEY {
            return v;
        }
    }
    String::new()
}

fn drop_extra_opt(extra_opts: &str, key: &str) -> String {
    let mut kept: Vec<[String; 2]> = Vec::new();
    let mut removed = false;
    for pair in parse_extra_opts(extra_opts) {
        if pair[0] == key {
            removed = true;
            continue;
        }
        kept.push(pair);
    }
    if !removed {
        return extra_opts.to_string();
    }
    if kept.is_empty() {
        String::new()
    } else {
        serde_json::to_string(&kept).unwrap_or_default()
    }
}

fn resolve_dialer_proxy_dependencies(proxies: &mut [MergedProxy], stats: &mut MergeStats) {
    if proxies.is_empty() {
        return;
    }
    let mut names: IndexSet<String> = IndexSet::new();
    let mut index_by_name: IndexMap<String, usize> = IndexMap::new();
    for (i, p) in proxies.iter().enumerate() {
        names.insert(p.name.clone());
        index_by_name.entry(p.name.clone()).or_insert(i);
    }
    let mut targets: Vec<String> = Vec::with_capacity(proxies.len());
    for p in proxies.iter() {
        let target = dialer_proxy_target(p);
        if !target.is_empty() && !names.contains(&target) {
            let reason = format!(
                "dialer-proxy 指向的节点「{}」不在本次导入的节点列表里（字段已保留，内核可能忽略该依赖）",
                target
            );
            note_dialer_reason(stats, &reason);
        }
        targets.push(target);
    }

    let mut broken: IndexSet<usize> = IndexSet::new();
    for i in 0..proxies.len() {
        if targets[i].is_empty() || broken.contains(&i) {
            continue;
        }
        let mut path: Vec<usize> = Vec::new();
        let mut seen_at: IndexMap<usize, usize> = IndexMap::new();
        let mut cur = i;
        loop {
            if let Some(&start) = seen_at.get(&cur) {
                for &node_idx in &path[start..] {
                    broken.insert(node_idx);
                }
                break;
            }
            if targets[cur].is_empty() {
                break;
            }
            let Some(&next) = index_by_name.get(&targets[cur]) else {
                break;
            };
            seen_at.insert(cur, path.len());
            path.push(cur);
            cur = next;
        }
    }
    if broken.is_empty() {
        return;
    }
    let reason = format!(
        "dialer-proxy 依赖成环 {} 个节点，已移除环上依赖以避免内核反复互相拨号",
        broken.len()
    );
    note_dialer_reason(stats, &reason);
    for idx in broken {
        proxies[idx].extra_opts = drop_extra_opt(&proxies[idx].extra_opts, DIALER_PROXY_KEY);
    }
}

// ────────────────────────── Proxy Item Parser ──────────────────────────

#[allow(clippy::too_many_arguments)]
fn apply_pair(
    key: &str,
    raw_value: &str,
    relay_mode: bool,
    fields: &mut IndexMap<String, String>,
    extras: &mut Vec<[String; 2]>,
    extra_seen: &mut IndexSet<String>,
    declared_type: &str,
    anchors: &IndexMap<String, String>,
) {
    let value = resolve_alias(raw_value, anchors);
    if relay_mode {
        if matches!(key, "name" | "type" | "server" | "port") {
            if let Ok(decoded) = decode_scalar(&value, anchors) {
                fields.insert(key.to_string(), decoded);
            }
        } else {
            let normalized_type = declared_type.trim().to_ascii_lowercase();
            if RELAY_CREDENTIAL_TYPES.contains(&normalized_type.as_str())
                && (key == "password" || key == "uuid")
                && !fields.contains_key(key)
            {
                if let Ok(decoded) = decode_scalar(&value, anchors) {
                    fields.insert(key.to_string(), decoded);
                }
            }
            if RELAY_BANDWIDTH_TYPES.contains(&normalized_type.as_str()) {
                if matches!(key, "auth-str" | "auth_str" | "auth") {
                    if !fields.contains_key("password") {
                        if let Ok(decoded) = decode_scalar(&value, anchors) {
                            fields.insert("password".to_string(), decoded);
                        }
                    }
                } else if matches!(key, "up" | "upmbps" | "down" | "downmbps" | "protocol") {
                    if let Some(slot) = relay_credential_slot(key) {
                        if !fields.contains_key(slot) {
                            if let Ok(decoded) = decode_scalar(&value, anchors) {
                                fields.insert(slot.to_string(), decoded);
                            }
                        }
                    }
                }
            }
            if let Some(captured) = capture_extra_opt(key, &value, anchors) {
                extra_seen.insert(key.to_string());
                extras.push([key.to_string(), captured]);
            }
        }
        return;
    }

    if !SUPPORTED_KEYS.contains(&key) {
        if let Some(captured) = capture_extra_opt(key, &value, anchors) {
            extra_seen.insert(key.to_string());
            extras.push([key.to_string(), captured]);
        }
        return;
    }
    if matches!(key, "reality-opts" | "ws-opts" | "grpc-opts" | "alpn") {
        fields.insert(key.to_string(), value);
    } else if let Ok(decoded) = decode_scalar(&value, anchors) {
        fields.insert(key.to_string(), decoded);
    }
}

/// Parse a single `proxies` item line group into a validated `MergedProxy`.
/// Uses thread-local anchors cached by the most recent `proxy_item_groups` call
/// (supplemented by any inline anchors defined within `item_lines`).
pub fn parse_proxy_item(item_lines: &[String]) -> Result<Option<MergedProxy>, YamlError> {
    let anchors = LAST_ANCHORS.with(|cell| {
        let mut map = cell.borrow().clone();
        let local = collect_anchors(item_lines);
        for (k, v) in local {
            map.entry(k).or_insert(v);
        }
        map
    });
    let mut stats = MergeStats::default();
    parse_proxy_item_internal(item_lines, &anchors, &mut stats)
}

/// Parse every item in `proxies:` in one pass using file-scoped anchors on the current thread.
/// Safe to execute on any worker thread without touching `LAST_ANCHORS`.
pub fn parse_all_proxies(yaml: &str) -> Result<ParseAllProxiesOutput, YamlError> {
    let anchors = collect_anchors_from_yaml(yaml);
    let groups = proxy_item_groups_only(yaml);
    let total_groups = groups.len();
    let mut proxies: Vec<MergedProxy> = Vec::new();
    let mut stats = MergeStats::default();
    for item_lines in &groups {
        let local = collect_anchors(item_lines);
        let parsed = if local.is_empty() {
            parse_proxy_item_internal(item_lines, &anchors, &mut stats)
        } else {
            let mut merged_anchors = anchors.clone();
            for (k, v) in local {
                merged_anchors.entry(k).or_insert(v);
            }
            parse_proxy_item_internal(item_lines, &merged_anchors, &mut stats)
        };
        match parsed {
            Ok(Some(proxy)) => proxies.push(proxy),
            Ok(None) => {}
            Err(YamlError::Node(_)) => {}
            Err(YamlError::Merge(msg)) => return Err(YamlError::Merge(msg)),
        }
    }
    Ok(ParseAllProxiesOutput {
        total_groups,
        proxies,
        stats,
    })
}

fn parse_proxy_item_internal(
    item_lines: &[String],
    anchors: &IndexMap<String, String>,
    stats: &mut MergeStats,
) -> Result<Option<MergedProxy>, YamlError> {
    let joined = item_lines.join("\n");
    let text = joined.trim();
    if text.len() > MAX_PROXY_ITEM_BYTES {
        let reason = "单个节点内容大小超过上限 (128KB)，已跳过该节点";
        note_limit_skip(stats, reason);
        return Err(YamlError::Node(reason.to_string()));
    }

    let content_lines: Vec<String> = item_lines
        .iter()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .cloned()
        .collect();
    let content_joined = content_lines.join("\n");
    let content_text = if !content_lines.is_empty() {
        content_joined.trim()
    } else {
        text
    };
    let parse_lines: &[String] = if !content_lines.is_empty() {
        &content_lines
    } else {
        item_lines
    };

    let mut fields: IndexMap<String, String> = IndexMap::new();
    let mut extras: Vec<[String; 2]> = Vec::new();
    let mut extra_seen: IndexSet<String> = IndexSet::new();
    let mut merge_values: Vec<String> = Vec::new();

    let declared_type = peek_type(text);
    let relay_mode = is_relay_type(&declared_type) && !has_structured_slots(&declared_type);

    let body_raw = content_text.strip_prefix("- ").unwrap_or(content_text);
    let body = strip_modifiers(body_raw);
    let mut flow_inner: Option<String> = None;

    if body.trim_start().starts_with('{') {
        let trimmed_body = body.trim();
        let open = trimmed_body.find('{').unwrap_or(0);
        let close = matching_close(trimmed_body, open)
            .ok_or_else(|| YamlError::Node("代理节点 flow-map 未闭合".to_string()))?;
        let content = &trimmed_body[open + 1..close];
        flow_inner = Some(content.to_string());
        let pairs = split_flow_map(content)?;
        for pair in pairs {
            let Some(idx) = find_unquoted_colon(&pair) else {
                continue;
            };
            if idx == 0 {
                continue;
            }
            let Ok(key) = decode_scalar(pair[..idx].trim(), anchors) else {
                continue;
            };
            if key.is_empty() {
                continue;
            }
            if key == "<<" {
                merge_values.push(pair[idx + 1..].trim().to_string());
                continue;
            }
            if fields.contains_key(&key) || extra_seen.contains(&key) {
                continue;
            }
            apply_pair(
                &key,
                pair[idx + 1..].trim(),
                relay_mode,
                &mut fields,
                &mut extras,
                &mut extra_seen,
                &declared_type,
                anchors,
            );
        }
    } else if !parse_lines.is_empty() {
        let mut base_indent = line_indent(&parse_lines[0]);
        if parse_lines[0].trim() == "-" {
            for bl in &parse_lines[1..] {
                let bt = bl.trim();
                if bt.is_empty() || bt.starts_with('#') {
                    continue;
                }
                base_indent = line_indent(bl);
                break;
            }
        }
        for (li, line) in parse_lines.iter().enumerate() {
            let trimmed_line = line.trim();
            let t = trimmed_line.strip_prefix("- ").unwrap_or(trimmed_line);
            if t.is_empty() || t == "-" || t.starts_with('#') || t.starts_with("- ") {
                continue;
            }
            if line_indent(line) > base_indent {
                continue;
            }
            let Some(idx) = find_unquoted_colon(t) else {
                continue;
            };
            if idx == 0 {
                continue;
            }
            let Ok(key) = decode_scalar(t[..idx].trim(), anchors) else {
                continue;
            };
            if key.is_empty() {
                continue;
            }
            if key == "<<" {
                merge_values.push(t[idx + 1..].trim().to_string());
                continue;
            }
            if fields.contains_key(&key) || extra_seen.contains(&key) {
                continue;
            }
            let mut raw_value = t[idx + 1..].trim().to_string();
            if raw_value.is_empty() {
                raw_value = nested_value_of(parse_lines, li, false, 1);
            } else if is_block_scalar_header(&raw_value) {
                raw_value = block_scalar_body(parse_lines, li, &raw_value);
            }
            apply_pair(
                &key,
                &raw_value,
                relay_mode,
                &mut fields,
                &mut extras,
                &mut extra_seen,
                &declared_type,
                anchors,
            );
        }
    }

    // YAML merge keys (`<<: *base` / `<<: [*a, *b]`): explicit keys win, merge only fills missing.
    for merge_raw in &merge_values {
        for pair in flow_pairs(merge_raw, anchors) {
            let Ok(mk) = decode_scalar(&pair[0], anchors) else {
                continue;
            };
            if mk.is_empty() || mk == "<<" || fields.contains_key(&mk) || extra_seen.contains(&mk) {
                continue;
            }
            apply_pair(
                &mk,
                &pair[1],
                relay_mode,
                &mut fields,
                &mut extras,
                &mut extra_seen,
                &declared_type,
                anchors,
            );
        }
    }

    let name = fields.get("name").cloned().unwrap_or_default();
    let server = fields.get("server").cloned().unwrap_or_default();
    let port_str = fields.get("port").map(String::as_str).unwrap_or("0");
    let proxy_type = fields
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_direct_outbound = proxy_type == "direct";

    if name.is_empty() || proxy_type.is_empty() || (server.is_empty() && !is_direct_outbound) {
        return Err(YamlError::Node(
            "代理节点缺少 name、type 或 server".to_string(),
        ));
    }
    if !matches!(
        proxy_type.as_str(),
        "ss" | "ssr" | "vless" | "vmess" | "trojan" | "hysteria2"
    ) && !is_relay_type(&proxy_type)
    {
        note_skipped_type(stats, &proxy_type);
        return Err(YamlError::Node(format!("不支持的代理类型：{}", proxy_type)));
    }
    if !is_ascii_digits(port_str, 1, 5) {
        return Err(YamlError::Node("代理节点端口格式无效".to_string()));
    }
    let port_num: i32 = port_str
        .parse::<i32>()
        .map_err(|_| YamlError::Node("代理节点端口格式无效".to_string()))?;
    if (port_num <= 0 || port_num > 65535) && !is_direct_outbound {
        return Err(YamlError::Node("代理节点端口超出范围".to_string()));
    }

    let mut p = MergedProxy {
        name,
        proxy_type,
        server,
        port: port_num,
        cipher: fields.get("cipher").cloned().unwrap_or_default(),
        password: fields.get("password").cloned().unwrap_or_default(),
        protocol: fields.get("protocol").cloned().unwrap_or_default(),
        protocol_param: fields
            .get("protocol-param")
            .or_else(|| fields.get("protocol_param"))
            .cloned()
            .unwrap_or_default(),
        obfs: fields.get("obfs").cloned().unwrap_or_default(),
        obfs_param: fields
            .get("obfs-param")
            .or_else(|| fields.get("obfs_param"))
            .cloned()
            .unwrap_or_default(),
        ..MergedProxy::default()
    };
    if p.obfs_param.is_empty() {
        p.obfs_param = fields.get("obfs-password").cloned().unwrap_or_default();
    }
    p.uuid = fields.get("uuid").cloned().unwrap_or_default();
    let alter_id_text = fields
        .get("alterId")
        .or_else(|| fields.get("alter-id"))
        .map(String::as_str)
        .unwrap_or("0");
    if !is_ascii_digits(alter_id_text, 1, 10) {
        return Err(YamlError::Node("代理节点 alterId 格式无效".to_string()));
    }
    p.alter_id = alter_id_text
        .parse::<i32>()
        .map_err(|_| YamlError::Node("代理节点 alterId 格式无效".to_string()))?;
    p.udp = parse_boolean(fields.get("udp").map(String::as_str).unwrap_or("false"));
    p.network = fields.get("network").cloned().unwrap_or_default();
    p.tls = parse_boolean(fields.get("tls").map(String::as_str).unwrap_or("false"));
    p.servername = fields
        .get("servername")
        .or_else(|| fields.get("sni"))
        .cloned()
        .unwrap_or_default();
    p.skip_cert_verify = parse_boolean(
        fields
            .get("skip-cert-verify")
            .map(String::as_str)
            .unwrap_or("false"),
    );
    p.flow = fields.get("flow").cloned().unwrap_or_default();
    p.client_fingerprint = fields
        .get("client-fingerprint")
        .cloned()
        .unwrap_or_default();
    p.cert_fingerprint = fields.get("fingerprint").cloned().unwrap_or_default();

    if p.proxy_type == "hysteria2" || p.proxy_type == "hysteria" {
        let up_raw = fields
            .get("up")
            .or_else(|| fields.get("upmbps"))
            .map(String::as_str)
            .unwrap_or("");
        let down_raw = fields
            .get("down")
            .or_else(|| fields.get("downmbps"))
            .map(String::as_str)
            .unwrap_or("");
        p.hy_up = normalize_bandwidth(up_raw);
        p.hy_down = normalize_bandwidth(down_raw);
    }
    if supports_alpn(&p.proxy_type) {
        p.alpn_list = normalize_alpn_list(fields.get("alpn").map(String::as_str).unwrap_or(""));
    }

    parse_nested_options(&fields, &mut p, item_lines, &mut extras, anchors);

    let text_checks: [(&str, &str); 22] = [
        (&p.name, "name"),
        (&p.server, "server"),
        (&p.cipher, "cipher"),
        (&p.password, "password"),
        (&p.protocol, "protocol"),
        (&p.protocol_param, "protocol-param"),
        (&p.obfs, "obfs"),
        (&p.obfs_param, "obfs-param"),
        (&p.uuid, "uuid"),
        (&p.network, "network"),
        (&p.servername, "servername"),
        (&p.flow, "flow"),
        (&p.client_fingerprint, "client-fingerprint"),
        (&p.cert_fingerprint, "fingerprint"),
        (&p.reality_public_key, "reality-public-key"),
        (&p.reality_short_id, "reality-short-id"),
        (&p.ws_path, "ws-path"),
        (&p.ws_host, "ws-host"),
        (&p.grpc_service_name, "grpc-service-name"),
        (&p.hy_up, "up"),
        (&p.hy_down, "down"),
        (&p.alpn_list, "alpn"),
    ];
    for (val, field_name) in text_checks {
        validate_node_text(val, field_name, stats)?;
    }
    for pair in &extras {
        validate_node_text(&pair[1], "extra-value", stats)?;
    }
    p.extra_opts = if !extras.is_empty() {
        serde_json::to_string(&extras).unwrap_or_default()
    } else {
        String::new()
    };

    if (p.proxy_type == "ss" || p.proxy_type == "ssr")
        && (p.cipher.is_empty() || p.password.is_empty())
    {
        return Err(YamlError::Node(format!(
            "代理节点「{}」缺少 cipher 或 password",
            p.name
        )));
    }
    if p.proxy_type == "ssr" && (p.protocol.is_empty() || p.obfs.is_empty()) {
        return Err(YamlError::Node(format!(
            "SSR 节点「{}」缺少 protocol 或 obfs",
            p.name
        )));
    }
    if (p.proxy_type == "vless" || p.proxy_type == "vmess") && p.uuid.is_empty() {
        return Err(YamlError::Node(format!(
            "代理节点「{}」缺少 uuid",
            p.name
        )));
    }
    if p.proxy_type == "vmess" && p.cipher.is_empty() {
        return Err(YamlError::Node(format!(
            "VMess 节点「{}」缺少 cipher",
            p.name
        )));
    }
    if p.proxy_type == "trojan" && p.password.is_empty() {
        return Err(YamlError::Node(format!(
            "Trojan 节点「{}」缺少 password",
            p.name
        )));
    }
    if p.proxy_type == "hysteria2" && p.password.is_empty() {
        return Err(YamlError::Node(format!(
            "Hysteria2 节点「{}」缺少 password",
            p.name
        )));
    }

    p.raw_template = match flow_inner {
        Some(ref inner) => build_raw_template(inner, anchors),
        None => String::new(),
    };

    Ok(Some(p))
}

// ────────────────────────── Verbatim Raw Template Builder ──────────────────────────

fn build_raw_template(inner: &str, anchors: &IndexMap<String, String>) -> String {
    let trimmed = inner.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return String::new();
    }
    let Ok(pairs) = split_flow_map(trimmed) else {
        return String::new();
    };
    let mut kept: Vec<String> = Vec::new();
    let mut kept_keys: IndexSet<String> = IndexSet::new();
    let mut dup_keys: Vec<String> = Vec::new();
    let mut unremovable: Vec<String> = Vec::new();

    for pair in pairs {
        let pair_text = pair.trim();
        let Some(idx) = find_unquoted_colon(pair_text) else {
            continue;
        };
        if idx == 0 {
            continue;
        }
        let Ok(key) = decode_scalar(pair_text[..idx].trim(), anchors) else {
            continue;
        };
        if key.is_empty() || RAW_TEMPLATE_STRIP_KEYS.contains(&key.as_str()) || key == "<<" {
            continue;
        }
        if pair_text.contains('\n') || pair_text.contains('\r') {
            continue;
        }
        if kept_keys.contains(&key) {
            dup_keys.push(key);
            continue;
        }
        kept_keys.insert(key);
        let Ok(deduped_pair) = dedupe_nested_flow_map(
            pair_text,
            idx,
            &mut dup_keys,
            &mut unremovable,
            0,
            anchors,
        ) else {
            return String::new();
        };
        kept.push(deduped_pair);
    }

    if !unremovable.is_empty() {
        return String::new();
    }
    kept.join(", ")
}

fn dedupe_flow_map_pairs(
    inner: &str,
    dup_keys: &mut Vec<String>,
    unremovable: &mut Vec<String>,
    depth: usize,
    anchors: &IndexMap<String, String>,
) -> Result<String, YamlError> {
    let mut kept: Vec<String> = Vec::new();
    let mut seen: IndexSet<String> = IndexSet::new();
    for pair in split_flow_map(inner)? {
        let pair_text = pair.trim();
        let Some(idx) = find_unquoted_colon(pair_text) else {
            kept.push(pair_text.to_string());
            continue;
        };
        if idx == 0 {
            kept.push(pair_text.to_string());
            continue;
        }
        let Ok(key) = decode_scalar(pair_text[..idx].trim(), anchors) else {
            kept.push(pair_text.to_string());
            continue;
        };
        if key.is_empty() || key == "<<" {
            kept.push(pair_text.to_string());
            continue;
        }
        if seen.contains(&key) {
            dup_keys.push(key);
            continue;
        }
        seen.insert(key);
        if depth < RAW_TEMPLATE_MAX_NEST_DEPTH {
            kept.push(dedupe_nested_flow_map(
                pair_text,
                idx,
                dup_keys,
                unremovable,
                depth,
                anchors,
            )?);
        } else {
            kept.push(pair_text.to_string());
        }
    }
    Ok(kept.join(", "))
}

fn dedupe_nested_flow_map(
    pair: &str,
    idx: usize,
    dup_keys: &mut Vec<String>,
    unremovable: &mut Vec<String>,
    depth: usize,
    anchors: &IndexMap<String, String>,
) -> Result<String, YamlError> {
    let value = pair[idx + 1..].trim();
    if !value.starts_with('{') {
        return Ok(pair.to_string());
    }
    let Some(close) = matching_close(value, 0) else {
        unremovable.push("(nested-map)".to_string());
        return Ok(pair.to_string());
    };
    let before = dup_keys.len();
    let deduped = dedupe_flow_map_pairs(
        &value[1..close],
        dup_keys,
        unremovable,
        depth + 1,
        anchors,
    )?;
    if dup_keys.len() == before {
        return Ok(pair.to_string());
    }
    Ok(format!(
        "{} {{{}}}{}",
        &pair[..=idx],
        deduped,
        &value[close + 1..]
    ))
}

// ────────────────────────── Normalizers, Fingerprint & Serialization ──────────────────────────

/// Normalize Hysteria / Hysteria2 bandwidth values (`^[0-9]+(\.[0-9]+)?[A-Za-z]{0,6}$`).
pub fn normalize_bandwidth(value: &str) -> String {
    let v = value.trim();
    if v.is_empty() {
        return String::new();
    }
    let bytes = v.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return String::new();
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return String::new();
        }
    }
    let unit_start = i;
    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
        i += 1;
    }
    let unit_len = i - unit_start;
    if i == bytes.len() && unit_len <= 6 {
        v.to_string()
    } else {
        String::new()
    }
}

/// Normalize ALPN list (`["h3","h2"]` / `[h3]` / `http/1.1,h2` -> `"h3,h2"`).
pub fn normalize_alpn_list(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|&c| c != '[' && c != ']' && c != '"' && c != '\'' && !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        return String::new();
    }
    if cleaned
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b',' | b'/' | b'-'))
    {
        cleaned
    } else {
        String::new()
    }
}

/// Compute a stable node identity fingerprint including `name` and all structured/extra fields.
pub fn identity_fingerprint(p: &MergedProxy) -> String {
    let parts = [
        format!("name={}", json_quote(&p.name)),
        format!("type={}", json_quote(&p.proxy_type)),
        format!("server={}", json_quote(&p.server)),
        format!("port={}", p.port),
        format!("cipher={}", json_quote(&p.cipher)),
        format!("password={}", json_quote(&p.password)),
        format!("protocol={}", json_quote(&p.protocol)),
        format!("protocolParam={}", json_quote(&p.protocol_param)),
        format!("obfs={}", json_quote(&p.obfs)),
        format!("obfsParam={}", json_quote(&p.obfs_param)),
        format!("uuid={}", json_quote(&p.uuid)),
        format!("alterId={}", p.alter_id),
        format!("udp={}", if p.udp { "true" } else { "false" }),
        format!("network={}", json_quote(&p.network)),
        format!("tls={}", if p.tls { "true" } else { "false" }),
        format!("servername={}", json_quote(&p.servername)),
        format!(
            "skipCertVerify={}",
            if p.skip_cert_verify { "true" } else { "false" }
        ),
        format!("flow={}", json_quote(&p.flow)),
        format!("clientFingerprint={}", json_quote(&p.client_fingerprint)),
        format!("certFingerprint={}", json_quote(&p.cert_fingerprint)),
        format!("realityPublicKey={}", json_quote(&p.reality_public_key)),
        format!("realityShortId={}", json_quote(&p.reality_short_id)),
        format!("wsPath={}", json_quote(&p.ws_path)),
        format!("wsHost={}", json_quote(&p.ws_host)),
        format!("grpcServiceName={}", json_quote(&p.grpc_service_name)),
        format!("hyUp={}", json_quote(&p.hy_up)),
        format!("hyDown={}", json_quote(&p.hy_down)),
        format!("alpn={}", json_quote(&p.alpn_list)),
        format!("extra={}", json_quote(&p.extra_opts)),
    ];
    parts.join("|")
}

fn encode_scalar(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        let code = ch as u32;
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 || code == 0x7f => {
                out.push_str(&format!("\\x{:02x}", code));
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Safely serialize structured `MergedProxy` nodes into readable Clash YAML (`proxies:` section).
pub fn to_yaml(proxies: &[MergedProxy]) -> Result<String, YamlError> {
    let mut lines: Vec<String> = Vec::with_capacity(proxies.len() + 1);
    lines.push("proxies:".to_string());

    for p in proxies {
        let mut fields: Vec<String> = Vec::new();
        fields.push(format!("name: {}", encode_scalar(&p.name)));
        fields.push(format!("type: {}", encode_scalar(&p.proxy_type)));
        fields.push(format!("server: {}", encode_scalar(&p.server)));
        fields.push(format!("port: {}", p.port));

        if !p.cipher.is_empty() {
            fields.push(format!("cipher: {}", encode_scalar(&p.cipher)));
        }
        if !p.password.is_empty() {
            fields.push(format!("password: {}", encode_scalar(&p.password)));
        }
        if !p.protocol.is_empty() {
            fields.push(format!("protocol: {}", encode_scalar(&p.protocol)));
        }
        if !p.protocol_param.is_empty() {
            fields.push(format!(
                "protocol-param: {}",
                encode_scalar(&p.protocol_param)
            ));
        }
        if !p.obfs.is_empty() {
            fields.push(format!("obfs: {}", encode_scalar(&p.obfs)));
        }
        if !p.obfs_param.is_empty() {
            let obfs_key = if p.proxy_type == "hysteria2" {
                "obfs-password"
            } else {
                "obfs-param"
            };
            fields.push(format!("{}: {}", obfs_key, encode_scalar(&p.obfs_param)));
        }
        if !p.uuid.is_empty() {
            fields.push(format!("uuid: {}", encode_scalar(&p.uuid)));
        }
        if p.proxy_type == "vmess" {
            fields.push(format!("alterId: {}", p.alter_id));
        }
        if p.udp {
            fields.push("udp: true".to_string());
        }
        if !p.network.is_empty() {
            fields.push(format!("network: {}", encode_scalar(&p.network)));
        }
        if p.tls {
            fields.push("tls: true".to_string());
        }
        if !p.servername.is_empty() {
            let sni_key = if uses_sni_key(&p.proxy_type) {
                "sni"
            } else {
                "servername"
            };
            fields.push(format!("{}: {}", sni_key, encode_scalar(&p.servername)));
        }
        if p.skip_cert_verify {
            fields.push("skip-cert-verify: true".to_string());
        }
        if !p.flow.is_empty() {
            fields.push(format!("flow: {}", encode_scalar(&p.flow)));
        }
        if !p.client_fingerprint.is_empty() {
            fields.push(format!(
                "client-fingerprint: {}",
                encode_scalar(&p.client_fingerprint)
            ));
        }
        if !p.cert_fingerprint.is_empty() {
            fields.push(format!(
                "fingerprint: {}",
                encode_scalar(&p.cert_fingerprint)
            ));
        }
        if p.proxy_type == "hysteria2" || p.proxy_type == "hysteria" {
            if !p.hy_up.is_empty() {
                fields.push(format!("up: {}", encode_scalar(&p.hy_up)));
            }
            if !p.hy_down.is_empty() {
                fields.push(format!("down: {}", encode_scalar(&p.hy_down)));
            }
        }
        if !p.alpn_list.is_empty() && supports_alpn(&p.proxy_type) {
            let flow_items: Vec<String> = p
                .alpn_list
                .split(',')
                .filter(|it| !it.is_empty())
                .map(encode_scalar)
                .collect();
            if !flow_items.is_empty() {
                fields.push(format!("alpn: [{}]", flow_items.join(", ")));
            }
        }
        if !p.reality_public_key.is_empty() || !p.reality_short_id.is_empty() {
            let mut reality = Vec::new();
            if !p.reality_public_key.is_empty() {
                reality.push(format!(
                    "public-key: {}",
                    encode_scalar(&p.reality_public_key)
                ));
            }
            if !p.reality_short_id.is_empty() {
                reality.push(format!("short-id: {}", encode_scalar(&p.reality_short_id)));
            }
            fields.push(format!("reality-opts: {{{}}}", reality.join(", ")));
        }
        if !p.ws_path.is_empty() || !p.ws_host.is_empty() {
            let mut ws = Vec::new();
            if !p.ws_path.is_empty() {
                ws.push(format!("path: {}", encode_scalar(&p.ws_path)));
            }
            if !p.ws_host.is_empty() {
                ws.push(format!("headers: {{Host: {}}}", encode_scalar(&p.ws_host)));
            }
            fields.push(format!("ws-opts: {{{}}}", ws.join(", ")));
        }
        if !p.grpc_service_name.is_empty() {
            fields.push(format!(
                "grpc-opts: {{grpc-service-name: {}}}",
                encode_scalar(&p.grpc_service_name)
            ));
        }

        let mut emitted_keys: IndexSet<String> = IndexSet::new();
        for f in &fields {
            if let Some(ci) = f.find(':') {
                if ci > 0 {
                    emitted_keys.insert(f[..ci].trim().to_string());
                }
            }
        }
        for pair in parse_extra_opts(&p.extra_opts) {
            let key = &pair[0];
            let value = &pair[1];
            if emitted_keys.contains(key)
                || matches!(key.as_str(), "name" | "type" | "server" | "port")
                || !is_emit_extra_key(key)
            {
                continue;
            }
            if value.starts_with('{')
                || value.starts_with('[')
                || value == "true"
                || value == "false"
                || is_yaml_number(value)
            {
                fields.push(format!("{}: {}", key, value));
            } else {
                fields.push(format!("{}: {}", key, encode_scalar(value)));
            }
            emitted_keys.insert(key.clone());
        }

        lines.push(format!("  - {{{}}}", fields.join(", ")));
    }

    let mut output = lines.join("\n");
    output.push('\n');
    if output.len() > MAX_MERGED_OUTPUT_BYTES {
        return Err(YamlError::Merge("合并结果大小超过上限 (20MB)".to_string()));
    }
    Ok(output)
}

/// Allocate a unique proxy name: first occurrence keeps `base_name`, subsequent duplicates
/// receive ` (2)`, ` (3)`, ... while avoiding collisions with already-used names.
pub fn unique_proxy_name(
    base_name: &str,
    used: &mut IndexSet<String>,
    next_by_base: &mut IndexMap<String, usize>,
) -> String {
    let tracked = next_by_base.get(base_name).copied();
    if tracked.is_none() && !used.contains(base_name) {
        used.insert(base_name.to_string());
        next_by_base.insert(base_name.to_string(), 2);
        return base_name.to_string();
    }
    let mut suffix = tracked.unwrap_or(2);
    let mut candidate = format!("{} ({})", base_name, suffix);
    while used.contains(&candidate) {
        suffix += 1;
        candidate = format!("{} ({})", base_name, suffix);
    }
    used.insert(candidate.clone());
    next_by_base.insert(base_name.to_string(), suffix + 1);
    candidate
}

/// Merge multiple subscription YAML documents:
/// cross-subscription fingerprint deduplication -> previous-YAML name preservation
/// -> unique name suffixing -> output size guard -> `dialer-proxy` validation.
pub fn merge(
    yamls: &[String],
    source_name: &str,
    previous_yaml: &str,
) -> Result<MergeOutput, YamlError> {
    if yamls.len() > MAX_MERGE_SOURCES {
        return Err(YamlError::Merge("订阅来源数量超过上限 (1000)".to_string()));
    }
    if source_name.len() > MAX_PROXY_FIELD_LENGTH {
        return Err(YamlError::Merge("订阅字段长度超过上限 (64KB)".to_string()));
    }

    let mut stats = MergeStats::default();

    // 1) Parse all fresh nodes across subscription sources.
    let mut fresh: Vec<MergedProxy> = Vec::new();
    let mut count: usize = 0;
    for yaml in yamls {
        let anchors = collect_anchors_from_yaml(yaml);
        for item_lines in proxy_item_groups_only(yaml) {
            count += 1;
            if count > MAX_MERGED_PROXY_NODES {
                return Err(YamlError::Merge("订阅节点数量超过上限 (10000)".to_string()));
            }
            match parse_proxy_item_internal(&item_lines, &anchors, &mut stats) {
                Ok(Some(p)) => fresh.push(p),
                Ok(None) | Err(YamlError::Node(_)) => continue,
                Err(e @ YamlError::Merge(_)) => return Err(e),
            }
        }
    }

    // 2) Build fingerprint -> preserved name map from `previous_yaml`.
    let mut previous_name_by_fingerprint: IndexMap<String, String> = IndexMap::new();
    if !previous_yaml.is_empty() {
        let prev_anchors = collect_anchors_from_yaml(previous_yaml);
        let mut prev_stats = MergeStats::default();
        let mut prev_count: usize = 0;
        for item_lines in proxy_item_groups_only(previous_yaml) {
            prev_count += 1;
            if prev_count > MAX_MERGED_PROXY_NODES {
                return Err(YamlError::Merge("历史缓存节点数量超过上限".to_string()));
            }
            match parse_proxy_item_internal(&item_lines, &prev_anchors, &mut prev_stats) {
                Ok(Some(old)) => {
                    let fp = identity_fingerprint(&old);
                    previous_name_by_fingerprint.entry(fp).or_insert(old.name);
                }
                Ok(None) | Err(YamlError::Node(_)) => continue,
                Err(e @ YamlError::Merge(_)) => return Err(e),
            }
        }
    }

    // 3) Cross-subscription fingerprint dedup + stable name assignment.
    let mut used: IndexSet<String> = IndexSet::new();
    let mut seen_fingerprints: IndexSet<String> = IndexSet::new();
    let mut next_by_base: IndexMap<String, usize> = IndexMap::new();
    let mut merged: Vec<MergedProxy> = Vec::new();
    let mut output_bytes: usize = 9; // "proxies:\n"

    for mut p in fresh {
        let fp = identity_fingerprint(&p);
        if !seen_fingerprints.insert(fp.clone()) {
            continue;
        }
        if let Some(preserved) = previous_name_by_fingerprint.get(&fp) {
            if !used.contains(preserved) {
                p.name = preserved.clone();
                used.insert(preserved.clone());
            } else {
                p.name = unique_proxy_name(&p.name, &mut used, &mut next_by_base);
            }
        } else {
            p.name = unique_proxy_name(&p.name, &mut used, &mut next_by_base);
        }
        output_bytes += 5 + p.name.len() + p.server.len() + p.password.len() + 80;
        if output_bytes > MAX_MERGED_OUTPUT_BYTES {
            return Err(YamlError::Merge("合并结果大小超过上限 (20MB)".to_string()));
        }
        merged.push(p);
    }

    // 4) Validate `dialer-proxy` references and break cycles.
    resolve_dialer_proxy_dependencies(&mut merged, &mut stats);

    Ok(MergeOutput {
        proxies: merged,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merged_proxy_default_and_serde() {
        let def = MergedProxy::default();
        assert_eq!(def.proxy_type, "ss");
        assert_eq!(def.port, 0);
        assert_eq!(def.alter_id, 0);
        assert!(!def.udp);
        assert!(!def.tls);
        assert!(!def.skip_cert_verify);

        let from_empty: MergedProxy = serde_json::from_str("{}").unwrap();
        assert_eq!(from_empty.proxy_type, "ss");

        let json = serde_json::to_string(&def).unwrap();
        assert!(json.contains("\"type\":\"ss\""));
        assert!(json.contains("\"skipCertVerify\":false"));
        assert!(json.contains("\"rawTemplate\":\"\""));
    }

    #[test]
    fn test_unescape_double_quoted_emoji_and_escapes() {
        // Non-BMP flag emoji written by Go yaml.v3 marshal
        let raw = r"\U0001F1EF\U0001F1F5日本•移联01";
        assert_eq!(unescape_double_quoted(raw), "🇯🇵日本•移联01");

        // HK flag + standard escapes
        let hk = r#"\U0001F1ED\U0001F1F0 \"HK\" \\ \t\n\x41\u4e2d"#;
        assert_eq!(unescape_double_quoted(hk), "🇭🇰 \"HK\" \\ \t\nA中");

        // Line folding backslash + newline + indentation
        assert_eq!(unescape_double_quoted("abc\\\n   def"), "abcdef");

        // Unknown escape preserved verbatim
        assert_eq!(unescape_double_quoted(r"\q\z"), r"\q\z");

        // Invalid / out-of-range hex kept literally
        assert_eq!(unescape_double_quoted(r"\xZZ\u12\U99999999"), r"\xZZ\u12\U99999999");

        // Surrogate pair \uD83C\uDDED\uD83C\uDDF0 -> 🇭🇰
        assert_eq!(
            unescape_double_quoted(r"\uD83C\uDDED\uD83C\uDDF0"),
            "🇭🇰"
        );
    }

    #[test]
    fn test_flow_map_vless_reality_and_raw_template_dedupe() {
        let yaml = r#"
proxies:
  - {name: "\U0001F1ED\U0001F1F0 Reality 01", type: vless, server: edge.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, udp: true, flow: xtls-rprx-vision, servername: www.microsoft.com, client-fingerprint: chrome, fingerprint: pin123, reality-opts: {public-key: pubkeyABC, short-id: a1b2, _spider-x: /, _spider-x: /dup}, ws-opts: {path: /ws, headers: {Host: ws.example.com}, max-early-data: 2048, custom-opt: first, custom-opt: second}, alpn: [h2, http/1.1], tfo: true, tfo: false}
"#;
        let groups = proxy_item_groups(yaml);
        assert_eq!(groups.len(), 1);
        let p = parse_proxy_item(&groups[0]).unwrap().unwrap();
        assert_eq!(p.name, "🇭🇰 Reality 01");
        assert_eq!(p.proxy_type, "vless");
        assert_eq!(p.server, "edge.example.com");
        assert_eq!(p.port, 443);
        assert_eq!(p.uuid, "11111111-2222-3333-4444-555555555555");
        assert!(p.tls);
        assert!(p.udp);
        assert_eq!(p.flow, "xtls-rprx-vision");
        assert_eq!(p.servername, "www.microsoft.com");
        assert_eq!(p.client_fingerprint, "chrome");
        assert_eq!(p.cert_fingerprint, "pin123");
        assert_eq!(p.reality_public_key, "pubkeyABC");
        assert_eq!(p.reality_short_id, "a1b2");
        assert_eq!(p.ws_path, "/ws");
        assert_eq!(p.ws_host, "ws.example.com");
        assert_eq!(p.alpn_list, "h2,http/1.1");

        // Verify extra opts captured `tfo` (first value) and `ws-opts.max-early-data`
        let extras = parse_extra_opts(&p.extra_opts);
        assert!(extras.contains(&["tfo".to_string(), "true".to_string()]));
        assert!(extras.contains(&["ws-opts.max-early-data".to_string(), "2048".to_string()]));

        // raw_template strips name & uuid, keeps first duplicate `tfo: true` and dedupes nested flow-map keys
        assert!(!p.raw_template.contains("{name:"));
        assert!(!p.raw_template.contains(", name:"));
        assert!(p.raw_template.contains("servername: www.microsoft.com"));
        assert!(!p.raw_template.contains("uuid:"));
        assert!(p.raw_template.contains("tfo: true"));
        assert!(!p.raw_template.contains("tfo: false"));
        assert!(p.raw_template.contains("custom-opt: first"));
        assert!(!p.raw_template.contains("custom-opt: second"));
    }

    #[test]
    fn test_bare_hyphen_block_yaml_and_anytls_structured() {
        let yaml = "\u{FEFF}proxies:\r\n  # top comment inside proxies\r\n  -\r\n    name: 🇯🇵 AnyTLS-01\r\n    type: anytls\r\n    server: any.example.com\r\n    port: 443\r\n    password: my-secret-pass\r\n    sni: sni.example.com\r\n    tls: true\r\n    skip-cert-verify: true\r\n    alpn:\r\n      - h2\r\n      - http/1.1\r\n    idle-session-check-interval: 30\r\n  -\r\n    name: 🇸🇬 SS-Bare\r\n    type: ss\r\n    server: ss.example.com\r\n    port: 8388\r\n    cipher: aes-256-gcm\r\n    password: pass\r\n";
        assert!(has_structured_slots("anytls"));
        assert!(uses_sni_key("anytls"));
        assert!(supports_alpn("anytls"));

        let groups = proxy_item_groups(yaml);
        assert_eq!(groups.len(), 2);

        let p1 = parse_proxy_item(&groups[0]).unwrap().unwrap();
        assert_eq!(p1.name, "🇯🇵 AnyTLS-01");
        assert_eq!(p1.proxy_type, "anytls");
        assert_eq!(p1.password, "my-secret-pass");
        assert_eq!(p1.servername, "sni.example.com");
        assert!(p1.tls);
        assert!(p1.skip_cert_verify);
        assert_eq!(p1.alpn_list, "h2,http/1.1");
        assert_eq!(p1.raw_template, ""); // block style has no raw_template
        let extras = parse_extra_opts(&p1.extra_opts);
        assert!(extras.contains(&[
            "idle-session-check-interval".to_string(),
            "30".to_string()
        ]));

        // Verify `to_yaml` emits `sni:` (not `servername:`) for anytls
        let out_yaml = to_yaml(std::slice::from_ref(&p1)).unwrap();
        assert!(out_yaml.contains("sni: \"sni.example.com\""));
        assert!(!out_yaml.contains("servername:"));
        assert!(out_yaml.contains("alpn: [\"h2\", \"http/1.1\"]"));

        let p2 = parse_proxy_item(&groups[1]).unwrap().unwrap();
        assert_eq!(p2.name, "🇸🇬 SS-Bare");
        assert_eq!(p2.cipher, "aes-256-gcm");
        assert_eq!(p2.password, "pass");
    }

    #[test]
    fn test_anchors_aliases_merge_keys_and_cycle_protection() {
        let yaml = r#"
x-common: &base_ss
  type: ss
  cipher: aes-256-gcm
  password: &shared_pw supersecret
  udp: true

x-ws: &base_ws {path: /inherited, headers: {Host: inherit.example.com}}
x-chain1: &chain1 *chain2
x-chain2: &chain2 chacha20-ietf-poly1305
x-loop1: &loop1 *loop2
x-loop2: &loop2 *loop1

proxies:
  - name: InheritedSS
    <<: *base_ss
    server: 1.1.1.1
    port: 443
  - {name: OverrideSS, <<: *base_ss, server: 2.2.2.2, port: 443, cipher: *chain1, password: *shared_pw}
  - name: MergedWsVless
    type: vless
    server: 3.3.3.3
    port: 443
    uuid: u-1234
    ws-opts: {<<: *base_ws, path: /override}
    flow: *loop1
"#;
        let out = merge(&[yaml.to_string()], "sub", "").unwrap();
        assert_eq!(out.proxies.len(), 3);

        assert_eq!(out.proxies[0].name, "InheritedSS");
        assert_eq!(out.proxies[0].proxy_type, "ss");
        assert_eq!(out.proxies[0].cipher, "aes-256-gcm");
        assert_eq!(out.proxies[0].password, "supersecret");
        assert!(out.proxies[0].udp);

        assert_eq!(out.proxies[1].name, "OverrideSS");
        assert_eq!(out.proxies[1].cipher, "chacha20-ietf-poly1305");
        assert_eq!(out.proxies[1].password, "supersecret");

        assert_eq!(out.proxies[2].name, "MergedWsVless");
        assert_eq!(out.proxies[2].ws_path, "/override");
        assert_eq!(out.proxies[2].ws_host, "inherit.example.com");
        // Cyclic alias resolves to empty string without hanging or dropping node
        assert_eq!(out.proxies[2].flow, "");
    }

    #[test]
    fn test_block_scalars_literal_and_folded() {
        let yaml = r#"
proxies:
  - name: BlockScalarNode
    type: trojan
    server: t.example.com
    port: 443
    password: >-
      part1
      part2
    sni: |2
      sni.example.com
"#;
        let groups = proxy_item_groups(yaml);
        assert_eq!(groups.len(), 1);
        let p = parse_proxy_item(&groups[0]).unwrap().unwrap();
        assert_eq!(p.password, "part1 part2");
        assert_eq!(p.servername, "sni.example.com");
    }

    #[test]
    fn test_merge_dedup_previous_yaml_and_dialer_proxy() {
        let sub1 = r#"
proxies:
  - {name: HK, type: ss, server: 1.1.1.1, port: 443, cipher: aes-256-gcm, password: p1}
  - {name: HK, type: ss, server: 2.2.2.2, port: 443, cipher: aes-256-gcm, password: p2}
  - {name: NodeA, type: ss, server: 3.3.3.3, port: 443, cipher: aes-256-gcm, password: p3, dialer-proxy: NodeB}
  - {name: NodeB, type: ss, server: 4.4.4.4, port: 443, cipher: aes-256-gcm, password: p4, dialer-proxy: NodeA}
  - {name: NodeC, type: ss, server: 5.5.5.5, port: 443, cipher: aes-256-gcm, password: p5, dialer-proxy: ExternalNode}
"#;
        // sub2 duplicates first HK identically -> deduplicated by fingerprint
        let sub2 = r#"
proxies:
  - {name: HK, type: ss, server: 1.1.1.1, port: 443, cipher: aes-256-gcm, password: p1}
"#;
        let prev = r#"
proxies:
  - {name: HK, type: ss, server: 1.1.1.1, port: 443, cipher: aes-256-gcm, password: p1}
"#;
        let out = merge(&[sub1.to_string(), sub2.to_string()], "test", prev).unwrap();
        assert_eq!(out.proxies.len(), 5);
        assert_eq!(out.proxies[0].name, "HK");
        assert_eq!(out.proxies[1].name, "HK (2)");

        // Cycle between NodeA and NodeB was broken
        assert_eq!(dialer_proxy_target(&out.proxies[2]), "");
        assert_eq!(dialer_proxy_target(&out.proxies[3]), "");
        // Missing external target was kept and diagnosed
        assert_eq!(dialer_proxy_target(&out.proxies[4]), "ExternalNode");
        assert_eq!(out.stats.skipped_dialer_reasons.len(), 2);

        // Round-trip via to_yaml
        let rendered = to_yaml(&out.proxies).unwrap();
        let reparsed = merge(&[rendered], "roundtrip", "").unwrap();
        assert_eq!(reparsed.proxies.len(), 5);
        assert_eq!(reparsed.proxies[0].name, "HK");
        assert_eq!(reparsed.proxies[1].name, "HK (2)");
    }

    #[test]
    fn test_extract_section_remove_section_and_sequence_names() {
        let yaml = r#"port: 7890
proxies:
    - {name: "🇭🇰 Node 1", type: ss, server: a, port: 443, cipher: aes-256-gcm, password: p}
    - name: 'Node ''2'''
      type: ss
      server: b
      port: 443
      cipher: aes-256-gcm
      password: p
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - 🇭🇰 Node 1
rules:
  - MATCH,PROXY
"#;
        let extracted = extract_section(yaml, "proxies");
        assert!(extracted.starts_with("  - {name:"));
        assert_eq!(
            sequence_item_names(yaml, "proxies"),
            vec!["🇭🇰 Node 1".to_string(), "Node '2'".to_string()]
        );
        assert_eq!(
            sequence_item_names(yaml, "proxy-groups"),
            vec!["PROXY".to_string()]
        );

        let removed = remove_section(yaml, "rules");
        assert!(!removed.contains("MATCH,PROXY"));
        assert!(removed.contains("proxy-groups:"));
        assert!(removed.contains("port: 7890"));
    }

    #[test]
    fn test_dns_extraction_flow_and_block() {
        let dns_block = r#"
  proxy-server-nameserver:
    - 'https://dns.example.com/dns-query'
    - 223.5.5.5
    - 223.5.5.5
  nameserver-policy:
    "+.airport.example":
      - https://private.example/dns-query
      - 119.29.29.29
    "api.example.org": [8.8.8.8, 1.1.1.1]
  proxy-server-nameserver-policy: {'+.edge.net': 'tls://dot.edge.net'}
"#;
        let servers = extract_dns_proxy_servers(dns_block);
        assert_eq!(
            servers,
            vec![
                "https://dns.example.com/dns-query".to_string(),
                "223.5.5.5".to_string()
            ]
        );

        let pairs = extract_dns_policy_pairs(dns_block);
        assert_eq!(
            pairs,
            vec![
                [
                    "+.airport.example".to_string(),
                    "https://private.example/dns-query".to_string()
                ],
                ["+.airport.example".to_string(), "119.29.29.29".to_string()],
                ["api.example.org".to_string(), "8.8.8.8".to_string()],
                ["api.example.org".to_string(), "1.1.1.1".to_string()],
                ["+.edge.net".to_string(), "tls://dot.edge.net".to_string()],
            ]
        );
    }

    #[test]
    fn test_relay_protocol_tuic_and_hysteria_v1_backfill() {
        let yaml = r#"
proxies:
  - {name: TuicNode, type: tuic, server: t.example.com, port: 443, uuid: 1234-5678, password: pw1, congestion-controller: bbr}
  - {name: Hy1Node, type: hysteria, server: h.example.com, port: 443, auth-str: authpass, up: 50 Mbps, down: 100, protocol: wechat-video}
  - {name: DirectOut, type: direct}
"#;
        let out = merge(&[yaml.to_string()], "relay", "").unwrap();
        assert_eq!(out.proxies.len(), 3);

        assert_eq!(out.proxies[0].uuid, "1234-5678");
        assert_eq!(out.proxies[0].password, "pw1");
        let tuic_extras = parse_extra_opts(&out.proxies[0].extra_opts);
        assert!(tuic_extras.contains(&[
            "congestion-controller".to_string(),
            "bbr".to_string()
        ]));

        assert_eq!(out.proxies[1].password, "authpass");
        assert_eq!(out.proxies[1].hy_down, "100");
        assert_eq!(out.proxies[1].protocol, "wechat-video");

        assert_eq!(out.proxies[2].proxy_type, "direct");
        assert_eq!(out.proxies[2].port, 0);
    }

    #[test]
    fn test_normalizers_and_predicates() {
        assert_eq!(normalize_bandwidth("100Mbps"), "100Mbps");
        assert_eq!(normalize_bandwidth("50.5"), "50.5");
        assert_eq!(normalize_bandwidth("100 Mbps"), "");
        assert_eq!(normalize_bandwidth("abc"), "");

        assert_eq!(normalize_alpn_list(r#"["h3", "http/1.1"]"#), "h3,http/1.1");
        assert_eq!(normalize_alpn_list("[h2]"), "h2");
        assert_eq!(normalize_alpn_list("h3;bad"), "");

        assert!(is_safe_extra_key("auth_str"));
        assert!(is_safe_extra_key("dialer-proxy"));
        assert!(!is_safe_extra_key("__proto__"));
        assert!(!is_safe_extra_key("prototype"));
        assert!(!is_safe_extra_key("constructor"));
        assert!(!is_safe_extra_key("UpperKey"));

        assert!(has_structured_slots("anytls"));
        assert!(has_structured_slots("VLESS"));
        assert!(!has_structured_slots("tuic"));
        assert!(is_relay_type("tuic"));
        assert!(is_relay_type("future-quic"));
        assert!(!is_relay_type("bad_type!"));
    }

    #[test]
    fn test_unsupported_type_and_per_node_limit_stats() {
        let big_pw = "a".repeat(MAX_PROXY_FIELD_LENGTH + 10);
        let yaml = format!(
            "proxies:\n  - {{name: BadProto, type: bad_proto!, server: 1.1.1.1, port: 443}}\n  - {{name: TooBig, type: ss, server: 1.1.1.1, port: 443, cipher: aes-256-gcm, password: {}}}\n  - {{name: Good, type: ss, server: 1.1.1.1, port: 443, cipher: aes-256-gcm, password: ok}}\n",
            big_pw
        );
        let out = merge(&[yaml], "src", "").unwrap();
        assert_eq!(out.proxies.len(), 1);
        assert_eq!(out.proxies[0].name, "Good");
        assert_eq!(out.stats.skipped_unsupported, 1);
        assert_eq!(out.stats.skipped_types.get("bad_proto!"), Some(&1));
        assert_eq!(out.stats.skipped_limit, 1);
        assert_eq!(out.stats.skipped_limit_reasons.len(), 1);
    }

    #[test]
    fn test_unique_proxy_name() {
        let mut used = IndexSet::new();
        let mut next = IndexMap::new();
        assert_eq!(unique_proxy_name("🇭🇰 HK", &mut used, &mut next), "🇭🇰 HK");
        assert_eq!(
            unique_proxy_name("🇭🇰 HK", &mut used, &mut next),
            "🇭🇰 HK (2)"
        );
        used.insert("🇭🇰 HK (3)".to_string());
        assert_eq!(
            unique_proxy_name("🇭🇰 HK", &mut used, &mut next),
            "🇭🇰 HK (4)"
        );
    }
}
