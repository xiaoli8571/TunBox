use std::collections::HashSet;

use indexmap::IndexMap;
use serde_json::Value;

use crate::Map;
use crate::crypt;
use crate::error::{ConfigError, Result};
use crate::keys::{self, Tier, Tiers};
use crate::lenient::scalar_text;
use crate::report::{IGNORED, Kind, LoadReport, Notice};
use crate::rule::RuleLines;
use crate::shape::Shapes;
use crate::yaml::{self, ParsedDocument, SourceLines};

#[derive(Clone, Debug)]
pub struct RawConfig {
    general: Map,
    pub proxies: Vec<Map>,
    pub proxy_groups: Vec<Map>,
    pub proxy_providers: IndexMap<String, Map>,
    pub rule_providers: IndexMap<String, Map>,
    pub rules: RuleLines,
    pub sub_rules: IndexMap<String, Vec<String>>,
    pub hosts: Map,
    dns: Map,
    tun: Map,
    sniffer: Map,
    ntp: Map,
    /// As written, with no defaults: a network is joined only when its section is there.
    pub mesh: Map,
    pub geox_url: Map,
    pub profile: Map,
    pub experimental: Map,
    pub tls: Map,
    pub mitm: Map,
    pub extra: Map,
    pub lines: SourceLines,
    pub report: LoadReport,
    /// Empty until the sections are decoded, and again once one of them is edited.
    shapes: Option<Shapes>,
    tagged: bool,
}

impl Default for RawConfig {
    fn default() -> Self {
        RawConfig::bare()
    }
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "sequence",
        Value::Object(_) => "map",
    }
}

fn expect_map(value: Value, what: &str) -> Result<Map> {
    match value {
        Value::Null => Ok(Map::new()),
        Value::Object(map) => Ok(map),
        other => Err(ConfigError::new(format!(
            "yaml: unmarshal errors: cannot unmarshal {} into {what}",
            kind_of(&other)
        ))),
    }
}

fn expect_maps(value: Value, what: &str, lines: &[u32]) -> Result<Vec<Map>> {
    let items = match value {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) => items,
        other => {
            return Err(ConfigError::new(format!(
                "yaml: unmarshal errors: cannot unmarshal {} into []map[string]interface {{}} ({what})",
                kind_of(&other)
            )));
        }
    };
    items
        .into_iter()
        .enumerate()
        .map(|(index, item)| match item {
            Value::Object(map) => Ok(map),
            other => {
                let line = lines.get(index).copied();
                Err(ConfigError::new(format!(
                    "yaml: unmarshal errors: {what}[{index}]: cannot unmarshal {} into map[string]interface {{}}",
                    kind_of(&other)
                ))
                .with_line(line))
            }
        })
        .collect()
}

pub(crate) fn expect_strings(value: Value, what: &str) -> Result<Vec<String>> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .into_iter()
            .map(|item| {
                scalar_text(&item).ok_or_else(|| {
                    ConfigError::new(format!(
                        "yaml: unmarshal errors: cannot unmarshal {} into string ({what})",
                        kind_of(&item)
                    ))
                })
            })
            .collect(),
        other => Err(ConfigError::new(format!(
            "yaml: unmarshal errors: cannot unmarshal {} into []string ({what})",
            kind_of(&other)
        ))),
    }
}

fn expect_named_maps(value: Value, what: &str) -> Result<IndexMap<String, Map>> {
    let map = expect_map(value, what)?;
    map.into_iter()
        .map(|(name, item)| {
            expect_map(item, what)
                .map(|inner| (name.clone(), inner))
                .map_err(|err| err.prefixed(&format!("{what}[{name}]: ")))
        })
        .collect()
}

/// The app writes every key it knows, so an unsupported key left empty asks for nothing.
pub(crate) fn asks_for_something(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

/// The segments of a `keys::SECTIONS` name; a key holding a dot is never one of them.
fn section_path(name: &str) -> impl Iterator<Item = &str> {
    name.split('.').filter(|part| !part.is_empty())
}

/// Whether `key` is a field of the fixed section at `path`; `None` where names are the user's.
fn known_section_key(path: &[String], key: &str) -> Option<bool> {
    let at = |name: &str| section_path(name).eq(path.iter().map(String::as_str));
    if let Some((_, tiers)) = keys::SECTIONS.iter().find(|(name, _)| at(name)) {
        return Some(tiers.of(key).is_some());
    }
    let (_, is_field) = keys::FIELD_SECTIONS.iter().find(|(name, _)| at(name))?;
    Some(is_field(key))
}

/// Reports the keys of `user`, the section `top`, and of the sections nested in it.
fn section_warnings(report: &mut LoadReport, top: &str, user: &Map) {
    for (name, tiers) in keys::SECTIONS {
        let mut parts = section_path(name);
        if parts.next() != Some(top) {
            continue;
        }
        let nested = parts.try_fold(user, |map, part| match map.get(part) {
            Some(Value::Object(inner)) => Some(inner),
            _ => None,
        });
        if let Some(map) = nested {
            section_user_keys(report, name, map, tiers);
        }
    }
}

/// Drops unknown keys whose value defined an anchor, once aliases have expanded.
pub(crate) fn strip_anchored_templates(root: &mut Map, templates: &HashSet<Vec<String>>) {
    fn walk(map: &mut Map, path: &mut Vec<String>, templates: &HashSet<Vec<String>>) {
        map.retain(|key, value| {
            let Some(known) = known_section_key(path, key) else {
                return true;
            };
            path.push(key.clone());
            let keep = known || !templates.contains(path);
            if keep && let Value::Object(child) = value {
                walk(child, path, templates);
            }
            path.pop();
            keep
        });
    }
    if !templates.is_empty() {
        walk(root, &mut Vec::with_capacity(3), templates);
    }
}

fn section_user_keys(report: &mut LoadReport, name: &str, user: &Map, tiers: &Tiers) {
    for (key, value) in user {
        match tiers.of(key) {
            // `tun::load` reports those, as what ignoring one does can hang on other keys.
            Some(Tier::T2) if name != "tun" && asks_for_something(value) => {
                report.add(unsupported(name, key));
            }
            None => report.info("unknown_key", format!("{name}.{key}"), "unknown key"),
            _ => {}
        }
    }
}

fn unsupported(section: &str, key: &str) -> Notice {
    let path = match section {
        "" => key.to_string(),
        _ => format!("{section}.{key}"),
    };
    let text = match (section, key) {
        ("", "global-client-fingerprint") => {
            "key was removed and is ignored; set client-fingerprint on each node instead"
        }
        _ => IGNORED,
    };
    Notice::ignored_key(Kind::Info("unsupported_key"), path, text)
}

impl RawConfig {
    pub(crate) fn bare() -> RawConfig {
        RawConfig {
            general: keys::general_defaults(),
            proxies: Vec::new(),
            proxy_groups: Vec::new(),
            proxy_providers: IndexMap::new(),
            rule_providers: IndexMap::new(),
            rules: RuleLines::default(),
            sub_rules: IndexMap::new(),
            hosts: Map::new(),
            dns: keys::dns_defaults(),
            tun: keys::tun_defaults(),
            sniffer: keys::sniffer_defaults(),
            ntp: keys::ntp_defaults(),
            mesh: Map::new(),
            geox_url: keys::geox_defaults(),
            profile: keys::profile_defaults(),
            experimental: keys::experimental_defaults(),
            tls: keys::tls_defaults(),
            mitm: keys::mitm_defaults(),
            extra: Map::new(),
            lines: SourceLines::default(),
            report: LoadReport::default(),
            shapes: None,
            tagged: false,
        }
    }

    pub(crate) fn tagged(&self) -> bool {
        self.tagged
    }

    pub fn general(&self) -> &Map {
        &self.general
    }

    pub fn dns(&self) -> &Map {
        &self.dns
    }

    pub fn tun(&self) -> &Map {
        &self.tun
    }

    pub fn sniffer(&self) -> &Map {
        &self.sniffer
    }

    pub fn ntp(&self) -> &Map {
        &self.ntp
    }

    pub fn general_mut(&mut self) -> &mut Map {
        self.shapes = None;
        &mut self.general
    }

    pub fn dns_mut(&mut self) -> &mut Map {
        self.shapes = None;
        &mut self.dns
    }

    pub fn tun_mut(&mut self) -> &mut Map {
        self.shapes = None;
        &mut self.tun
    }

    pub fn sniffer_mut(&mut self) -> &mut Map {
        self.shapes = None;
        &mut self.sniffer
    }

    pub fn ntp_mut(&mut self) -> &mut Map {
        self.shapes = None;
        &mut self.ntp
    }

    pub(crate) fn take_shapes(&mut self) -> Result<Shapes> {
        match self.shapes.take() {
            Some(shapes) => Ok(shapes),
            None => Shapes::decode(self),
        }
    }

    pub fn from_document(mut doc: ParsedDocument) -> Result<RawConfig> {
        strip_anchored_templates(&mut doc.root, &doc.anchored);
        let mut raw = RawConfig::bare();
        let mut scalars = Map::new();
        raw.lines = doc.lines;
        raw.tagged = doc.tagged;
        raw.rules = doc.rules.unwrap_or_default();
        for (key, value) in doc.root {
            match key.as_str() {
                "proxies" => raw.proxies = expect_maps(value, "proxies", &raw.lines.proxies)?,
                "proxy-groups" => {
                    raw.proxy_groups = expect_maps(value, "proxy-groups", &raw.lines.proxy_groups)?;
                }
                "proxy-providers" => {
                    raw.proxy_providers = expect_named_maps(value, "proxy-providers")?
                }
                "rule-providers" => {
                    raw.rule_providers = expect_named_maps(value, "rule-providers")?
                }
                "rules" => {
                    raw.rules = expect_strings(value, "rules")?
                        .iter()
                        .map(String::as_str)
                        .collect();
                }
                "sub-rules" => {
                    let map = expect_map(value, "sub-rules")?;
                    for (name, rules) in map {
                        raw.sub_rules.insert(
                            name.clone(),
                            expect_strings(rules, &format!("sub-rules[{name}]"))?,
                        );
                    }
                }
                "hosts" => raw.hosts = expect_map(value, "hosts")?,
                name @ ("dns" | "tun" | "sniffer" | "ntp" | "geox-url" | "profile") => {
                    raw.section(name, value)?;
                }
                "mesh" => {
                    raw.mesh = expect_map(value, "mesh")?;
                    section_warnings(&mut raw.report, "mesh", &raw.mesh);
                }
                name @ ("experimental" | "tls" | "mitm") => {
                    let user = expect_map(value, name)?;
                    let (slot, defaults) = match name {
                        "experimental" => (&mut raw.experimental, keys::experimental_defaults()),
                        "tls" => (&mut raw.tls, keys::tls_defaults()),
                        _ => (&mut raw.mitm, keys::mitm_defaults()),
                    };
                    *slot = keys::overlay(&defaults, user);
                }
                other => match keys::TOP.of(other) {
                    Some(Tier::T0 | Tier::T1 | Tier::Inert) => {
                        scalars.insert(key, value);
                    }
                    Some(Tier::T2) => {
                        if asks_for_something(&value) {
                            raw.report.add(unsupported("", other));
                        }
                        raw.extra.insert(key, value);
                    }
                    None => {
                        raw.report.info("unknown_key", other, "unknown key");
                        raw.extra.insert(key, value);
                    }
                },
            }
        }
        raw.general = keys::overlay(&keys::general_defaults(), scalars);
        raw.shapes = Some(Shapes::decode(&raw)?);
        Ok(raw)
    }

    pub(crate) fn section(&mut self, name: &str, value: Value) -> Result<()> {
        let user = expect_map(value, name)?;
        let (slot, defaults) = match name {
            "dns" => (&mut self.dns, keys::dns_defaults()),
            "tun" => (&mut self.tun, keys::tun_defaults()),
            "sniffer" => (&mut self.sniffer, keys::sniffer_defaults()),
            "ntp" => (&mut self.ntp, keys::ntp_defaults()),
            "geox-url" => (&mut self.geox_url, keys::geox_defaults()),
            _ => (&mut self.profile, keys::profile_defaults()),
        };
        section_warnings(&mut self.report, name, &user);
        *slot = keys::overlay(&defaults, user);
        if name == "sniffer" {
            stringify_sniff_ports(slot);
        }
        Ok(())
    }

    fn sections(&self) -> [(&'static str, &Map); 9] {
        [
            ("dns", &self.dns),
            ("tun", &self.tun),
            ("sniffer", &self.sniffer),
            ("ntp", &self.ntp),
            ("geox-url", &self.geox_url),
            ("profile", &self.profile),
            ("experimental", &self.experimental),
            ("tls", &self.tls),
            ("mitm", &self.mitm),
        ]
    }

    fn sub_rules_json(&self) -> Option<Value> {
        (!self.sub_rules.is_empty()).then(|| {
            Value::Object(
                self.sub_rules
                    .iter()
                    .map(|(name, rules)| {
                        (
                            name.clone(),
                            Value::Array(rules.iter().cloned().map(Value::String).collect()),
                        )
                    })
                    .collect(),
            )
        })
    }

    fn json_with(&self, heavy: bool) -> Value {
        let mut out = self.general.clone();
        out.insert("proxy-providers".into(), named_json(&self.proxy_providers));
        out.insert("rule-providers".into(), named_json(&self.rule_providers));
        out.insert(
            "sub-rules".into(),
            self.sub_rules_json().unwrap_or(Value::Null),
        );
        if heavy {
            out.insert(
                "proxies".into(),
                Value::Array(self.proxies.iter().cloned().map(Value::Object).collect()),
            );
            out.insert(
                "proxy-groups".into(),
                Value::Array(
                    self.proxy_groups
                        .iter()
                        .cloned()
                        .map(Value::Object)
                        .collect(),
                ),
            );
            out.insert(
                "rule".into(),
                Value::Array(
                    self.rules
                        .iter()
                        .map(|rule| Value::String(rule.to_string()))
                        .collect(),
                ),
            );
        } else {
            for key in ["proxies", "proxy-groups", "rule", "sub-rules"] {
                out.insert(key.into(), Value::Null);
            }
        }
        out.insert("hosts".into(), Value::Object(self.hosts.clone()));
        for (name, section) in self.sections() {
            out.insert(name.into(), Value::Object(section.clone()));
        }
        if !self.mesh.is_empty() {
            out.insert("mesh".into(), Value::Object(self.mesh.clone()));
        }
        for (key, value) in &self.extra {
            out.insert(key.clone(), value.clone());
        }
        Value::Object(out)
    }

    pub fn to_json(&self) -> Value {
        self.json_with(true)
    }

    pub fn to_json_light(&self) -> Value {
        self.json_with(false)
    }
}

fn named_json(items: &IndexMap<String, Map>) -> Value {
    if items.is_empty() {
        return Value::Null;
    }
    Value::Object(
        items
            .iter()
            .map(|(name, item)| (name.clone(), Value::Object(item.clone())))
            .collect(),
    )
}

pub fn raw_to_yaml(raw: &RawConfig) -> String {
    let mut out = String::new();
    for (key, value) in &raw.general {
        if matches!(
            key.as_str(),
            "proxy-providers" | "rule-providers" | "sub-rules"
        ) {
            continue;
        }
        yaml::write_entry(&mut out, key, value);
    }
    for (key, items) in [
        ("proxy-providers", &raw.proxy_providers),
        ("rule-providers", &raw.rule_providers),
    ] {
        if !items.is_empty() {
            yaml::write_entry(&mut out, key, &named_json(items));
        }
    }
    if let Some(sub_rules) = raw.sub_rules_json() {
        yaml::write_entry(&mut out, "sub-rules", &sub_rules);
    }
    yaml::write_entry(&mut out, "hosts", &Value::Object(raw.hosts.clone()));
    for (name, section) in raw.sections() {
        yaml::write_entry(&mut out, name, &Value::Object(section.clone()));
    }
    if !raw.mesh.is_empty() {
        yaml::write_entry(&mut out, "mesh", &Value::Object(raw.mesh.clone()));
    }
    for (key, value) in &raw.extra {
        yaml::write_entry(&mut out, key, value);
    }
    yaml::write_map_list(&mut out, "proxies", &raw.proxies);
    yaml::write_map_list(&mut out, "proxy-groups", &raw.proxy_groups);
    yaml::write_rules(&mut out, "rules", &raw.rules);
    out
}

/// `RawSniffingConfig.Ports` is a string list, so a number in the file reads back as text.
fn stringify_sniff_ports(sniffer: &mut Map) {
    let Some(Value::Object(protocols)) = sniffer.get_mut("sniff") else {
        return;
    };
    for protocol in protocols.values_mut() {
        if let Some(Value::Array(ports)) = protocol.get_mut("ports") {
            for port in ports.iter_mut() {
                if let Value::Number(number) = port {
                    *port = Value::String(number.to_string());
                }
            }
        }
    }
}

pub fn parse_raw_str(text: &str) -> Result<RawConfig> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    RawConfig::from_document(yaml::parse_document(text)?)
}

pub(crate) fn parse_encrypted_document(
    bytes: &[u8],
    age_secret_key: Option<&str>,
) -> Result<ParsedDocument> {
    let keys: Vec<&str> = age_secret_key.into_iter().collect();
    let plain = crypt::decrypt_config(bytes, &keys)?;
    let text = std::str::from_utf8(&plain)
        .map_err(|_| ConfigError::new("yaml: invalid leading UTF-8 octet"))?;
    yaml::parse_document(text.strip_prefix('\u{feff}').unwrap_or(text))
}

pub fn parse_raw_with_key(bytes: &[u8], age_secret_key: Option<&str>) -> Result<RawConfig> {
    RawConfig::from_document(parse_encrypted_document(bytes, age_secret_key)?)
}

pub fn parse_raw(bytes: &[u8]) -> Result<RawConfig> {
    parse_raw_with_key(bytes, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_default_raw_config() {
        let json = RawConfig::default().to_json();
        let get = |path: &str| {
            path.split('.')
                .try_fold(&json, |value, key| value.get(key))
                .cloned()
                .unwrap_or(Value::Null)
        };
        assert_eq!(get("mode"), "rule");
        assert_eq!(get("log-level"), "info");
        assert_eq!(get("ipv6"), true);
        assert_eq!(get("find-process-mode"), "strict");
        assert_eq!(get("geo-update-interval"), 24);
        assert_eq!(get("geodata-loader"), Value::Null);
        assert_eq!(get("authentication"), serde_json::json!([]));
        assert_eq!(get("skip-auth-prefixes"), Value::Null);
        assert_eq!(get("dns.enhanced-mode"), "redir-host");
        assert_eq!(get("dns.fake-ip-range"), "198.18.0.1/16");
        assert_eq!(get("dns.fake-ip-ttl"), 1);
        assert_eq!(get("dns.ipv6-timeout"), 100);
        assert_eq!(get("dns.use-hosts"), true);
        assert_eq!(get("dns.fake-ip-filter-mode"), "blacklist");
        assert_eq!(get("dns.fallback-filter.geoip"), false);
        assert_eq!(get("dns.fallback-filter.geoip-code"), "");
        assert_eq!(
            get("dns.default-nameserver"),
            serde_json::json!(["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.0.0.1"])
        );
        assert_eq!(
            get("dns.nameserver"),
            serde_json::json!(["https://doh.pub/dns-query", "tls://223.5.5.5:853"])
        );
        assert_eq!(get("tun.stack"), Value::Null);
        assert_eq!(get("tun.dns-hijack"), serde_json::json!(["0.0.0.0:53"]));
        assert_eq!(get("tun.auto-route"), true);
        assert_eq!(get("ntp.server"), "time.apple.com");
        assert_eq!(get("ntp.port"), 123);
        assert_eq!(get("ntp.interval"), 30);
        assert_eq!(get("sniffer.force-dns-mapping"), true);
        assert_eq!(get("sniffer.parse-pure-ip"), true);
        assert_eq!(get("sniffer.override-destination"), true);
        assert_eq!(get("profile.store-selected"), true);
        assert_eq!(
            get("geox-url.mmdb"),
            "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb"
        );
        assert_eq!(get("experimental.quic-go-disable-ecn"), Value::Null);
        assert_eq!(get("hosts"), serde_json::json!({}));
        assert_eq!(get("rule"), serde_json::json!([]));
        assert_eq!(get("proxies"), serde_json::json!([]));
        assert_eq!(get("proxy-groups"), serde_json::json!([]));
        assert!(json.get("rules").is_none());
    }

    #[test]
    fn user_values_override_defaults_key_by_key() {
        let raw = parse_raw(b"dns:\n  enable: true\n  fallback-filter:\n    geoip-code: US\nmixed-port: 7890\nmode: Global\n").unwrap();
        let json = raw.to_json();
        assert_eq!(json["dns"]["enable"], true);
        assert_eq!(json["dns"]["fallback-filter"]["geoip-code"], "US");
        assert_eq!(json["dns"]["fallback-filter"]["geoip"], false);
        assert_eq!(json["dns"]["use-hosts"], true);
        assert_eq!(json["mixed-port"], 7890);
        assert_eq!(json["mode"], "Global");
    }

    fn loaded_warnings(text: &str) -> Vec<crate::Warning> {
        crate::load_str(text, &crate::LoadOptions::default())
            .unwrap()
            .report
            .read(crate::Platform::Linux)
    }

    #[test]
    fn an_unsupported_key_left_empty_is_not_worth_a_warning() {
        let empty = "external-ui-url: \"\"\nexternal-controller-tls: \"\"\ntun:\n  dns-mode: \"\"\nsniffer:\n  sniffing: null\n  port-whitelist: []\n";
        assert!(loaded_warnings(empty).is_empty());
        let set =
            "external-ui-url: https://a.test/ui.zip\ntun:\n  endpoint-independent-nat: true\n";
        assert_eq!(loaded_warnings(set).len(), 2);
    }

    #[test]
    fn the_removed_global_fingerprint_points_at_the_nodes() {
        let raw = parse_raw_str("global-client-fingerprint: chrome\n").unwrap();
        let warning = &raw.report.read(crate::Platform::TARGET)[0];
        assert_eq!(warning.code(), "unsupported_key");
        assert_eq!(
            warning.message(),
            "key was removed and is ignored; set client-fingerprint on each node instead"
        );
    }

    #[test]
    fn a_tun_key_that_changes_what_is_captured_says_so() {
        let reported = loaded_warnings(
            "iptables: {enable: true}\ntun:\n  include-package: [a.b]\n  exclude-uid-range: ['1:2']\n  endpoint-independent-nat: true\n",
        );
        let warned: Vec<(&str, &str, &str)> = reported
            .iter()
            .map(|w| (w.code(), w.path(), w.message()))
            .collect();
        let plain = "key is not supported by this core and is ignored";
        assert_eq!(
            warned,
            [
                ("unsupported_key", "iptables", plain),
                (
                    "unsupported_key",
                    "tun.include-package",
                    "key is not supported by this core and is ignored, so the TUN captures other apps than the profile says; an app that embeds the core picks the apps itself"
                ),
                (
                    "unsupported_key",
                    "tun.exclude-uid-range",
                    "key is not supported by this core and is ignored, so the TUN captures other traffic than the profile says"
                ),
                ("unsupported_key", "tun.endpoint-independent-nat", plain),
            ]
        );
    }

    #[test]
    fn unknown_and_t2_keys_are_kept_and_reported() {
        let text = "iptables:\n  enable: true\nfoo: bar\ntun:\n  enable: true\n  icmp-timeout: 4\n";
        let json = parse_raw_str(text).unwrap().to_json();
        assert_eq!(json["foo"], "bar");
        assert_eq!(json["iptables"]["enable"], true);
        assert_eq!(json["tun"]["icmp-timeout"], 4);
        let reported = loaded_warnings(text);
        let paths: Vec<&str> = reported.iter().map(|w| w.path()).collect();
        assert!(paths.contains(&"iptables"));
        assert!(paths.contains(&"foo"));
        assert!(paths.contains(&"tun.icmp-timeout"));
    }

    #[test]
    fn anchored_template_keys_are_neither_reported_nor_kept() {
        let raw = parse_raw_str(
            "p: &p {type: http, interval: 3600}\nname: &n plain\nproxy-providers:\n  a: {<<: *p, url: 'https://x'}\nfoo: bar\n",
        )
        .unwrap();
        let json = raw.to_json();
        assert_eq!(json["proxy-providers"]["a"]["interval"], 3600);
        assert!(json.get("p").is_none());
        assert!(json.get("name").is_none());
        let reported = raw.report.read(crate::Platform::TARGET);
        let paths: Vec<&str> = reported.iter().map(|w| w.path()).collect();
        assert_eq!(paths, ["foo"]);
    }

    #[test]
    fn the_rules_key_reads_back_as_rule() {
        let raw = parse_raw(b"rules:\n  - MATCH,DIRECT\n").unwrap();
        assert_eq!(raw.to_json()["rule"], serde_json::json!(["MATCH,DIRECT"]));
    }

    #[test]
    fn yaml_output_parses_back_to_the_same_config() {
        let raw = parse_raw(
            b"mixed-port: 7890\nproxies:\n  - {name: a, type: ss, server: x, port: 1, cipher: aes-128-gcm, password: '0123'}\nproxy-groups:\n  - {name: g, type: select, proxies: [a]}\nrules:\n  - DOMAIN,a.com,g\n  - MATCH,DIRECT\nfoo: [1, 2]\n",
        )
        .unwrap();
        let again = parse_raw(raw_to_yaml(&raw).as_bytes()).unwrap();
        assert_eq!(raw.to_json(), again.to_json());
    }

    #[test]
    fn type_errors_in_scalars_are_hard_errors() {
        assert!(parse_raw(b"mixed-port: abc\n").is_err());
        assert!(parse_raw(b"proxies: nope\n").is_err());
        assert!(parse_raw(b"proxies:\n  - 1\n").is_err());
        assert!(parse_raw(b"mode: sideways\n").is_err());
    }
}
