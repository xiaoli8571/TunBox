use concord_common::budget::{ByteBudget, DEFAULT_RESOURCE_LIMIT, max_slice_bytes};
use indexmap::IndexMap;
use serde_json::Value;

use crate::Map;
use crate::crypt;
use crate::error::{ConfigError, Result};
use crate::filter::{self, CompiledFilter};
use crate::lenient::{Fields, scalar_text};
use crate::net::parse_unsigned_ranges;
use crate::report::LoadReport;
use crate::{share_link, yaml};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpSource {
    pub url: String,
    pub path: String,
    pub proxy: String,
    pub header: IndexMap<String, Vec<String>>,
    pub size_limit: i64,
}

impl HttpSource {
    /// A positive `size-limit` in bytes; anything else configures none.
    pub fn limit(&self) -> Option<u64> {
        u64::try_from(self.size_limit)
            .ok()
            .filter(|limit| *limit > 0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxySource {
    File { path: String },
    Http(HttpSource),
    Inline { payload: Vec<Map> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthCheckDef {
    pub enable: bool,
    pub url: Option<concord_common::TestUrl>,
    pub interval: u32,
    pub timeout: u32,
    pub lazy: bool,
    pub expected_status: String,
}

/// A template that fails to parse fails the selection that first reaches the rewrite, as
/// mihomo's `Replace` does, not the definition.
#[derive(Clone, Debug)]
pub struct NameRewrite {
    pattern: String,
    target: String,
    matcher: filter::Matcher,
    replacement: Result<filter::CompiledReplacement>,
}

impl PartialEq for NameRewrite {
    fn eq(&self, other: &Self) -> bool {
        (&self.pattern, &self.target) == (&other.pattern, &other.target)
    }
}

impl Eq for NameRewrite {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OverrideDef {
    pub expr: bool,
    pub tfo: Option<bool>,
    pub mptcp: Option<bool>,
    pub udp: Option<bool>,
    pub udp_over_tcp: Option<bool>,
    pub up: Option<String>,
    pub down: Option<String>,
    pub dialer_proxy: Option<String>,
    pub skip_cert_verify: Option<bool>,
    pub name_cert_verify: Option<String>,
    pub interface_name: Option<String>,
    pub routing_mark: Option<u32>,
    pub ip_version: Option<String>,
    pub additional_prefix: Option<String>,
    pub additional_suffix: Option<String>,
    pub proxy_name: Vec<NameRewrite>,
}

#[derive(Clone, Debug)]
struct ProviderFilters {
    include: (String, CompiledFilter),
    exclude: (String, CompiledFilter),
}

impl ProviderFilters {
    fn compile(include: String, exclude: String) -> Result<Self> {
        let exclude_matcher = if exclude.is_empty() {
            CompiledFilter::default()
        } else {
            CompiledFilter::compile(&exclude)
                .map_err(|err| ConfigError::new(format!("invalid excludeFilter regex: {err}")))?
        };
        let include_matcher = CompiledFilter::compile(&include)
            .map_err(|err| ConfigError::new(format!("invalid filter regex: {err}")))?;
        Ok(Self {
            include: (include, include_matcher),
            exclude: (exclude, exclude_matcher),
        })
    }
}

impl PartialEq for ProviderFilters {
    fn eq(&self, other: &Self) -> bool {
        self.include.0 == other.include.0 && self.exclude.0 == other.exclude.0
    }
}

impl Eq for ProviderFilters {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyProviderDef {
    pub name: String,
    pub source: ProxySource,
    pub interval: u32,
    filters: ProviderFilters,
    pub exclude_type: String,
    pub dialer_proxy: String,
    pub age_secret_key: String,
    pub health_check: HealthCheckDef,
    pub override_: OverrideDef,
    /// `payload` of a file or http provider: its nodes until a load succeeds.
    pub fallback: Vec<Map>,
    pub raw: Map,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleBehavior {
    Domain,
    IpCidr,
    Classical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleFormat {
    Yaml,
    Text,
    Mrs,
    /// Surge's DOMAIN-SET, text in which `.example.com` covers `example.com` too; Concord's own.
    DomainSet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleSource {
    File { path: String },
    Http(HttpSource),
    Inline { payload: Vec<String> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleProviderDef {
    pub name: String,
    pub source: RuleSource,
    /// `None` here and in `format` is Concord's own: it is read from the content.
    pub behavior: Option<RuleBehavior>,
    pub format: Option<RuleFormat>,
    pub interval: u32,
    /// `payload` of a file or http provider: its rules until a load succeeds.
    pub fallback: Vec<String>,
    /// Where mihomo finds the provider in `BundleMRS.7z` when its local file is missing; never read.
    pub path_in_bundle: String,
    pub raw: Map,
}

fn http_key(key: &str) -> bool {
    matches!(key, "url" | "path" | "proxy" | "header" | "size-limit")
}

fn http_source(f: &mut Fields<'_>) -> Result<HttpSource> {
    Ok(HttpSource {
        url: f.string("url")?,
        path: f.string("path")?,
        proxy: f.string("proxy")?,
        header: f.list_map("header")?,
        size_limit: f.i64("size-limit")?,
    })
}

fn opt_override(f: &mut Fields<'_>, key: &str) -> Result<Option<String>> {
    f.opt_string(key)
}

fn parse_override(f: &mut Fields<'_>) -> Result<OverrideDef> {
    let Some(mut o) = f.sub("override")? else {
        return Ok(OverrideDef::default());
    };
    let mut def = OverrideDef {
        expr: o.has("override-expr"),
        tfo: o.opt_bool("tfo")?,
        mptcp: o.opt_bool("mptcp")?,
        udp: o.opt_bool("udp")?,
        udp_over_tcp: o.opt_bool("udp-over-tcp")?,
        up: opt_override(&mut o, "up")?,
        down: opt_override(&mut o, "down")?,
        dialer_proxy: opt_override(&mut o, "dialer-proxy")?,
        skip_cert_verify: o.opt_bool("skip-cert-verify")?,
        name_cert_verify: opt_override(&mut o, "name-cert-verify")?,
        interface_name: opt_override(&mut o, "interface-name")?,
        routing_mark: if o.has("routing-mark") {
            Some(o.mark("routing-mark")?)
        } else {
            None
        },
        ip_version: opt_override(&mut o, "ip-version")?,
        additional_prefix: opt_override(&mut o, "additional-prefix")?,
        additional_suffix: opt_override(&mut o, "additional-suffix")?,
        proxy_name: Vec::new(),
    };
    let rewrites = match o.raw("proxy-name") {
        Some(Value::Array(items)) => items.as_slice(),
        None | Some(Value::Null) => &[],
        Some(_) => return Err(ConfigError::new("'override.proxy-name' is not a slice")),
    };
    for item in rewrites {
        let Value::Object(entry) = item else {
            return Err(ConfigError::new("override.proxy-name entries must be maps"));
        };
        let mut e = Fields::new(entry, "override.proxy-name", false);
        let pattern = e.req_string("pattern")?;
        let target = e.req_string("target")?;
        e.finish()?;
        let matcher = filter::compile_pattern(&pattern, false)?;
        let replacement = matcher.compile_replacement(&target);
        def.proxy_name.push(NameRewrite {
            pattern,
            target,
            matcher,
            replacement,
        });
    }
    Ok(def)
}

pub(crate) fn read_proxy_provider(
    name: &str,
    map: Map,
    report: &mut LoadReport,
) -> Result<ProxyProviderDef> {
    let mut f = Fields::tracked(&map, false);
    f.require("type");
    let type_name = f.string("type")?;
    let health_check = match f.sub("health-check")? {
        Some(mut h) => {
            let enable = h.boolean("enable")?;
            let mut check = HealthCheckDef {
                enable,
                url: concord_common::TestUrl::new(&h.string("url")?),
                interval: h.u32("interval")?,
                timeout: h.u32("timeout")?,
                lazy: h.opt_bool("lazy")?.unwrap_or(true),
                expected_status: h.string("expected-status")?,
            };
            if enable && check.interval == 0 {
                check.interval = 300;
            }
            check
        }
        None => HealthCheckDef {
            enable: false,
            url: None,
            interval: 0,
            timeout: 0,
            lazy: true,
            expected_status: String::new(),
        },
    };
    parse_unsigned_ranges::<u16>(&health_check.expected_status)?;
    let interval = f.u32("interval")?;
    let include = f.string("filter")?;
    let exclude = f.string("exclude-filter")?;
    let exclude_type = f.string("exclude-type")?;
    let dialer_proxy = f.string("dialer-proxy")?;
    let age_secret_key = f.string("age-secret-key")?;
    let override_ = parse_override(&mut f)?;
    let mut fallback = Vec::new();
    let payload = match f.raw("payload") {
        Some(Value::Array(items)) => items.as_slice(),
        None | Some(Value::Null) => &[],
        Some(_) => return Err(ConfigError::new("'payload' is not a slice")),
    };
    for item in payload {
        match item {
            Value::Object(entry) => fallback.push(entry.clone()),
            _ => return Err(ConfigError::new("payload entries must be maps")),
        }
    }
    let source = match type_name.as_str() {
        "file" => ProxySource::File {
            path: f.string("path")?,
        },
        "http" => ProxySource::Http(http_source(&mut f)?),
        "inline" => ProxySource::Inline {
            payload: std::mem::take(&mut fallback),
        },
        other => {
            return Err(ConfigError::new(format!("unsupport vehicle type: {other}")));
        }
    };
    f.note_unknown(http_key);
    report.report_ignored(&format!("proxy-providers.{name}."), &f.take_ignored());
    f.finish()?;
    let filters = ProviderFilters::compile(include, exclude)?;
    if !age_secret_key.is_empty() {
        crypt::verify_secret_key(&age_secret_key)
            .map_err(|err| ConfigError::new(format!("invalid age-secret-key: {err}")))?;
    }
    Ok(ProxyProviderDef {
        name: name.to_string(),
        source,
        interval,
        filters,
        exclude_type,
        dialer_proxy,
        age_secret_key,
        health_check,
        override_,
        fallback,
        raw: map,
    })
}

impl ProxyProviderDef {
    pub fn select_proxies(&self, mut proxies: Vec<Map>) -> Result<Vec<Map>> {
        let excluded_types = (!self.exclude_type.is_empty()).then(|| self.exclude_type.split('|'));
        let mut seen = std::collections::HashSet::new();
        let mut out: Vec<Map> = Vec::new();
        // A mapping's latest selection stays in `proxies`, where later segments match and
        // rewrite it; only a second selection needs the first as a copy.
        let mut slots = vec![None; proxies.len()];
        let limit = match &self.source {
            ProxySource::Http(source) => source.limit(),
            ProxySource::File { .. } | ProxySource::Inline { .. } => None,
        }
        .unwrap_or(DEFAULT_RESOURCE_LIMIT);
        let mut name_bytes = ByteBudget::new(limit.min(max_slice_bytes()));
        for part in self.filters.include.1.parts() {
            for (mapping, slot) in proxies.iter_mut().zip(&mut slots) {
                if let Some(mut types) = excluded_types.clone()
                    && mapping
                        .get("type")
                        .and_then(Value::as_str)
                        .is_none_or(|kind| types.any(|t| t.eq_ignore_ascii_case(kind)))
                {
                    continue;
                }
                let Some(Value::String(name)) = mapping.get("name") else {
                    continue;
                };
                if self.filters.exclude.1.is_match(name) || !part.is_match(name) {
                    continue;
                }
                if !seen.insert(name.clone()) {
                    continue;
                }
                if let Some(earlier) = slot.replace(out.len()).and_then(|i| out.get_mut(i)) {
                    *earlier = mapping.clone();
                }
                out.push(Map::new());
                if !self.dialer_proxy.is_empty() {
                    put(
                        mapping,
                        "dialer-proxy",
                        Value::String(self.dialer_proxy.clone()),
                    );
                }
                self.apply_override(mapping, &mut name_bytes)?;
            }
        }
        for (mapping, slot) in proxies.into_iter().zip(slots) {
            if let Some(selected) = slot.and_then(|i| out.get_mut(i)) {
                *selected = mapping;
            }
        }
        if out.is_empty() {
            return Err(ConfigError::new(if self.filters.include.0.is_empty() {
                "file doesn't have any proxy"
            } else {
                "doesn't match any proxy, please check your filter"
            }));
        }
        Ok(out)
    }

    fn apply_override(&self, mapping: &mut Map, name_bytes: &mut ByteBudget) -> Result<()> {
        let o = &self.override_;
        let flags = [
            ("tfo", o.tfo),
            ("mptcp", o.mptcp),
            ("udp", o.udp),
            ("udp-over-tcp", o.udp_over_tcp),
            ("skip-cert-verify", o.skip_cert_verify),
        ];
        for (key, value) in flags {
            if let Some(value) = value {
                put(mapping, key, Value::Bool(value));
            }
        }
        let texts = [
            ("up", &o.up),
            ("down", &o.down),
            ("dialer-proxy", &o.dialer_proxy),
            ("name-cert-verify", &o.name_cert_verify),
            ("interface-name", &o.interface_name),
            ("ip-version", &o.ip_version),
        ];
        for (key, value) in texts {
            if let Some(value) = value {
                put(mapping, key, Value::String(value.clone()));
            }
        }
        if let Some(mark) = o.routing_mark {
            put(mapping, "routing-mark", Value::from(mark));
        }
        if o.proxy_name.is_empty() && o.additional_prefix.is_none() && o.additional_suffix.is_none()
        {
            return Ok(());
        }
        let mut name = mapping
            .get("name")
            .and_then(scalar_text)
            .unwrap_or_default();
        for rewrite in &o.proxy_name {
            // A name between rewrites may take the whole budget; only published names share it.
            let limit = name_bytes.limit();
            let replace = |compiled| {
                let target = &rewrite.target;
                rewrite
                    .matcher
                    .replace_compiled(&name, target, compiled, limit)
            };
            name = rewrite
                .replacement
                .as_ref()
                .map_err(Clone::clone)
                .and_then(replace)
                .map_err(|err| err.prefixed("proxy name replace error: "))?;
        }
        let prefix = o.additional_prefix.as_deref().unwrap_or_default();
        let suffix = o.additional_suffix.as_deref().unwrap_or_default();
        let length = prefix
            .len()
            .saturating_add(name.len())
            .saturating_add(suffix.len());
        name_bytes
            .charge_usize(length)
            .map_err(|err| ConfigError::new(err.to_string()))?;
        let value = if prefix.is_empty() && suffix.is_empty() {
            name
        } else {
            format!("{prefix}{name}{suffix}")
        };
        mapping.insert("name".into(), Value::String(value));
        Ok(())
    }
}

fn read_rule_provider(name: &str, map: Map, report: &mut LoadReport) -> Result<RuleProviderDef> {
    let mut f = Fields::tracked(&map, false);
    f.require("type");
    let type_name = f.string("type")?;
    let behavior_text = f.string("behavior")?;
    let format_text = f.string("format")?;
    let interval = f.u32("interval")?;
    let path_in_bundle = f.string("path-in-bundle")?;
    let behavior = match behavior_text.as_str() {
        "" => None,
        "domain" => Some(RuleBehavior::Domain),
        "ipcidr" => Some(RuleBehavior::IpCidr),
        "classical" => Some(RuleBehavior::Classical),
        other => {
            f.finish()?;
            return Err(ConfigError::new(format!(
                "unsupported behavior type: {other}"
            )));
        }
    };
    let format = match format_text.as_str() {
        "" => None,
        "yaml" => Some(RuleFormat::Yaml),
        "text" => Some(RuleFormat::Text),
        "mrs" => Some(RuleFormat::Mrs),
        "domain-set" if matches!(behavior, None | Some(RuleBehavior::Domain)) => {
            Some(RuleFormat::DomainSet)
        }
        "domain-set" => {
            return Err(ConfigError::new(
                "the domain-set format needs the domain behavior",
            ));
        }
        other => {
            return Err(ConfigError::new(format!(
                "unsupported format type: {other}"
            )));
        }
    };
    let mut fallback = Vec::new();
    let source = match type_name.as_str() {
        "file" => RuleSource::File {
            path: f.string("path")?,
        },
        "http" => RuleSource::Http(http_source(&mut f)?),
        "inline" => RuleSource::Inline {
            payload: f.strings("payload")?,
        },
        other => {
            return Err(ConfigError::new(format!(
                "unsupported vehicle type: {other}"
            )));
        }
    };
    if !matches!(source, RuleSource::Inline { .. }) {
        fallback = f.strings("payload")?;
        fallback.retain(|entry| !entry.is_empty());
    }
    f.note_unknown(http_key);
    report.report_ignored(&format!("rule-providers.{name}."), &f.take_ignored());
    f.finish()?;
    Ok(RuleProviderDef {
        name: name.to_string(),
        source,
        behavior,
        format,
        interval,
        fallback,
        path_in_bundle,
        raw: map,
    })
}

/// Node keys are read without case and with `_` for `-`, first spelling first, so a spelling the
/// node already has would win over the override.
fn put(mapping: &mut Map, key: &str, value: Value) {
    mapping.retain(|existing, _| !existing.replace('_', "-").eq_ignore_ascii_case(key));
    mapping.insert(key.into(), value);
}

pub(crate) fn take_rule_providers(
    maps: &mut IndexMap<String, Map>,
    report: &mut LoadReport,
) -> Result<Vec<RuleProviderDef>> {
    let mut providers = Vec::with_capacity(maps.len());
    for (name, map) in maps {
        let provider = read_rule_provider(name, std::mem::take(map), report)
            .map_err(|err| err.prefixed(&format!("parse rule provider {name} error: ")))?;
        if !provider.path_in_bundle.is_empty()
            && !matches!(provider.source, RuleSource::Inline { .. })
        {
            report.info(
                "not_applied",
                format!("rule-providers.{name}.path-in-bundle"),
                "BundleMRS.7z is not read by this core; the provider loads from its path or url",
            );
        }
        providers.push(provider);
    }
    Ok(providers)
}

pub fn parse_provider_content_bounded(
    bytes: &[u8],
    age_secret_key: Option<&str>,
    decrypt_limit: u64,
) -> Result<Vec<Map>> {
    let keys: Vec<&str> = age_secret_key
        .filter(|k| !k.is_empty())
        .into_iter()
        .collect();
    let plain = crypt::decrypt_config_bounded(bytes, &keys, decrypt_limit)?;
    let parsed = std::str::from_utf8(&plain)
        .map_err(|_| ConfigError::new("yaml: invalid leading UTF-8 octet"))
        .and_then(|text| yaml::parse_document(text.strip_prefix('\u{feff}').unwrap_or(text)));
    let proxies = match parsed {
        Ok(mut doc) => doc.root.remove("proxies"),
        Err(yaml_err) => {
            return share_link::decode_subscription_bytes(&plain)
                .map_err(|link_err| ConfigError::new(format!("{yaml_err}, {link_err}")));
        }
    };
    match proxies {
        None | Some(Value::Null) => Err(ConfigError::new("file must have a `proxies` field")),
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::Object(map) => Ok(map),
                _ => Err(ConfigError::new(
                    "yaml: unmarshal errors: cannot unmarshal a non-map into map[string]interface {}",
                )),
            })
            .collect(),
        Some(_) => Err(ConfigError::new(
            "yaml: unmarshal errors: cannot unmarshal a non-sequence into proxies",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn read_proxy_provider(name: &str, map: Map) -> Result<ProxyProviderDef> {
        super::read_proxy_provider(name, map, &mut LoadReport::default())
    }

    fn read_rule_provider(name: &str, map: Map) -> Result<RuleProviderDef> {
        super::read_rule_provider(name, map, &mut LoadReport::default())
    }

    fn map(value: Value) -> Map {
        match value {
            Value::Object(map) => map,
            _ => Map::new(),
        }
    }

    #[test]
    fn a_share_link_provider_keeps_its_nodes_with_non_utf8_lines() {
        let body = b"trojan://a@x.example:443#one\n# \xb6\xa9\xd4\xc4\n\
            trojan://b@y.example:443#\xb6\xa9\n";
        let proxies = parse_provider_content_bounded(body, None, 1 << 20).unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[1]["server"], "y.example");
    }

    #[test]
    fn proxy_providers_cover_the_three_vehicles() {
        let http = read_proxy_provider(
            "p",
            map(json!({"type": "http", "url": "https://x/sub", "path": "./p.yaml", "interval": 3600,
                "header": {"User-Agent": ["clash"]}, "health-check": {"enable": true, "url": "https://t"},
                "override": {"additional-prefix": "A-", "udp": true}})),
        )
        .unwrap();
        assert!(matches!(&http.source, ProxySource::Http(h) if h.url == "https://x/sub"));
        assert_eq!(http.health_check.interval, 300);
        assert!(http.health_check.lazy);
        assert_eq!(http.override_.additional_prefix.as_deref(), Some("A-"));
        let file =
            read_proxy_provider("f", map(json!({"type": "file", "path": "a.yaml"}))).unwrap();
        assert!(matches!(file.source, ProxySource::File { .. }));
        let inline = read_proxy_provider(
            "i",
            map(json!({"type": "inline", "payload": [{"name": "a", "type": "direct"}]})),
        )
        .unwrap();
        assert!(matches!(&inline.source, ProxySource::Inline { payload } if payload.len() == 1));
        assert!(inline.fallback.is_empty());
        let spare = read_proxy_provider(
            "s",
            map(json!({"type": "file", "path": "a.yaml", "payload": [{"name": "a", "type": "direct"}]})),
        )
        .unwrap();
        assert_eq!(spare.fallback.len(), 1);
        assert!(read_proxy_provider("x", map(json!({"type": "ftp"}))).is_err());
        assert!(read_proxy_provider("x", map(json!({}))).is_err());
        assert!(
            read_proxy_provider(
                "x",
                map(json!({"type": "file", "path": "a", "filter": "(x"}))
            )
            .is_err()
        );
    }

    #[test]
    fn only_a_positive_size_limit_configures_one() {
        for (size_limit, limit) in [(0, None), (-1, None), (1 << 40, Some(1 << 40))] {
            let source = HttpSource {
                url: String::new(),
                path: String::new(),
                proxy: String::new(),
                header: IndexMap::new(),
                size_limit,
            };
            assert_eq!(source.limit(), limit, "size-limit {size_limit}");
        }
    }

    #[test]
    fn a_payload_that_is_not_a_list_is_refused() {
        let err = read_proxy_provider(
            "p",
            map(json!({"type": "inline", "payload": {"name": "a", "type": "direct"}})),
        )
        .unwrap_err();
        assert_eq!(err.message(), "'payload' is not a slice");
    }

    #[test]
    fn a_proxy_name_rewrite_that_is_not_a_list_is_refused() {
        let parsed = |rewrite: Value| {
            read_proxy_provider(
                "p",
                map(json!({"type": "file", "path": "a", "override": {"proxy-name": rewrite}})),
            )
        };
        let err = parsed(json!({"pattern": "a", "target": "b"})).unwrap_err();
        assert_eq!(err.message(), "'override.proxy-name' is not a slice");
        assert!(parsed(Value::Null).unwrap().override_.proxy_name.is_empty());
        let listed = parsed(json!([{"pattern": "a", "target": "b"}])).unwrap();
        assert_eq!(listed.override_.proxy_name.len(), 1);
    }

    #[test]
    fn an_override_replaces_every_spelling_of_its_key() {
        let def = read_proxy_provider(
            "p",
            map(json!({"type": "file", "path": "a", "dialer-proxy": "relay",
                "override": {"skip-cert-verify": false}})),
        )
        .unwrap();
        let node = map(
            json!({"name": "a", "type": "trojan", "server": "s", "port": 443, "password": "p",
            "skip_cert_verify": true, "Dialer_Proxy": "other"}),
        );
        let out = def.select_proxies(vec![node]).unwrap();
        let Ok(crate::ProxyParse::Ok(parsed)) =
            crate::parse_proxy(&out[0], &crate::Capabilities::full())
        else {
            panic!("{out:?}");
        };
        assert_eq!(parsed.common.dialer_proxy, "relay");
        let crate::proxy::ProxyKind::Trojan(trojan) = &parsed.kind else {
            panic!("{parsed:?}");
        };
        assert!(!trojan.tls.skip_cert_verify);
    }

    #[test]
    fn provider_name_expansion_is_bounded_by_the_resource_limit() {
        let provider = |limit| {
            read_proxy_provider(
                "p",
                map(json!({"type": "http", "url": "https://example.com/nodes",
                    "size-limit": limit, "override": {"additional-suffix": "!",
                    "proxy-name": [{"pattern": "(blue)", "target": "$1-$1"}]}})),
            )
            .unwrap()
        };
        let nodes = || vec![map(json!({"name": "blue", "type": "direct"}))];
        assert_eq!(
            provider(10).select_proxies(nodes()).unwrap()[0]["name"],
            "blue-blue!"
        );
        assert!(provider(9).select_proxies(nodes()).is_err());
    }

    #[test]
    fn provider_rewrites_bound_intermediate_names_and_the_published_sum() {
        let provider = |limit, rewrites: Value| {
            read_proxy_provider(
                "p",
                map(json!({"type": "http", "url": "https://example.com/nodes",
                    "size-limit": limit, "override": {"proxy-name": rewrites}})),
            )
            .unwrap()
        };
        let nodes = || {
            vec![
                map(json!({"name": "green", "type": "direct"})),
                map(json!({"name": "blue", "type": "direct"})),
            ]
        };
        let grow_then_shrink = json!([
            {"pattern": "^blue$", "target": "blue-blue"},
            {"pattern": "^blue-blue$", "target": "blue"},
        ]);
        assert!(
            provider(9, grow_then_shrink.clone())
                .select_proxies(nodes())
                .is_ok()
        );
        assert!(
            provider(8, grow_then_shrink.clone())
                .select_proxies(nodes())
                .is_err()
        );
        // Alone, `blue` publishes 4 bytes: only the 9 between the rewrites can exceed the limit.
        let blue = || vec![map(json!({"name": "blue", "type": "direct"}))];
        assert!(
            provider(9, grow_then_shrink.clone())
                .select_proxies(blue())
                .is_ok()
        );
        assert!(
            provider(8, grow_then_shrink)
                .select_proxies(blue())
                .is_err()
        );
        let growing = json!([{"pattern": "^(.*)$", "target": "$1$1"}]);
        assert!(provider(17, growing).select_proxies(nodes()).is_err());
    }

    #[test]
    fn provider_excludes_types_with_ascii_case_folding() {
        let def = read_proxy_provider(
            "p",
            map(json!({"type":"file", "path":"a", "exclude-type":"SS|ſſ"})),
        )
        .unwrap();
        let nodes = ["ss", "trojan", "ſſ"].map(|kind| map(json!({"name":kind,"type":kind})));
        let selected = def.select_proxies(nodes.into()).unwrap();
        assert_eq!(
            selected
                .iter()
                .map(|node| node["type"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["trojan"]
        );

        let def = read_proxy_provider(
            "p",
            map(json!({"type":"file", "path":"a", "exclude-type":"ſſ"})),
        )
        .unwrap();
        assert_eq!(
            def.select_proxies(vec![map(json!({"name":"ss","type":"ss"}))])
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn provider_filters_preserve_existing_anchor_syntax() {
        for pattern in [r"(?-u:^hk$)", r"^hk$(?#$)"] {
            let def = read_proxy_provider(
                "p",
                map(json!({"type":"file", "path":"a", "filter":pattern})),
            )
            .unwrap();
            let nodes = ["hk", "hk\n"].map(|name| map(json!({"name":name,"type":"ss"})));
            let selected = def.select_proxies(nodes.into()).unwrap();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0]["name"], "hk");
        }
    }

    #[test]
    fn provider_checks_exclude_regex_before_include() {
        let invalid = |exclude: &str| {
            read_proxy_provider(
                "p",
                map(json!({
                    "type": "file", "path": "a", "filter": "(", "exclude-filter": exclude,
                })),
            )
            .unwrap_err()
        };
        assert!(
            invalid("(")
                .message()
                .starts_with("invalid excludeFilter regex:")
        );
        assert!(
            invalid("keep")
                .message()
                .starts_with("invalid filter regex:")
        );
    }

    #[test]
    fn selecting_proxies_applies_filters_and_overrides() {
        let def = read_proxy_provider(
            "p",
            map(json!({"type": "file", "path": "a", "filter": "hk", "exclude-filter": "drop", "exclude-type": "vmess|ss",
                "dialer-proxy": "chain", "override": {"additional-prefix": "P-", "additional-suffix": "-S", "udp": false}})),
        )
        .unwrap();
        let proxies = vec![
            map(json!({"name": "hk1", "type": "trojan"})),
            map(json!({"name": "hk1", "type": "trojan"})),
            map(json!({"name": "hk2", "type": "VMess"})),
            map(json!({"name": "hkdrop", "type": "trojan"})),
            map(json!({"name": "jp1", "type": "trojan"})),
        ];
        let out = def.select_proxies(proxies.clone()).unwrap();
        assert_eq!(out, def.select_proxies(proxies).unwrap());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["name"], "P-hk1-S");
        assert_eq!(out[0]["dialer-proxy"], "chain");
        assert_eq!(out[0]["udp"], false);
        assert!(
            def.select_proxies(vec![map(json!({"name": "us", "type": "ss"}))])
                .is_err()
        );
    }

    #[test]
    fn a_bad_rename_template_fails_only_a_selection_that_reaches_it() {
        let def = read_proxy_provider(
            "p",
            map(json!({
                "type": "file",
                "path": "a",
                "filter": "keep",
                "override": {"proxy-name": [{"pattern": "x", "target": "$2147483648"}]}
            })),
        )
        .unwrap();
        let select = |name: &str| {
            let node = map(json!({"name": name, "type": "trojan"}));
            def.select_proxies(vec![node]).unwrap_err().to_string()
        };
        assert_eq!(
            select("drop"),
            "doesn't match any proxy, please check your filter"
        );
        assert!(select("keep").starts_with("proxy name replace error: "));
    }

    #[test]
    fn selecting_proxies_orders_by_backtick_filter_segments_and_dedups_before_rename() {
        let def = read_proxy_provider(
            "p",
            map(json!({
                "type": "file",
                "path": "a",
                "filter": "jp`hk`01",
                "override": {"proxy-name": [{"pattern": "-(a|b)$", "target": "-same"}]}
            })),
        )
        .unwrap();
        let proxies = vec![
            map(json!({"name": "hk-a", "type": "trojan"})),
            map(json!({"name": "jp-01", "type": "trojan"})),
            map(json!({"name": "hk-b", "type": "trojan"})),
            map(json!({"name": "us-01", "type": "trojan"})),
            map(json!({"name": "jp-02", "type": "trojan"})),
        ];
        let names: Vec<String> = def
            .select_proxies(proxies)
            .unwrap()
            .into_iter()
            .map(|m| m["name"].as_str().unwrap().to_string())
            .collect();
        // jp segment first (jp-01, jp-02), then hk segment (hk-a & hk-b both rewrite to hk-same),
        // then 01 segment (only us-01; jp-01 was already emitted under jp).
        assert_eq!(names, ["jp-01", "jp-02", "hk-same", "hk-same", "us-01"]);

        // A renamed proxy is matched again by a later segment and rewritten again, as mihomo's
        // in-place override does.
        let prefixed = read_proxy_provider(
            "p2",
            map(json!({
                "type": "file",
                "path": "a",
                "filter": "a`b",
                "override": {"additional-prefix": "b-"}
            })),
        )
        .unwrap();
        let proxy = map(json!({"name": "a", "type": "trojan", "server": "a.example.test"}));
        let selected = prefixed.select_proxies(vec![proxy]).unwrap();
        assert_eq!(selected[0]["name"], "b-a");
        assert_eq!(selected[1]["name"], "b-b-a");
    }

    #[test]
    fn rule_providers() {
        let def = read_rule_provider(
            "r",
            map(json!({"type": "http", "url": "https://x", "behavior": "domain", "format": "mrs", "interval": 86400})),
        )
        .unwrap();
        assert_eq!(
            (def.behavior, def.format),
            (Some(RuleBehavior::Domain), Some(RuleFormat::Mrs))
        );
        let set = read_rule_provider(
            "s",
            map(json!({"type": "http", "url": "https://x", "behavior": "domain", "format": "domain-set"})),
        )
        .unwrap();
        assert_eq!(set.format, Some(RuleFormat::DomainSet));
        assert!(
            read_rule_provider(
                "s",
                map(json!({"type": "http", "url": "https://x", "behavior": "classical", "format": "domain-set"})),
            )
            .is_err()
        );
        let inline = read_rule_provider(
            "i",
            map(json!({"type": "inline", "behavior": "classical", "payload": ["DOMAIN,a.com"]})),
        )
        .unwrap();
        assert!(matches!(&inline.source, RuleSource::Inline { payload } if payload.len() == 1));
        assert!(inline.fallback.is_empty());
        let file = read_rule_provider(
            "f",
            map(json!({"type": "file", "behavior": "classical", "path": "a", "payload": ["DOMAIN,a.com"]})),
        )
        .unwrap();
        assert_eq!(file.fallback, ["DOMAIN,a.com"]);
        assert!(
            read_rule_provider(
                "x",
                map(json!({"type": "file", "behavior": "weird", "path": "a"}))
            )
            .is_err()
        );
        assert!(
            read_rule_provider(
                "x",
                map(json!({"type": "file", "behavior": "domain", "format": "bin", "path": "a"}))
            )
            .is_err()
        );
        let bundled = read_rule_provider(
            "b",
            map(json!({"type": "file", "behavior": "domain", "path": "a", "path-in-bundle": "geo/cn.mrs"})),
        )
        .unwrap();
        assert_eq!(bundled.path_in_bundle, "geo/cn.mrs");
        let bare = read_rule_provider("u", map(json!({"type": "file", "path": "a"}))).unwrap();
        assert_eq!((bare.behavior, bare.format), (None, None));
        let surge = read_rule_provider(
            "d",
            map(json!({"type": "file", "path": "a", "format": "domain-set"})),
        )
        .unwrap();
        assert_eq!(surge.format, Some(RuleFormat::DomainSet));
    }

    #[test]
    fn provider_content_is_yaml_or_a_share_link_list() {
        let limit = concord_common::budget::DEFAULT_RESOURCE_LIMIT;
        let yaml = b"proxies:\n  - {name: a, type: ss, server: x, port: 1, cipher: aes-128-gcm, password: p}\n";
        assert_eq!(
            parse_provider_content_bounded(yaml, None, limit)
                .unwrap()
                .len(),
            1
        );
        assert!(parse_provider_content_bounded(b"mode: rule\n", None, limit).is_err());
        let links = b"trojan://pw@a.example:443#one\nsocks5://b.example:1080#two\n";
        let proxies = parse_provider_content_bounded(links, None, limit).unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["name"], "one");
        let encoded = base64_of(links);
        assert_eq!(
            parse_provider_content_bounded(encoded.as_bytes(), None, limit)
                .unwrap()
                .len(),
            2
        );
        assert!(parse_provider_content_bounded(b"garbage without links", None, limit).is_err());
    }

    fn base64_of(data: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(data)
    }
}
