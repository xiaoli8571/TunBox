use std::net::IpAddr;

use indexmap::IndexMap;
use percent_encoding::percent_decode_str;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::Ignored;
use crate::net::IpCidr;
use crate::report::{Cause, Kind};
use crate::rule::{self, Cond, RuleDef};

mod fields;
pub(crate) use fields::DnsFields;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rcode {
    Success,
    FormatError,
    ServerFailure,
    NameError,
    NotImplemented,
    Refused,
}

impl Rcode {
    fn parse(name: &str) -> Option<Rcode> {
        Some(match name {
            "success" => Rcode::Success,
            "format_error" => Rcode::FormatError,
            "server_failure" => Rcode::ServerFailure,
            "name_error" => Rcode::NameError,
            "not_implemented" => Rcode::NotImplemented,
            "refused" => Rcode::Refused,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamScheme {
    Udp,
    Tcp,
    Tls,
    Https,
    Http,
    Quic,
    System,
    Dhcp(String),
    Rcode(Rcode),
    /// An `easytier` node's overlay names, answered by that node.
    EasyTier,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    pub scheme: UpstreamScheme,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub userinfo: String,
    pub proxy: Option<String>,
    pub params: IndexMap<String, String>,
    pub text: String,
}

impl Upstream {
    fn same_target(&self, other: &Upstream) -> bool {
        self.scheme == other.scheme
            && self.host == other.host
            && self.port == other.port
            && self.path == other.path
            && self.userinfo == other.userinfo
            && self.proxy == other.proxy
            && self.params == other.params
    }

    pub fn is_pure_ip(&self) -> bool {
        matches!(self.scheme, UpstreamScheme::System) || self.host.parse::<IpAddr>().is_ok()
    }
}

fn pure_server(server: &str) -> String {
    if server == "system" {
        return "system://".to_string();
    }
    match server.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => format!("udp://{server}"),
        Ok(IpAddr::V6(_)) => format!("udp://[{server}]"),
        Err(_) if server.contains("://") => server.to_string(),
        Err(_) => format!("udp://{server}"),
    }
}

/// Errors here and in [`parse_upstream`] quote nothing of the entry but the scheme before `://`:
/// an unescaped `/`, `?` or `#` in a password puts part of it where a host, a port or a name is
/// read.
fn split_host_port(hostport: &str, default_port: u16) -> Result<(String, u16)> {
    if hostport.is_empty() {
        return Ok((String::new(), default_port));
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| ConfigError::new("missing ']' in address"))?;
        return match after.strip_prefix(':') {
            None if after.is_empty() => Ok((host.to_string(), default_port)),
            Some(port) => Ok((host.to_string(), parse_port(port)?)),
            None => Err(ConfigError::new("invalid address")),
        };
    }
    match hostport.matches(':').count() {
        0 => Ok((hostport.to_string(), default_port)),
        1 => {
            let (host, port) = hostport.split_once(':').unwrap_or((hostport, ""));
            Ok((host.to_string(), parse_port(port)?))
        }
        _ => Err(ConfigError::new("too many colons in address")),
    }
}

fn parse_port(text: &str) -> Result<u16> {
    text.parse::<u16>()
        .map_err(|_| ConfigError::new("invalid port after host"))
}

pub fn parse_upstream(server: &str) -> Result<Upstream> {
    let normalized = pure_server(server);
    let (scheme, rest) = normalized
        .split_once("://")
        .ok_or_else(|| ConfigError::new("invalid DNS server"))?;
    let scheme = scheme.to_ascii_lowercase();
    let (body, fragment) = match rest.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment)),
        None => (rest, None),
    };
    let mut proxy = None;
    let mut params = IndexMap::new();
    if let Some(fragment) = fragment {
        let decoded = percent_decode_str(fragment)
            .decode_utf8_lossy()
            .into_owned();
        for part in decoded.split('&') {
            match part.split_once('=') {
                Some((key, value)) => {
                    params.insert(key.to_string(), value.to_string());
                }
                None => proxy = Some(part.to_string()),
            }
        }
    }
    let authority_end = body.find(['/', '?']).unwrap_or(body.len());
    let authority = body.get(..authority_end).unwrap_or_default();
    let path = body.get(authority_end..).unwrap_or_default().to_string();
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, host)) => (user.to_string(), host),
        None => (String::new(), authority),
    };
    let make = |scheme: UpstreamScheme, host: String, port: u16, path: String| Upstream {
        scheme,
        host,
        port,
        path,
        userinfo,
        proxy,
        params,
        text: server.to_string(),
    };
    let upstream = match scheme.as_str() {
        "udp" => {
            let (host, port) = split_host_port(hostport, 53)?;
            make(UpstreamScheme::Udp, host, port, String::new())
        }
        "tcp" => {
            let (host, port) = split_host_port(hostport, 53)?;
            make(UpstreamScheme::Tcp, host, port, String::new())
        }
        "tls" => {
            let (host, port) = split_host_port(hostport, 853)?;
            make(UpstreamScheme::Tls, host, port, String::new())
        }
        "quic" => {
            let (host, port) = split_host_port(hostport, 853)?;
            make(UpstreamScheme::Quic, host, port, String::new())
        }
        "https" => {
            let (host, port) = split_host_port(hostport, 443)?;
            make(UpstreamScheme::Https, host, port, path)
        }
        "http" => {
            let (host, port) = split_host_port(hostport, 80)?;
            make(UpstreamScheme::Http, host, port, path)
        }
        "system" => make(UpstreamScheme::System, String::new(), 0, String::new()),
        "dhcp" => {
            let iface = body.to_string();
            if iface == "system" {
                make(UpstreamScheme::System, String::new(), 0, String::new())
            } else {
                make(UpstreamScheme::Dhcp(iface), String::new(), 0, String::new())
            }
        }
        "rcode" => {
            let name = hostport.to_string();
            let code =
                Rcode::parse(&name).ok_or_else(|| ConfigError::new("unsupported RCode type"))?;
            make(UpstreamScheme::Rcode(code), name, 0, String::new())
        }
        "et" | "easytier" => {
            if hostport.is_empty() {
                return Err(ConfigError::new("missing EasyTier proxy name"));
            }
            make(
                UpstreamScheme::EasyTier,
                hostport.to_string(),
                0,
                String::new(),
            )
        }
        "ts" | "tailscale" => {
            return Err(ConfigError::new(format!(
                "unsupported DNS scheme {scheme}://, it names a node this core sets aside"
            )));
        }
        other => {
            return Err(ConfigError::new(format!("unsupport scheme: {other}")));
        }
    };
    Ok(upstream)
}

/// An easytier or tailscale server is asked through a node of that type, which this core has no
/// DNS client for, so the server is skipped; a list left with none answers REFUSED rather than
/// letting the names go to another resolver.
fn overlay(server: &str) -> Option<&'static str> {
    let scheme = server.split_once("://").map_or("", |(scheme, _)| scheme);
    match scheme.to_ascii_lowercase().as_str() {
        "ts" | "tailscale" => Some(
            "DNS through a tailscale node is not supported by this core; the node still carries connections",
        ),
        _ => None,
    }
}

/// Gateway, first assignable address and exclusive end of a fake-IP pool.
pub fn fake_ip_bounds(network: IpCidr) -> Result<(u128, u128, u128)> {
    let (addr, width) = match network.addr {
        IpAddr::V4(ip) => (u128::from(ip.to_bits()), 32u32),
        IpAddr::V6(ip) => (ip.to_bits(), 128u32),
    };
    let host_bits = width.saturating_sub(u32::from(network.prefix));
    let span = 1u128.checked_shl(host_bits).map_or(u128::MAX, |n| n - 1);
    let gateway = (addr & !span).saturating_add(1);
    let first = gateway.saturating_add(3);
    let last = addr | span;
    if first >= last {
        return Err(ConfigError::new("ipnet don't have valid ip"));
    }
    Ok((gateway, first, last))
}

fn check_domain(pattern: &str, field: &str, index: usize) -> Result<()> {
    crate::domain::check(pattern).map_err(|reason| {
        let err = crate::domain::InvalidDomain {
            domain: pattern.to_owned(),
            reason,
        };
        ConfigError::new(format!("{field}[{index}]: {err}"))
    })
}

fn fake_ip_range(text: &str, key: &str, v4: bool) -> Result<Option<IpCidr>> {
    if text.is_empty() {
        return Ok(None);
    }
    let cidr = crate::net::parse_cidr(text).map_err(|err| err.prefixed(&format!("dns.{key}: ")))?;
    if cidr.is_ipv4() != v4 {
        let family = if v4 { "IPv4" } else { "IPv6" };
        return Err(ConfigError::new(format!(
            "dns.{key} must be a {family} prefix"
        )));
    }
    Ok(Some(cidr))
}

fn only_set_aside(servers: &[String]) -> bool {
    !servers.is_empty() && servers.iter().all(|server| overlay(server).is_some())
}

fn fallback(
    servers: &[String],
    nameserver: &[String],
    notes: &mut Vec<Ignored>,
) -> Result<Vec<Upstream>> {
    let fallback = parse_upstreams(servers, "dns.fallback", notes)?;
    if fallback.is_empty() || !only_set_aside(nameserver) {
        return Ok(fallback);
    }
    notes.push(Ignored {
        kind: Kind::Warn(Cause::DnsFallbackDropped),
        key: "dns.fallback".to_string(),
        why: "dns.nameserver has no server this core asks, so its names are refused and not sent to the fallback".to_string(),
    });
    Ok(Vec::new())
}

pub fn parse_upstreams(
    servers: &[String],
    what: &str,
    notes: &mut Vec<Ignored>,
) -> Result<Vec<Upstream>> {
    let mut out: Vec<Upstream> = Vec::with_capacity(servers.len());
    let mut skipped = false;
    for (index, server) in servers.iter().enumerate() {
        if let Some(why) = overlay(server) {
            skipped = true;
            notes.push(Ignored {
                kind: Kind::Warn(Cause::DnsUpstreamSkipped),
                key: format!("{what}[{index}]"),
                why: format!("{server}: {why}"),
            });
            continue;
        }
        let upstream = parse_upstream(server)
            .map_err(|err| ConfigError::new(format!("DNS NameServer[{index}] format error: {err}")))
            .map_err(|err| err.prefixed(&format!("{what}: ")))?;
        if !out.iter().any(|existing| existing.same_target(&upstream)) {
            out.push(upstream);
        }
    }
    if skipped && out.is_empty() {
        out.push(parse_upstream("rcode://refused")?);
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyKey {
    Domain(String),
    GeoSite(String),
    RuleSet(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEntry {
    pub key: PolicyKey,
    pub servers: Vec<Upstream>,
}

fn policy_keys(key: &str) -> Vec<PolicyKey> {
    let lower = key.to_lowercase();
    let prefixed = |prefix: &str, make: fn(String) -> PolicyKey| -> Option<Vec<PolicyKey>> {
        if !lower.starts_with(prefix) {
            return None;
        }
        let body = key.get(prefix.len()..).unwrap_or_default();
        Some(if body.contains(',') {
            body.split(',').map(|part| make(part.to_string())).collect()
        } else {
            vec![make(body.to_string())]
        })
    };
    if let Some(keys) = prefixed("geosite:", PolicyKey::GeoSite) {
        return keys;
    }
    if let Some(keys) = prefixed("rule-set:", PolicyKey::RuleSet) {
        return keys;
    }
    if key.contains(',') {
        return key
            .split(',')
            .map(|part| PolicyKey::Domain(part.to_string()))
            .collect();
    }
    vec![PolicyKey::Domain(key.to_string())]
}

pub fn parse_policy(
    map: Option<&Map>,
    what: &str,
    notes: &mut Vec<Ignored>,
) -> Result<Vec<PolicyEntry>> {
    let Some(map) = map else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (key, value) in map {
        let servers = crate::lenient::value_to_strings(value);
        let upstreams = parse_upstreams(&servers, &format!("{what}[{key}]"), notes)?;
        let mut keys = policy_keys(key);
        for (index, key) in keys.iter().enumerate() {
            if let PolicyKey::Domain(pattern) = key {
                check_domain(pattern, what, out.len() + index)?;
            }
        }
        if let Some(last) = keys.pop() {
            out.extend(keys.into_iter().map(|key| PolicyEntry {
                key,
                servers: upstreams.clone(),
            }));
            out.push(PolicyEntry {
                key: last,
                servers: upstreams,
            });
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EnhancedMode {
    Normal,
    FakeIp,
    #[default]
    RedirHost,
}

impl EnhancedMode {
    pub const ALL: [Self; 3] = [Self::Normal, Self::FakeIp, Self::RedirHost];

    pub fn as_str(self) -> &'static str {
        match self {
            EnhancedMode::Normal => "normal",
            EnhancedMode::FakeIp => "fake-ip",
            EnhancedMode::RedirHost => "redir-host",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FakeIpFilterMode {
    #[default]
    Blacklist,
    Whitelist,
    Rule,
}

impl FakeIpFilterMode {
    pub const ALL: [Self; 3] = [Self::Blacklist, Self::Whitelist, Self::Rule];

    pub fn as_str(self) -> &'static str {
        match self {
            FakeIpFilterMode::Blacklist => "blacklist",
            FakeIpFilterMode::Whitelist => "whitelist",
            FakeIpFilterMode::Rule => "rule",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheAlgorithm {
    #[default]
    Lru,
    Arc,
}

impl CacheAlgorithm {
    pub const ALL: [Self; 2] = [Self::Lru, Self::Arc];

    pub fn as_str(self) -> &'static str {
        match self {
            CacheAlgorithm::Lru => "lru",
            CacheAlgorithm::Arc => "arc",
        }
    }

    /// Only the exact name `arc` selects ARC; anything else, including an empty value, is LRU.
    pub fn parse(text: &str) -> Self {
        if text == Self::Arc.as_str() {
            Self::Arc
        } else {
            Self::Lru
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FallbackFilter {
    pub geoip: bool,
    pub geoip_code: String,
    pub geosite: Vec<String>,
    pub ipcidr: Vec<IpCidr>,
    pub domain: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsConfig {
    pub enable: bool,
    pub enhanced_mode: EnhancedMode,
    pub nameserver: Vec<Upstream>,
    pub default_nameserver: Vec<Upstream>,
    pub nameserver_policy: Vec<PolicyEntry>,
    pub proxy_server_nameserver: Vec<Upstream>,
    pub direct_nameserver: Vec<Upstream>,
    pub direct_nameserver_follow_policy: bool,
    pub use_hosts: bool,
    pub use_system_hosts: bool,
    pub respect_rules: bool,
    pub ipv6: bool,
    pub fake_ip_range: Option<IpCidr>,
    pub fake_ip_filter: Vec<String>,
    pub fake_ip_filter_rules: Vec<RuleDef>,
    pub fake_ip_filter_mode: FakeIpFilterMode,
    pub fake_ip_ttl: u32,
    pub fallback: Vec<Upstream>,
    pub fallback_lazy_query: bool,
    pub fallback_filter: FallbackFilter,
    pub ipv6_timeout: u32,
    pub prefer_h3: bool,
    pub cache_algorithm: CacheAlgorithm,
    pub cache_max_size: i32,
    pub fake_ip_range6: Option<IpCidr>,
    pub proxy_server_nameserver_policy: Vec<PolicyEntry>,
    pub listen: String,
    pub listen_routing_mark: u32,
}

pub(crate) fn parse_enhanced(text: &str) -> Result<EnhancedMode> {
    if text.is_empty() {
        return Ok(EnhancedMode::default());
    }
    EnhancedMode::ALL
        .into_iter()
        .find(|mode| mode.as_str().eq_ignore_ascii_case(text))
        .ok_or_else(|| ConfigError::new(format!("dns.enhanced-mode: invalid mode \"{text}\"")))
}

pub(crate) fn parse_filter_mode(text: &str) -> Result<FakeIpFilterMode> {
    if text.is_empty() {
        return Ok(FakeIpFilterMode::default());
    }
    FakeIpFilterMode::ALL
        .into_iter()
        .find(|mode| mode.as_str().eq_ignore_ascii_case(text))
        .ok_or_else(|| {
            ConfigError::new(format!("dns.fake-ip-filter-mode: invalid mode \"{text}\""))
        })
}

fn domain_rule(cond: &Cond) -> bool {
    matches!(
        cond,
        Cond::Domain(_)
            | Cond::DomainSuffix(_)
            | Cond::DomainKeyword(_)
            | Cond::DomainRegex(_)
            | Cond::DomainWildcard(_)
            | Cond::GeoSite(_)
            | Cond::RuleSet(_)
            | Cond::Match
    )
}

fn fake_ip_rules(lines: &[String]) -> Result<Vec<RuleDef>> {
    let mut out = Vec::with_capacity(lines.len());
    for (index, line) in lines.iter().enumerate() {
        let rule = rule::parse_rule(line).map_err(|err| {
            ConfigError::new(format!("dns.fake-ip-filter[{index}] [{line}] error: {err}"))
        })?;
        let action = rule.target.to_lowercase();
        if action != "fake-ip" && action != "real-ip" {
            return Err(ConfigError::new(format!(
                "dns.fake-ip-filter[{index}] [{line}] error: invalid action '{action}', must be 'fake-ip' or 'real-ip'"
            )));
        }
        if !domain_rule(&rule.cond) {
            return Err(ConfigError::new(format!(
                "dns.fake-ip-filter[{index}] [{line}] error: rule type '{}' not supported, only domain-based rules allowed",
                rule.cond.type_name()
            )));
        }
        out.push(rule);
    }
    Ok(out)
}

fn cidr_entry(text: &str) -> Result<IpCidr> {
    if let Some(cidr) = IpCidr::parse(text.trim()) {
        return Ok(cidr);
    }
    let ip: IpAddr = text
        .trim()
        .parse()
        .map_err(|_| ConfigError::new(format!("netip.ParsePrefix(\"{text}\"): invalid prefix")))?;
    Ok(IpCidr {
        addr: ip,
        prefix: if ip.is_ipv4() { 32 } else { 128 },
    })
}

impl DnsConfig {
    fn read_fake_ip(&mut self, range: &str, range6: &str, ipv6: bool) -> Result<()> {
        self.fake_ip_range = fake_ip_range(range, "fake-ip-range", true)?;
        if ipv6 {
            self.fake_ip_range6 = fake_ip_range(range6, "fake-ip-range6", false)?;
        }
        if self.enhanced_mode == EnhancedMode::FakeIp {
            if self.fake_ip_filter_mode == FakeIpFilterMode::Rule {
                self.fake_ip_filter_rules = fake_ip_rules(&self.fake_ip_filter)?;
            }
            let (v4, v6) = self.fake_ip_ranges(ipv6)?;
            if self.enable {
                for (key, range) in [("fake-ip-range", v4), ("fake-ip-range6", v6)] {
                    if let Some(range) = range {
                        fake_ip_bounds(range)
                            .map_err(|err| err.prefixed(&format!("dns.{key}: ")))?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn fake_ip_ranges(&self, ipv6: bool) -> Result<(Option<IpCidr>, Option<IpCidr>)> {
        // Disabled DNS still rejects two empty ranges, but builds no pool to check for usability.
        let v6 = self
            .fake_ip_range6
            .filter(|_| !self.enable || (ipv6 && self.ipv6));
        if self.fake_ip_range.is_none() && v6.is_none() {
            return Err(ConfigError::new(
                "disallow `fake-ip-range` and `fake-ip-range6` both empty with fake-ip mode",
            ));
        }
        Ok((self.fake_ip_range, v6))
    }

    /// The keys that hold a `dhcp://` upstream. The core runs it as `system://`, so the interface
    /// is not bound.
    pub fn dhcp_keys(&self) -> Vec<&'static str> {
        let lists: [(&'static str, &[Upstream]); 5] = [
            ("dns.nameserver", &self.nameserver),
            ("dns.default-nameserver", &self.default_nameserver),
            ("dns.proxy-server-nameserver", &self.proxy_server_nameserver),
            ("dns.direct-nameserver", &self.direct_nameserver),
            ("dns.fallback", &self.fallback),
        ];
        let policies: [(&'static str, &[PolicyEntry]); 2] = [
            ("dns.nameserver-policy", &self.nameserver_policy),
            (
                "dns.proxy-server-nameserver-policy",
                &self.proxy_server_nameserver_policy,
            ),
        ];
        let dhcp = |upstream: &Upstream| matches!(upstream.scheme, UpstreamScheme::Dhcp(_));
        let listed = lists.into_iter().filter(|(_, list)| list.iter().any(dhcp));
        let in_policies = policies
            .into_iter()
            .filter(|(_, entries)| entries.iter().flat_map(|entry| &entry.servers).any(dhcp));
        listed
            .map(|(key, _)| key)
            .chain(in_policies.map(|(key, _)| key))
            .collect()
    }

    pub fn from_map(map: &Map, ipv6: bool) -> Result<DnsConfig> {
        Ok(DnsConfig::read(map, ipv6)?.0)
    }

    /// With `ipv6` off mihomo drops `fake-ip-range6` before reading it (`parseIPV6`). A number
    /// out of range takes its default, returned as a note.
    pub fn read(map: &Map, ipv6: bool) -> Result<(DnsConfig, Vec<Ignored>)> {
        DnsFields::decode(map, true)
            .map_err(|err| err.within("dns"))?
            .build(ipv6)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::dns_defaults;
    use serde_json::json;

    impl DnsConfig {
        pub(crate) fn upstream_proxy_names(&self) -> impl Iterator<Item = &str> {
            let direct = [
                &self.nameserver,
                &self.fallback,
                &self.default_nameserver,
                &self.proxy_server_nameserver,
                &self.direct_nameserver,
            ];
            let lists = direct.into_iter().flatten();
            let policies = self
                .nameserver_policy
                .iter()
                .chain(&self.proxy_server_nameserver_policy)
                .flat_map(|entry| entry.servers.iter());
            lists.chain(policies).filter_map(|up| up.proxy.as_deref())
        }
    }

    fn dns_with(patch: serde_json::Value) -> Result<DnsConfig> {
        let mut map = dns_defaults();
        if let serde_json::Value::Object(patch) = patch {
            for (key, value) in patch {
                map.insert(key, value);
            }
        }
        DnsConfig::from_map(&map, true)
    }

    #[test]
    fn what_mihomo_never_reads_is_not_checked() {
        let filter = serde_json::json!({"fallback-filter": {"ipcidr": ["bogus"]}});
        assert!(dns_with(filter.clone()).is_ok());
        let mut with_fallback = filter;
        with_fallback["fallback"] = serde_json::json!(["8.8.8.8"]);
        assert!(dns_with(with_fallback).is_err());

        let mut map = dns_defaults();
        map.insert("fake-ip-range6".into(), "fc00::/18x".into());
        assert!(
            DnsConfig::from_map(&map, false)
                .unwrap()
                .fake_ip_range6
                .is_none()
        );
        assert!(DnsConfig::from_map(&map, true).is_err());
    }

    #[test]
    fn defaults_parse() {
        let dns = DnsConfig::from_map(&dns_defaults(), true).unwrap();
        assert!(!dns.enable);
        assert_eq!(dns.nameserver.len(), 2);
        assert_eq!(dns.nameserver[0].scheme, UpstreamScheme::Https);
        assert_eq!(dns.nameserver[0].host, "doh.pub");
        assert_eq!(dns.nameserver[0].port, 443);
        assert_eq!(dns.nameserver[0].path, "/dns-query");
        assert_eq!(dns.nameserver[1].scheme, UpstreamScheme::Tls);
        assert_eq!(dns.nameserver[1].port, 853);
        assert_eq!(dns.default_nameserver.len(), 4);
        assert_eq!(dns.fake_ip_range, IpCidr::parse("198.18.0.1/16"));
    }

    #[test]
    fn upstream_forms() {
        let up = parse_upstream("8.8.8.8").unwrap();
        assert_eq!(
            (up.scheme.clone(), up.host.as_str(), up.port),
            (UpstreamScheme::Udp, "8.8.8.8", 53)
        );
        let up = parse_upstream("2001:4860:4860::8888").unwrap();
        assert_eq!((up.host.as_str(), up.port), ("2001:4860:4860::8888", 53));
        let up = parse_upstream("tcp://1.1.1.1:5353").unwrap();
        assert_eq!((up.scheme.clone(), up.port), (UpstreamScheme::Tcp, 5353));
        let up = parse_upstream("system://").unwrap();
        assert_eq!(up.scheme, UpstreamScheme::System);
        assert_eq!(
            parse_upstream("system").unwrap().scheme,
            UpstreamScheme::System
        );
        assert_eq!(
            parse_upstream("dhcp://system").unwrap().scheme,
            UpstreamScheme::System
        );
        let up = parse_upstream("dhcp://en0").unwrap();
        assert_eq!(up.scheme, UpstreamScheme::Dhcp("en0".into()));
        let up = parse_upstream("rcode://refused").unwrap();
        assert_eq!(up.scheme, UpstreamScheme::Rcode(Rcode::Refused));
        let up = parse_upstream("quic://dns.adguard.com").unwrap();
        assert_eq!((up.scheme.clone(), up.port), (UpstreamScheme::Quic, 853));
        let up = parse_upstream("http://dns.example/q").unwrap();
        assert_eq!((up.scheme.clone(), up.port), (UpstreamScheme::Http, 80));
    }

    #[test]
    fn fragments_carry_a_proxy_and_params() {
        let up = parse_upstream("https://dns.google/dns-query#My%20Proxy&h3=true&ecs=1.2.3.0/24")
            .unwrap();
        assert_eq!(up.proxy.as_deref(), Some("My Proxy"));
        assert_eq!(up.params.get("h3").map(String::as_str), Some("true"));
        assert_eq!(up.params.get("ecs").map(String::as_str), Some("1.2.3.0/24"));
        let up = parse_upstream("1.1.1.1#proxy").unwrap();
        assert_eq!(up.proxy.as_deref(), Some("proxy"));
        let up = parse_upstream("https://1.1.1.1/dns-query#DIRECT&h3=true").unwrap();
        assert_eq!(up.proxy.as_deref(), Some("DIRECT"));
        assert_eq!(up.params.get("h3").map(String::as_str), Some("true"));
        let up = parse_upstream("quic://dns.adguard.com#DIRECT").unwrap();
        assert_eq!(
            (up.scheme, up.proxy.as_deref()),
            (UpstreamScheme::Quic, Some("DIRECT"))
        );
        let up = parse_upstream("tls://[2606:4700::1111]:853").unwrap();
        assert_eq!((up.host.as_str(), up.port), ("2606:4700::1111", 853));
    }

    #[test]
    fn easytier_servers_name_their_node() {
        for text in ["easytier://office", "et://office"] {
            let up = parse_upstream(text).unwrap();
            assert_eq!(
                (up.scheme, up.host.as_str()),
                (UpstreamScheme::EasyTier, "office")
            );
        }
    }

    #[test]
    fn unsupported_forms_are_errors() {
        for bad in [
            "ts://node",
            "tailscale://node",
            "easytier://",
            "ftp://x",
            "rcode://nope",
            "tcp://a:b:c:d",
        ] {
            assert!(parse_upstream(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nameserver_policy_keeps_document_order_and_splits_lists() {
        let dns = dns_with(json!({
            "nameserver-policy": {
                "geosite:cn,private": "223.5.5.5",
                "rule-set:ads": ["https://a/dns-query#proxy"],
                "+.lan": "system://",
                "a.com,b.com": ["1.1.1.1", "1.1.1.1"]
            }
        }))
        .unwrap();
        let keys: Vec<&PolicyKey> = dns.nameserver_policy.iter().map(|p| &p.key).collect();
        assert_eq!(
            keys,
            [
                &PolicyKey::GeoSite("cn".into()),
                &PolicyKey::GeoSite("private".into()),
                &PolicyKey::RuleSet("ads".into()),
                &PolicyKey::Domain("+.lan".into()),
                &PolicyKey::Domain("a.com".into()),
                &PolicyKey::Domain("b.com".into()),
            ]
        );
        assert_eq!(dns.nameserver_policy[5].servers.len(), 1);
        assert_eq!(dns.upstream_proxy_names().collect::<Vec<_>>(), ["proxy"]);
    }

    #[test]
    fn policy_expansion_keeps_the_first_spelling_and_all_server_options() {
        let server = "https://user@dns.test/query#via&h3=true";
        let dns = dns_with(json!({"nameserver-policy": {
            "a.test,+.lan,b.test": ["1.1.1.1", "udp://1.1.1.1:53", server],
            "c.test": server
        }}))
        .unwrap();
        let expected = [
            parse_upstream("1.1.1.1").unwrap(),
            parse_upstream(server).unwrap(),
        ];
        assert_eq!(dns.nameserver_policy.len(), 4);
        for (entry, name) in dns
            .nameserver_policy
            .iter()
            .zip(["a.test", "+.lan", "b.test", "c.test"])
        {
            assert_eq!(entry.key, PolicyKey::Domain(name.into()));
            let first = usize::from(name == "c.test");
            assert_eq!(entry.servers, expected[first..]);
        }
    }

    #[test]
    fn dns_load_checks_each_policy_domain_even_when_disabled() {
        for field in ["nameserver-policy", "proxy-server-nameserver-policy"] {
            for key in ["a.test,,b.test", "a.test,x.+.test", "x.+.test,a.test"] {
                let err = dns_with(json!({
                    "enable": false,
                    "proxy-server-nameserver": ["1.1.1.1"],
                    (field): {(key): "1.1.1.1"}
                }))
                .unwrap_err();
                assert!(err.message().contains(field), "{err}");
                assert!(err.message().contains("invalid domain"), "{err}");
            }
        }
    }

    #[test]
    fn dns_load_checks_only_active_fallback_domains() {
        let mut patch = json!({"fallback-filter": {"domain": ["+.test", "a.+.test"]}});
        assert!(dns_with(patch.clone()).is_ok());
        patch["fallback"] = json!(["1.1.1.1"]);
        let err = dns_with(patch).unwrap_err();
        assert!(err.message().contains("fallback-filter.domain[1]"), "{err}");
    }

    #[test]
    fn dns_load_checks_only_active_fake_ip_pools() {
        assert!(
            dns_with(json!({"enhanced-mode":"redir-host","fake-ip-range":"192.0.2.1/30"})).is_ok()
        );
        assert!(
            dns_with(
                json!({"enable":false,"enhanced-mode":"fake-ip","fake-ip-range":"192.0.2.1/30"})
            )
            .is_ok()
        );
        for (field, small, enough) in [
            ("fake-ip-range", "192.0.2.1/30", "192.0.2.1/29"),
            (
                "fake-ip-range6",
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/126",
                "fd00::1/125",
            ),
        ] {
            let mut patch =
                json!({"enable": true, "ipv6":true, "enhanced-mode":"fake-ip", (field):small});
            let err = dns_with(patch.clone()).unwrap_err();
            assert!(err.message().contains(field), "{err}");
            patch[field] = json!(enough);
            assert!(dns_with(patch).is_ok());
        }
        assert!(dns_with(json!({"enable":true,"ipv6":false,"enhanced-mode":"fake-ip","fake-ip-range6":"fd00::/126"})).is_ok());
    }

    #[test]
    fn dns_load_needs_both_ipv6_switches_for_a_v6_only_pool() {
        let mut map = dns_defaults();
        map.insert("enhanced-mode".into(), "fake-ip".into());
        map.insert("fake-ip-range".into(), "".into());
        map.insert("fake-ip-range6".into(), "fd00::/125".into());
        assert!(DnsConfig::from_map(&map, true).is_ok());
        map.insert("enable".into(), true.into());
        for global in [true, false] {
            for local in [true, false] {
                map.insert("ipv6".into(), local.into());
                assert_eq!(DnsConfig::from_map(&map, global).is_ok(), global && local);
            }
        }
    }

    #[test]
    fn invalid_dns_is_rejected() {
        assert!(dns_with(json!({"enable": true, "nameserver": []})).is_err());
        assert!(dns_with(json!({"respect-rules": true})).is_err());
        assert!(dns_with(json!({"default-nameserver": ["dns.google"]})).is_err());
        assert!(dns_with(json!({"default-nameserver": []})).is_err());
        assert!(dns_with(json!({"fake-ip-range": "fc00::/64"})).is_err());
        assert!(dns_with(json!({"enhanced-mode": "fake-ip", "fake-ip-range": ""})).is_err());
        assert!(dns_with(json!({"enhanced-mode": "mapping"})).is_err());
        assert!(dns_with(json!({"proxy-server-nameserver-policy": {"a.com": "1.1.1.1"}})).is_err());
    }

    #[test]
    fn fake_ip_rule_mode_validates_actions() {
        let ok = dns_with(json!({
            "enhanced-mode": "fake-ip",
            "fake-ip-filter-mode": "rule",
            "fake-ip-filter": ["DOMAIN-SUFFIX,lan,real-ip", "MATCH,fake-ip"]
        }))
        .unwrap();
        assert_eq!(ok.fake_ip_filter_rules.len(), 2);
        let bad = dns_with(json!({
            "enhanced-mode": "fake-ip",
            "fake-ip-filter-mode": "rule",
            "fake-ip-filter": ["IP-CIDR,10.0.0.0/8,real-ip"]
        }));
        assert!(
            bad.unwrap_err()
                .message()
                .contains("only domain-based rules allowed")
        );
    }
}
