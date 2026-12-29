use super::{
    CacheAlgorithm, DnsConfig, IpCidr, Upstream, check_domain, cidr_entry, fallback,
    only_set_aside, overlay, parse_enhanced, parse_filter_mode, parse_policy, parse_upstream,
    parse_upstreams,
};
use crate::Map;
use crate::error::{ConfigError, Result};
use crate::keys::{default_number, dns_defaults};
use crate::lenient::{Fields, Ignored, MihomoType};
use crate::shape::{Deferred, Judge};

#[derive(Clone, Debug)]
pub(crate) struct DnsFields {
    scalars: DnsConfig,
    nameserver: Vec<String>,
    proxy_server_nameserver: Vec<String>,
    direct_nameserver: Vec<String>,
    default_nameserver: Vec<String>,
    fallback: Vec<String>,
    nameserver_policy: Option<Map>,
    proxy_server_nameserver_policy: Option<Map>,
    fake_ip_range: String,
    fake_ip_range6: String,
    fallback_filter: Deferred<FilterFields>,
    deferred: Option<ConfigError>,
    notes: Vec<Ignored>,
}

#[derive(Clone, Debug, Default)]
struct FilterFields {
    geoip: bool,
    geoip_code: String,
    geosite: Vec<String>,
    domain: Vec<String>,
    ipcidr: Vec<String>,
    deferred: Option<ConfigError>,
}

impl FilterFields {
    fn decode(mut f: Fields<'_>, mut judge: Judge<'_>) -> Result<FilterFields> {
        let plain = MihomoType::Plain;
        Ok(FilterFields {
            geoip: judge.read(&mut f, "geoip", plain, Fields::boolean)?,
            geoip_code: judge.read(&mut f, "geoip-code", plain, Fields::string)?,
            geosite: judge.read(&mut f, "geosite", plain, Fields::strings)?,
            domain: judge.read(&mut f, "domain", plain, Fields::strings)?,
            ipcidr: judge.read(&mut f, "ipcidr", plain, Fields::strings)?,
            deferred: judge.finish(),
        })
    }

    fn cidrs(&self) -> Result<Vec<IpCidr>> {
        let entry = |(index, text): (usize, &String)| {
            cidr_entry(text).map_err(|err| {
                ConfigError::new(format!("DNS FallbackIP[{index}] format error: {err}"))
            })
        };
        self.ipcidr.iter().enumerate().map(entry).collect()
    }
}

impl DnsFields {
    pub fn decode(map: &Map, as_written: bool) -> Result<DnsFields> {
        let defaults = dns_defaults();
        let mut f = Fields::new(map, "dns", false);
        let mut judge = Judge::new("dns", map, as_written);
        let (plain, int) = (MihomoType::Plain, MihomoType::INT);
        let enhanced = MihomoType::Name(|name| parse_enhanced(name).is_ok());
        let filter_mode = MihomoType::Name(|name| parse_filter_mode(name).is_ok());
        let scalars = DnsConfig {
            enable: judge.read(&mut f, "enable", plain, Fields::boolean)?,
            enhanced_mode: judge.read(&mut f, "enhanced-mode", enhanced, |f, key| {
                parse_enhanced(&f.string(key)?)
            })?,
            respect_rules: judge.read(&mut f, "respect-rules", plain, Fields::boolean)?,
            use_hosts: judge.read(&mut f, "use-hosts", plain, Fields::boolean)?,
            use_system_hosts: judge.read(&mut f, "use-system-hosts", plain, Fields::boolean)?,
            ipv6: judge.read(&mut f, "ipv6", plain, Fields::boolean)?,
            prefer_h3: judge.read(&mut f, "prefer-h3", plain, Fields::boolean)?,
            ipv6_timeout: judge.read(&mut f, "ipv6-timeout", MihomoType::UINT, |f, key| {
                f.loose(key, default_number(&defaults, key))
            })?,
            fake_ip_ttl: judge.read(&mut f, "fake-ip-ttl", int, |f, key| {
                f.loose(key, default_number(&defaults, key))
            })?,
            fake_ip_filter: judge.read(&mut f, "fake-ip-filter", plain, Fields::strings)?,
            fake_ip_filter_mode: judge.read(
                &mut f,
                "fake-ip-filter-mode",
                filter_mode,
                |f, key| parse_filter_mode(&f.string(key)?),
            )?,
            fallback_lazy_query: judge.read(
                &mut f,
                "fallback-lazy-query",
                plain,
                Fields::boolean,
            )?,
            direct_nameserver_follow_policy: judge.read(
                &mut f,
                "direct-nameserver-follow-policy",
                plain,
                Fields::boolean,
            )?,
            cache_algorithm: CacheAlgorithm::parse(&judge.read(
                &mut f,
                "cache-algorithm",
                plain,
                Fields::string,
            )?),
            cache_max_size: judge.read(&mut f, "cache-max-size", int, |f, key| f.loose(key, 0))?,
            listen: judge.read(&mut f, "listen", plain, Fields::string)?,
            listen_routing_mark: judge.read(&mut f, "listen-routing-mark", int, Fields::mark)?,
            ..DnsConfig::default()
        };
        let nameserver = judge.read(&mut f, "nameserver", plain, Fields::strings)?;
        let fallback = judge.read(&mut f, "fallback", plain, Fields::strings)?;
        let filter_judge = Judge::new(
            "dns",
            map,
            as_written && f.mihomo_refuses("fallback-filter", plain),
        );
        let fallback_filter = match judge.read(&mut f, "fallback-filter", plain, Fields::sub)? {
            Some(filter) => FilterFields::decode(filter, filter_judge),
            None => Ok(FilterFields::default()),
        };
        if let Err(err) = &fallback_filter
            && asks_fallback(&fallback, &nameserver)
        {
            return Err(err.clone());
        }
        let policy = |f: &mut Fields<'_>, key: &str| Ok(f.object(key)?.cloned());
        Ok(DnsFields {
            scalars,
            proxy_server_nameserver: judge.read(
                &mut f,
                "proxy-server-nameserver",
                plain,
                Fields::strings,
            )?,
            direct_nameserver: judge.read(&mut f, "direct-nameserver", plain, Fields::strings)?,
            default_nameserver: judge.read(&mut f, "default-nameserver", plain, Fields::strings)?,
            nameserver_policy: judge.read(&mut f, "nameserver-policy", plain, policy)?,
            proxy_server_nameserver_policy: judge.read(
                &mut f,
                "proxy-server-nameserver-policy",
                plain,
                policy,
            )?,
            fake_ip_range: judge.read(&mut f, "fake-ip-range", plain, Fields::string)?,
            fake_ip_range6: judge.read(&mut f, "fake-ip-range6", plain, Fields::string)?,
            nameserver,
            fallback,
            fallback_filter,
            deferred: judge.finish(),
            notes: f.take_ignored(),
        })
    }

    pub fn build(mut self, ipv6: bool) -> Result<(DnsConfig, Vec<Ignored>)> {
        let notes = std::mem::take(&mut self.notes);
        let (dns, mut upstream_notes) = self.assemble(ipv6).map_err(|err| err.within("dns"))?;
        upstream_notes.extend(notes);
        Ok((dns, upstream_notes))
    }

    fn assemble(self, ipv6: bool) -> Result<(DnsConfig, Vec<Ignored>)> {
        if let Some(err) = self.deferred {
            return Err(err);
        }
        let mut notes = Vec::new();
        if self.scalars.enable && self.nameserver.is_empty() {
            return Err(ConfigError::new(
                "if DNS configuration is turned on, NameServer cannot be empty",
            ));
        }
        let mut dns = self.scalars;
        if dns.respect_rules && self.proxy_server_nameserver.is_empty() {
            return Err(ConfigError::new(
                "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty",
            ));
        }
        dns.nameserver = parse_upstreams(&self.nameserver, "dns.nameserver", &mut notes)?;
        dns.fallback = fallback(&self.fallback, &self.nameserver, &mut notes)?;
        dns.nameserver_policy = parse_policy(
            self.nameserver_policy.as_ref(),
            "dns.nameserver-policy",
            &mut notes,
        )?;
        dns.proxy_server_nameserver = parse_upstreams(
            &self.proxy_server_nameserver,
            "dns.proxy-server-nameserver",
            &mut notes,
        )?;
        dns.proxy_server_nameserver_policy = parse_policy(
            self.proxy_server_nameserver_policy.as_ref(),
            "dns.proxy-server-nameserver-policy",
            &mut notes,
        )?;
        if !dns.proxy_server_nameserver_policy.is_empty() && dns.proxy_server_nameserver.is_empty()
        {
            return Err(ConfigError::new(
                "disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set",
            ));
        }
        dns.direct_nameserver =
            parse_upstreams(&self.direct_nameserver, "dns.direct-nameserver", &mut notes)?;
        dns.default_nameserver = default_nameservers(&self.default_nameserver, &mut notes)?;
        dns.read_fake_ip(&self.fake_ip_range, &self.fake_ip_range6, ipv6)?;
        if !dns.fallback.is_empty() {
            let filter = self.fallback_filter?;
            if let Some(err) = filter.deferred {
                return Err(err);
            }
            for (index, pattern) in filter.domain.iter().enumerate() {
                check_domain(pattern, "dns.fallback-filter.domain", index)?;
            }
            dns.fallback_filter.ipcidr = filter.cidrs()?;
            dns.fallback_filter.geoip = filter.geoip;
            dns.fallback_filter.geoip_code = filter.geoip_code;
            dns.fallback_filter.geosite = filter.geosite;
            dns.fallback_filter.domain = filter.domain;
        }
        Ok((dns, notes))
    }
}

/// Whether the load keeps a fallback, the only case in which the filter's keys are read.
fn asks_fallback(fallback: &[String], nameserver: &[String]) -> bool {
    !fallback.is_empty() && !only_set_aside(nameserver)
}

fn default_nameservers(texts: &[String], notes: &mut Vec<Ignored>) -> Result<Vec<Upstream>> {
    if texts.is_empty() {
        return Err(ConfigError::new(
            "default nameserver should have at least one nameserver",
        ));
    }
    let servers = parse_upstreams(texts, "dns.default-nameserver", notes)?;
    let asked = |(_, text): &(usize, &String)| overlay(text).is_none();
    for (index, text) in texts.iter().enumerate().filter(asked) {
        if !parse_upstream(text)?.is_pure_ip() {
            return Err(ConfigError::new(format!(
                "dns.default-nameserver[{index}]: default nameserver should be pure IP: {text}"
            )));
        }
    }
    Ok(servers)
}
