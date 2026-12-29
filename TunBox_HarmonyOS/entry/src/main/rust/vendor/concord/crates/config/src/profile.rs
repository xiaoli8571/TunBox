use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use serde_json::Value;

use crate::Map;
use crate::builtin::{self, is_builtin};
use crate::dns::DnsConfig;
use crate::error::{ConfigError, Result};
use crate::general::General;
use crate::geox::GeoConfig;
use crate::group::{GroupDef, GroupKind, find_group_cycle, parse_with_filter};
use crate::hosts::{HostsConfig, parse_hosts};
use crate::mesh::MeshConfig;
use crate::mitm::ScriptKind;
use crate::mitm::modules::{AppliedModule, hosts_with_scripts, script_names};
use crate::ntp::NtpConfig;
use crate::privileged_port;
use crate::provider::{
    ProxyProviderDef, ProxySource, RuleProviderDef, read_proxy_provider, take_rule_providers,
};
use crate::proxy::{Capabilities, ProxyDef, ProxyParse, Quarantined, parse_proxy, proxy_notes};
use crate::raw::{RawConfig, parse_raw_with_key};
use crate::report::{Cause, Kind, LoadReport, Notice, Platform, SubjectKind, Warning};
use crate::rule::{RuleDef, RuleLines};
use crate::sniffer::SnifferConfig;
use crate::tls::TlsConfig;
use crate::tun::TunConfig;

mod rules;

use rules::{RuleContext, checked_rules};

const RESERVED_PROVIDER: &str = "default";
const DEFAULT_GROUP_INTERVAL: u32 = 300;

#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    pub capabilities: Capabilities,
    pub platform: Platform,
    pub age_secret_key: Option<String>,
    /// By name, each module the `mitm` section names by `path`, or why it could not be read.
    pub modules: crate::mitm::modules::ModuleTexts,
}

#[derive(Clone, Debug)]
pub struct Profile {
    pub general: General,
    pub dns: DnsConfig,
    pub tun: TunConfig,
    pub sniffer: SnifferConfig,
    pub hosts: HostsConfig,
    pub geo: GeoConfig,
    pub ntp: NtpConfig,
    pub mesh: MeshConfig,
    pub proxies: Vec<ProxyDef>,
    pub quarantined: Vec<Quarantined>,
    pub quarantined_names: HashSet<String>,
    pub groups: Vec<GroupDef>,
    pub refused_groups: Vec<String>,
    pub proxy_providers: Vec<ProxyProviderDef>,
    pub rule_providers: Vec<RuleProviderDef>,
    /// Checked lines, parsed one at a time when they are compiled. Definitions for all
    /// of them at once cost several times the text.
    pub rules: RuleLines,
    pub sub_rules: IndexMap<String, Vec<RuleDef>>,
    pub store_selected: bool,
    pub store_fake_ip: bool,
    pub dialer_ip4p_convert: bool,
    pub refuse_all: bool,
    pub mitm: crate::mitm::MitmDef,
    /// The modules the `mitm` section names; their rules, rule sets and network entries are
    /// already merged in, their section lines are not.
    pub modules: Vec<AppliedModule>,
    pub tls: TlsConfig,
    pub inbounds: crate::listener::InboundDefs,
    pub platform: Platform,
    pub report: LoadReport,
}

impl Profile {
    pub fn rejected_empty() -> Profile {
        let raw = RawConfig::default();
        let mut profile =
            load_raw(raw, &LoadOptions::default()).unwrap_or_else(|_| Profile::bare());
        profile.refuse_all = true;
        profile
    }

    fn bare() -> Profile {
        Profile {
            general: General::default(),
            dns: DnsConfig::default(),
            tun: TunConfig::default(),
            sniffer: SnifferConfig::default(),
            hosts: HostsConfig::default(),
            geo: GeoConfig::from_map(&Map::new()).unwrap_or(GeoConfig {
                mmdb_url: String::new(),
                asn_url: String::new(),
                geosite_url: String::new(),
            }),
            ntp: NtpConfig {
                enable: false,
                server: String::new(),
                port: 0,
                interval: 0,
                dialer_proxy: String::new(),
                write_to_system: false,
            },
            mesh: MeshConfig::default(),
            proxies: Vec::new(),
            quarantined: Vec::new(),
            quarantined_names: HashSet::new(),
            groups: Vec::new(),
            refused_groups: Vec::new(),
            proxy_providers: Vec::new(),
            rule_providers: Vec::new(),
            rules: RuleLines::default(),
            sub_rules: IndexMap::new(),
            store_selected: false,
            store_fake_ip: false,
            dialer_ip4p_convert: false,
            refuse_all: true,
            mitm: crate::mitm::MitmDef::default(),
            modules: Vec::new(),
            tls: TlsConfig::default(),
            inbounds: crate::listener::InboundDefs::default(),
            platform: Platform::TARGET,
            report: LoadReport::default(),
        }
    }

    pub fn warnings(&self) -> Vec<Warning> {
        self.report.read(self.platform)
    }
}

pub fn load(bytes: &[u8], options: &LoadOptions) -> Result<Profile> {
    let raw = parse_raw_with_key(bytes, options.age_secret_key.as_deref())?;
    load_raw(raw, options)
}

pub fn load_str(text: &str, options: &LoadOptions) -> Result<Profile> {
    load(text.as_bytes(), options)
}

struct Names {
    known: HashSet<String>,
    groups: HashSet<String>,
    quarantined: HashSet<String>,
    reserved: HashSet<String>,
}

/// The outbounds a profile names without defining them: the built-in ones, and TAILSCALE while
/// the profile joins the tailnet.
pub(crate) fn undefined_outbounds(tailnet: bool) -> HashSet<String> {
    let mut known: HashSet<String> = builtin::names()
        .filter(|name| *name != "GLOBAL")
        .map(str::to_string)
        .collect();
    if tailnet {
        known.insert(concord_common::mesh::TAILSCALE.to_string());
    }
    known
}

impl Names {
    fn initial(mesh: &MeshConfig) -> Names {
        let known = undefined_outbounds(mesh.tailscale.is_some());
        let mut reserved = HashSet::new();
        if mesh.tailscale.is_some() {
            reserved.insert(concord_common::mesh::TAILSCALE.to_string());
        }
        Names {
            known,
            groups: HashSet::new(),
            quarantined: HashSet::new(),
            reserved,
        }
    }

    fn resolves(&self, name: &str) -> bool {
        self.known.contains(name) || self.quarantined.contains(name)
    }

    fn proxy_duplicate(&self, name: &str) -> bool {
        (self.known.contains(name) && !is_builtin(name))
            || self.reserved.contains(name)
            || self.quarantined.contains(name)
    }
}

fn validate_mesh_dialer(mesh: &MeshConfig, names: &Names) -> Result<()> {
    if let Some(ts) = &mesh.tailscale
        && !ts.dialer_proxy.is_empty()
        && !names.resolves(&ts.dialer_proxy)
    {
        return Err(ConfigError::new(format!(
            "mesh.tailscale dialer-proxy [{}] not found",
            ts.dialer_proxy
        )));
    }
    Ok(())
}

fn parse_provider_proxies(
    providers: &[ProxyProviderDef],
    options: &LoadOptions,
    quarantined: &mut Vec<Quarantined>,
    report: &mut LoadReport,
) -> Result<()> {
    for provider in providers {
        let payload = match &provider.source {
            ProxySource::Inline { payload } => payload,
            _ => &provider.fallback,
        };
        if provider.override_.expr || payload.is_empty() {
            continue;
        }
        let selected = provider.select_proxies(payload.clone()).map_err(|err| {
            err.prefixed(&format!("parse proxy provider {} error: ", provider.name))
        })?;
        for (index, mapping) in selected.iter().enumerate() {
            let prefix = format!(
                "parse proxy provider {} error: proxy {index}: ",
                provider.name
            );
            let parsed =
                parse_proxy(mapping, &options.capabilities).map_err(|err| err.prefixed(&prefix))?;
            match parsed {
                ProxyParse::Ok(def) => report.provider_node_options(&provider.name, index, &def),
                ProxyParse::Quarantined { name, kind, reason } => {
                    report.quarantined_node(Some((&provider.name, index)), &name, &reason);
                    quarantined.push(Quarantined {
                        index: Some(index),
                        provider: Some(provider.name.clone()),
                        name,
                        kind,
                        reason,
                    });
                }
            }
        }
    }
    Ok(())
}

fn node_notices(def: &ProxyDef, path: &str) -> impl Iterator<Item = Notice> {
    let (subject, name) = (SubjectKind::Node, def.name.as_str());
    let ignored = def
        .ignored
        .iter()
        .map(move |note| Notice::ignored(note, path, Some((subject, name))));
    let said = proxy_notes(def).into_iter().map(move |text| {
        Notice::new(Kind::Info(subject.option_code()), path, text).subject(subject, name)
    });
    ignored.chain(said)
}

fn report_proxy_notes(report: &mut LoadReport, def: &ProxyDef, path: &str) {
    node_notices(def, path).for_each(|notice| report.add(notice));
}

fn provider_node_path(provider: &str, index: usize) -> String {
    format!("proxy-providers.{provider}[{index}]")
}

impl LoadReport {
    /// What the options of the node a proxy provider holds at `index` say.
    pub fn provider_node_options(&mut self, provider: &str, index: usize, def: &ProxyDef) {
        let path = provider_node_path(provider, index);
        node_notices(def, &path).for_each(|notice| self.add_provider_node(notice));
    }

    /// A node this core does not run: one of `proxies`, or the one a proxy provider holds at an
    /// index.
    pub fn quarantined_node(&mut self, provided: Option<(&str, usize)>, name: &str, reason: &str) {
        let path = match provided {
            Some((provider, index)) => provider_node_path(provider, index),
            None => format!("proxies.{name}"),
        };
        let notice = Notice::new(Kind::Warn(Cause::ProxyQuarantined), path, reason)
            .subject(SubjectKind::Node, name);
        match provided {
            Some(_) => self.add_provider_node(notice),
            None => self.add(notice),
        }
    }
}

fn quarantine_dependents(
    proxies: &mut Vec<ProxyDef>,
    quarantined: &mut Vec<Quarantined>,
    names: &mut Names,
    report: &mut LoadReport,
) {
    while let Some(position) = proxies.iter().position(|p| {
        !p.common.dialer_proxy.is_empty() && names.quarantined.contains(&p.common.dialer_proxy)
    }) {
        let def = proxies.remove(position);
        let reason = format!(
            "dialer-proxy '{}' is not supported by this core",
            def.common.dialer_proxy
        );
        report.quarantined_node(None, &def.name, &reason);
        names.known.remove(&def.name);
        names.quarantined.insert(def.name.clone());
        quarantined.push(Quarantined {
            index: None,
            provider: None,
            name: def.name.clone(),
            kind: def.kind.type_name().to_string(),
            reason,
        });
    }
}

fn validate_dialers(proxies: &[ProxyDef], names: &Names) -> Result<()> {
    let mut graph: HashMap<&str, &str> = HashMap::new();
    for proxy in proxies {
        let dialer = proxy.common.dialer_proxy.as_str();
        if dialer.is_empty() {
            continue;
        }
        if !names.resolves(dialer) {
            return Err(ConfigError::new(format!(
                "proxy [{}] dialer-proxy [{dialer}] not found",
                proxy.name
            )));
        }
        graph.insert(proxy.name.as_str(), dialer);
    }
    let mut done: HashSet<&str> = HashSet::new();
    for start in graph.keys().copied() {
        let mut path: Vec<&str> = Vec::new();
        let mut current = Some(start);
        while let Some(name) = current {
            if done.contains(name) {
                break;
            }
            if path.contains(&name) {
                return Err(ConfigError::new(format!(
                    "proxy [{start}] has circular dialer-proxy dependency"
                )));
            }
            path.push(name);
            current = graph.get(name).copied();
        }
        done.extend(path);
    }
    Ok(())
}

/// Why `group`'s `use` list is refused, checked in its order as mihomo does.
fn used_provider_issue(
    group: &GroupDef,
    provider_defs: &[ProxyProviderDef],
    groups: &HashSet<String>,
) -> Option<String> {
    group.use_providers.iter().find_map(|provider| {
        let defined = provider_defs.iter().any(|p| &p.name == provider);
        if provider == RESERVED_PROVIDER || (!defined && groups.contains(provider)) {
            Some(format!("proxy group {provider} can't contains in `use`"))
        } else {
            (!defined).then(|| format!("{}: '{provider}' not found", group.name))
        }
    })
}

fn resolve_groups(
    raw: &RawConfig,
    names: &mut Names,
    proxy_names: &[String],
    provider_defs: &[ProxyProviderDef],
    report: &mut LoadReport,
    quarantined_refs: &mut HashSet<String>,
) -> Result<(Vec<GroupDef>, Vec<String>)> {
    let mut groups = Vec::with_capacity(raw.proxy_groups.len());
    let mut filters = Vec::with_capacity(raw.proxy_groups.len());
    for (index, map) in raw.proxy_groups.iter().enumerate() {
        let line = raw.lines.proxy_groups.get(index).copied();
        if !matches!(map.get("name"), Some(Value::String(_))) {
            return Err(
                ConfigError::new(format!("proxy group {index}: missing name")).with_line(line),
            );
        }
        let (group, filter) = parse_with_filter(map).map_err(|err| {
            err.prefixed(&format!("proxy group[{index}]: "))
                .with_line(line)
        })?;
        if names.groups.contains(&group.name) || names.known.contains(&group.name) {
            return Err(ConfigError::new(format!(
                "proxy group {}: the duplicate name",
                group.name
            ))
            .with_line(line));
        }
        let prefix = format!("proxy-groups.{}.", group.name);
        report.report_ignored(&prefix, &group.ignored);
        names.groups.insert(group.name.clone());
        filters.push(filter.filter(|_| group.include_all_proxies));
        groups.push(group);
    }
    if let Some(cycle) = find_group_cycle(&groups) {
        return Err(ConfigError::new(format!(
            "loop is detected in ProxyGroup, please check following ProxyGroups: [{}]",
            cycle.join(" ")
        )));
    }
    names.known.extend(names.groups.iter().cloned());

    let mut sorted_proxies: Vec<&str> = proxy_names.iter().map(String::as_str).collect();
    sorted_proxies.sort_unstable();
    let mut sorted_providers: Vec<&str> = provider_defs.iter().map(|p| p.name.as_str()).collect();
    sorted_providers.sort_unstable();

    let mut refused = Vec::new();
    for (index, (group, filter)) in groups.iter_mut().zip(filters).enumerate() {
        let line = raw.lines.proxy_groups.get(index).copied();
        let fail = |message: String| {
            ConfigError::new(format!("proxy group[{index}]: {message}")).with_line(line)
        };
        if group.empty_fallback.is_empty() {
            group.empty_fallback = "COMPATIBLE".to_string();
        }
        let fallback = group.empty_fallback.clone();
        let fallback_ok = (is_builtin(&fallback) && fallback != "GLOBAL")
            || (names.resolves(&fallback) && !names.groups.contains(&fallback));
        if !fallback_ok {
            return Err(fail(format!(
                "{}: empty fallback proxy '{fallback}' not found",
                group.name
            )));
        }
        if group.include_all_providers {
            group.use_providers = sorted_providers.iter().map(|s| (*s).to_string()).collect();
        }
        let mut dropped = Vec::new();
        if group.include_all_proxies {
            dropped = group.expand_proxies(&sorted_proxies, &names.quarantined, filter);
            if group.proxies.is_empty() && group.use_providers.is_empty() {
                group.proxies = vec![fallback.clone()];
            }
        }
        if group.proxies.is_empty() && group.use_providers.is_empty() {
            return Err(fail(format!("{}: `use` or `proxies` missing", group.name)));
        }
        if let Some(issue) = used_provider_issue(group, provider_defs, &names.groups) {
            return Err(fail(issue));
        }
        let had_proxies = !group.proxies.is_empty();
        let mut kept = Vec::with_capacity(group.proxies.len());
        for proxy in std::mem::take(&mut group.proxies) {
            let builtin = is_builtin(&proxy) && proxy != "GLOBAL";
            if names.known.contains(&proxy) || builtin {
                kept.push(proxy);
            } else if names.quarantined.contains(&proxy) {
                quarantined_refs.insert(proxy.clone());
                dropped.push(proxy);
            } else {
                return Err(fail(format!("{}: '{proxy}' not found", group.name)));
            }
        }
        group.proxies = kept;
        if had_proxies && provider_defs.iter().any(|p| p.name == group.name) {
            return Err(fail(format!("{}: duplicate provider name", group.name)));
        }
        if !dropped.is_empty() {
            report.warn(
                Cause::GroupMembersDropped,
                format!("proxy-groups.{}", group.name),
                format!("dropped quarantined members: {}", dropped.join(", ")),
            );
        }
        if had_proxies && group.proxies.is_empty() && group.use_providers.is_empty() {
            report.warn(
                Cause::GroupRefused,
                format!("proxy-groups.{}", group.name),
                "every member is unsupported, connections through this group are refused",
            );
            refused.push(group.name.clone());
        }
        if names.quarantined.contains(&group.default_selected) {
            report.warn(
                Cause::GroupDefaultIgnored,
                format!("proxy-groups.{}", group.name),
                format!(
                    "default-selected '{}' is unsupported and ignored",
                    group.default_selected
                ),
            );
            group.default_selected.clear();
        }
        if group.kind != GroupKind::Select && had_proxies && group.interval == 0 {
            group.interval = DEFAULT_GROUP_INTERVAL;
        }
    }
    Ok((groups, refused))
}

fn note_ignored_sections(raw: &RawConfig, report: &mut LoadReport) {
    for key in [
        "certificate",
        "private-key",
        "client-auth-type",
        "client-auth-cert",
        "ech-key",
    ] {
        if raw.tls.get(key).is_some_and(|value| {
            value
                .as_str()
                .map_or(!value.is_null(), |text| !text.is_empty())
        }) {
            report.info(
                "not_applied",
                format!("tls.{key}"),
                "inbound TLS settings are not used by this core",
            );
        }
    }
}

pub fn load_raw(mut raw: RawConfig, options: &LoadOptions) -> Result<Profile> {
    let mut report = std::mem::take(&mut raw.report);
    let mut modules = crate::mitm::modules::read(&mut raw, &options.modules);
    let shapes = raw.take_shapes()?;
    let (general, general_notes) = shapes.general;
    let (dns, dns_notes) = shapes.dns.build(general.ipv6)?;
    let tun = crate::tun::load(&raw, shapes.tun, options.platform, &mut report)?;
    let sniffer = shapes.sniffer.build()?;
    let (ntp, ntp_notes) = shapes.ntp.build()?;
    let notes = [general_notes, dns_notes, ntp_notes].concat();
    report.report_ignored("", &notes);
    let geo = GeoConfig::from_map(&raw.geox_url)?;
    let hosts = parse_hosts(&raw.hosts, &mut report)?;

    note_ignored_sections(&raw, &mut report);
    if dns.enable {
        for key in dns.dhcp_keys() {
            report.warn(
                Cause::DhcpAsSystem,
                key,
                "a dhcp:// upstream is treated as system://: no DHCP client runs and its \
                 servers are not bound to the interface",
            );
        }
    }

    let mesh = MeshConfig::read(&raw.mesh)?;
    let mut names = Names::initial(&mesh);
    let mut proxies: Vec<ProxyDef> = Vec::with_capacity(raw.proxies.len());
    let mut quarantined: Vec<Quarantined> = Vec::new();
    for (index, map) in std::mem::take(&mut raw.proxies).into_iter().enumerate() {
        let line = raw.lines.proxies.get(index).copied();
        let parsed = parse_proxy(&map, &options.capabilities)
            .map_err(|err| err.prefixed(&format!("proxy {index}: ")).with_line(line))?;
        let name = match &parsed {
            ProxyParse::Ok(def) => def.name.clone(),
            ProxyParse::Quarantined { name, .. } => name.clone(),
        };
        if names.proxy_duplicate(&name) {
            return Err(
                ConfigError::new(format!("proxy {name} is the duplicate name")).with_line(line),
            );
        }
        match parsed {
            ProxyParse::Ok(def) => {
                report_proxy_notes(&mut report, &def, &format!("proxies[{index}]"));
                names.known.insert(name);
                proxies.push(*def);
            }
            ProxyParse::Quarantined { name, kind, reason } => {
                report.quarantined_node(None, &name, &reason);
                names.quarantined.insert(name.clone());
                quarantined.push(Quarantined {
                    index: Some(index),
                    provider: None,
                    name,
                    kind,
                    reason,
                });
            }
        }
    }
    quarantine_dependents(&mut proxies, &mut quarantined, &mut names, &mut report);

    let mut proxy_providers = Vec::with_capacity(raw.proxy_providers.len());
    for (name, map) in std::mem::take(&mut raw.proxy_providers) {
        if name == RESERVED_PROVIDER {
            return Err(ConfigError::new(format!(
                "can not defined a provider called `{RESERVED_PROVIDER}`"
            )));
        }
        let mut provider = read_proxy_provider(&name, map, &mut report)
            .map_err(|err| err.prefixed(&format!("parse proxy provider {name} error: ")))?;
        // The expressions can set `dialer-proxy` or `skip-cert-verify`, so its nodes must not run
        // without them.
        if provider.override_.expr {
            report.warn(
                Cause::ProviderEmptied,
                format!("proxy-providers.{name}"),
                "override.override-expr is not supported by this core; the provider has no proxies",
            );
            provider.source = ProxySource::Inline {
                payload: Vec::new(),
            };
        }
        proxy_providers.push(provider);
    }
    parse_provider_proxies(&proxy_providers, options, &mut quarantined, &mut report)?;
    let rule_providers = take_rule_providers(&mut raw.rule_providers, &mut report)?;

    let proxy_names: Vec<String> = proxies.iter().map(|p| p.name.clone()).collect();
    let mut referenced_quarantined = HashSet::new();
    let (mut groups, refused_groups) = resolve_groups(
        &raw,
        &mut names,
        &proxy_names,
        &proxy_providers,
        &mut report,
        &mut referenced_quarantined,
    )?;
    validate_dialers(&proxies, &names)?;
    validate_mesh_dialer(&mesh, &names)?;
    if !names.groups.contains("GLOBAL") {
        let extra: &[&str] = if mesh.tailscale.is_some() {
            &[concord_common::mesh::TAILSCALE]
        } else {
            &[]
        };
        groups.push(GroupDef::global(&proxies, &groups, extra));
    }

    let provider_names: HashSet<&str> = rule_providers.iter().map(|p| p.name.as_str()).collect();
    let mitm = crate::mitm::load(&raw.mitm, &raw.lines.mitm, &mut report);
    let rule_scripts = script_names(&mitm, &modules.list, ScriptKind::Rule);
    let rules = std::mem::take(&mut raw.rules);
    let ctx = RuleContext {
        names: &names,
        sub_rules: &raw.sub_rules,
        rule_providers: &provider_names,
        capabilities: &options.capabilities,
        rule_scripts: &rule_scripts,
        refuse_unknown_scripts: false,
    };
    let (rules, sub_rules) =
        checked_rules(rules, &raw.lines.rules, &mut modules, &ctx, &mut report)?;
    check_fake_ip_filter(&dns, &provider_names)?;
    let inbounds = crate::listener::from_general(raw.general(), options.platform, &mut report)?;
    crate::listener::check_refs(&inbounds, &names.known, &names.quarantined, &sub_rules)?;

    Ok(privileged_port::close_in(Profile {
        general,
        dns,
        tun,
        sniffer,
        hosts: hosts_with_scripts(hosts, &mitm, &mut modules.list, &mut report),
        geo,
        ntp,
        mesh,
        proxies,
        quarantined_names: names.quarantined,
        quarantined,
        groups,
        refused_groups,
        proxy_providers,
        rule_providers,
        sub_rules,
        store_selected: flag(&raw.profile, "store-selected"),
        store_fake_ip: flag(&raw.profile, "store-fake-ip"),
        dialer_ip4p_convert: flag(&raw.experimental, "dialer-ip4p-convert"),
        refuse_all: false,
        rules,
        mitm,
        modules: modules.list,
        tls: TlsConfig::from_map(&raw.tls),
        inbounds,
        platform: options.platform,
        report,
    }))
}

fn flag(map: &Map, key: &str) -> bool {
    map.get(key)
        .and_then(crate::lenient::to_bool)
        .unwrap_or(false)
}

fn check_fake_ip_filter(dns: &DnsConfig, provider_names: &HashSet<&str>) -> Result<()> {
    for rule in &dns.fake_ip_filter_rules {
        let mut sets = Vec::new();
        rule.cond.rule_sets(&mut sets);
        if let Some(missing) = sets.into_iter().find(|name| !provider_names.contains(name)) {
            return Err(ConfigError::new(format!(
                "dns.fake-ip-filter [{}] error: rule-set '{missing}' not found",
                rule.text
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "\
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: b, type: trojan, server: example.com, port: 443, password: p}
proxy-groups:
  - {name: g, type: select, proxies: [a, b]}
rules:
  - DOMAIN-SUFFIX,example.com,g
  - MATCH,DIRECT
";

    fn load_text(text: &str) -> Result<Profile> {
        load_str(text, &LoadOptions::default())
    }

    fn error(text: &str) -> String {
        load_text(text).unwrap_err().to_string()
    }

    #[test]
    fn a_plain_profile_loads() {
        let profile = load_text(BASE).unwrap();
        assert_eq!(profile.proxies.len(), 2);
        assert_eq!(profile.rules.len(), 2);
        assert_eq!(profile.groups.len(), 2);
        assert_eq!(profile.groups[1].name, "GLOBAL");
        assert_eq!(
            profile.groups[1].proxies,
            ["DIRECT", "REJECT", "a", "b", "g"]
        );
        assert_eq!(profile.groups[0].url, None);
        assert!(!warns(&profile));
    }

    #[test]
    fn the_empty_document_loads_on_defaults() {
        let profile = load_text("").unwrap();
        assert!(profile.rules.is_empty());
        assert!(profile.dns.default_nameserver.len() > 1);
        assert!(Profile::rejected_empty().refuse_all);
    }

    #[test]
    fn unsupported_nodes_are_quarantined_and_their_references_dropped() {
        let text = "\
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: ts, type: zerotier}
  - {name: kcp, type: vmess, server: x, port: 1, uuid: u, cipher: auto, network: mkcp}
proxy-groups:
  - {name: mixed, type: select, proxies: [a, ts]}
  - {name: only, type: select, proxies: [ts, kcp]}
rules:
  - MATCH,ts
";
        let profile = load_text(text).unwrap();
        assert_eq!(profile.proxies.len(), 1);
        assert_eq!(profile.quarantined.len(), 2);
        assert!(
            profile.quarantined_names.contains("ts") && profile.quarantined_names.contains("kcp")
        );
        assert_eq!(profile.groups[0].proxies, ["a"]);
        assert_eq!(profile.refused_groups, ["only"]);
        assert_eq!(profile.rules.get(0), Some("MATCH,ts"));
        assert!(warns(&profile));
    }

    #[test]
    fn names_that_never_existed_are_hard_errors() {
        let message = error("proxy-groups:\n  - {name: g, type: select, proxies: [missing]}\n");
        assert!(message.contains("'missing' not found"), "{message}");
        let message = error("rules:\n  - MATCH,nowhere\n");
        assert_eq!(
            message,
            "rules[0] [MATCH,nowhere] error: proxy [nowhere] not found"
        );
        let message = error("rules:\n  - RULE-SET,none,DIRECT\n");
        assert!(message.contains("rule set [none] not found"), "{message}");
        let message = error("rules:\n  - SUB-RULE,(DOMAIN,a.com),nothing\n");
        assert!(
            message.contains("sub-rule [nothing] not found"),
            "{message}"
        );
        let message = error("sub-rules:\n  s:\n    - SUB-RULE,(DOMAIN,a.com),DIRECT\n");
        assert!(message.contains("sub-rule [DIRECT] not found"), "{message}");
        assert!(error("proxies:\n  - {type: direct}\n").contains("proxy 0"));
    }

    #[test]
    fn a_group_in_use_or_global_as_a_member_is_refused_when_loading() {
        let message = error(
            "proxy-groups:\n  - {name: a, type: select, proxies: [DIRECT]}\n  - {name: b, type: select, use: [a]}\n",
        );
        assert!(
            message.ends_with("proxy group a can't contains in `use`"),
            "{message}"
        );
        let message = error("proxy-groups:\n  - {name: g, type: select, proxies: [GLOBAL]}\n");
        assert!(message.ends_with("g: 'GLOBAL' not found"), "{message}");
        assert!(
            load_text(
                "proxy-groups:\n  - {name: GLOBAL, type: select, proxies: [DIRECT]}\n  - {name: g, type: select, proxies: [GLOBAL]}\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn a_value_that_is_refused_names_its_key() {
        let cases = [
            (
                "mode: sideways\n",
                "yaml: unmarshal errors: mode: invalid mode \"sideways\"",
            ),
            (
                "dns: {enhanced-mode: odd}\n",
                "dns.enhanced-mode: invalid mode \"odd\"",
            ),
            (
                "dns: {fake-ip-filter-mode: odd}\n",
                "dns.fake-ip-filter-mode: invalid mode \"odd\"",
            ),
            (
                "dns: {default-nameserver: [1.1.1.1, dns.google]}\n",
                "dns.default-nameserver[1]: default nameserver should be pure IP: dns.google",
            ),
            (
                "dns: {default-nameserver: ['https://dns.google/secret-token']}\n",
                "dns.default-nameserver[0]: default nameserver should be pure IP: https://dns.google/secret-token",
            ),
            ("dns: {fake-ip-range: x}\n", "dns.fake-ip-range: "),
            (
                "dns: {nameserver-policy: {'+.a.test': 'gopher://node'}}\n",
                "dns.nameserver-policy[+.a.test]: DNS NameServer[0] format error: unsupport scheme: gopher",
            ),
            ("dns: {enable: x}\n", "'dns.enable' expected type"),
            ("tun: {route-address: [x]}\n", "tun.route-address[0]: "),
            ("hosts: {a.com: [1.1.1.1, x]}\n", "hosts[a.com]: "),
            (
                "sniffer: {sniff: {HTTP: {ports: [abc]}}}\n",
                "sniffer.sniff.HTTP.ports: intRanges error",
            ),
        ];
        for (text, expected) in cases {
            let message = error(text);
            assert!(message.starts_with(expected), "{text}: {message}");
        }
    }

    #[test]
    fn a_dns_server_of_a_node_set_aside_is_skipped_and_a_list_of_only_those_answers_refused() {
        a_node_dns_server_is_skipped("ts", "tailscale");
    }

    #[test]
    fn a_default_nameserver_of_a_node_set_aside_is_skipped_and_the_rest_must_be_addresses() {
        for scheme in ["ts", "tailscale"] {
            let dns =
                |servers: &str| load_text(&format!("dns:\n  default-nameserver: [{servers}]\n"));
            let mixed = dns(&format!("'{scheme}://192.0.2.1', 'udp://192.0.2.53'")).unwrap();
            let texts: Vec<&str> = mixed
                .dns
                .default_nameserver
                .iter()
                .map(|ns| ns.text.as_str())
                .collect();
            assert_eq!(texts, ["udp://192.0.2.53"], "{scheme}");
            let warned = |w: &crate::Warning| w.path() == "dns.default-nameserver[0]";
            assert!(mixed.warnings().iter().any(warned));

            let only = dns(&format!("'{scheme}://192.0.2.1'")).unwrap();
            let refused = crate::dns::UpstreamScheme::Rcode(crate::dns::Rcode::Refused);
            assert_eq!(only.dns.default_nameserver.len(), 1);
            assert_eq!(only.dns.default_nameserver[0].scheme, refused, "{scheme}");

            let named = dns(&format!("'{scheme}://192.0.2.1', 'udp://ns.example'")).unwrap_err();
            let expected =
                "dns.default-nameserver[1]: default nameserver should be pure IP: udp://ns.example";
            assert!(named.message().contains(expected), "{named}");
        }
    }

    fn a_node_dns_server_is_skipped(first: &str, second: &str) {
        let profile = load_text(&format!(
            "dns:\n  nameserver: ['{first}://node', 8.8.8.8]\n  nameserver-policy: {{'+.ts.net': '{second}://node'}}\n",
        ))
        .unwrap();
        let texts: Vec<&str> = profile
            .dns
            .nameserver
            .iter()
            .map(|ns| ns.text.as_str())
            .collect();
        assert_eq!(texts, ["8.8.8.8"]);
        let policy = &profile.dns.nameserver_policy[0].servers;
        assert_eq!(policy.len(), 1);
        assert_eq!(
            policy[0].scheme,
            crate::dns::UpstreamScheme::Rcode(crate::dns::Rcode::Refused)
        );
        let reported = profile.warnings();
        let warned: Vec<(&str, &str)> = reported.iter().map(|w| (w.code(), w.path())).collect();
        assert_eq!(
            warned,
            [
                ("not_applied", "dns.nameserver[0]"),
                ("not_applied", "dns.nameserver-policy[+.ts.net][0]"),
            ]
        );
    }

    #[test]
    fn a_sub_rule_aimed_at_a_proxy_loads_and_never_matches() {
        let profile =
            load_text("rules:\n  - SUB-RULE,(DOMAIN,a.com),DIRECT\n  - MATCH,DIRECT\n").unwrap();
        let reported = profile.warnings();
        let noted = reported.iter().find(|w| w.path() == "rules[0]").unwrap();
        assert_eq!(noted.code(), "rule_never_matches");
        assert_eq!(
            noted.message(),
            "SUB-RULE target DIRECT is not a sub-rule, so the rule never matches"
        );
    }

    #[test]
    fn unknown_and_malformed_rules_are_hard_errors() {
        assert!(error("rules:\n  - UNKNOWN-RULE,x,DIRECT\n").contains("rules[0]"));
        assert!(error("rules:\n  - DOMAIN,only\n").contains("format invalid"));
    }

    #[test]
    fn duplicates_and_cycles_are_rejected() {
        let two = "proxies:\n  - {name: a, type: direct}\n  - {name: a, type: direct}\n";
        assert_eq!(error(two), "proxy a is the duplicate name");
        let cycle = "proxy-groups:\n  - {name: a, type: select, proxies: [b]}\n  - {name: b, type: select, proxies: [a]}\n";
        assert!(error(cycle).starts_with("loop is detected in ProxyGroup"));
        let subs = "sub-rules:\n  a: [\"SUB-RULE,(DOMAIN,x.com),b\"]\n  b: [\"SUB-RULE,(DOMAIN,y.com),a\"]\n";
        assert!(error(subs).starts_with("sub-rule error: circular references"));
        let dialer = "proxies:\n  - {name: a, type: direct, dialer-proxy: b}\n  - {name: b, type: direct, dialer-proxy: a}\n";
        assert!(error(dialer).contains("circular dialer-proxy"));
        let missing = "proxies:\n  - {name: a, type: direct, dialer-proxy: zz}\n";
        assert!(error(missing).contains("dialer-proxy [zz] not found"));
    }

    #[test]
    fn profile_load_reports_a_missing_sub_rule_before_a_later_cycle_edge() {
        let yaml =
            "sub-rules:\n  a: ['SUB-RULE,(DOMAIN,x.com),missing', 'SUB-RULE,(DOMAIN,x.com),a']\n";
        assert_eq!(
            error(yaml),
            "sub-rules[a][0] [SUB-RULE,(DOMAIN,x.com),missing] error: sub-rule [missing] not found"
        );
    }

    #[test]
    fn profile_load_checks_a_sub_rule_chain_with_shared_successors() {
        let mut yaml = String::from("sub-rules:\n");
        // Every level names the next twice: walked once per path, this would not end.
        for index in 0..64 {
            let next = index + 1;
            let rule = format!("\"SUB-RULE,(DOMAIN,example.com),sub-{next}\"");
            yaml.push_str(&format!("  sub-{index}: [{rule}, {rule}]\n"));
        }
        yaml.push_str("  sub-64: ['MATCH,DIRECT']\nrules: ['MATCH,DIRECT']\n");
        let (done, loaded) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(load_text(&yaml).is_ok()));
        let ok = loaded
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the check walked a shared successor once per path");
        assert!(ok);
    }

    #[test]
    fn dialer_proxy_can_name_a_group() {
        let text = "\
proxies:
  - {name: a, type: direct, dialer-proxy: hop}
  - {name: b, type: direct}
proxy-groups:
  - {name: hop, type: select, proxies: [b]}
";
        let profile = load_text(text).unwrap();
        assert_eq!(profile.proxies[0].common.dialer_proxy, "hop");
    }

    #[test]
    fn include_all_expands_in_sorted_order_with_filters() {
        let text = "\
proxies:
  - {name: hk-2, type: direct}
  - {name: hk-1, type: direct}
  - {name: us-1, type: direct}
proxy-groups:
  - {name: all, type: url-test, include-all-proxies: true, filter: hk}
  - {name: filtered, type: select, include-all: true, filter: hk, exclude-filter: hk-1}
";
        let profile = load_text(text).unwrap();
        assert_eq!(profile.groups[0].proxies, ["hk-1", "hk-2"]);
        assert_eq!(profile.groups[0].interval, 300);
        assert_eq!(profile.groups[1].proxies, ["hk-1", "hk-2"]);
        assert_eq!(profile.groups[1].exclude_filter, "hk-1");
    }

    #[test]
    fn expanded_groups_match_individually_compiled_filters() {
        let raw = crate::parse_raw_str(
            "proxies:
  - {name: hk, type: direct}
  - {name: jp, type: direct}
  - {name: hk-x, type: unknown}
proxy-groups:
  - {name: plain, type: select, proxies: [jp], filter: jp}
  - {name: both, type: select, include-all: true, filter: 'hk`(?=jp)jp'}
  - {name: one, type: select, proxies: [DIRECT], include-all-proxies: true, filter: jp}
  - {name: all, type: select, include-all: true}",
        )
        .unwrap();
        let maps = raw.proxy_groups.clone();
        let loaded = load_raw(raw, &LoadOptions::default()).unwrap();
        for (map, got) in maps.iter().zip(&loaded.groups) {
            let (mut expected, _) = parse_with_filter(map).unwrap();
            if expected.include_all_proxies {
                let filter = expected.compile_filter().unwrap();
                let dropped =
                    expected.expand_proxies(&["hk", "jp"], &loaded.quarantined_names, filter);
                assert_eq!(
                    !dropped.is_empty(),
                    matches!(got.name.as_str(), "both" | "all")
                );
            }
            assert_eq!(got.proxies, expected.proxies);
        }
    }

    fn warns(profile: &Profile) -> bool {
        let reported = profile.warnings();
        reported
            .iter()
            .any(|w| w.level() == crate::report::Level::Warning)
    }

    fn warned_paths(text: &str) -> Vec<String> {
        let reported = load_text(text).unwrap().warnings();
        reported
            .iter()
            .map(|warning| warning.path().to_string())
            .collect()
    }

    #[test]
    fn loading_keeps_the_original_rule_provider_mappings_and_notices() {
        let raw = crate::parse_raw_str(
            "rule-providers:
  i: {type: inline, payload: [a.test, null, '']}
  f: {type: file, path: f, path-in-bundle: b, payload: [null, b.test]}
  h: {type: http, url: https://a.test/r, payload: [c.test, '']}",
        )
        .unwrap();
        let mut report = LoadReport::default();
        let expected = take_rule_providers(&mut raw.rule_providers.clone(), &mut report).unwrap();
        let original = |map: &Map| map["payload"].as_array().unwrap().as_ptr();
        let arrays: Vec<_> = raw.rule_providers.values().map(original).collect();
        let profile = load_raw(raw, &LoadOptions::default()).unwrap();
        assert_eq!(profile.rule_providers, expected);
        assert_eq!(profile.warnings(), report.read(profile.platform));
        for ((got, old), ptr) in profile.rule_providers.iter().zip(expected).zip(arrays) {
            assert!(got.raw.keys().eq(old.raw.keys()));
            assert_eq!(original(&got.raw), ptr);
        }
    }

    #[test]
    fn a_rule_provider_path_in_bundle_is_warned_and_the_provider_kept() {
        let text = "rule-providers:\n  cn: {type: http, behavior: domain, format: mrs, url: \"https://a.test/cn.mrs\", path: ./cn.mrs, path-in-bundle: geo/geosite/cn.mrs}\n  \
                    own: {type: inline, behavior: domain, payload: [a.test], path-in-bundle: x}\n\
                    rules:\n  - RULE-SET,cn,DIRECT\n  - RULE-SET,own,DIRECT\n  - MATCH,DIRECT\n";
        let profile = load_text(text).unwrap();
        assert_eq!(profile.rule_providers.len(), 2);
        let reported = profile.warnings();
        let warned: Vec<_> = reported.iter().map(|w| (w.code(), w.path())).collect();
        assert_eq!(
            warned,
            [("not_applied", "rule-providers.cn.path-in-bundle")]
        );
    }

    #[test]
    fn a_key_written_with_no_value_reads_as_mihomo_reads_it() {
        let text = "tun:\n  enable: true\n  auto-route:\n  route-exclude-address:\n\
                    dns:\n  enable: true\n  nameserver: [8.8.8.8]\n  enhanced-mode: fake-ip\n  fake-ip-range:\n\
                    proxies:\n  - {name: n, type: ss, server: s.test, port: 8388, cipher: none, password: }\n";
        let profile = load_text(text).unwrap();
        assert!(profile.tun.auto_route);
        assert!(profile.tun.route_exclude_address.is_empty());
        assert_eq!(
            profile
                .dns
                .fake_ip_range
                .map(|range| range.to_string())
                .as_deref(),
            Some("198.18.0.1/16")
        );
        assert_eq!(profile.proxies.len(), 1);
    }

    #[test]
    fn a_number_out_of_range_falls_back_with_a_warning() {
        let text = "mixed-port: 70000\nport: -1\nkeep-alive-idle: -1\ngeo-update-interval: -1\n\
                    ntp: {enable: true, port: 70000, interval: -5}\n\
                    dns: {fake-ip-ttl: -1, cache-max-size: 3000000000, listen-routing-mark: -1, ipv6-timeout: 5000000000}\n";
        let profile = load_text(text).unwrap();
        let general = &profile.general;
        assert_eq!((general.mixed_port, general.port), (0, 0));
        assert_eq!(
            (general.keep_alive_idle, general.geo_update_interval),
            (0, 24)
        );
        assert_eq!((profile.ntp.port, profile.ntp.interval), (123, 30));
        let dns = &profile.dns;
        assert_eq!(
            (dns.fake_ip_ttl, dns.ipv6_timeout, dns.cache_max_size),
            (1, 100, 0)
        );
        assert_eq!(dns.listen_routing_mark, u32::MAX);
        let reported = profile.warnings();
        let warned: Vec<(&str, &str)> = reported
            .iter()
            .map(|warning| (warning.code(), warning.path()))
            .collect();
        for path in [
            "port",
            "mixed-port",
            "keep-alive-idle",
            "geo-update-interval",
            "dns.ipv6-timeout",
            "dns.fake-ip-ttl",
            "dns.cache-max-size",
            "ntp.port",
            "ntp.interval",
        ] {
            assert!(
                warned.contains(&("out_of_range", path)),
                "{path}: {warned:?}"
            );
        }
        let reported = profile.warnings();
        let message = reported
            .iter()
            .find(|w| w.path() == "mixed-port")
            .unwrap()
            .message();
        assert_eq!(message, "mixed-port is ignored: 70000 is out of range");
    }

    #[test]
    fn an_include_all_group_names_the_set_aside_nodes_it_lost() {
        let profile = load_text(
            "proxies:\n  - {name: hk-a, type: socks5, server: 127.0.0.1, port: 1}\n  - {name: hk-b, type: zerotier}\n\
             proxy-groups:\n  - {name: HK, type: select, include-all-proxies: true, filter: hk}\n  \
             - {name: TS, type: select, include-all-proxies: true, filter: hk-b, empty-fallback: DIRECT}\n",
        )
        .unwrap();
        let reported = profile.warnings();
        let dropped: Vec<(&str, &str)> = reported
            .iter()
            .filter(|w| w.code() == "group_members_dropped")
            .map(|w| (w.path(), w.message()))
            .collect();
        assert_eq!(
            dropped,
            [
                ("proxy-groups.HK", "dropped quarantined members: hk-b"),
                ("proxy-groups.TS", "dropped quarantined members: hk-b"),
            ]
        );
        let ts = profile.groups.iter().find(|g| g.name == "TS").unwrap();
        assert_eq!(ts.proxies, ["DIRECT"]);
    }

    #[test]
    fn a_dialing_key_on_a_group_is_reported_as_ignored() {
        let profile = load_text(
            "proxy-groups:\n  - {name: g, type: select, proxies: [DIRECT], routing-mark: 7, dialer-proxy: x, interface-name: ''}\n",
        )
        .unwrap();
        let reported = profile.warnings();
        let noted: Vec<(&str, &str, &str)> = reported
            .iter()
            .map(|w| (w.code(), w.path(), w.message()))
            .collect();
        assert_eq!(
            noted,
            [
                (
                    "not_applied",
                    "proxy-groups.g.routing-mark",
                    "routing-mark is ignored: a group does not dial"
                ),
                (
                    "not_applied",
                    "proxy-groups.g.dialer-proxy",
                    "dialer-proxy is ignored: a group does not dial"
                ),
            ]
        );
    }

    #[test]
    fn inbound_tfo_asks_for_something_the_core_does_not_do() {
        assert!(warned_paths("skip-auth-prefixes: [127.0.0.1/8]\ninbound-tfo: null\n").is_empty());
        assert_eq!(warned_paths("inbound-tfo: true\n"), ["inbound-tfo"]);
    }

    #[test]
    fn a_dns_entry_keeps_its_parts_and_reports_parse_errors() {
        let text = "dns:\n  enable: true\n  nameserver:\n\
                    \x20   - ts://user:hunter2@node/hunter2\n\
                    \x20   - dhcp://user:hunter2?x@en0\n\
                    \x20   - rcode://user:hunter2@refused\n\
                    \x20   - https://resolver.example/dns-query/a@b\n";
        let profile = load_text(text).unwrap();
        let reported = profile.warnings();
        let paths: Vec<&str> = reported.iter().map(|w| w.path()).collect();
        assert_eq!(paths, ["dns.nameserver[0]", "dns.nameserver"]);
        let warned = format!("{reported:?}");
        assert!(
            warned.contains("ts://user:hunter2@node/hunter2"),
            "{warned}"
        );
        let https = profile.dns.nameserver.last().unwrap();
        assert_eq!(
            (https.host.as_str(), https.path.as_str()),
            ("resolver.example", "/dns-query/a@b")
        );

        for (entry, reason) in [
            ("https://u:hunter2/x@a.test", "invalid port after host"),
            ("https://u:hunter2?x@a.test", "invalid port after host"),
            ("https://u:hunter2#x@a.test", "invalid port after host"),
            ("udp://[hunter2/x@a.test", "missing ']' in address"),
            ("udp://[a]hunter2/x@a.test", "invalid address"),
            ("udp://a:hunter2:b/x@a.test", "too many colons in address"),
            ("rcode://u:hunter2#x@refused", "unsupported RCode type"),
        ] {
            let refused = error(&format!("dns:\n  nameserver: ['{entry}']\n"));
            assert!(
                refused.contains("NameServer[0]") && refused.ends_with(reason),
                "{refused}"
            );
        }
        let named = error("dns:\n  default-nameserver: ['udp://hunter2#x@1.1.1.1']\n");
        assert!(
            named.contains("default-nameserver[0]: default nameserver should be pure IP: udp://hunter2#x@1.1.1.1"),
            "{named}"
        );
    }

    #[test]
    fn a_dhcp_interface_upstream_is_warned_once_per_key() {
        let text = "dns:\n  enable: true\n  nameserver: [\"dhcp://en0\", \"dhcp://en1\", 8.8.8.8]\n  fallback: [\"dhcp://en1\"]\n";
        let profile = load_str(text, &LoadOptions::default()).unwrap();
        let reported = profile.warnings();
        let warned: Vec<_> = reported.iter().map(|w| (w.path(), w.message())).collect();
        assert_eq!(
            warned,
            [
                (
                    "dns.nameserver",
                    "a dhcp:// upstream is treated as system://: no DHCP client runs and its servers are not bound to the interface"
                ),
                (
                    "dns.fallback",
                    "a dhcp:// upstream is treated as system://: no DHCP client runs and its servers are not bound to the interface"
                ),
            ]
        );
        assert!(warned_paths("dns:\n  enable: false\n  nameserver: [\"dhcp://en0\"]\n").is_empty());
    }

    #[test]
    fn rules_that_can_never_match_are_noted_once_per_list() {
        let text = "sub-rules:\n  s:\n    - DOMAIN,a.test,DIRECT\n\
                    rules:\n  - DOMAIN,*.a.test,DIRECT\n  - DOMAIN-SUFFIX,+.b.test,DIRECT\n  - DOMAIN-WILDCARD,*.c.test,DIRECT\n  - DOMAIN,d.test,DIRECT\n  - MATCH,DIRECT\n  - DOMAIN,e.test,DIRECT\n  - DOMAIN,*.f.test,DIRECT\n";
        let profile = load_text(text).unwrap();
        let reported = profile.warnings();
        let notes: Vec<(&str, &str)> = reported
            .iter()
            .filter(|warning| warning.level() == crate::report::Level::Info)
            .map(|warning| (warning.path(), warning.message()))
            .collect();
        assert_eq!(
            notes,
            [
                ("rules", "2 rules after MATCH are never reached"),
                (
                    "rules",
                    "[DOMAIN,*.a.test,DIRECT] and 1 more never match: DOMAIN and DOMAIN-SUFFIX take \
                     no wildcard, use DOMAIN-WILDCARD"
                ),
            ]
        );
    }

    #[test]
    fn a_node_option_the_core_reads_differently_is_noted_under_its_node() {
        let text = "proxies:\n  - {name: a, type: trojan, server: h.test, port: 443, password: p, client-fingerprint: chrome_pq}\n";
        let profile = load_text(text).unwrap();
        assert_eq!(profile.proxies.len(), 1);
        let warning = &profile.warnings()[0];
        assert_eq!(
            (warning.code(), warning.path()),
            ("proxy_option", "proxies[0]")
        );
        assert_eq!(
            warning.message(),
            "a: client-fingerprint `chrome_pq` is deprecated and is treated as `chrome`"
        );
    }

    #[test]
    fn experimental_keys_for_quic_go_take_any_value_without_an_effect_or_a_warning() {
        let loaded = |text: &str| {
            let mut profile = load_text(text).unwrap();
            let report = std::mem::take(&mut profile.report);
            (format!("{profile:?}"), report.read(profile.platform))
        };
        let empty = loaded("");
        for key in crate::keys::EXPERIMENTAL_UNREAD {
            for value in ["true", "false", "bogus", "[a]", "{a: 1}", "null"] {
                let text = format!("experimental:\n  {key}: {value}\n");
                assert_eq!(loaded(&text), empty, "{key}: {value}");
            }
        }
    }

    #[test]
    fn settings_that_are_not_applied_are_warned_unless_they_are_the_defaults() {
        assert!(warned_paths("tls:\n  certificate: \"\"\n  custom-certifactes: []\n").is_empty());
        assert_eq!(
            warned_paths("tls:\n  certificate: server.crt\n  ech-key: k\n"),
            ["tls.certificate", "tls.ech-key"]
        );
    }

    #[test]
    fn loading_keeps_the_original_proxy_provider_mapping() {
        for kind in ["inline", "file", "http"] {
            let raw = crate::parse_raw_str(&format!(
                "proxy-providers:
  p:
    Type: {kind}
    path: p.yaml
    url: https://a.test/p
    payload: [{{name: a, type: direct}}]
    override: {{additional-prefix: x}}"
            ))
            .unwrap();
            let map = raw.proxy_providers.get("p").unwrap();
            let expected =
                read_proxy_provider("p", map.clone(), &mut LoadReport::default()).unwrap();
            let original = map["payload"].as_array().unwrap().as_ptr();
            let profile = load_raw(raw, &LoadOptions::default()).unwrap();
            let got = &profile.proxy_providers[0];
            assert_eq!(got, &expected);
            assert!(got.raw.keys().eq(expected.raw.keys()));
            assert_eq!(got.raw["payload"].as_array().unwrap().as_ptr(), original);
        }
    }

    #[test]
    fn an_inline_provider_is_read_after_its_filters_and_overrides() {
        let text = "proxy-providers:\n  p:\n    type: inline\n    exclude-type: ssh\n    \
                    override: {up: 50 Mbps, down: 200 Mbps}\n    payload:\n      \
                    - {name: h, type: hysteria, server: s.test, port: 443}\n      \
                    - {name: bad, type: ssh, server: s.test}\n      \
                    - {type: ss, server: s.test}\n\
                    proxy-groups:\n  - {name: G, type: select, use: [p]}\nrules:\n  - MATCH,G\n";
        let profile = load_text(text).unwrap();
        assert!(profile.warnings().is_empty(), "{:?}", profile.report);
    }

    #[test]
    fn a_provider_with_override_expr_is_emptied_and_the_profile_still_loads() {
        let profile = load_text(
            "proxy-providers:\n  sub:\n    type: http\n    url: https://example.com/s\n    path: s.yaml\n    override:\n      override-expr:\n        - '.udp = true'\nproxy-groups:\n  - {name: G, type: select, use: [sub]}\nrules:\n  - MATCH,G\n",
        )
        .unwrap();
        assert_eq!(
            profile.proxy_providers[0].source,
            ProxySource::Inline {
                payload: Vec::new()
            }
        );
        assert!(
            warned_paths(
                "proxy-providers:\n  sub:\n    type: inline\n    override:\n      override-expr: ['.udp = true']\n")
            .contains(&"proxy-providers.sub".to_string())
        );
    }

    #[test]
    fn a_restricted_lan_loads_without_a_warning() {
        let text = "allow-lan: true\nbind-address: 192.168.1.2\nlan-allowed-ips: [192.168.0.0/16]\nlan-disallowed-ips: [192.168.1.1/32]\n";
        assert!(warned_paths(text).is_empty());
        assert_eq!(load_text(text).unwrap().general.lan_allowed_ips.len(), 1);
    }

    #[test]
    fn listeners_and_tunnels_load_and_keep_the_profile_text() {
        let text = "listeners:\n  - {name: l, type: socks, port: 1, proxy: a}\n\
                    tunnels: ['tcp,:2,1.1.1.1:53,g']\nss-config: ''\n";
        let profile = load_text(&format!("{BASE}{text}")).unwrap();
        assert_eq!(profile.inbounds.listeners[0].name, "l");
        assert_eq!(profile.inbounds.tunnels[0].proxy.as_deref(), Some("g"));
        assert!(profile.warnings().is_empty(), "{:?}", profile.report);
        let raw = crate::raw::parse_raw(text.as_bytes()).unwrap();
        assert_eq!(raw.to_json()["listeners"][0]["name"], "l");
    }

    #[test]
    fn inbound_references_must_exist() {
        let listener = |extra: &str| {
            format!("{BASE}listeners:\n  - {{name: l, type: http, port: 1, {extra}}}\n")
        };
        assert!(error(&listener("proxy: nope")).contains("listener l: proxy nope not found"));
        assert!(error(&listener("rule: nope")).contains("listener l: sub-rule nope not found"));
        let with_sub = format!(
            "{}sub-rules:\n  inner: [\"MATCH,DIRECT\"]\n",
            listener("rule: inner")
        );
        load_text(&with_sub).unwrap();
        let tunnel = format!("{BASE}tunnels: ['tcp,:2,1.1.1.1:53,nope']\n");
        assert!(error(&tunnel).contains("tunnel proxy nope not found"));
    }

    #[test]
    fn providers_and_the_reserved_name() {
        let text = "\
proxy-providers:
  sub: {type: http, url: 'https://x/sub', path: ./sub.yaml}
  inline:
    type: inline
    payload:
      - {name: c, type: socks5, server: 127.0.0.3, port: 1080}
      - {name: d, type: zerotier}
proxy-groups:
  - {name: g, type: select, use: [sub]}
";
        let profile = load_text(text).unwrap();
        assert_eq!(profile.proxy_providers.len(), 2);
        assert_eq!(profile.quarantined[0].provider.as_deref(), Some("inline"));
        assert!(
            error("proxy-groups:\n  - {name: g, type: select, use: [none]}\n")
                .contains("'none' not found")
        );
    }

    #[test]
    fn default_is_the_reserved_provider_name_as_in_mihomo() {
        assert!(
            error("proxy-providers:\n  default: {type: file, path: a}\n")
                .contains("can not defined a provider called `default`")
        );
        assert!(
            error("proxy-groups:\n  - {name: g, type: select, use: [default]}\n")
                .contains("proxy group default can't contains in `use`")
        );
        let profile = load_text(
            "proxy-providers:\n  COMPATIBLE:\n    type: inline\n    payload:\n      \
             - {name: c, type: socks5, server: 127.0.0.3, port: 1080}\n\
             proxy-groups:\n  - {name: g, type: select, use: [COMPATIBLE]}\n",
        )
        .unwrap();
        assert_eq!(profile.proxy_providers[0].name, "COMPATIBLE");
    }

    #[test]
    fn a_dns_section_with_a_proxy_pointing_nowhere_still_loads() {
        let profile = load_text(
            "dns:\n  enable: true\n  nameserver: ['https://dns.google/dns-query#proxy-x']\n",
        )
        .unwrap();
        assert_eq!(
            profile.dns.upstream_proxy_names().collect::<Vec<_>>(),
            ["proxy-x"]
        );
    }

    #[test]
    fn mesh_tailscale_reserves_tailscale_builtin_and_excludes_it_from_include_all() {
        let profile = load_text(
            "mesh:\n  tailscale: {enable: true}\n\
             proxies:\n  - {name: hop, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: TAILSCALE}\n\
             proxy-groups:\n  - {name: all, type: select, include-all-proxies: true}\n\
             \x20 - {name: pick, type: select, proxies: [TAILSCALE, DIRECT]}\n\
             rules:\n  - DOMAIN,exit.test,TAILSCALE\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let all = profile.groups.iter().find(|g| g.name == "all").unwrap();
        assert_eq!(all.proxies, ["hop"]);
        let pick = profile.groups.iter().find(|g| g.name == "pick").unwrap();
        assert_eq!(pick.proxies, ["TAILSCALE", "DIRECT"]);
        let global = profile.groups.iter().find(|g| g.name == "GLOBAL").unwrap();
        assert!(global.proxies.iter().any(|p| p == "TAILSCALE"));

        assert!(
            error(
                "mesh:\n  tailscale: {enable: true}\n\
                 proxies:\n  - {name: TAILSCALE, type: socks5, server: 127.0.0.1, port: 1080}\n",
            )
            .contains("duplicate name")
        );
        assert!(
            error(
                "mesh:\n  tailscale: {enable: true}\n\
                 proxy-groups:\n  - {name: TAILSCALE, type: select, proxies: [DIRECT]}\n",
            )
            .contains("duplicate name")
        );
        assert!(
            error("mesh:\n  tailscale:\n    enable: true\n    dialer-proxy: missing\n")
                .contains("not found")
        );

        let without_mesh = load_text(
            "mesh:\n  tailscale: {}\n\
             proxies:\n  - {name: TAILSCALE, type: socks5, server: 127.0.0.1, port: 1080}\n",
        )
        .unwrap();
        assert_eq!(without_mesh.proxies[0].name, "TAILSCALE");
    }

    #[test]
    fn proxy_type_tailscale_is_quarantined_and_points_to_mesh_tailscale() {
        let profile = load_text(
            "proxies:\n  - {name: old-ts, type: tailscale, hostname: laptop}\n\
             rules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        assert!(profile.proxies.is_empty());
        assert_eq!(profile.quarantined.len(), 1);
        assert_eq!(profile.quarantined[0].name, "old-ts");
        assert!(
            profile.quarantined[0].reason.contains("mesh.tailscale"),
            "{}",
            profile.quarantined[0].reason
        );
    }
}
