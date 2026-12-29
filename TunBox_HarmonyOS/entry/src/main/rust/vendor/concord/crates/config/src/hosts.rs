use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::value_to_strings;
use crate::report::{Cause, LoadReport};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostValue {
    Ips(Vec<IpAddr>),
    Domain(String),
    /// The host's own addresses, read when the profile is applied.
    Lan,
    /// Surge's `script:<name>`: the `dns` script of that name answers for the domain.
    Script(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostEntry {
    pub domain: String,
    pub value: HostValue,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostsConfig {
    pub entries: Vec<HostEntry>,
}

fn find_host(names: &HashMap<String, usize>, name: &str) -> Option<usize> {
    if let Some(&index) = names.get(name) {
        return Some(index);
    }
    for (depth, (at, _)) in name.match_indices('.').enumerate() {
        let (_, parent) = name.split_at(at + 1);
        let mut hit = names.get(&format!("+.{parent}"));
        if depth == 0 {
            hit = hit.max(names.get(&format!("*.{parent}")));
        }
        if let Some(&index) = hit {
            return Some(index);
        }
    }
    None
}

pub const SCRIPT_PREFIX: &str = "script:";

impl HostsConfig {
    /// Leaves out, with a warning, each entry naming no declared `dns` script.
    pub(crate) fn with_scripts(
        mut self,
        declared: &HashSet<String>,
        report: &mut LoadReport,
    ) -> Self {
        self.entries.retain(|entry| match &entry.value {
            HostValue::Script(name) if !declared.contains(name) => {
                report.warn(
                    Cause::HostUnknownScript,
                    format!("hosts.{}", entry.domain),
                    format!("dns script [{name}] not found, so the entry is left out"),
                );
                false
            }
            _ => true,
        });
        self
    }
}

fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains(' ')
}

fn alias_cycle(
    entries: &[HostEntry],
    names: &HashMap<String, usize>,
    domain: &str,
    target: &str,
) -> bool {
    let mut visited = HashSet::new();
    let mut current = target.to_ascii_lowercase();
    while let Some(i) = find_host(names, &current) {
        let Some(HostEntry {
            value: HostValue::Domain(next),
            ..
        }) = entries.get(i)
        else {
            break;
        };
        if next.eq_ignore_ascii_case(domain) {
            return true;
        }
        if !visited.insert(current) {
            break;
        }
        current = next.to_ascii_lowercase();
    }
    false
}

pub fn parse_hosts(map: &Map, report: &mut LoadReport) -> Result<HostsConfig> {
    let mut config = HostsConfig {
        entries: vec![HostEntry {
            domain: "localhost".to_string(),
            value: HostValue::Ips(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        }],
    };
    let mut index: Option<HashMap<String, usize>> = None;
    for (domain, value) in map {
        let items = value_to_strings(value);
        let script = items
            .first()
            .and_then(|item| item.strip_prefix(SCRIPT_PREFIX));
        let parsed = if items.len() == 1 && items.first().is_some_and(|item| item == "lan") {
            HostValue::Lan
        } else if let Some(name) = script.filter(|_| items.len() == 1) {
            HostValue::Script(name.trim().to_string())
        } else if items.len() == 1
            && items
                .first()
                .is_some_and(|item| item.parse::<IpAddr>().is_err())
        {
            HostValue::Domain(items.first().cloned().unwrap_or_default())
        } else {
            let mut ips = Vec::with_capacity(items.len());
            for item in &items {
                ips.push(item.parse::<IpAddr>().map_err(|_| {
                    ConfigError::new(format!("hosts[{domain}]: {value} is not a valid value"))
                })?);
            }
            if ips.is_empty() {
                return Err(ConfigError::new(format!(
                    "hosts[{domain}]: {value} is not a valid value"
                )));
            }
            HostValue::Ips(ips)
        };
        if !valid_domain(domain) {
            report.info(
                "invalid_host",
                format!("hosts.{domain}"),
                "skip invalid hosts entry",
            );
            continue;
        }
        if let HostValue::Domain(target) = &parsed {
            if target.eq_ignore_ascii_case(domain) {
                report.info(
                    "invalid_host",
                    format!("hosts.{domain}"),
                    "the entry maps the name to itself and is skipped, so the name is resolved by DNS",
                );
                continue;
            }
            let names = index.get_or_insert_with(|| {
                config
                    .entries
                    .iter()
                    .enumerate()
                    .map(|(i, entry)| (entry.domain.to_ascii_lowercase(), i))
                    .collect()
            });
            if alias_cycle(&config.entries, names, domain, target) {
                return Err(ConfigError::new(format!(
                    "{domain}, there is a cycle in domain name mapping"
                )));
            }
        }
        // Map keys are unique. Only the built-in localhost can be displaced.
        if domain == "localhost" {
            config.entries.remove(0);
            index = None;
        }
        if let Some(names) = &mut index {
            names.insert(domain.to_ascii_lowercase(), config.entries.len());
        }
        config.entries.push(HostEntry {
            domain: domain.clone(),
            value: parsed,
        });
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: serde_json::Value) -> Result<HostsConfig> {
        let serde_json::Value::Object(map) = value else {
            return Err(ConfigError::new("not a map"));
        };
        parse_hosts(&map, &mut LoadReport::default())
    }

    #[test]
    fn ips_lists_and_domain_aliases() {
        let hosts = parse(json!({
            "a.example": "1.2.3.4",
            "b.example": ["1.2.3.4", "::1"],
            "c.example": "a.example",
            "+.wild.example": "9.9.9.9"
        }))
        .unwrap();
        assert_eq!(hosts.entries.len(), 5);
        assert!(matches!(&hosts.entries[3].value, HostValue::Domain(d) if d == "a.example"));
        assert_eq!(hosts.entries[4].domain, "+.wild.example");
        assert_eq!(hosts.entries[0].domain, "localhost");
    }

    #[test]
    fn a_name_mapped_to_itself_is_skipped_with_a_warning() {
        let map: Map =
            serde_json::from_value(json!({"a.example": "A.example", "b.example": "a.example"}))
                .unwrap();
        let mut report = LoadReport::default();
        let hosts = parse_hosts(&map, &mut report).unwrap();
        assert_eq!(hosts.entries.len(), 2);
        assert_eq!(hosts.entries[1].domain, "b.example");
        assert!(matches!(&hosts.entries[1].value, HostValue::Domain(d) if d == "a.example"));
        assert_eq!(report.read(crate::Platform::TARGET).len(), 1);
        assert_eq!(
            report.read(crate::Platform::TARGET)[0].code(),
            "invalid_host"
        );
        assert_eq!(
            report.read(crate::Platform::TARGET)[0].path(),
            "hosts.a.example"
        );
    }

    #[test]
    fn aliases_follow_the_latest_matching_entry_in_the_parsed_prefix() {
        for (patterns, fails) in [
            (["+.b.test", "*.b.test"], true),
            (["*.b.test", "+.b.test"], true),
            (["X.b.test", "+.b.test"], false),
            (["x.B.test", "X.b.test"], true),
            (["+.b.test", "+.test"], false),
        ] {
            let mut map = Map::new();
            map.insert(patterns[0].into(), json!("192.0.2.1"));
            map.insert(patterns[1].into(), json!("END.test"));
            map.insert("localhost".into(), json!("192.0.2.2"));
            map.insert("mid.test".into(), json!("x.b.test"));
            map.insert("end.test".into(), json!("MID.test"));
            let result = parse_hosts(&map, &mut LoadReport::default());
            if fails {
                assert_eq!(
                    result.unwrap_err().message(),
                    "end.test, there is a cycle in domain name mapping"
                );
            } else {
                let hosts = result.unwrap();
                assert_eq!(hosts.entries.len(), 5);
                assert_eq!(hosts.entries[2].domain, "localhost");
                assert_eq!(hosts.entries[0].domain, patterns[0]);
            }
        }
    }

    #[test]
    fn a_skipped_localhost_mapping_keeps_the_default_and_case_variants() {
        let hosts = parse(json!({"LOCALHOST":"192.0.2.1","localhost":"Localhost"})).unwrap();
        assert_eq!(hosts.entries.len(), 2);
        assert_eq!(hosts.entries[0].domain, "localhost");
        assert_eq!(hosts.entries[1].domain, "LOCALHOST");
    }

    #[test]
    fn domain_cycles_are_rejected() {
        let err = parse(
            json!({"a.example": "b.example", "b.example": "c.example", "c.example": "a.example"}),
        )
        .unwrap_err();
        assert!(
            err.message().contains("cycle in domain name mapping"),
            "{err}"
        );
        assert!(parse(json!({"a.example": "b.example", "b.example": "9.9.9.9"})).is_ok());
    }

    #[test]
    fn a_script_value_names_the_dns_script_that_answers() {
        let hosts =
            parse(json!({"a.example": "script:pick", "b.example": ["script:pick", "1.2.3.4"]}));
        assert!(hosts.is_err(), "a script stands alone");
        let hosts = parse(json!({"a.example": "script: pick"})).unwrap();
        assert_eq!(hosts.entries[1].domain, "a.example");
        assert_eq!(hosts.entries[1].value, HostValue::Script("pick".into()));
    }

    #[test]
    fn lan_stands_for_the_hosts_own_addresses() {
        let hosts = parse(json!({"router.lan": "lan"})).unwrap();
        assert_eq!(hosts.entries[1].domain, "router.lan");
        assert_eq!(hosts.entries[1].value, HostValue::Lan);
    }

    #[test]
    fn long_alias_chains_and_distant_cycles_are_checked_without_a_hop_cap() {
        let mut map = serde_json::Map::new();
        map.insert("h0.example".into(), json!("1.2.3.4"));
        for i in 1..=1100 {
            map.insert(
                format!("h{i}.example"),
                json!(format!("h{}.example", i - 1)),
            );
        }
        assert!(parse(serde_json::Value::Object(map.clone())).is_ok());

        map.insert("h0.example".into(), json!("h1100.example"));
        let err = parse(serde_json::Value::Object(map)).unwrap_err();
        assert!(
            err.message().contains("cycle in domain name mapping"),
            "{err}"
        );
    }
}
