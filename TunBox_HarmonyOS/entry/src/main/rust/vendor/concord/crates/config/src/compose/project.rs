use serde_json::Value;

use crate::Map;
use crate::base::{ProfileOutbound, is_match_rule};
use crate::error::{ConfigError, Result};
use crate::keys::{self, Tier};
use crate::raw::RawConfig;
use crate::yaml::ParsedDocument;

/// The sections a projection can read, `general` being the top-level settings.
const SECTIONS: [&str; 7] = [
    "general", "dns", "tun", "sniffer", "ntp", "geox-url", "profile",
];

/// The top-level keys a load reads as sections of their own rather than as settings.
const SECTION_KEYS: [&str; 17] = [
    "proxies",
    "proxy-groups",
    "proxy-providers",
    "rule-providers",
    "rules",
    "sub-rules",
    "hosts",
    "dns",
    "tun",
    "sniffer",
    "ntp",
    "geox-url",
    "profile",
    "mesh",
    "experimental",
    "tls",
    "mitm",
];

/// What a host shows of a made config without loading it: one section written wrong leaves the
/// others and the outbounds readable.
#[derive(Clone, Debug, PartialEq)]
pub struct Projection {
    pub proxies: Vec<ProfileOutbound>,
    pub proxy_groups: Vec<ProfileOutbound>,
    pub rules: usize,
    pub match_rules: Vec<String>,
    pub sections: Vec<(String, Result<Value>)>,
}

fn outbounds(root: &Map, key: &str) -> Vec<ProfileOutbound> {
    let Some(Value::Array(items)) = root.get(key) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(Value::as_object)
        .map(|item| {
            let text = |key: &str| {
                item.get(key)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            ProfileOutbound {
                name: text("name"),
                kind: text("type"),
            }
        })
        .collect()
}

fn general(root: &Map) -> Map {
    let scalars = root
        .iter()
        .filter(|(key, _)| !SECTION_KEYS.contains(&key.as_str()))
        .filter(|(key, _)| matches!(keys::TOP.of(key), Some(Tier::T0 | Tier::T1 | Tier::Inert)))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    keys::overlay(&keys::general_defaults(), scalars)
}

fn section(root: &Map, name: &str) -> Result<Value> {
    if name == "general" {
        return Ok(Value::Object(general(root)));
    }
    if !SECTIONS.contains(&name) {
        return Err(ConfigError::new(format!(
            "{name} is not a section a projection reads"
        )));
    }
    let mut raw = RawConfig::bare();
    raw.section(name, root.get(name).cloned().unwrap_or(Value::Null))?;
    let map = match name {
        "dns" => raw.dns().clone(),
        "tun" => raw.tun().clone(),
        "sniffer" => raw.sniffer().clone(),
        "ntp" => raw.ntp().clone(),
        "geox-url" => raw.geox_url,
        _ => raw.profile,
    };
    Ok(Value::Object(map))
}

pub fn project(document: &ParsedDocument, sections: &[String]) -> Projection {
    let root = &document.root;
    let rules: Vec<&str> = match (&document.rules, root.get("rules")) {
        (Some(lines), _) => lines.iter().collect(),
        (None, Some(Value::Array(items))) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    Projection {
        proxies: outbounds(root, "proxies"),
        proxy_groups: outbounds(root, "proxy-groups"),
        rules: rules.len(),
        match_rules: rules
            .iter()
            .filter(|rule| is_match_rule(rule))
            .map(|rule| rule.to_string())
            .collect(),
        sections: sections
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    section(root, name).map_err(|err| err.with_path(format!("/{name}"))),
                )
            })
            .collect(),
    }
}
