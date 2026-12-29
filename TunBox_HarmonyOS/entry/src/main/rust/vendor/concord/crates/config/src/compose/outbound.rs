use std::collections::HashSet;

use serde_json::Value;

use super::{Report, note, text_of};
use crate::Map;
use crate::base::is_match_rule;
use crate::error::{ConfigError, Result};
use crate::mesh::MeshConfig;
use crate::yaml::ParsedDocument;

/// Where a mapping stands: an item of `/rules`, the value of a key, or an item of another list.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Site {
    Rule,
    Key,
    Item,
}

pub(super) struct Target {
    candidates: Vec<String>,
    otherwise: Option<String>,
    /// A rule's text and the parameters after its outbound.
    line: Option<(String, Vec<String>)>,
}

fn strings(value: Option<&Value>, what: &str) -> Result<Vec<String>> {
    let items = match value {
        None => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(ConfigError::new(format!("{what} must be a list of names"))),
    };
    items
        .iter()
        .map(|item| match item {
            Value::String(name) => Ok(name.clone()),
            _ => Err(ConfigError::new(format!("{what} must be a list of names"))),
        })
        .collect()
}

/// The outbound reference `map` makes where it stands, or none when it names neither an outbound
/// nor what stands in for one.
pub(super) fn target_of(map: &Map, site: Site) -> Result<Option<Target>> {
    if !map.contains_key("outbound") && !map.contains_key("otherwise") {
        return Ok(None);
    }
    let allowed: &[&str] = match site {
        Site::Rule => &["rule", "outbound", "otherwise", "params"],
        Site::Key => &["outbound", "otherwise"],
        Site::Item => {
            return Err(ConfigError::new(
                "an outbound reference stands only as the value of a key or as an item of /rules",
            ));
        }
    };
    if let Some(key) = map.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(ConfigError::new(format!(
            "an outbound reference takes {}, not {key}",
            allowed.join(", ")
        )));
    }
    let otherwise = match map.get("otherwise") {
        None => None,
        Some(Value::String(name)) => Some(name.clone()),
        Some(_) => return Err(ConfigError::new("otherwise must be a name")),
    };
    let candidates = strings(map.get("outbound"), "outbound")?;
    if candidates.is_empty() {
        return Err(ConfigError::new(
            "an outbound reference names at least one outbound",
        ));
    }
    let line = match (site, map.get("rule")) {
        (Site::Rule, Some(Value::String(rule))) => {
            Some((rule.clone(), strings(map.get("params"), "params")?))
        }
        (Site::Rule, _) => {
            return Err(ConfigError::new(
                "an outbound reference in /rules needs its rule",
            ));
        }
        _ => None,
    };
    Ok(Some(Target {
        candidates,
        otherwise,
        line,
    }))
}

/// Only an overwrite cancels a source loss. Rechecking a reference in its parent does not.
#[derive(Default)]
pub(super) struct Marks {
    targets: Vec<(Vec<String>, Target)>,
    pub(super) losses: super::Losses,
}

impl Marks {
    pub(super) fn overwrite(&mut self, at: &[String]) {
        self.losses
            .retain(|(path, _)| !path.get(..at.len()).is_some_and(|prefix| prefix == at));
        self.clear(at);
    }

    pub(super) fn clear(&mut self, at: &[String]) {
        self.targets.retain(|(path, _)| !path.starts_with(at));
    }

    pub(super) fn holds(&self, at: &[String]) -> bool {
        self.targets.iter().any(|(path, _)| path == at)
    }

    /// Records what the mapping at `at` makes now, replacing what it made before.
    pub(super) fn set(&mut self, at: &[String], target: Option<Target>) {
        self.targets.retain(|(path, _)| path != at);
        if let Some(target) = target {
            self.targets.push((at.to_vec(), target));
        }
    }

    /// Moves the references below the items of `list` from `from` on by `by` places.
    pub(super) fn shift(&mut self, list: &[String], from: usize, by: isize) {
        for (path, _) in &mut self.targets {
            if !path.starts_with(list) {
                continue;
            }
            let Some(slot) = path.get_mut(list.len()) else {
                continue;
            };
            if let Some(index) = slot.parse::<usize>().ok().filter(|i| *i >= from) {
                *slot = index.saturating_add_signed(by).to_string();
            }
        }
    }

    pub(super) fn written(
        &mut self,
        at: &mut Vec<String>,
        value: &Value,
        site: Site,
    ) -> Result<()> {
        match value {
            Value::Object(map) => match target_of(map, site)? {
                Some(target) => self.set(at, Some(target)),
                None => {
                    for (key, inner) in map {
                        at.push(key.clone());
                        self.written(at, inner, Site::Key)?;
                        at.pop();
                    }
                }
            },
            Value::Array(items) => {
                let site = match at.as_slice() {
                    [only] if only == "rules" => Site::Rule,
                    _ => Site::Item,
                };
                for (index, item) in items.iter().enumerate() {
                    at.push(index.to_string());
                    self.written(at, item, site)?;
                    at.pop();
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn rule_lines(document: &ParsedDocument) -> Box<dyn Iterator<Item = &str> + '_> {
    if let Some(lines) = &document.rules {
        return Box::new(lines.iter());
    }
    match document.root.get("rules") {
        Some(Value::Array(items)) => Box::new(items.iter().filter_map(Value::as_str)),
        _ => Box::new(std::iter::empty()),
    }
}

pub(super) fn match_target(document: &ParsedDocument) -> Option<String> {
    let line = rule_lines(document)
        .filter(|line| is_match_rule(line))
        .last()?;
    line.split(',')
        .nth(1)
        .map(|target| target.trim().to_string())
}

/// What a reference may name: the outbounds the document defines, and those the loader knows
/// without a definition.
fn defined(root: &Map) -> HashSet<String> {
    let tailnet = match root.get("mesh") {
        Some(Value::Object(mesh)) => MeshConfig::joins(mesh).unwrap_or(false),
        _ => false,
    };
    let mut names = crate::profile::undefined_outbounds(tailnet);
    for key in ["proxies", "proxy-groups"] {
        if let Some(Value::Array(items)) = root.get(key) {
            names.extend(
                items
                    .iter()
                    .filter_map(|item| item.get("name")?.as_str().map(str::to_string)),
            );
        }
    }
    names
}

struct Resolver {
    defined: HashSet<String>,
    matched: Option<String>,
}

impl Resolver {
    fn choose(&self, target: &Target) -> Option<String> {
        if let Some(found) = target
            .candidates
            .iter()
            .find(|name| self.defined.contains(*name))
        {
            return Some(found.clone());
        }
        match target.otherwise.as_deref() {
            Some("match") => Some(self.matched.clone().unwrap_or_else(|| "DIRECT".to_string())),
            other => other.map(str::to_string),
        }
    }
}

fn rule_index(at: &[String]) -> Option<usize> {
    at.get(1)?.parse().ok()
}

/// Replaces each reference a patch wrote by the first of its candidates the document defines,
/// else by its `otherwise` (`match` being `matched`, the target of the source's last MATCH rule,
/// or `DIRECT`), else drops the key or the rule that held it.
pub(super) fn resolve_outbounds(
    document: &mut ParsedDocument,
    matched: Option<String>,
    marks: Marks,
    report: &mut Report,
) {
    let resolver = Resolver {
        defined: defined(&document.root),
        matched,
    };
    let (mut rules, keys): (Vec<_>, Vec<_>) =
        (marks.targets.into_iter()).partition(|(_, target)| target.line.is_some());
    rules.sort_by_key(|(at, _)| std::cmp::Reverse(rule_index(at).unwrap_or(0)));
    let mut dropped = Vec::new();
    if let Some(Value::Array(items)) = document.root.get_mut("rules") {
        for (at, target) in rules {
            let (Some(index), Some((rule, params))) =
                (rule_index(&at).filter(|i| *i < items.len()), &target.line)
            else {
                continue;
            };
            match resolver.choose(&target) {
                Some(name) => {
                    let params: String = params.iter().map(|param| format!(",{param}")).collect();
                    if let Some(item) = items.get_mut(index) {
                        *item = Value::String(format!("{rule},{name}{params}"));
                    }
                }
                None => {
                    items.remove(index);
                    dropped.push(text_of(&at));
                }
            }
        }
    }
    for at in dropped.into_iter().rev() {
        note(&mut report.unresolved, at);
    }
    let mut root = Value::Object(std::mem::take(&mut document.root));
    for (at, target) in keys {
        let Some((key, parent)) = at.split_last() else {
            continue;
        };
        let Ok(Some(Value::Object(map))) = super::patch::walk(&mut root, parent, false) else {
            continue;
        };
        match resolver.choose(&target) {
            Some(name) => {
                map.insert(key.clone(), Value::String(name));
            }
            None => {
                map.shift_remove(key);
                note(&mut report.unresolved, text_of(&at));
            }
        }
    }
    if let Value::Object(map) = root {
        document.root = map;
    }
}

/// Puts rules a patch unfolded back into their compact form once they are all lines again.
pub(super) fn fold_rules(document: &mut ParsedDocument) {
    let Some(Value::Array(items)) = document.root.get("rules") else {
        return;
    };
    if document.rules.is_some() || !items.iter().all(Value::is_string) {
        return;
    }
    let lines = items.iter().filter_map(Value::as_str).collect();
    document.root.shift_remove("rules");
    document.rules = Some(lines);
}
