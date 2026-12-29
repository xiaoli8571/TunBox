use serde_json::Value;

use super::outbound::{Marks, Site, fold_rules, match_target, resolve_outbounds, target_of};
use super::pointer::index_in;
use super::{Edit, PatchEntry, Report};
use crate::Map;
use crate::error::{ConfigError, Result};
use crate::rule::RuleLines;
use crate::yaml::ParsedDocument;

/// Sets each entry over `document` in order, then resolves the outbound references the entries
/// wrote; `otherwise: match` reads the last MATCH rule of the document as the patch found it.
pub fn apply_patch(
    document: &mut ParsedDocument,
    patch: &[PatchEntry],
    losses: super::Losses,
    report: &mut Report,
) -> Result<()> {
    let matched = (!patch.is_empty())
        .then(|| match_target(document))
        .flatten();
    let mut marks = Marks::default();
    marks.losses = losses;
    for entry in patch {
        if entry
            .condition
            .as_ref()
            .is_some_and(|condition| !condition.holds(document))
        {
            continue;
        }
        let applied = apply(document, entry, &mut marks);
        applied.map_err(|err| err.with_path(entry.path.as_str()))?;
    }
    report.inbounds = marks.losses.iter().map(|(_, n)| n).sum();
    resolve_outbounds(document, matched, marks, report);
    fold_rules(document);
    Ok(())
}

fn apply(document: &mut ParsedDocument, entry: &PatchEntry, marks: &mut Marks) -> Result<()> {
    let segments = entry.path.segments();
    match segments.first().map(String::as_str) {
        None => return whole(document, &entry.edit, marks),
        Some("rules") if segments.len() == 1 => {
            return rules_entry(document, &entry.edit, marks);
        }
        Some("rules") => unfold_rules(document),
        Some(_) => {}
    }
    let mut root = Value::Object(std::mem::take(&mut document.root));
    let applied = apply_value(&mut root, segments, &entry.edit, marks);
    if let Value::Object(map) = root {
        document.root = map;
    }
    applied
}

/// The document itself, which a patch replaces or merges into.
fn whole(document: &mut ParsedDocument, edit: &Edit, marks: &mut Marks) -> Result<()> {
    let value = match edit {
        Edit::Replace(value) | Edit::Merge(value) => value,
        _ => {
            return Err(ConfigError::new(
                "the document itself can only be replaced or merged into",
            ));
        }
    };
    let Value::Object(map) = value else {
        return Err(ConfigError::new("the document is a mapping"));
    };
    unfold_rules(document);
    let mut at = Vec::new();
    if let Edit::Merge(_) = edit {
        return merge_into(&mut document.root, map, &mut at, marks).map(drop);
    }
    marks.overwrite(&[]);
    document.root = map.clone();
    for (key, value) in map {
        at.push(key.clone());
        marks.written(&mut at, value, Site::Key)?;
        at.pop();
    }
    Ok(())
}

fn apply_value(
    root: &mut Value,
    segments: &[String],
    edit: &Edit,
    marks: &mut Marks,
) -> Result<()> {
    let mut at = segments.to_vec();
    match edit {
        Edit::Fill => {
            let value = crate::keys::default_at(segments.iter().map(String::as_str))
                .ok_or_else(|| ConfigError::new("the path has no default"))?;
            if get(root, segments).is_some() {
                return Ok(());
            }
            return apply_value(root, segments, &Edit::Replace(value), marks);
        }
        Edit::Replace(value) => {
            *walk(root, segments, true)?.ok_or_else(unreachable)? = value.clone();
            marks.overwrite(segments);
            marks.written(&mut at, value, site(root, segments))?;
        }
        Edit::Merge(value) => {
            let Value::Object(patch) = value else {
                return Err(ConfigError::new("merge takes a mapping"));
            };
            let slot = walk(root, segments, true)?.ok_or_else(unreachable)?;
            let mut changed = !slot.is_object();
            if changed {
                *slot = Value::Object(Map::new());
                marks.overwrite(segments);
            }
            if let Value::Object(target) = slot {
                changed |= merge_into(target, patch, &mut at, marks)?;
            }
            if !changed {
                return Ok(());
            }
            if let Some(Value::Object(target)) = get(root, segments) {
                marks.set(segments, target_of(target, site(root, segments))?);
            }
        }
        Edit::Delete => {
            marks.overwrite(segments);
            if !delete(root, segments, marks)? {
                return Ok(());
            }
        }
        Edit::Prepend(items) | Edit::Append(items) => {
            let slot = walk(root, segments, true)?.ok_or_else(unreachable)?;
            match slot {
                Value::Null => *slot = Value::Array(Vec::new()),
                Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                    *slot = Value::Array(vec![slot.take()]);
                }
                Value::Array(_) | Value::Object(_) => {}
            }
            let Value::Array(list) = slot else {
                return Err(ConfigError::new("is not a list"));
            };
            let start = if let Edit::Prepend(_) = edit {
                list.splice(0..0, items.iter().cloned());
                marks.shift(segments, 0, items.len() as isize);
                0
            } else {
                list.extend(items.iter().cloned());
                list.len() - items.len()
            };
            for (offset, item) in items.iter().enumerate() {
                at.push((start + offset).to_string());
                marks.written(&mut at, item, Site::Item)?;
                at.pop();
            }
        }
    }
    owner(root, segments, marks)
}

/// Reads again, as they now stand, each reference the entry at `segments` edited inside, and a
/// mapping whose reference field it set.
fn owner(root: &Value, segments: &[String], marks: &mut Marks) -> Result<()> {
    for end in (1..segments.len()).rev() {
        let Some((at, [field, ..])) = segments.split_at_checked(end) else {
            continue;
        };
        let rule = matches!(at, [first, _] if first == "rules");
        let sets = matches!(field.as_str(), "outbound" | "otherwise")
            || (rule && matches!(field.as_str(), "rule" | "params"));
        if !sets && !marks.holds(at) {
            continue;
        }
        match get(root, at) {
            Some(Value::Object(map)) => marks.set(at, target_of(map, site(root, at))?),
            _ => marks.clear(at),
        }
    }
    Ok(())
}

/// Where the value at `at` stands.
fn site(root: &Value, at: &[String]) -> Site {
    let Some((_, parent)) = at.split_last() else {
        return Site::Key;
    };
    match get(root, parent) {
        Some(Value::Array(_)) if parent == ["rules"] => Site::Rule,
        Some(Value::Array(_)) => Site::Item,
        _ => Site::Key,
    }
}

fn get<'v>(mut node: &'v Value, segments: &[String]) -> Option<&'v Value> {
    for segment in segments {
        node = match node {
            Value::Object(map) => map.get(segment)?,
            Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(node)
}

fn unreachable() -> ConfigError {
    ConfigError::new("the path leads nowhere")
}

/// The value at `segments`. With `create`, missing keys are added as null and any value on the
/// way that is neither a mapping nor a list becomes an empty mapping, as the patch owns what it
/// names; without it, a missing key gives `None`.
pub(super) fn walk<'v>(
    mut node: &'v mut Value,
    segments: &[String],
    create: bool,
) -> Result<Option<&'v mut Value>> {
    for segment in segments {
        if create && !matches!(node, Value::Object(_) | Value::Array(_)) {
            *node = Value::Object(Map::new());
        }
        node = match node {
            Value::Object(map) => {
                if create {
                    map.entry(segment.clone()).or_insert(Value::Null)
                } else {
                    match map.get_mut(segment) {
                        Some(value) => value,
                        None => return Ok(None),
                    }
                }
            }
            Value::Array(items) => {
                let index = index_in(segment, items.len())?;
                match items.get_mut(index) {
                    Some(item) => item,
                    None => return Ok(None),
                }
            }
            _ => return Ok(None),
        };
    }
    Ok(Some(node))
}

/// Whether it removed anything.
fn delete(root: &mut Value, segments: &[String], marks: &mut Marks) -> Result<bool> {
    let Some((last, parent)) = segments.split_last() else {
        return Ok(false);
    };
    match walk(root, parent, false)? {
        Some(Value::Object(map)) => {
            if map.shift_remove(last).is_none() {
                return Ok(false);
            }
        }
        Some(Value::Array(items)) => {
            let index = index_in(last, items.len())?;
            items.remove(index);
            marks.shift(parent, index + 1, -1);
            return Ok(true);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// RFC 7386: `null` removes a key, a mapping merges into the one it meets, anything else
/// replaces what it meets. Each mapping it changes is read again for the reference it makes;
/// whether it changed `target` is returned.
fn merge_into(
    target: &mut Map,
    patch: &Map,
    at: &mut Vec<String>,
    marks: &mut Marks,
) -> Result<bool> {
    let mut changed = false;
    for (key, value) in patch {
        at.push(key.clone());
        match value {
            Value::Null => {
                changed |= target.shift_remove(key).is_some();
                marks.overwrite(at);
            }
            Value::Object(inner) => {
                let slot = target.entry(key.clone()).or_insert(Value::Null);
                let mut moved = !slot.is_object();
                if moved {
                    *slot = Value::Object(Map::new());
                    marks.overwrite(at);
                }
                if let Value::Object(slot) = slot {
                    moved |= merge_into(slot, inner, at, marks)?;
                    if moved {
                        marks.set(at, target_of(slot, Site::Key)?);
                    }
                }
                changed |= moved;
            }
            value => {
                changed |= target.insert(key.clone(), value.clone()).as_ref() != Some(value);
                marks.overwrite(at);
                marks.written(at, value, Site::Key)?;
            }
        }
        at.pop();
    }
    Ok(changed)
}

/// The rules as compact lines, while every one is a line.
fn compact(document: &mut ParsedDocument) -> Result<Option<RuleLines>> {
    if let Some(lines) = document.rules.take() {
        return Ok(Some(lines));
    }
    let lines = match document.root.get("rules") {
        None | Some(Value::Null) => RuleLines::default(),
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
            items.iter().filter_map(Value::as_str).collect()
        }
        Some(Value::Array(_)) => return Ok(None),
        Some(_) => return Err(ConfigError::new("is not a list")),
    };
    document.root.shift_remove("rules");
    Ok(Some(lines))
}

/// `/rules` itself, kept as compact lines until an item that is not a line joins them.
fn rules_entry(document: &mut ParsedDocument, edit: &Edit, marks: &mut Marks) -> Result<()> {
    let rules = ["rules".to_string()];
    let items = match edit {
        Edit::Delete => {
            document.rules = None;
            document.root.shift_remove("rules");
            marks.clear(&rules);
            return Ok(());
        }
        Edit::Fill => return Err(ConfigError::new("the path has no default")),
        Edit::Merge(_) => return Err(ConfigError::new("rules is a list; merge takes a mapping")),
        Edit::Replace(Value::Null) => &[][..],
        Edit::Replace(Value::Array(items)) => &items[..],
        Edit::Replace(_) => return Err(ConfigError::new("rules must be a list")),
        Edit::Prepend(items) | Edit::Append(items) => &items[..],
    };
    if let Edit::Replace(_) = edit {
        document.rules = None;
        document.root.shift_remove("rules");
        marks.clear(&rules);
    }
    let lines = items.iter().all(Value::is_string);
    let current = if lines { compact(document)? } else { None };
    if let Some(current) = current {
        let added = items.iter().filter_map(Value::as_str);
        document.rules = Some(match edit {
            Edit::Prepend(_) => added.chain(current.iter()).collect(),
            _ => current.iter().chain(added).collect(),
        });
        return Ok(());
    }
    unfold_rules(document);
    let slot = document
        .root
        .entry("rules".to_string())
        .or_insert(Value::Null);
    if slot.is_null() {
        *slot = Value::Array(Vec::new());
    }
    let Value::Array(list) = slot else {
        return Err(ConfigError::new("is not a list"));
    };
    let start = if let Edit::Prepend(_) = edit {
        list.splice(0..0, items.iter().cloned());
        marks.shift(&rules, 0, items.len() as isize);
        0
    } else {
        list.extend(items.iter().cloned());
        list.len() - items.len()
    };
    let mut at = rules.to_vec();
    for (offset, item) in items.iter().enumerate() {
        at.push((start + offset).to_string());
        marks.written(&mut at, item, Site::Rule)?;
        at.pop();
    }
    Ok(())
}

/// Puts compact rule lines back into the mapping, for an entry that reaches inside the list.
fn unfold_rules(document: &mut ParsedDocument) {
    if let Some(lines) = document.rules.take() {
        let items = lines
            .iter()
            .map(|line| Value::String(line.to_string()))
            .collect();
        document.root.insert("rules".into(), Value::Array(items));
    }
}
