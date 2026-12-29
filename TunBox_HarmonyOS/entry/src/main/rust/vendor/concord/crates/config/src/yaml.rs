use std::collections::{BTreeMap, HashMap, HashSet};

use granit_parser::{Event, Options, Parser, ScalarStyle, StructureStyle, Tag};
use serde_json::{Number, Value};

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::rule::RuleLines;

mod emit;
#[cfg(test)]
pub(crate) use emit::to_yaml;
pub use emit::{write_entry, write_map, write_map_list, write_rules};

/// go-yaml's alias guard, which mihomo decodes profiles with: past 100 aliased and 1000 decoded
/// nodes, the aliased share may not exceed 99% up to the low count, 10% from the high one.
const ALIAS_MIN_ALIASED: usize = 100;
const ALIAS_MIN_DECODED: usize = 1000;
const ALIAS_RATIO_LOW: usize = 400_000;
const ALIAS_RATIO_HIGH: usize = 4_000_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceLines {
    pub proxies: Vec<u32>,
    pub proxy_groups: Vec<u32>,
    pub rules: Vec<u32>,
    /// By list name, the lines of the `mitm` section's list items.
    pub mitm: BTreeMap<String, Vec<u32>>,
    /// Read by [parse_override] only: by `top.list`, the lines of the items of a list one
    /// level down, and by `top` or `top.key`, the line of each key two levels deep at most.
    pub nested: BTreeMap<String, Vec<u32>>,
    pub keys: BTreeMap<String, u32>,
}

#[derive(Debug, Default)]
pub struct ParsedDocument {
    pub root: Map,
    pub lines: SourceLines,
    /// The first document's top-level rule strings; `root` then has none.
    pub rules: Option<RuleLines>,
    /// Keys whose value defines an anchor or carries one an alias or merge copied in, by their
    /// path segments; a list item's segment is its index.
    pub anchored: HashSet<Vec<String>>,
    /// Whether a scalar carries a tag other than `!!str`, under which mihomo's decoder may read a
    /// key or value that is not the text here.
    pub tagged: bool,
}

pub fn parse_document(text: &str) -> Result<ParsedDocument> {
    if u32::try_from(text.len()).is_err() {
        return Err(ConfigError::new("the profile is larger than 4 GiB"));
    }
    build_with(text, ParseMode::CompactRules)
}

/// The YAML form used by rule-set format detection, with its original merge syntax.
pub fn parse_document_plain(text: &str) -> Result<ParsedDocument> {
    build_with(text, ParseMode::Plain)
}

/// A document whose every list and key two levels deep keeps its lines, as a Stash override
/// is read.
pub fn parse_override(text: &str) -> Result<ParsedDocument> {
    build_with(text, ParseMode::Override)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseMode {
    CompactRules,
    Plain,
    Override,
}

enum Sequence {
    Rules(RuleLines),
    Values(Vec<Value>),
}

enum RootRules {
    Value(usize, Value),
    Compact(RuleLines),
}

fn set_rules(slot: &mut Option<RootRules>, value: RootRules, line: usize) -> Result<()> {
    if slot.replace(value).is_some() {
        return Err(error_at("mapping key \"rules\" already defined", line));
    }
    Ok(())
}

fn is_merge_tag(tag: &Tag) -> bool {
    let (handle, suffix) = tag.parts();
    "!!merge".strip_prefix(handle) == Some(suffix)
        || tag.suffix_in_namespace("tag:yaml.org,2002:").as_deref() == Some("merge")
}

enum Key {
    Scalar(String),
    Merge,
    TaggedMerge,
}

impl Key {
    fn as_str(&self) -> &str {
        match self {
            Key::Scalar(name) => name,
            Key::Merge | Key::TaggedMerge => "<<",
        }
    }
}

type Paths = Vec<Vec<String>>;

struct Anchor {
    value: Value,
    scalar_spelling: Option<String>,
    templates: Paths,
}

enum Frame {
    Seq {
        items: Sequence,
        anchor: usize,
        templates: Paths,
        text: bool,
    },
    Map {
        map: Map,
        rules: Option<RootRules>,
        key: Option<Key>,
        merges: Vec<(Value, Paths)>,
        anchor: usize,
        templates: Paths,
        text: bool,
    },
}

struct Builder {
    frames: Vec<Frame>,
    anchors: HashMap<usize, Anchor>,
    anchored: HashSet<Vec<String>>,
    decoded: usize,
    aliased: usize,
    root: Option<Value>,
    rules: Option<RuleLines>,
    lines: SourceLines,
    mode: ParseMode,
    tagged: bool,
}

fn error_at(message: impl Into<String>, line: usize) -> ConfigError {
    let line = u32::try_from(line).unwrap_or(u32::MAX);
    ConfigError::at(format!("yaml: line {line}: {}", message.into()), line)
}

fn build_with(text: &str, mode: ParseMode) -> Result<ParsedDocument> {
    let mut options = Options::default();
    options.emit_comments = false;
    let mut builder = Builder::new(mode);
    for event in Parser::new_from_str_with_options(text, options) {
        let (event, span) = event.map_err(|err| error_at(err.info(), err.marker().line()))?;
        let line = span.start.line();
        match event {
            Event::DocumentEnd => break,
            Event::Scalar(value, style, anchor, tag) => {
                builder.decoded += 1;
                builder.scalar(&value, style, anchor, tag.as_deref(), line)?;
            }
            Event::SequenceStart(style, anchor, tag) => {
                builder.require_value(line)?;
                builder.decoded += 1;
                builder.record_line(line);
                let text = builder.child_text();
                let compact = mode == ParseMode::CompactRules
                    && style == StructureStyle::Block
                    && anchor == 0
                    && tag.is_none()
                    && matches!(builder.frames.as_slice(), [Frame::Map { key: Some(k), .. }] if k.as_str() == "rules");
                builder.frames.push(Frame::Seq {
                    items: if compact {
                        Sequence::Rules(RuleLines::default())
                    } else {
                        Sequence::Values(Vec::new())
                    },
                    anchor,
                    templates: Vec::new(),
                    text,
                });
            }
            Event::MappingStart(_, anchor, _) => {
                builder.require_value(line)?;
                builder.decoded += 1;
                builder.record_line(line);
                let text = builder.child_text();
                builder.frames.push(Frame::Map {
                    map: Map::new(),
                    rules: None,
                    key: None,
                    merges: Vec::new(),
                    anchor,
                    templates: Vec::new(),
                    text,
                });
            }
            Event::SequenceEnd => {
                if let Some(Frame::Seq {
                    items,
                    anchor,
                    templates,
                    ..
                }) = builder.frames.pop()
                {
                    match items {
                        Sequence::Rules(rules) => builder.finish_rules(rules, line)?,
                        Sequence::Values(items) => {
                            builder.finish(Value::Array(items), anchor, None, templates, line)?;
                        }
                    }
                }
            }
            Event::MappingEnd => {
                if let Some(Frame::Map {
                    mut map,
                    rules,
                    anchor,
                    merges,
                    mut templates,
                    ..
                }) = builder.frames.pop()
                {
                    for (source, carried) in merges {
                        merge_into(&mut map, source, carried, &mut templates);
                    }
                    if let Some(rules) = rules {
                        map.shift_remove("rules");
                        match rules {
                            RootRules::Compact(rules) => builder.rules = Some(rules),
                            RootRules::Value(index, value) => {
                                map.shift_insert(index, "rules".into(), value);
                            }
                        }
                    }
                    builder.finish(Value::Object(map), anchor, None, templates, line)?;
                }
            }
            Event::Alias(id) => builder.alias(id, line)?,
            _ => {}
        }
    }
    let mut parsed = ParsedDocument::default();
    match builder.root.take() {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => parsed.root = map,
        Some(_) => {
            return Err(ConfigError::at(
                "yaml: unmarshal errors: line 1: cannot unmarshal a non-mapping node into config.RawConfig",
                1,
            ));
        }
    }
    parsed.rules = builder.rules;
    parsed.lines = builder.lines;
    parsed.anchored = builder.anchored;
    parsed.tagged = builder.tagged;
    Ok(parsed)
}

/// Moves into `templates` the paths each merge source carries under the keys it adds.
fn merge_into(map: &mut Map, source: Value, carried: Paths, templates: &mut Paths) {
    let listed = source.is_array();
    let sources = match source {
        Value::Array(items) => items,
        other => vec![other],
    };
    let mut added = HashSet::new();
    for (index, item) in sources.into_iter().enumerate() {
        if let Value::Object(inner) = item {
            for (key, value) in inner {
                if !map.contains_key(&key) {
                    added.insert((index, key.clone()));
                    map.insert(key, value);
                }
            }
        }
    }
    templates.extend(carried.into_iter().filter_map(|path| {
        let (index, rest) = match listed {
            true => (path.first()?.parse().ok()?, path.get(1..)?),
            false => (0, path.as_slice()),
        };
        added
            .contains(&(index, rest.first()?.clone()))
            .then(|| rest.to_vec())
    }));
}

/// `inner` under `key`, with `key` itself first.
fn nest(key: &str, inner: Paths) -> impl Iterator<Item = Vec<String>> {
    let key = key.to_string();
    std::iter::once(vec![key.clone()]).chain(inner.into_iter().map(move |mut path| {
        path.insert(0, key.clone());
        path
    }))
}

fn allowed_alias_ratio(decoded: usize) -> f64 {
    if decoded <= ALIAS_RATIO_LOW {
        0.99
    } else if decoded >= ALIAS_RATIO_HIGH {
        0.10
    } else {
        let span = (ALIAS_RATIO_HIGH - ALIAS_RATIO_LOW) as f64;
        0.99 - 0.89 * ((decoded - ALIAS_RATIO_LOW) as f64 / span)
    }
}

/// Mapping keys count as nodes, as go-yaml decodes them.
fn count_nodes(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(count_nodes).sum::<usize>(),
        Value::Object(map) => {
            1 + map
                .iter()
                .map(|(key, value)| count_text(key) + count_nodes(value))
                .sum::<usize>()
        }
        Value::String(text) => count_text(text),
        _ => 1,
    }
}

fn count_text(text: &str) -> usize {
    1 + text.len() / 64
}

fn charge_alias(decoded: &mut usize, aliased: &mut usize, nodes: usize, line: usize) -> Result<()> {
    *decoded = decoded.saturating_add(nodes);
    *aliased = aliased.saturating_add(nodes);
    if *aliased > ALIAS_MIN_ALIASED
        && *decoded > ALIAS_MIN_DECODED
        && *aliased as f64 / *decoded as f64 > allowed_alias_ratio(*decoded)
    {
        return Err(error_at("document contains excessive aliasing", line));
    }
    Ok(())
}

impl Builder {
    fn new(mode: ParseMode) -> Builder {
        Builder {
            frames: Vec::new(),
            anchors: HashMap::new(),
            anchored: HashSet::new(),
            decoded: 0,
            aliased: 0,
            root: None,
            rules: None,
            lines: SourceLines::default(),
            mode,
            tagged: false,
        }
    }

    fn child_text(&self) -> bool {
        match self.frames.last() {
            Some(Frame::Seq { text, .. }) => *text,
            Some(Frame::Map {
                key: Some(key),
                text,
                ..
            }) => *text || key.as_str() == "short-id",
            _ => false,
        }
    }

    fn record_key(&mut self, key: &str, line: usize) {
        if self.mode != ParseMode::Override {
            return;
        }
        let line = u32::try_from(line).unwrap_or(u32::MAX);
        let path = match self.frames.as_slice() {
            [_] => key.to_string(),
            [Frame::Map { key: Some(top), .. }, Frame::Map { .. }] => {
                format!("{}.{key}", top.as_str())
            }
            _ => return,
        };
        self.lines.keys.entry(path).or_insert(line);
    }

    fn record_line(&mut self, line: usize) {
        let line = u32::try_from(line).unwrap_or(u32::MAX);
        if self.mode == ParseMode::Override
            && let [
                Frame::Map { key: Some(top), .. },
                Frame::Map {
                    key: Some(list), ..
                },
                Frame::Seq { .. },
            ] = self.frames.as_slice()
        {
            let path = format!("{}.{}", top.as_str(), list.as_str());
            self.lines.nested.entry(path).or_default().push(line);
        }
        let target = match self.frames.as_slice() {
            [Frame::Map { key: Some(key), .. }, Frame::Seq { .. }] => match key.as_str() {
                "proxies" => &mut self.lines.proxies,
                "proxy-groups" => &mut self.lines.proxy_groups,
                "rules" => &mut self.lines.rules,
                _ => return,
            },
            [
                Frame::Map { key: Some(top), .. },
                Frame::Map {
                    key: Some(list), ..
                },
                Frame::Seq { .. },
            ] if top.as_str() == "mitm" => self
                .lines
                .mitm
                .entry(list.as_str().to_string())
                .or_default(),
            _ => return,
        };
        target.push(line);
    }

    fn expects_key(&self) -> bool {
        matches!(self.frames.last(), Some(Frame::Map { key: None, .. }))
    }

    fn require_value(&self, line: usize) -> Result<()> {
        if self.expects_key() {
            return Err(error_at("invalid map key: expected a scalar", line));
        }
        Ok(())
    }

    fn set_key(&mut self, name: Key, line: usize) {
        self.record_key(name.as_str(), line);
        if let Some(Frame::Map { key, .. }) = self.frames.last_mut() {
            *key = Some(name);
        }
    }

    fn alias(&mut self, id: usize, line: usize) -> Result<()> {
        let anchor = self
            .anchors
            .get(&id)
            .ok_or_else(|| error_at("unknown anchor referenced", line))?;
        if self.expects_key() {
            let key = anchor.value.as_str().or(anchor.scalar_spelling.as_deref());
            let key = key.ok_or_else(|| error_at("invalid map key: expected a scalar", line))?;
            charge_alias(&mut self.decoded, &mut self.aliased, count_text(key), line)?;
            self.set_key(Key::Scalar(key.to_owned()), line);
            Ok(())
        } else {
            let nodes = count_nodes(&anchor.value);
            charge_alias(&mut self.decoded, &mut self.aliased, nodes, line)?;
            let (value, templates) = (anchor.value.clone(), anchor.templates.clone());
            self.record_line(line);
            self.finish(value, 0, None, templates, line)
        }
    }

    fn finish_rules(&mut self, mut rules: RuleLines, line: usize) -> Result<()> {
        let Some(Frame::Map {
            rules: slot, key, ..
        }) = self.frames.last_mut()
        else {
            return Err(error_at("expected rules in the root mapping", line));
        };
        key.take();
        rules.shrink_to_fit();
        set_rules(slot, RootRules::Compact(rules), line)
    }

    fn scalar(
        &mut self,
        text: &str,
        style: ScalarStyle,
        anchor: usize,
        tag: Option<&Tag>,
        line: usize,
    ) -> Result<()> {
        let is_key = self.expects_key();
        self.tagged |= tag.is_some_and(|tag| {
            !tag.is_yaml_core_schema_tag("str") && !(is_key && text == "<<" && is_merge_tag(tag))
        });
        if !is_key {
            self.record_line(line);
            if anchor == 0
                && tag.is_none()
                && let Some(Frame::Seq {
                    items: Sequence::Rules(rules),
                    ..
                }) = self.frames.last_mut()
                && (style != ScalarStyle::Plain || resolve_plain_non_string(text, false).is_none())
            {
                rules.push(text);
                return Ok(());
            }
        }
        if !is_key || anchor != 0 {
            let value = resolve_scalar(text, style, tag, !is_key && self.child_text());
            let scalar_spelling = (anchor != 0 && !value.is_string()).then(|| text.to_string());
            if !is_key {
                return self.finish(value, anchor, scalar_spelling, Vec::new(), line);
            }
            self.anchors.insert(
                anchor,
                Anchor {
                    value,
                    scalar_spelling,
                    templates: Vec::new(),
                },
            );
        }
        let key = match text {
            "<<" if style == ScalarStyle::Plain && tag.is_none() => Key::Merge,
            "<<" if self.mode != ParseMode::Plain && tag.is_some_and(is_merge_tag) => {
                Key::TaggedMerge
            }
            _ => Key::Scalar(text.to_string()),
        };
        self.set_key(key, line);
        Ok(())
    }

    /// `inner` holds the template paths inside `value`, relative to it.
    fn finish(
        &mut self,
        value: Value,
        anchor: usize,
        scalar_spelling: Option<String>,
        inner: Paths,
        line: usize,
    ) -> Result<()> {
        if anchor != 0 {
            self.anchors.insert(
                anchor,
                Anchor {
                    value: value.clone(),
                    scalar_spelling,
                    templates: inner.clone(),
                },
            );
        }
        let defines = anchor != 0 || !inner.is_empty();
        let root = self.frames.len() == 1;
        match self.frames.last_mut() {
            None => {
                self.root = Some(value);
                self.anchored = inner.into_iter().collect();
            }
            Some(Frame::Seq {
                items, templates, ..
            }) => {
                if defines {
                    let index = match items {
                        Sequence::Values(items) => items.len(),
                        Sequence::Rules(prior) => prior.len(),
                    };
                    templates.extend(nest(&index.to_string(), inner));
                }
                match items {
                    Sequence::Values(items) => items.push(value),
                    Sequence::Rules(prior) => {
                        let mut expanded: Vec<Value> = prior
                            .iter()
                            .map(|line| Value::String(line.to_string()))
                            .collect();
                        expanded.push(value);
                        *items = Sequence::Values(expanded);
                    }
                }
            }
            Some(Frame::Map {
                map,
                rules,
                key,
                merges,
                templates,
                ..
            }) => match key.take() {
                Some(Key::Merge | Key::TaggedMerge)
                    if value.is_object()
                        || value
                            .as_array()
                            .is_some_and(|items| items.iter().all(Value::is_object)) =>
                {
                    if defines {
                        templates.push(Vec::new());
                    }
                    merges.push((value, inner));
                }
                Some(Key::Merge) => {
                    return Err(error_at(
                        "map merge requires map or sequence of maps as the value",
                        line,
                    ));
                }
                Some(key) => {
                    let name = match key {
                        Key::Scalar(name) => name,
                        _ => key.as_str().to_owned(),
                    };
                    if defines {
                        templates.extend(nest(&name, inner));
                    }
                    if root && name == "rules" {
                        set_rules(rules, RootRules::Value(map.len(), value), line)?;
                    } else if map.contains_key(&name) {
                        return Err(error_at("mapping key already defined", line));
                    } else {
                        map.insert(name, value);
                    }
                }
                None => return Err(error_at("invalid map key: expected a scalar", line)),
            },
        }
        Ok(())
    }
}

fn is_canonical_int(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" && text == "0" || !digits.starts_with('0'))
}

fn is_canonical_float(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let Some((whole, fraction)) = digits.split_once('.') else {
        return false;
    };
    !whole.is_empty()
        && !fraction.is_empty()
        && whole.bytes().all(|b| b.is_ascii_digit())
        && fraction.bytes().all(|b| b.is_ascii_digit())
        && (whole == "0" || !whole.starts_with('0'))
        && !fraction.ends_with('0')
}

pub fn resolve_scalar(
    text: &str,
    style: ScalarStyle,
    tag: Option<&Tag>,
    force_text: bool,
) -> Value {
    if style == ScalarStyle::Plain
        && !tag.is_some_and(|tag| tag.is_yaml_core_schema_tag("str"))
        && let Some(value) = resolve_plain_non_string(text, force_text)
    {
        return value;
    }
    Value::String(text.to_string())
}

fn resolve_plain_non_string(text: &str, force_text: bool) -> Option<Value> {
    if matches!(text, "" | "~" | "null" | "Null" | "NULL") {
        return Some(Value::Null);
    }
    if force_text {
        return None;
    }
    match text {
        "true" | "True" | "TRUE" => return Some(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Some(Value::Bool(false)),
        _ => {}
    }
    if is_canonical_int(text) {
        if let Ok(n) = text.parse::<i64>() {
            return Some(Value::Number(n.into()));
        }
        if let Ok(n) = text.parse::<u64>() {
            return Some(Value::Number(n.into()));
        }
    } else if is_canonical_float(text)
        && let Some(n) = text.parse::<f64>().ok().and_then(Number::from_f64)
    {
        return Some(Value::Number(n));
    }
    None
}

pub fn plain_resolves_to_string(text: &str) -> bool {
    resolve_plain_non_string(text, false).is_none()
}

#[cfg(test)]
mod tests;
