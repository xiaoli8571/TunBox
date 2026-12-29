//! `rule_set.compile` and `rule_set.dump`: text or YAML to `.mrs`, and `.mrs` back to text.

use std::borrow::Cow;
use std::net::IpAddr;

use concord_common::budget::{BudgetExceeded, ByteBudget, DEFAULT_MRS_INFLATE_LIMIT};
use concord_common::cidr::{IpCidrSet, parse_prefix};
use serde_json::Value;

use super::{Behavior, Format, insert_domain, lines};
use crate::domain_set::DomainSetBuilder;
use crate::error::FormatError;
use crate::mrs::{self, Mrs, MrsBehavior, MrsPayload};

const MRS_CANDIDATES: [(Behavior, MrsBehavior); 2] = [
    (Behavior::Domain, MrsBehavior::Domain),
    (Behavior::IpCidr, MrsBehavior::IpCidr),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetInfo {
    pub behavior: Behavior,
    pub format: Format,
}

#[derive(Debug)]
pub struct CompiledRuleSet {
    pub info: SetInfo,
    /// The `.mrs` bytes to write beside the source; `None` when the set stays as it is.
    pub mrs: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CompileSetError {
    #[error("rule set has no usable entries")]
    Empty,
    #[error("rule set mixes domains and IP ranges")]
    Mixed,
    #[error("rule set is not a readable mrs file")]
    Invalid,
    #[error("rule set exceeds size limit: {0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
}

impl CompileSetError {
    pub fn code(self) -> &'static str {
        match self {
            CompileSetError::Empty => "rule_set_empty",
            CompileSetError::Mixed => "rule_set_mixed",
            CompileSetError::Invalid => "rule_set_invalid",
            CompileSetError::Budget(_) => "rule_set_too_large",
        }
    }
}

fn yaml_string_list(value: &Value) -> Option<Option<Vec<String>>> {
    match value {
        Value::Null => Some(None),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::String(text) => Some(text.clone()),
                Value::Number(num) => Some(num.to_string()),
                Value::Bool(flag) => Some(flag.to_string()),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .map(Some),
        _ => None,
    }
}

pub(super) enum YamlDocument {
    Entries(Vec<String>),
    /// A mapping with no list under `payload` or `rules`.
    OtherMapping,
    NotMapping,
}

pub(super) fn yaml_document(buf: &[u8]) -> YamlDocument {
    let Some(parsed) = std::str::from_utf8(buf)
        .ok()
        .and_then(|text| concord_config::yaml::parse_document_plain(lines::unmarked(text)).ok())
    else {
        return YamlDocument::NotMapping;
    };
    let payload = match parsed.root.get("payload") {
        Some(value) => yaml_string_list(value),
        None => Some(None),
    };
    let rules = match parsed.root.get("rules") {
        Some(value) => yaml_string_list(value),
        None => Some(None),
    };
    match (payload, rules) {
        (Some(payload), Some(rules)) if payload.is_some() || rules.is_some() => {
            YamlDocument::Entries(
                [payload, rules]
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|entry| entry.trim().to_string())
                    .filter(|entry| !entry.is_empty())
                    .collect(),
            )
        }
        _ => YamlDocument::OtherMapping,
    }
}

/// What a line is in a list that declares no behavior.
pub(super) enum BareLine {
    Rule,
    Range(IpAddr, u8),
    Domain,
}

impl BareLine {
    pub(super) fn of(entry: &str) -> BareLine {
        if entry.contains(',') {
            BareLine::Rule
        } else if let Some((ip, bits)) = parse_prefix(entry) {
            BareLine::Range(ip, bits)
        } else if let Ok(ip) = entry.parse::<IpAddr>() {
            BareLine::Range(ip, if ip.is_ipv4() { 32 } else { 128 })
        } else {
            BareLine::Domain
        }
    }
}

/// A bare address as the prefix an IP set takes.
pub(super) fn as_prefix(entry: &str) -> Cow<'_, str> {
    if entry.contains('/') {
        return entry.into();
    }
    match entry.parse::<IpAddr>() {
        Ok(ip) => format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }).into(),
        Err(_) => entry.into(),
    }
}

/// Whether bare lines hold domains, IP ranges, or both; `None` when a line is a rule.
pub(super) fn bare_kinds(
    entries: impl IntoIterator<Item = impl AsRef<str>>,
) -> Option<(bool, bool)> {
    let (mut domains, mut cidrs) = (false, false);
    for entry in entries {
        match BareLine::of(entry.as_ref()) {
            BareLine::Rule => return None,
            BareLine::Range(..) => cidrs = true,
            BareLine::Domain => domains = true,
        }
    }
    Some((domains, cidrs))
}

fn plain_domain(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('.') && !value.contains(['+', '*', '/'])
}

/// The set a rule line fits in if every line fits the same one, and its entry there.
fn narrow(line: &str) -> Option<(Behavior, bool, &str)> {
    let (rule_type, value) = line.split_once(',')?;
    if value.contains(',') {
        return None;
    }
    let (rule_type, value) = (rule_type.trim(), value.trim());
    let is = |name: &str| rule_type.eq_ignore_ascii_case(name);
    if (is("DOMAIN") || is("DOMAIN-SUFFIX")) && plain_domain(value) {
        Some((Behavior::Domain, is("DOMAIN-SUFFIX"), value))
    } else if (is("IP-CIDR") || is("IP-CIDR6")) && parse_prefix(value).is_some() {
        Some((Behavior::IpCidr, false, value))
    } else {
        None
    }
}

/// A list of rule lines as the narrowest set that holds it, with that set's entries.
pub(super) fn classify_classical<I>(lines: impl Fn() -> I) -> (Behavior, Vec<String>)
where
    I: Iterator,
    I::Item: AsRef<str>,
{
    let classical = (Behavior::Classical, Vec::new());
    let mut found = None;
    for line in lines() {
        let Some((behavior, ..)) = narrow(line.as_ref()) else {
            return classical;
        };
        if found.replace(behavior).is_some_and(|old| old != behavior) {
            return classical;
        }
    }
    let entries = lines()
        .filter_map(|line| {
            let (_, suffix, value) = narrow(line.as_ref())?;
            Some(if suffix {
                format!("+.{value}")
            } else {
                value.to_string()
            })
        })
        .collect();
    (found.unwrap_or(Behavior::Domain), entries)
}

pub(super) fn classify(entries: &[String]) -> Result<(Behavior, Vec<String>), CompileSetError> {
    if entries.is_empty() {
        return Err(CompileSetError::Empty);
    }
    match bare_kinds(entries) {
        None => Ok(classify_classical(|| entries.iter())),
        Some((_, false)) => Ok((Behavior::Domain, entries.to_vec())),
        Some((false, true)) => Ok((
            Behavior::IpCidr,
            entries
                .iter()
                .map(|entry| as_prefix(entry).into_owned())
                .collect(),
        )),
        Some((true, true)) => Err(CompileSetError::Mixed),
    }
}

fn encode_keys(behavior: Behavior, keys: &[String]) -> Result<Vec<u8>, CompileSetError> {
    match behavior {
        Behavior::Domain => {
            let mut builder = DomainSetBuilder::new();
            let mut count = 0u64;
            for line in keys {
                if insert_domain(&mut builder, line).is_none() {
                    count += 1;
                }
            }
            let set = builder.build().ok_or(CompileSetError::Empty)?;
            Ok(mrs::encode(count, &MrsPayload::Domain(set)))
        }
        Behavior::IpCidr => {
            let mut set = IpCidrSet::new();
            let mut count = 0u64;
            for line in keys {
                if set.add_str(line) {
                    count += 1;
                }
            }
            if count == 0 {
                return Err(CompileSetError::Empty);
            }
            set.merge();
            Ok(mrs::encode(count, &MrsPayload::IpCidr(set)))
        }
        Behavior::Classical => Err(CompileSetError::Empty),
    }
}

pub fn compile_rule_set(buf: &[u8], allow_empty: bool) -> Result<CompiledRuleSet, CompileSetError> {
    let (format, entries) = super::detect::rule_set_entries(buf)?;
    if format == Format::Mrs {
        return Ok(CompiledRuleSet {
            info: inspect_mrs(buf)?,
            mrs: None,
        });
    }
    compile_entries(format, &entries, allow_empty)
}

pub(super) fn inspect_mrs(buf: &[u8]) -> Result<SetInfo, CompileSetError> {
    for (behavior, mrs_behavior) in MRS_CANDIDATES {
        match nonempty_mrs(buf, mrs_behavior) {
            Ok(_) => {
                return Ok(SetInfo {
                    behavior,
                    format: Format::Mrs,
                });
            }
            Err(FormatError::Budget(exceeded)) => return Err(exceeded.into()),
            Err(FormatError::Message(_)) => {}
        }
    }
    Err(CompileSetError::Invalid)
}

pub(super) fn compile_entries(
    format: Format,
    entries: &[String],
    allow_empty: bool,
) -> Result<CompiledRuleSet, CompileSetError> {
    if entries.is_empty() && allow_empty {
        return Ok(CompiledRuleSet {
            info: SetInfo {
                behavior: Behavior::Classical,
                format,
            },
            mrs: None,
        });
    }
    let (behavior, keys) = classify(entries)?;
    let info = SetInfo { behavior, format };
    if behavior == Behavior::Classical {
        return Ok(CompiledRuleSet { info, mrs: None });
    }
    Ok(CompiledRuleSet {
        info,
        mrs: Some(encode_keys(behavior, &keys)?),
    })
}

fn bare(key: &str) -> &str {
    key.strip_prefix('.').unwrap_or(key)
}

fn group_domains(keys: &mut Vec<String>) {
    keys.sort_by(|left, right| bare(left).cmp(bare(right)));
    let mut index = 0;
    while let Some([first, second]) = keys.get_mut(index..index + 2) {
        if bare(first) == bare(second) {
            *first = format!("+.{}", bare(first));
            second.clear();
            index += 1;
        }
        index += 1;
    }
    keys.retain(|key| !key.is_empty());
    keys.sort();
}

fn nonempty_mrs(buf: &[u8], behavior: MrsBehavior) -> Result<Mrs, FormatError> {
    match mrs::decode(buf, behavior)? {
        Mrs { count: 0, .. } => Err(FormatError::new("empty rule")),
        file => Ok(file),
    }
}

pub(super) fn mrs_text(buf: &[u8], kind: MrsBehavior, limit: u64) -> Result<String, FormatError> {
    let file = nonempty_mrs(buf, kind)?;
    // Two stored patterns can become one output line when an exact and a suffix rule combine.
    let mut budget = ByteBudget::new(match kind {
        MrsBehavior::Domain => limit.saturating_mul(2),
        MrsBehavior::IpCidr => limit,
    });
    let mut lines = Vec::new();
    let mut append = |key: &str| -> Result<(), BudgetExceeded> {
        budget
            .charge_usize(key.len() + 1)
            .map(|()| lines.push(key.to_owned()))
    };
    let size = match &file.payload {
        MrsPayload::Domain(set) => {
            let mut result = Ok(());
            set.foreach(|key| {
                result = append(key);
                result.is_ok()
            });
            result?;
            group_domains(&mut lines);
            let mut output = ByteBudget::new(limit);
            lines
                .iter()
                .try_for_each(|line| output.charge_usize(line.len() + 1))?;
            output.used()
        }
        MrsPayload::IpCidr(set) => {
            set.try_prefixes(|(ip, bits)| append(&format!("{ip}/{bits}")))?;
            budget.used()
        }
    };
    let mut text = String::new();
    text.try_reserve_exact(concord_common::budget::check_slice_len(size, limit)?)
        .map_err(|err| FormatError::new(err.to_string()))?;
    text.extend(lines.iter().flat_map(|line| [line.as_str(), "\n"]));
    Ok(text)
}

/// The text of an `.mrs` file. On failure, the error of each behavior tried.
pub fn dump_mrs(buf: &[u8]) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    for (_, behavior) in MRS_CANDIDATES {
        match mrs_text(buf, behavior, DEFAULT_MRS_INFLATE_LIMIT) {
            Ok(text) => return Ok(text),
            Err(err) => errors.push(err.to_string()),
        }
    }
    Err(errors)
}
