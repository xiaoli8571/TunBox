use std::borrow::Cow;
use std::collections::HashSet;

use indexmap::IndexMap;

use super::Names;
use crate::builtin::is_builtin;
use crate::error::{ConfigError, Result};
use crate::mitm::modules::Modules;
use crate::proxy::Capabilities;
use crate::report::{Cause, LoadReport};
use crate::rule::{
    Cond, RuleDef, RuleLines, SubRuleError, parse_rule, resolve_sub_target, sub_rule_section,
    verify_sub_rules,
};

enum Scope<'a> {
    Top,
    Sub(&'a str),
}

/// The profile's rules with every module's ahead of them, and its sub-rules, each line checked.
pub(super) fn checked_rules(
    rules: RuleLines,
    source_lines: &[u32],
    modules: &mut Modules,
    ctx: &RuleContext<'_>,
    report: &mut LoadReport,
) -> Result<(RuleLines, IndexMap<String, Vec<RuleDef>>)> {
    each_checked_rule(rules.iter(), source_lines, Scope::Top, ctx, report, drop)?;
    let module_ctx = RuleContext {
        refuse_unknown_scripts: true,
        ..*ctx
    };
    let rules = modules.ahead(rules, |line| {
        each_checked_rule([line], &[], Scope::Top, &module_ctx, report, drop)
    });
    let mut sub_rules = IndexMap::with_capacity(ctx.sub_rules.len());
    for (name, lines) in ctx.sub_rules {
        let mut defs = Vec::with_capacity(lines.len());
        let iter = lines.iter().map(String::as_str);
        each_checked_rule(iter, &[], Scope::Sub(name), ctx, report, |r| defs.push(r))?;
        sub_rules.insert(name.clone(), defs);
    }
    verify_sub_rules(&sub_rules).map_err(|err| match err {
        SubRuleError::Cycle(path) => {
            ConfigError::new(format!("sub-rule error: circular references [{path}]"))
        }
        SubRuleError::Unknown {
            source,
            index,
            rule,
        } => ConfigError::new(format!(
            "{}[{index}] [{rule}] error: sub-rule [{}] not found",
            sub_rule_section(source),
            rule.target
        )),
    })?;
    Ok((rules, sub_rules))
}

fn cond_types(cond: &Cond, out: &mut Vec<&'static str>) {
    cond.walk(&mut |cond| {
        if !matches!(cond, Cond::Flagged { .. }) {
            out.push(cond.type_name());
        }
    });
}

#[derive(Clone, Copy)]
pub(super) struct RuleContext<'a> {
    pub(super) names: &'a Names,
    pub(super) sub_rules: &'a IndexMap<String, Vec<String>>,
    pub(super) rule_providers: &'a HashSet<&'a str>,
    pub(super) capabilities: &'a Capabilities,
    pub(super) rule_scripts: &'a HashSet<String>,
    /// A rule naming no declared script is refused, not kept with a warning.
    pub(super) refuse_unknown_scripts: bool,
}

/// `DOMAIN` and `DOMAIN-SUFFIX` compare literally, and no host has a `*` or `+` in it.
fn is_dead_domain(cond: &Cond) -> bool {
    match cond {
        Cond::Domain(payload) | Cond::DomainSuffix(payload) => payload.contains(['*', '+']),
        _ => false,
    }
}

fn report_dead_rules(report: &mut LoadReport, path: &str, after_match: usize, dead: &[String]) {
    if after_match > 0 {
        report.info(
            "rule_unreachable",
            path,
            format!("{after_match} rules after MATCH are never reached"),
        );
    }
    if let Some(first) = dead.first() {
        let more = match dead.len() {
            1 => String::new(),
            count => format!(" and {} more", count - 1),
        };
        report.info(
            "rule_never_matches",
            path,
            format!(
                "[{first}]{more} never match: DOMAIN and DOMAIN-SUFFIX take no wildcard, \
                 use DOMAIN-WILDCARD"
            ),
        );
    }
}

fn each_checked_rule<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    source_lines: &[u32],
    scope: Scope<'_>,
    ctx: &RuleContext<'_>,
    report: &mut LoadReport,
    mut keep: impl FnMut(RuleDef),
) -> Result<()> {
    let path = match scope {
        Scope::Top => Cow::Borrowed("rules"),
        Scope::Sub(name) => Cow::Owned(sub_rule_section(name)),
    };
    let mut types: Vec<&'static str> = Vec::new();
    let mut matched = false;
    let mut after_match = 0;
    let mut dead = Vec::new();
    for (index, line) in lines.into_iter().enumerate() {
        let fail = |message: &str| {
            ConfigError::new(format!("{path}[{index}] [{line}] error: {message}"))
                .with_line(source_lines.get(index).copied())
        };
        let rule = parse_rule(line).map_err(|err| fail(&err.message()))?;
        types.clear();
        cond_types(&rule.cond, &mut types);
        if let Some(unsupported) = types
            .iter()
            .find(|t| !ctx.capabilities.rule_types.contains(t))
        {
            if *unsupported == "UID" {
                return Err(fail("uid rule not support this platform"));
            }
            return Err(fail(&format!(
                "rule type {unsupported} is not supported by this core"
            )));
        }
        let proxy = || is_builtin(&rule.target) || ctx.names.resolves(&rule.target);
        if matches!(rule.cond, Cond::SubRule(_)) {
            if let Scope::Top = scope {
                let named = ctx.sub_rules.contains_key(&rule.target).then_some(true);
                let matches_sub_rule = resolve_sub_target(named, false, proxy)
                    .ok_or_else(|| fail(&format!("sub-rule [{}] not found", rule.target)))?;
                if !matches_sub_rule {
                    report.info(
                        "rule_never_matches",
                        format!("{path}[{index}]"),
                        format!(
                            "SUB-RULE target {} is not a sub-rule, so the rule never matches",
                            rule.target
                        ),
                    );
                }
            }
        } else if !proxy() {
            return Err(fail(&format!("proxy [{}] not found", rule.target)));
        }
        let mut sets = Vec::new();
        rule.cond.rule_sets(&mut sets);
        if let Some(m) = sets.into_iter().find(|n| !ctx.rule_providers.contains(n)) {
            return Err(fail(&format!("rule set [{m}] not found")));
        }
        let mut scripts = Vec::new();
        rule.cond.scripts(&mut scripts);
        if let Some(m) = scripts.into_iter().find(|n| !ctx.rule_scripts.contains(*n)) {
            let msg = format!("rule script [{m}] not found, so the rule never matches");
            if ctx.refuse_unknown_scripts {
                return Err(fail(&msg));
            }
            report.warn(Cause::RuleUnknownScript, format!("{path}[{index}]"), msg);
        }
        if matched {
            after_match += 1;
        } else if is_dead_domain(&rule.cond) {
            dead.push(rule.text.clone());
        }
        matched |= rule.cond == Cond::Match;
        keep(rule);
    }
    report_dead_rules(report, &path, after_match, &dead);
    Ok(())
}
