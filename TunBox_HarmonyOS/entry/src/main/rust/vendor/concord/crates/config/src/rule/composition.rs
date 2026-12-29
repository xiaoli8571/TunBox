use std::collections::HashMap;

use indexmap::IndexMap;

use super::{Cond, RuleDef};

#[derive(Debug)]
pub enum SubRuleError<'a> {
    Cycle(String),
    Unknown {
        source: &'a str,
        index: usize,
        rule: &'a RuleDef,
    },
}

/// A named sub-rule takes precedence over a proxy, which gets the caller's empty-list value.
pub fn resolve_sub_target<T>(
    list: Option<T>,
    empty: T,
    proxy_exists: impl FnOnce() -> bool,
) -> Option<T> {
    list.or_else(|| proxy_exists().then_some(empty))
}

pub fn sub_rule_section(name: &str) -> String {
    format!("sub-rules[{name}]")
}

pub fn verify_sub_rules(rules: &IndexMap<String, Vec<RuleDef>>) -> Result<(), SubRuleError<'_>> {
    enum Visit {
        Open,
        Done,
    }

    let mut visits = HashMap::new();
    let mut stack = Vec::new();
    for (root, rules_at_root) in rules {
        if visits.contains_key(root.as_str()) {
            continue;
        }
        visits.insert(root.as_str(), Visit::Open);
        stack.push((root.as_str(), rules_at_root.iter().enumerate()));
        while let Some((source, edges)) = stack.last_mut() {
            let source = *source;
            let next = edges.find(|(_, rule)| matches!(rule.cond, Cond::SubRule(_)));
            let Some((index, rule)) = next else {
                visits.insert(source, Visit::Done);
                stack.pop();
                continue;
            };
            let target = rule.target.as_str();
            match visits.get(target) {
                Some(Visit::Done) => {}
                Some(Visit::Open) => {
                    let path: Vec<&str> = stack
                        .iter()
                        .map(|(name, _)| *name)
                        .chain(std::iter::once(target))
                        .collect();
                    return Err(SubRuleError::Cycle(path.join("->")));
                }
                None => {
                    let Some(children) = rules.get(target) else {
                        return Err(SubRuleError::Unknown {
                            source,
                            index,
                            rule,
                        });
                    };
                    visits.insert(target, Visit::Open);
                    stack.push((target, children.iter().enumerate()));
                }
            }
        }
    }
    Ok(())
}
