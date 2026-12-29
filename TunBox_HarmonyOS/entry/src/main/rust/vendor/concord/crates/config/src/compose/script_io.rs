use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::rule::RuleLines;
use crate::yaml::ParsedDocument;

/// Containers a script may count on, each one that a load reads the same whether it is missing
/// or empty. `mesh` is not among them: its presence alone joins a network.
const CONTAINERS: [(&str, bool); 11] = [
    ("proxies", true),
    ("proxy-groups", true),
    ("rules", true),
    ("proxy-providers", false),
    ("rule-providers", false),
    ("dns", false),
    ("tun", false),
    ("sniffer", false),
    ("ntp", false),
    ("hosts", false),
    ("profile", false),
];

fn empty(list: bool) -> Value {
    if list {
        Value::Array(Vec::new())
    } else {
        Value::Object(Map::new())
    }
}

/// The document as the JSON a profile script's `main` takes: what the source wrote, its rules
/// as a list, and the containers it left out as empty ones.
pub fn script_input(document: &ParsedDocument) -> Result<String> {
    let mut out = String::from("{");
    let mut first = true;
    let mut entry = |out: &mut String, key: &str, value: &Value| -> Result<()> {
        if !first {
            out.push(',');
        }
        first = false;
        out.push_str(&serde_json::to_string(key)?);
        out.push(':');
        out.push_str(&serde_json::to_string(value)?);
        Ok(())
    };
    for (key, value) in &document.root {
        let missing = value.is_null() && CONTAINERS.iter().any(|(name, _)| name == key);
        if !missing {
            entry(&mut out, key, value)?;
        }
    }
    if let Some(lines) = &document.rules {
        let items = lines
            .iter()
            .map(|line| Value::String(line.to_string()))
            .collect();
        entry(&mut out, "rules", &Value::Array(items))?;
    }
    for (key, list) in CONTAINERS {
        let given = document.root.get(key).is_some_and(|value| !value.is_null());
        if !given && !(key == "rules" && document.rules.is_some()) {
            entry(&mut out, key, &empty(list))?;
        }
    }
    out.push('}');
    Ok(out)
}

pub fn script_output(text: &str) -> Result<ParsedDocument> {
    let Value::Object(mut root) = serde_json::from_str(text)? else {
        return Err(ConfigError::new(
            "the script did not return a configuration object",
        ));
    };
    let rules = match root.get("rules") {
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => {
            let lines: RuleLines = items.iter().filter_map(Value::as_str).collect();
            root.shift_remove("rules");
            Some(lines)
        }
        _ => None,
    };
    Ok(ParsedDocument {
        root,
        rules,
        ..ParsedDocument::default()
    })
}
