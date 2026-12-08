//! Subscription/profile validation, YAML/JSON projection, age decryption,
//! and pre-launch static reference checks (replacing `libgojni.so` profile symbols).

use age::armor::ArmoredReader;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

const MAX_PROFILE_BYTES: usize = 8 * 1024 * 1024;
const AGE_ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const ERR_AGE_SECRET_KEY_REQUIRED: &str = "AgeSecretKeyRequired";

const BUILTIN_RULE_TARGETS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "PASS-RULE",
    "COMPATIBLE",
    "GLOBAL",
];

fn err_json(msg: &str) -> String {
    json!({ "error": msg }).to_string()
}

pub fn strip_null_fields(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|_, v| !v.is_null());
            for v in map.values_mut() {
                strip_null_fields(v);
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                strip_null_fields(v);
            }
        }
        _ => {}
    }
}

pub fn split_rule_fields(rule: &str) -> Vec<&str> {
    let mut fields = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (idx, ch) in rule.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                fields.push(rule[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    fields.push(rule[start..].trim());
    fields
}

/// Retag large integer or `0x`-prefixed hex `short-id:` YAML scalars as quoted
/// strings so numeric short-ids are preserved losslessly.
pub fn retag_short_id(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.split_inclusive('\n').enumerate() {
        let _ = idx;
        if let Some(pos) = line.find("short-id:") {
            let prefix = &line[..pos + "short-id:".len()];
            let rest = &line[pos + "short-id:".len()..];
            let (val_part, comment_part, line_end) = split_yaml_line_tail(rest);
            let trimmed = val_part.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('"')
                && !trimmed.starts_with('\'')
                && (trimmed.starts_with("0x")
                    || trimmed.starts_with("0X")
                    || trimmed.bytes().all(|b| b.is_ascii_digit()))
            {
                let leading_ws = &val_part[..val_part.len() - val_part.trim_start().len()];
                out.push_str(prefix);
                out.push_str(leading_ws);
                out.push('"');
                out.push_str(trimmed);
                out.push('"');
                out.push_str(comment_part);
                out.push_str(line_end);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

fn split_yaml_line_tail(rest: &str) -> (&str, &str, &str) {
    let (body, line_end) = if let Some(s) = rest.strip_suffix("\r\n") {
        (s, "\r\n")
    } else if let Some(s) = rest.strip_suffix('\n') {
        (s, "\n")
    } else {
        (rest, "")
    };
    if let Some(hash_idx) = body.find(" #") {
        (&body[..hash_idx], &body[hash_idx..], line_end)
    } else {
        (body, "", line_end)
    }
}

pub fn has_age_armor_header(bytes: &[u8]) -> bool {
    bytes.starts_with(AGE_ARMOR_HEADER.as_bytes())
}

pub fn decrypt_age_bytes(ciphertext: &[u8], secret_key_text: &str) -> Result<Vec<u8>, String> {
    let trimmed_key = secret_key_text.trim();
    if trimmed_key.is_empty() {
        return Err(ERR_AGE_SECRET_KEY_REQUIRED.to_string());
    }
    let id_file = age::IdentityFile::from_buffer(std::io::Cursor::new(trimmed_key.as_bytes()))
        .map_err(|e| format!("invalid age identity: {e}"))?;
    let identities = id_file
        .into_identities()
        .map_err(|e| format!("invalid age identity: {e}"))?;
    if identities.is_empty() {
        return Err(ERR_AGE_SECRET_KEY_REQUIRED.to_string());
    }

    let decryptor = age::Decryptor::new_buffered(ArmoredReader::new(ciphertext))
        .map_err(|e| format!("age header parse error: {e}"))?;
    let mut reader = decryptor
        .decrypt(identities.iter().map(|id| id.as_ref() as &dyn age::Identity))
        .map_err(|e| format!("age decrypt error: {e}"))?;
    let mut plaintext = Vec::new();
    reader
        .by_ref()
        .take((MAX_PROFILE_BYTES + 1) as u64)
        .read_to_end(&mut plaintext)
        .map_err(|e| format!("age read error: {e}"))?;
    if plaintext.len() > MAX_PROFILE_BYTES {
        return Err("decrypted profile exceeds 8 MiB limit".to_string());
    }
    Ok(plaintext)
}

pub fn check_static_rules(
    rules: &[String],
    outbounds: &HashSet<String>,
    sub_rules: &HashSet<String>,
    rule_providers: &HashSet<String>,
) -> Result<(), String> {
    for raw_rule in rules {
        let rule = raw_rule.trim();
        if rule.is_empty() {
            continue;
        }
        let fields = split_rule_fields(rule);
        let kind = fields[0].to_ascii_uppercase();
        if kind.is_empty() {
            return Err(format!("invalid rule: {rule}"));
        }
        let target = if matches!(kind.as_str(), "MATCH" | "FINAL") {
            if fields.len() < 2 {
                return Err(format!("invalid rule: {rule}"));
            }
            fields[1]
        } else if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
            if fields.len() < 3 {
                return Err(format!("invalid rule: {rule}"));
            }
            check_logic_rule_set_providers(fields[1], rule_providers)?;
            let mut target_idx = fields.len() - 1;
            while target_idx > 2
                && matches!(
                    fields[target_idx].to_ascii_lowercase().as_str(),
                    "no-resolve" | "src"
                )
            {
                target_idx -= 1;
            }
            fields[target_idx]
        } else {
            if fields.len() < 3 {
                return Err(format!("invalid rule: {rule}"));
            }
            let payload = fields[1];
            if kind == "RULE-SET" {
                if payload.is_empty() {
                    return Err(format!("invalid rule: {rule}"));
                }
                if !rule_providers.contains(payload) {
                    return Err(format!("rule provider {payload} not found"));
                }
            } else if matches!(kind.as_str(), "GEOIP" | "GEOSITE" | "IP-ASN") && payload.is_empty() {
                return Err("missing geo rule payload".to_string());
            }
            fields[2]
        };

        if target.is_empty() {
            return Err(format!("invalid rule: {rule}"));
        }
        if kind == "SUB-RULE" {
            if !sub_rules.contains(target) {
                return Err(format!("sub-rule {target} not found"));
            }
        } else if !outbounds.contains(target) {
            return Err(format!("rule proxy {target} not found"));
        }
    }
    Ok(())
}

fn validate_json_config_references(val: &Value) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "configuration root must be a YAML mapping".to_string())?;
    let mut outbounds: HashSet<String> =
        BUILTIN_RULE_TARGETS.iter().map(|s| (*s).to_string()).collect();

    if let Some(proxies) = obj.get("proxies").and_then(Value::as_array) {
        for p in proxies {
            if let Some(name) = p.get("name").and_then(Value::as_str) {
                if !name.is_empty() {
                    outbounds.insert(name.to_string());
                }
            }
        }
    }
    if let Some(groups) = obj.get("proxy-groups").and_then(Value::as_array) {
        for g in groups {
            if let Some(name) = g.get("name").and_then(Value::as_str) {
                if !name.is_empty() {
                    outbounds.insert(name.to_string());
                }
            }
        }
    }

    let rule_providers: HashSet<String> = obj
        .get("rule-providers")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    let sub_rule_names: HashSet<String> = obj
        .get("sub-rules")
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    if let Some(rules) = obj.get("rules").and_then(Value::as_array) {
        let list: Vec<String> = rules
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        check_static_rules(&list, &outbounds, &sub_rule_names, &rule_providers)?;
    }
    if let Some(sub_map) = obj.get("sub-rules").and_then(Value::as_object) {
        for rules_val in sub_map.values() {
            if let Some(rules) = rules_val.as_array() {
                let list: Vec<String> = rules
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                check_static_rules(&list, &outbounds, &sub_rule_names, &rule_providers)?;
            }
        }
    }
    Ok(())
}

#[cfg(target_env = "ohos")]
fn parse_yaml_value_platform(text: &str) -> Result<Value, String> {
    meow_config::parse_yaml_value(text).map_err(|e| format!("{e:#}"))
}

#[cfg(not(target_env = "ohos"))]
fn parse_yaml_value_platform(text: &str) -> Result<Value, String> {
    serde_saphyr::from_str::<Value>(text).map_err(|e| format!("{e}"))
}

#[cfg(target_env = "ohos")]
fn serialize_yaml_value_platform(val: &Value) -> Result<String, String> {
    meow_config::serialize_yaml_value(val).map_err(|e| format!("{e:#}"))
}

#[cfg(not(target_env = "ohos"))]
fn serialize_yaml_value_platform(val: &Value) -> Result<String, String> {
    serde_saphyr::to_string(val).map_err(|e| format!("{e}"))
}

#[cfg(target_env = "ohos")]
fn validate_static_raw_references(raw: &meow_config::raw::RawConfig) -> Result<(), String> {
    let mut outbounds: HashSet<String> =
        BUILTIN_RULE_TARGETS.iter().map(|s| (*s).to_string()).collect();

    if let Some(proxies) = &raw.proxies {
        for p in proxies {
            if let Some(name) = p.get("name").and_then(Value::as_str) {
                if !name.is_empty() {
                    outbounds.insert(name.to_string());
                }
            }
        }
    }
    if let Some(groups) = &raw.proxy_groups {
        for g in groups {
            if !g.name.is_empty() {
                outbounds.insert(g.name.clone());
            }
        }
    }

    let rule_providers: HashSet<String> = raw
        .rule_providers
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let sub_rule_names: HashSet<String> = raw
        .sub_rules
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();

    if let Some(rules) = &raw.rules {
        check_static_rules(rules, &outbounds, &sub_rule_names, &rule_providers)?;
    }
    if let Some(sub_map) = &raw.sub_rules {
        for rules in sub_map.values() {
            check_static_rules(rules, &outbounds, &sub_rule_names, &rule_providers)?;
        }
    }
    Ok(())
}

pub fn decode_yaml(text: &str) -> String {
    if text.as_bytes().len() > MAX_PROFILE_BYTES {
        return err_json("YAML input exceeds 8 MiB limit");
    }
    let mut val = match parse_yaml_value_platform(text) {
        Ok(v) => v,
        Err(e) => return err_json(&format!("YAML parse failed: {e}")),
    };
    if val.is_null() {
        return json!({ "map": Map::<String, Value>::new() }).to_string();
    }
    if !val.is_object() {
        return err_json("YAML root must be a mapping");
    }
    strip_null_fields(&mut val);
    json!({ "map": val }).to_string()
}

pub fn prepare_profile(text: &str, runtime_document: bool) -> String {
    if text.is_empty() || text.as_bytes().len() > MAX_PROFILE_BYTES {
        return err_json("profile size out of range");
    }

    #[cfg(target_env = "ohos")]
    {
        let raw = match meow_config::parse_raw_yaml(text) {
            Ok(r) => r,
            Err(err) => {
                let msg = if runtime_document {
                    crate::meow_start_diagnostics::describe(
                        crate::meow_start_diagnostics::LOAD_CONFIG,
                        &format!("{err:#}"),
                    )
                } else {
                    format!("{err:#}")
                };
                return err_json(&msg);
            }
        };
        // Match Meow's `effective_rule_strict(raw.strict)` (omitted/true = strict;
        // explicit `strict: false` = lenient). In runtime lenient mode, Meow warns
        // and skips dangling rule targets/providers (and supports dynamic rules
        // targeting proxy-provider nodes) instead of rejecting the entire profile.
        if !runtime_document || raw.strict != Some(false) {
            if let Err(err) = validate_static_raw_references(&raw) {
                return err_json(&err);
            }
        }
        if runtime_document {
            return json!({ "yaml": text }).to_string();
        }
        let val = match parse_yaml_value_platform(text) {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        if !val.is_object() {
            return err_json("profile root must be a YAML mapping");
        }
        match serialize_yaml_value_platform(&val) {
            Ok(out) => json!({ "yaml": out }).to_string(),
            Err(e) => err_json(&e),
        }
    }

    #[cfg(not(target_env = "ohos"))]
    {
        let val = match parse_yaml_value_platform(text) {
            Ok(v) => v,
            Err(e) => return err_json(&e),
        };
        let lenient_runtime = runtime_document
            && val.get("strict").and_then(Value::as_bool) == Some(false);
        if !lenient_runtime {
            if let Err(e) = validate_json_config_references(&val) {
                return err_json(&e);
            }
        }
        if runtime_document {
            return json!({ "yaml": text }).to_string();
        }
        match serialize_yaml_value_platform(&val) {
            Ok(out) => json!({ "yaml": out }).to_string(),
            Err(e) => err_json(&e),
        }
    }
}

fn validate_yaml_document(text: &str) -> Result<(), String> {
    let retagged = retag_short_id(text);
    let val = parse_yaml_value_platform(&retagged)?;
    if !val.is_object() {
        return Err("profile is not a YAML mapping".to_string());
    }
    #[cfg(target_env = "ohos")]
    {
        meow_config::parse_raw_yaml(&retagged).map_err(|e| format!("{e:#}"))?;
    }
    Ok(())
}

pub fn validate_profile(text: &str, age_secret_key: &str, profile_path: &str) -> String {
    if profile_path.trim().is_empty() || text.is_empty() {
        return err_json("profile path or content is empty");
    }
    if text.as_bytes().len() > MAX_PROFILE_BYTES {
        return err_json("profile size out of range");
    }

    let decrypted_buf: Vec<u8>;
    let candidate_bytes: &[u8] = if has_age_armor_header(text.as_bytes()) {
        match decrypt_age_bytes(text.as_bytes(), age_secret_key) {
            Ok(plain) => {
                decrypted_buf = plain;
                &decrypted_buf
            }
            Err(err) => return err_json(&err),
        }
    } else {
        text.as_bytes()
    };

    let Ok(candidate_str) = std::str::from_utf8(candidate_bytes) else {
        return err_json("profile content is not valid UTF-8");
    };

    let converted_yaml: String;
    let final_bytes: &[u8] = match validate_yaml_document(candidate_str) {
        Ok(()) => candidate_bytes,
        Err(first_issue) => {
            let outcome = crate::sub_converter::convert(candidate_str);
            if outcome.count == 0 || outcome.yaml.trim().is_empty() {
                return err_json(&first_issue);
            }
            if validate_yaml_document(&outcome.yaml).is_err() {
                return err_json(&first_issue);
            }
            converted_yaml = outcome.yaml;
            converted_yaml.as_bytes()
        }
    };

        let err = match write_file_atomic(Path::new(profile_path), final_bytes) {
            Ok(()) => None,
            Err(e) => Some(e),
        };
        if let Some(e) = err {
            return err_json(&e);
        }
        "{}".to_string()
}

fn check_logic_rule_set_providers(expr: &str, rule_providers: &HashSet<String>) -> Result<(), String> {
    let bytes = expr.as_bytes();
    let needle = b"(RULE-SET,";
    let mut pos = 0usize;
    while pos + needle.len() <= bytes.len() {
        let mut matched = true;
        for (i, &nb) in needle.iter().enumerate() {
            let b = bytes[pos + i];
            let eq = if nb == b'(' || nb == b',' || nb == b'-' {
                b == nb
            } else {
                b.to_ascii_uppercase() == nb
            };
            if !eq {
                matched = false;
                break;
            }
        }
        if matched {
            let rest = &expr[pos + needle.len()..];
            let end = rest.find(')').unwrap_or(rest.len());
            let inner = rest[..end].trim();
            let provider = inner.split(',').next().unwrap_or("").trim();
            if provider.is_empty() {
                return Err("rule provider  not found".to_string());
            }
            if !rule_providers.contains(provider) {
                return Err(format!("rule provider {provider} not found"));
            }
            pos += needle.len() + end;
        } else {
            pos += 1;
        }
    }
    Ok(())
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create profile directory failed: {e}"))?;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::path::PathBuf::from(format!(
        "{}.{}.{}.tmp",
        target.display(),
        std::process::id(),
        nanos
    ));
    std::fs::write(&tmp, bytes).map_err(|e| format!("write profile temp failed: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename profile temp failed: {e}"));
    }
    Ok(())
}

pub fn get_profile_base(profile_path: &str) -> String {
    let bytes = match std::fs::read(profile_path) {
        Ok(b) => b,
        Err(e) => return err_json(&format!("read profile failed: {e}")),
    };
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_BYTES {
        return err_json("profile size out of range");
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return err_json("profile is not valid UTF-8");
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let retagged = retag_short_id(text);

    #[cfg(target_env = "ohos")]
    {
        let raw = match meow_config::parse_raw_yaml(&retagged) {
            Ok(r) => r,
            Err(e) => return err_json(&format!("parse profile failed: {e:#}")),
        };
        let proxies = raw.proxies.as_ref().map_or(0, Vec::len);
        let proxy_groups = raw.proxy_groups.as_ref().map_or(0, Vec::len);
        let rules = raw.rules.as_ref().map_or(0, Vec::len);
        let match_rules = raw
            .rules
            .as_deref()
            .map(collect_match_rules)
            .unwrap_or_default();
        let mut config_val = match serde_json::to_value(&raw) {
            Ok(v) => v,
            Err(e) => return err_json(&format!("serialize profile failed: {e}")),
        };
        strip_null_fields(&mut config_val);
        json!({
            "config": config_val,
            "digest": digest,
            "proxies": proxies,
            "proxyGroups": proxy_groups,
            "rules": rules,
            "matchRules": match_rules,
        })
        .to_string()
    }

    #[cfg(not(target_env = "ohos"))]
    {
        let mut config_val = match parse_yaml_value_platform(&retagged) {
            Ok(v) => v,
            Err(e) => return err_json(&format!("parse profile failed: {e}")),
        };
        if !config_val.is_object() {
            return err_json("profile root must be a YAML mapping");
        }
        strip_null_fields(&mut config_val);
        let proxies = config_val
            .get("proxies")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let proxy_groups = config_val
            .get("proxy-groups")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let rules_vec: Vec<String> = config_val
            .get("rules")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let rules = rules_vec.len();
        let match_rules = collect_match_rules(&rules_vec);
        json!({
            "config": config_val,
            "digest": digest,
            "proxies": proxies,
            "proxyGroups": proxy_groups,
            "rules": rules,
            "matchRules": match_rules,
        })
        .to_string()
    }
}

pub fn get_profile_outbounds(profile_path: &str) -> String {
    let text = match std::fs::read_to_string(profile_path) {
        Ok(s) => s,
        Err(e) => return err_json(&format!("read profile failed: {e}")),
    };
    if text.is_empty() || text.as_bytes().len() > MAX_PROFILE_BYTES {
        return err_json("profile size out of range");
    }
    let retagged = retag_short_id(&text);

    #[cfg(target_env = "ohos")]
    {
        let raw = match meow_config::parse_raw_yaml(&retagged) {
            Ok(r) => r,
            Err(e) => return err_json(&format!("parse profile failed: {e:#}")),
        };
        let proxies: Vec<Value> = raw
            .proxies
            .as_ref()
            .map(|list| {
                list.iter()
                    .filter_map(|p| {
                        let name = p.get("name").and_then(Value::as_str)?;
                        if name.is_empty() {
                            return None;
                        }
                        let ty = p.get("type").and_then(Value::as_str).unwrap_or("");
                        Some(json!({ "name": name, "type": ty }))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let groups: Vec<Value> = raw
            .proxy_groups
            .as_ref()
            .map(|list| {
                list.iter()
                    .filter(|g| !g.name.is_empty())
                    .map(|g| json!({ "name": g.name, "type": g.group_type }))
                    .collect()
            })
            .unwrap_or_default();
        json!({ "proxies": proxies, "proxy-groups": groups }).to_string()
    }

    #[cfg(not(target_env = "ohos"))]
    {
        let val = match parse_yaml_value_platform(&retagged) {
            Ok(v) => v,
            Err(e) => return err_json(&format!("parse profile failed: {e}")),
        };
        let proxies: Vec<Value> = val
            .get("proxies")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|p| {
                        let name = p.get("name").and_then(Value::as_str)?;
                        if name.is_empty() {
                            return None;
                        }
                        let ty = p.get("type").and_then(Value::as_str).unwrap_or("");
                        Some(json!({ "name": name, "type": ty }))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let groups: Vec<Value> = val
            .get("proxy-groups")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|g| {
                        let name = g.get("name").and_then(Value::as_str)?;
                        if name.is_empty() {
                            return None;
                        }
                        let ty = g.get("type").and_then(Value::as_str).unwrap_or("");
                        Some(json!({ "name": name, "type": ty }))
                    })
                    .collect()
            })
            .unwrap_or_default();
        json!({ "proxies": proxies, "proxy-groups": groups }).to_string()
    }
}

fn collect_match_rules(rules: &[String]) -> Vec<String> {
    rules
        .iter()
        .filter_map(|r| {
            let trimmed = r.trim();
            if trimmed.is_empty() {
                return None;
            }
            let head = trimmed.split(',').next().unwrap_or("").trim();
            if head.eq_ignore_ascii_case("MATCH") {
                Some(r.clone())
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_null_fields_removes_nulls_recursively() {
        let mut val = json!({
            "a": 1,
            "b": null,
            "nested": { "keep": "x", "drop": null },
            "arr": [1, null, { "y": null, "z": 2 }]
        });
        strip_null_fields(&mut val);
        assert_eq!(
            val,
            json!({
                "a": 1,
                "nested": { "keep": "x" },
                "arr": [1, null, { "z": 2 }]
            })
        );
    }

    #[test]
    fn split_rule_fields_handles_logic_parens() {
        assert_eq!(
            split_rule_fields("AND,((DOMAIN,a.com),(NETWORK,tcp)),Proxy"),
            vec!["AND", "((DOMAIN,a.com),(NETWORK,tcp))", "Proxy"]
        );
        assert_eq!(split_rule_fields("MATCH,Proxy"), vec!["MATCH", "Proxy"]);
    }

    #[test]
    fn static_rule_validation_rejects_dangling_targets_and_providers() {
        let mut outbounds = HashSet::from(["DIRECT".to_string(), "Proxy".to_string()]);
        let sub_rules = HashSet::from(["SubA".to_string()]);
        let providers = HashSet::from(["ad".to_string()]);

        assert!(check_static_rules(
            &[
                "DOMAIN-SUFFIX,example.com,Proxy".to_string(),
                "RULE-SET,ad,DIRECT".to_string(),
                "SUB-RULE,(DOMAIN,foo.com),SubA".to_string(),
                "AND,((IP-CIDR,1.1.1.1/32),(NETWORK,UDP)),DIRECT,no-resolve".to_string(),
                "OR,((DOMAIN,a.com),(DST-PORT,443)),Proxy,src,no-resolve".to_string(),
                "MATCH,Proxy".to_string(),
            ],
            &outbounds,
            &sub_rules,
            &providers
        )
        .is_ok());

        // Lenient runtime (`strict: false`) defers dangling rules to Meow's own
        // warn-and-skip admission, whereas omitted/true strict still rejects.
        let dangling_strict = prepare_profile("rules:\n  - DOMAIN,a.com,MissingGroup\n  - MATCH,DIRECT\n", true);
        assert!(dangling_strict.contains("rule proxy MissingGroup not found"));
        let dangling_lenient = prepare_profile("strict: false\nrules:\n  - DOMAIN,a.com,MissingGroup\n  - MATCH,DIRECT\n", true);
        assert!(!dangling_lenient.contains("\"error\""), "lenient runtime should pass: {dangling_lenient}");

        let err_missing_proxy = check_static_rules(
            &["MATCH,Missing".to_string()],
            &outbounds,
            &sub_rules,
            &providers,
        )
        .unwrap_err();
        assert!(err_missing_proxy.contains("rule proxy Missing not found"));

        let err_missing_rp = check_static_rules(
            &["RULE-SET,nope,Proxy".to_string()],
            &outbounds,
            &sub_rules,
            &providers,
        )
        .unwrap_err();
        assert!(err_missing_rp.contains("rule provider nope not found"));

        outbounds.insert("SubA".to_string());
        let err_missing_sub = check_static_rules(
            &["SUB-RULE,(DOMAIN,x.com),MissingSub".to_string()],
            &outbounds,
            &sub_rules,
            &providers,
        )
        .unwrap_err();
        assert!(err_missing_sub.contains("sub-rule MissingSub not found"));
    }

    #[test]
    #[allow(deprecated)]
    fn age_encrypt_armor_decrypt_roundtrip_and_missing_key() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        let secret_key = {
            use age::secrecy::ExposeSecret;
            identity.to_string().expose_secret().to_string()
        };
        let yaml = b"proxies:\n  - name: test\n    type: ss\n";
        let armored = age::encrypt_and_armor(&recipient, yaml).expect("encrypt");

        assert!(has_age_armor_header(armored.as_bytes()));
        assert_eq!(
            decrypt_age_bytes(armored.as_bytes(), "").unwrap_err(),
            ERR_AGE_SECRET_KEY_REQUIRED
        );
        let plain = decrypt_age_bytes(armored.as_bytes(), &secret_key).expect("decrypt");
        assert_eq!(plain, yaml);
    }

    #[test]
    fn decode_yaml_returns_map_or_empty_object() {
        let ok = decode_yaml("mode: rule\nempty: null\n");
        let parsed: Value = serde_json::from_str(&ok).unwrap();
        assert_eq!(parsed["map"]["mode"], "rule");
        assert!(parsed["map"].get("empty").is_none());

        let empty = decode_yaml("");
        let parsed_empty: Value = serde_json::from_str(&empty).unwrap();
        assert_eq!(parsed_empty["map"], json!({}));
    }

    #[test]
    fn get_profile_base_returns_match_rules_string_array() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "tunbox-probe-base-{}-{}.yaml",
            std::process::id(),
            nanos
        ));
        let yaml = "proxies:\n  - name: n1\n    type: ss\n    server: 1.1.1.1\n    port: 443\nrules:\n  - DOMAIN,a.com,n1\n  - MATCH,Proxy\n";
        std::fs::write(&path, yaml).unwrap();
        let raw = get_profile_base(path.to_str().unwrap());
        let _ = std::fs::remove_file(&path);
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["proxies"], 1);
        assert_eq!(parsed["rules"], 2);
        assert_eq!(parsed["matchRules"], json!(["MATCH,Proxy"]));
    }
}
