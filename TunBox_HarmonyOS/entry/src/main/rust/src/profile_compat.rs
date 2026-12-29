//! Subscription/profile validation, YAML/JSON projection, age decryption,
//! and pre-launch static reference checks (replacing `libgojni.so` profile symbols).

use crate::core_bridge::MAX_PROFILE_BYTES;
use age::armor::ArmoredReader;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

const AGE_ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const ERR_AGE_SECRET_KEY_REQUIRED: &str = "AgeSecretKeyRequired";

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

pub(crate) fn parse_yaml_map(text: &str) -> Result<Map<String, Value>, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut doc = concord_config::yaml::parse_document(text).map_err(|e| e.to_string())?;
    if let Some(rules) = doc.rules.take() {
        doc.root.insert("rules".into(), Value::Array(rules.iter().map(Value::from).collect()));
    }
    Ok(doc.root)
}

pub fn decode_yaml(text: &str) -> String {
    if text.len() > MAX_PROFILE_BYTES {
        return err_json("YAML input exceeds 8 MiB limit");
    }
    let mut val = match parse_yaml_map(text) {
        Ok(v) => Value::Object(v),
        Err(e) => return err_json(&format!("YAML parse failed: {e}")),
    };
    strip_null_fields(&mut val);
    let mut reply = Map::new();
    reply.insert("map".into(), val);
    Value::Object(reply).to_string()
}

pub fn prepare_profile(text: &str, runtime_document: bool) -> String {
    if text.is_empty() || text.len() > MAX_PROFILE_BYTES {
        return err_json("profile size out of range");
    }
    if let Err(e) = validate_yaml_document(text) {
        return err_json(&e);
    }
    if runtime_document {
        return json!({ "yaml": text }).to_string();
    }
    match parse_yaml_map(text) {
        Ok(map) => {
            let mut output = String::new();
            concord_config::yaml::write_map(&mut output, &map);
            json!({ "yaml": output }).to_string()
        }
        Err(e) => err_json(&e),
    }
}

fn validate_yaml_document(text: &str) -> Result<usize, String> {
    let mut raw = concord_config::parse_raw_str(text).map_err(|e| e.to_string())?;
    // Same static count as getProfileBase, before providers are loaded.
    let count = raw.proxies.len();
    // Do not import interception directives from subscriptions.
    raw.mitm.clear();
    let opts = concord_config::LoadOptions {
        platform: concord_config::Platform::Ohos,
        ..Default::default()
    };
    concord_config::load_raw(raw, &opts).map_err(|e| e.to_string())?;
    Ok(count)
}

pub fn validate_profile(text: &str, age_secret_key: &str, profile_path: &str) -> String {
    if profile_path.trim().is_empty() || text.is_empty() {
        return err_json("profile path or content is empty");
    }
    if text.len() > MAX_PROFILE_BYTES {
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
    let (final_bytes, count) = match validate_yaml_document(candidate_str) {
        Ok(count) => (candidate_bytes, count),
        Err(first_issue) => {
            let outcome = crate::sub_converter::convert(candidate_str);
            if outcome.count == 0 || outcome.yaml.trim().is_empty() {
                return err_json(&first_issue);
            }
            // Never replace a usable profile with one that cannot be reopened.
            if outcome.yaml.len() > MAX_PROFILE_BYTES {
                return err_json("converted profile exceeds 8 MiB limit");
            }
            let Ok(count) = validate_yaml_document(&outcome.yaml) else {
                return err_json(&first_issue);
            };
            converted_yaml = outcome.yaml;
            (converted_yaml.as_bytes(), count)
        }
    };

    match write_file_atomic(Path::new(profile_path), final_bytes) {
        Ok(()) => json!({ "nodeCount": count }).to_string(),
        Err(e) => err_json(&e),
    }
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
    if let Err(e) = std::fs::write(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("write profile temp failed: {e}"));
    }
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("rename profile temp failed: {e}"));
    }
    Ok(())
}

pub fn get_profile_base(profile_path: &str) -> String {
    get_profile_with_overrides(profile_path, "")
}

// Top-level overrides replace one key at a time. The host applies the four sections
// with OHOS-specific precedence after choosing the physical network and DNS policy.
fn apply_overrides(config: &mut Value, text: &str) -> Result<Value, String> {
    use concord_config::compose::{Edit, PatchEntry, Pointer, Report, apply_patch, text_of};
    if text.trim().is_empty() { return Ok(Value::Null); }
    if text.len() > MAX_PROFILE_BYTES { return Err("override size out of range".into()); }
    let mut input = Value::Object(parse_yaml_map(text)?);
    strip_null_fields(&mut input);
    let Value::Object(mut fields) = input else { return Err("expected override mapping".into()); };
    let mut platform = Map::new();
    for key in ["dns", "sniffer", "tun", "ntp"] {
        if let Some(value) = fields.shift_remove(key) { platform.insert(key.to_string(), value); }
    }
    if !fields.is_empty() {
        let mut entries = Vec::with_capacity(fields.len());
        for (key, value) in fields {
            let path = Pointer::parse(&text_of(&[key])).map_err(|e| e.to_string())?;
            entries.push(PatchEntry { path, edit: Edit::Replace(value), condition: None });
        }
        let Value::Object(root) = config else { return Err("expected profile mapping".into()); };
        let mut doc = concord_config::yaml::ParsedDocument {root: std::mem::take(root), ..Default::default()};
        let mut report = Report::default();
        apply_patch(&mut doc, &entries, Vec::new(), &mut report).map_err(|e| e.to_string())?;
        if !report.unresolved.is_empty() { return Err("unresolved outbound in profile override".into()); }
        if let Some(rules) = doc.rules {
            doc.root.insert("rules".into(), Value::Array(rules.iter().map(Value::from).collect()));
        }
        *root = doc.root;
    }
    Ok(Value::Object(platform))
}

fn read_profile(profile_path: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    std::fs::File::open(profile_path)
        .and_then(|file| file.take((MAX_PROFILE_BYTES + 1) as u64).read_to_end(&mut bytes))
        .map_err(|e| format!("read profile failed: {e}"))?;
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_BYTES {
        return Err("profile size out of range".into());
    }
    Ok(bytes)
}

pub fn get_profile_with_overrides(profile_path: &str, overrides: &str) -> String {
    let bytes = match read_profile(profile_path) {
        Ok(b) => b,
        Err(e) => return err_json(&e),
    };
    let digest = format!("{:x}", Sha256::digest(&bytes));
    match concord_config::parse_raw(&bytes) {
        Ok(raw) => {
            // Concord's profile_base() is a summary that intentionally omits
            // proxies, groups and rule bodies. TunBox patches a runnable profile.
            let mut config_val = raw.to_json();
            if let Some(config) = config_val.as_object_mut() {
                if let Some(rules) = config.remove("rule") {
                    // RawConfig uses the legacy API key; the builder and YAML use "rules".
                    config.insert("rules".into(), rules);
                }
            }
            strip_null_fields(&mut config_val);
            let platform_overrides = match apply_overrides(&mut config_val, overrides) {
                Ok(v) => v,
                Err(e) => return err_json(&format!("profile override failed: {e}")),
            };
            let match_rules: Vec<_> = raw
                .rules
                .iter()
                .filter(|line| concord_config::is_match_rule(line))
                .collect();
            // Move the large sections rather than cloning them through json!.
            let mut reply = Map::new();
            reply.insert("config".into(), config_val);
            reply.insert("platformOverrides".into(), platform_overrides);
            reply.insert("digest".into(), digest.into());
            reply.insert("proxies".into(), raw.proxies.len().into());
            reply.insert("proxyGroups".into(), raw.proxy_groups.len().into());
            reply.insert("rules".into(), raw.rules.len().into());
            reply.insert("matchRules".into(), json!(match_rules));
            drop(raw);
            Value::Object(reply).to_string()
        }
        Err(e) => err_json(&format!("parse profile failed: {e}")),
    }
}

pub fn get_profile_outbounds(profile_path: &str) -> String {
    let bytes = match read_profile(profile_path) {
        Ok(b) => b,
        Err(e) => return err_json(&e),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return err_json("profile content is not valid UTF-8");
    };
    // Only name/type are projected. Don't materialize the detached rule list.
    let val = match concord_config::yaml::parse_document(text.strip_prefix('\u{feff}').unwrap_or(text)) {
        Ok(doc) => doc.root,
        Err(e) => return err_json(&format!("parse profile failed: {e}")),
    };
    let project = |key: &str| -> Vec<Value> {
        val.get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| {
                let name = item.get("name")?.as_str().filter(|name| !name.is_empty())?;
                let ty = item.get("type").and_then(Value::as_str).unwrap_or_default();
                Some(json!({ "name": name, "type": ty }))
            })
            .collect()
    };
    let proxies = project("proxies");
    let groups = project("proxy-groups");
    let mut reply = Map::new();
    reply.insert("proxies".into(), Value::Array(proxies));
    reply.insert("proxy-groups".into(), Value::Array(groups));
    Value::Object(reply).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validated_count_matches_stored_profile_and_failures_preserve_it() {
        let path = std::env::temp_dir().join(format!("tunbox-count-{}.yaml", std::process::id()));
        let file = path.to_str().unwrap();
        let check = |input: &str, count: usize| {
            let saved: Value = serde_json::from_str(&validate_profile(input, "", file)).unwrap();
            let previous: Value = serde_json::from_str(&get_profile_base(file)).unwrap();
            let names: Value = serde_json::from_str(&get_profile_outbounds(file)).unwrap();
            assert_eq!(saved["nodeCount"], count, "{saved}");
            assert_eq!(saved["nodeCount"], previous["proxies"]);
            assert_eq!(names["proxies"].as_array().unwrap().len(), count);
        };
        check("proxy-providers: {p: {type: inline, payload: [{name: web, type: socks5, server: 127.0.0.1, port: 1080}]}}", 0);
        check("trojan://fixture@localhost:443#A\ntrojan://fixture@localhost:444#B", 2);
        let anchored = "\u{feff}x-node: &n {type: socks5, server: 127.0.0.1, port: 1080}\nproxies: [{<<: *n, name: 香港}]\nrules: ['MATCH,香港']\n";
        check(anchored, 1);
        for bad in ["rules: ['MATCH,Missing']", AGE_ARMOR_HEADER] {
            let reply: Value = serde_json::from_str(&validate_profile(bad, "", file)).unwrap();
            assert!(reply["error"].is_string());
            assert!(reply.get("nodeCount").is_none());
            assert_eq!(std::fs::read_to_string(file).unwrap(), anchored);
        }
        std::fs::File::create(&path).unwrap().set_len((MAX_PROFILE_BYTES + 1) as u64).unwrap();
        assert!(get_profile_base(file).contains("size out of range"));
        assert!(get_profile_outbounds(file).contains("size out of range"));
        std::fs::remove_file(path).unwrap();
    }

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
    fn concord_validation_rejects_broken_refs_and_removed_relay_group() {
        for input in [
            "rules:\n  - MATCH,Missing\n",
            "strict: false\nrules:\n  - MATCH,Missing\n",
            "rules:\n  - RULE-SET,nope,DIRECT\n",
            "proxy-groups: [{name: old, type: relay, proxies: [DIRECT]}]\n",
        ] {
            let response: Value = serde_json::from_str(&prepare_profile(input, true)).unwrap();
            assert!(response["error"].is_string(), "{input}: {response}");
        }
    }

    #[test]
    fn native_mapping_keeps_short_id_and_rule_order() {
        let source = r#"proxies: [{name: a, reality-opts: {short-id: 0003}}]
rules: ["MATCH,DIRECT"]"#;
        let raw = parse_yaml_map(source).unwrap();
        assert_eq!(raw["proxies"][0]["reality-opts"]["short-id"], "0003");
        assert_eq!(raw["rules"][0], "MATCH,DIRECT");
    }

    #[test]
    fn age_encrypt_armor_decrypt_roundtrip_and_missing_key() {
        let identity = age::pq::Identity::generate();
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
    fn concord_compose_replaces_only_selected_keys_and_preserves_rules() {
        let mut base = json!({"mode":"rule", "hosts":{"old":"1.1.1.1"}, "rules":["DOMAIN,a.test,DIRECT","MATCH,Proxy"],
            "proxy-groups":[{"name":"Proxy","type":"select","proxies":["DIRECT"]}],
            "proxy-providers":{"p":{"type":"inline"}}, "dns":{"enable":true}});
        let platform = apply_overrides(&mut base, "hosts: {new: 8.8.8.8}\nmode: global\ndns: {enable: false}\nmeta/~: true\ntun: {mtu: 1400}\n").unwrap();
        assert_eq!(base["rules"], json!(["DOMAIN,a.test,DIRECT","MATCH,Proxy"]));
        assert_eq!(base["proxy-providers"]["p"]["type"], "inline");
        assert_eq!(base["hosts"], json!({"new":"8.8.8.8"}));
        assert_eq!(base["mode"], "global");
        assert_eq!(base["meta/~"], true);
        assert_eq!(base["dns"]["enable"], true);
        assert_eq!(platform["dns"]["enable"], false);
        assert_eq!(platform["tun"]["mtu"], 1400);
        apply_overrides(&mut base, "rules: ['DOMAIN,b.test,Proxy','MATCH,DIRECT']").unwrap();
        assert_eq!(base["rules"], json!(["DOMAIN,b.test,Proxy","MATCH,DIRECT"]));
        assert!(apply_overrides(&mut base, "rules: not-a-list").is_err());
    }

    #[test]
    fn get_profile_base_keeps_bulk_sections_for_the_runtime_builder() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "tunbox-probe-base-{}-{}.yaml",
            std::process::id(),
            nanos
        ));
        let yaml = r#"x-proxy: &node {type: socks5, server: 127.0.0.1, port: 1080}
proxies:
  - {<<: *node, name: '香港 | 测试'}
proxy-providers:
  local: {type: inline, payload: [{<<: *node, name: provider-node}]}
proxy-groups:
  - {name: Proxy, type: select, proxies: ['香港 | 测试'], use: [local]}
sub-rules:
  nested: ['MATCH,Proxy']
rules:
  - DOMAIN,a.example,Proxy
  - MATCH,Proxy
"#;
        std::fs::write(&path, yaml).unwrap();
        let raw = get_profile_base(path.to_str().unwrap());
        let _ = std::fs::remove_file(&path);
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["proxies"], 1);
        assert_eq!(parsed["proxyGroups"], 1);
        assert_eq!(parsed["rules"], 2);
        assert_eq!(parsed["matchRules"], json!(["MATCH,Proxy"]));
        let config = &parsed["config"];
        assert_eq!(config["proxies"][0]["server"], "127.0.0.1");
        assert_eq!(config["proxies"][0]["name"], "香港 | 测试");
        assert_eq!(config["proxy-groups"][0]["proxies"], json!(["香港 | 测试"]));
        assert_eq!(config["proxy-providers"]["local"]["payload"][0]["name"], "provider-node");
        assert_eq!(config["sub-rules"]["nested"], json!(["MATCH,Proxy"]));
        assert_eq!(config["rules"], json!(["DOMAIN,a.example,Proxy", "MATCH,Proxy"]));
        assert!(config.get("rule").is_none(), "TunBox composes only the rules key");
        let runtime = serde_json::to_string(config).unwrap();
        let reparsed = concord_config::parse_raw_str(&runtime).unwrap();
        assert_eq!(reparsed.proxies.len(), 1);
        assert_eq!(reparsed.proxy_groups.len(), 1);
        assert_eq!(reparsed.rules.iter().last(), Some("MATCH,Proxy"));
        validate_yaml_document(&runtime).unwrap();
    }
}
