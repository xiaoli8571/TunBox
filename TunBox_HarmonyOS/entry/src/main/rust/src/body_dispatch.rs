//! Subscription Body Dispatch (Phase 2).
//!
//! 1:1 port of `entry/src/main/ets/commons/subscription/BodyDispatch.ets`.

use crate::uri_node_parser::{base64_decode, is_base64_text};
use regex::Regex;
use serde::Serialize;
use std::borrow::Cow;
use std::sync::OnceLock;

pub const BODY_KIND_YAML: &str = "yaml";
pub const BODY_KIND_URI: &str = "uri";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BodyDispatchResult<'a> {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<Cow<'a, str>>,
    pub decoded: bool,
    pub was_base64: bool,
}

fn yaml_section_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // INFALLIBLE: static regex literal verified at compile/test time.
        Regex::new(r"(?m)^(?:\u{FEFF})?(?:proxies|proxy-groups|proxy-providers)[ \t\f\v\r]*:")
            .unwrap_or_else(|_| unreachable!())
    })
}

// Legacy one-argument callers receive the full body. ArkTS already holds the
// input, so it requests only changes: a decoded YAML document or no body field.
pub fn classify_json(body: &str, changes_only: bool) -> String {
    serde_json::to_string(&classify(body, changes_only)).unwrap_or_default()
}

fn classify(body: &str, changes_only: bool) -> BodyDispatchResult<'_> {
    let mut out = BodyDispatchResult {
        kind: BODY_KIND_URI.to_string(),
        body: (!changes_only).then_some(Cow::Borrowed(body)),
        decoded: false,
        was_base64: false,
    };
    let re = yaml_section_regex();
    if re.is_match(body) {
        out.kind = BODY_KIND_YAML.to_string();
        return out;
    }
    // Skip Base64 scanning/allocation for links and configuration documents.
    if body.contains(':') {
        return out;
    }
    let compact: Cow<'_, str> = if body.contains(char::is_whitespace) {
        Cow::Owned(body.chars().filter(|c| !c.is_whitespace()).collect())
    } else {
        Cow::Borrowed(body)
    };
    if compact.is_empty() || !is_base64_text(&compact) {
        return out;
    }
    out.was_base64 = true;
    let decoded = base64_decode(&compact);
    if decoded.is_empty() {
        return out;
    }
    if re.is_match(&decoded) {
        out.kind = BODY_KIND_YAML.to_string();
        out.decoded = true;
        out.body = Some(Cow::Owned(decoded));
        return out;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    #[test]
    fn classifies_plain_yaml_b64_yaml_and_uri() {
        let r1 = classify("proxies:\n  - {name: a, type: ss}\n", false);
        assert_eq!(r1.kind, BODY_KIND_YAML);
        assert!(!r1.decoded);

        let b64_yaml = STANDARD.encode("proxies:\n  - name: test\n");
        let r2 = classify(&b64_yaml, false);
        assert_eq!(r2.kind, BODY_KIND_YAML);
        assert!(r2.decoded);
        assert!(r2.was_base64);
        assert!(r2.body.unwrap().starts_with("proxies:"));

        let b64_uri = STANDARD.encode("vless://uuid@1.2.3.4:443#A\n");
        let r3 = classify(&b64_uri, false);
        assert_eq!(r3.kind, BODY_KIND_URI);
        assert!(!r3.decoded);
        assert!(r3.was_base64);
        assert_eq!(r3.body.unwrap(), b64_uri);
        for input in ["proxies: []", "ss://test", &b64_uri, "", &b64_yaml] {
            let mut compact: serde_json::Value = serde_json::from_str(&classify_json(input, true)).unwrap();
            let legacy: serde_json::Value = serde_json::from_str(&classify_json(input, false)).unwrap();
            if !compact["decoded"].as_bool().unwrap() {
                assert!(compact.get("body").is_none());
                compact["body"] = input.into();
            }
            assert_eq!(compact, legacy);
        }
    }
}
