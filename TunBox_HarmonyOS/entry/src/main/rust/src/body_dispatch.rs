//! Subscription Body Dispatch (Phase 2).
//!
//! 1:1 port of `entry/src/main/ets/commons/subscription/BodyDispatch.ets`.

use crate::uri_node_parser::{base64_decode, is_base64_text};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

pub const BODY_KIND_YAML: &str = "yaml";
pub const BODY_KIND_URI: &str = "uri";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BodyDispatchResult {
    pub kind: String,
    pub body: String,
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

pub fn classify(body: &str) -> BodyDispatchResult {
    let mut out = BodyDispatchResult {
        kind: BODY_KIND_URI.to_string(),
        body: body.to_string(),
        decoded: false,
        was_base64: false,
    };
    let re = yaml_section_regex();
    if re.is_match(body) {
        out.kind = BODY_KIND_YAML.to_string();
        return out;
    }
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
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
        out.body = decoded;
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
        let r1 = classify("proxies:\n  - {name: a, type: ss}\n");
        assert_eq!(r1.kind, BODY_KIND_YAML);
        assert!(!r1.decoded);

        let b64_yaml = STANDARD.encode("proxies:\n  - name: test\n");
        let r2 = classify(&b64_yaml);
        assert_eq!(r2.kind, BODY_KIND_YAML);
        assert!(r2.decoded);
        assert!(r2.was_base64);
        assert!(r2.body.starts_with("proxies:"));

        let b64_uri = STANDARD.encode("vless://uuid@1.2.3.4:443#A\n");
        let r3 = classify(&b64_uri);
        assert_eq!(r3.kind, BODY_KIND_URI);
        assert!(!r3.decoded);
        assert!(r3.was_base64);
        assert_eq!(r3.body, b64_uri);
    }
}
