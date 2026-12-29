use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::raw::parse_raw_with_key;

#[derive(Clone, Debug, PartialEq)]
pub struct ProfileBase {
    pub config: Value,
    pub digest: String,
    pub match_rules: Vec<String>,
    pub proxies: usize,
    pub proxy_groups: usize,
    pub rules: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileOutbound {
    pub name: String,
    pub kind: String,
}

pub fn is_match_rule(rule: &str) -> bool {
    let kind = rule.split(',').next().unwrap_or_default();
    kind.trim_matches(|c: char| c.is_whitespace())
        .eq_ignore_ascii_case("MATCH")
}

pub fn profile_base(bytes: &[u8], age_secret_key: Option<&str>) -> Result<ProfileBase> {
    let digest = hex::encode(Sha256::digest(bytes));
    let raw = parse_raw_with_key(bytes, age_secret_key)?;
    Ok(ProfileBase {
        digest,
        match_rules: raw
            .rules
            .iter()
            .filter(|rule| is_match_rule(rule))
            .map(str::to_string)
            .collect(),
        proxies: raw.proxies.len(),
        proxy_groups: raw.proxy_groups.len(),
        rules: raw.rules.len(),
        config: raw.to_json_light(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::raw::{parse_raw_str, raw_to_yaml};

    const BASE: &str = r#"x-defaults: &socks {type: socks5, server: 127.0.0.1, port: 1080}
mixed-port: 7000
dns:
  enable: true
  nameserver: [223.5.5.5]
proxies:
  - {<<: *socks, name: a}
proxy-groups:
  - {name: g, type: select, proxies: [a]}
sub-rules:
  sub: ["MATCH,g"]
rules:
  - DOMAIN-SUFFIX,example.com,g
  - match,DIRECT
  - MATCH,g
"#;

    #[test]
    fn base_leaves_the_bulk_sections_out_and_counts_them() {
        let base = profile_base(BASE.as_bytes(), None).unwrap();
        for key in ["proxies", "proxy-groups", "rule", "sub-rules"] {
            assert_eq!(base.config[key], Value::Null, "{key}");
        }
        assert_eq!(base.config["mixed-port"], 7000);
        assert_eq!(base.config["dns"]["enable"], true);
        assert_eq!((base.proxies, base.proxy_groups, base.rules), (1, 1, 3));
        assert_eq!(base.match_rules, ["match,DIRECT", "MATCH,g"]);
        assert_eq!(base.digest, hex::encode(Sha256::digest(BASE.as_bytes())));
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_the_first_key() {
        let profile =
            "\u{feff}proxies:\n  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}\n";
        assert_eq!(
            parse_raw_with_key(profile.as_bytes(), None)
                .unwrap()
                .proxies
                .len(),
            1
        );
    }

    #[test]
    fn match_rules_are_found_by_their_first_field() {
        assert!(is_match_rule(" match ,DIRECT"));
        assert!(!is_match_rule("DOMAIN,match,DIRECT"));
    }

    #[test]
    fn raw_to_yaml_strips_templates_and_round_trips_del_and_long_keys() {
        let long_key = "x".repeat(1030);
        let profile = format!(
            "x-tpl: &tpl\n  nameserver: [1.1.1.1]\ndns.x-dns-tpl: keep-top\ndns:\n  x-dns-tpl: &d [8.8.8.8]\n  <<: *tpl\n  fallback: *d\nexperimental:\n  x-exp-tpl: &exp true\n  dialer-ip4p-convert: *exp\nfoo: \"bar\\x7fbaz\"\n? {long_key}\n: ok\n"
        );
        let again = parse_raw_str(&raw_to_yaml(&parse_raw_str(&profile).unwrap())).unwrap();
        assert_eq!(again.dns()["nameserver"], json!(["1.1.1.1"]));
        assert_eq!(again.dns()["fallback"], json!(["8.8.8.8"]));
        assert!(
            !again.dns().contains_key("x-dns-tpl"),
            "nested dns template must be stripped"
        );
        assert_eq!(again.extra["dns.x-dns-tpl"], json!("keep-top"));
        assert_eq!(again.experimental["dialer-ip4p-convert"], json!(true));
        assert!(
            !again.experimental.contains_key("x-exp-tpl"),
            "experimental template must be stripped"
        );
        assert_eq!(again.extra["foo"], json!("bar\x7fbaz"));
        assert_eq!(again.extra[&long_key], json!("ok"));
        let reported = again.report.read(crate::Platform::TARGET);
        let unknown: Vec<&str> = reported
            .iter()
            .filter(|w| w.code() == "unknown_key")
            .map(|w| w.path())
            .collect();
        assert!(
            !unknown.contains(&"x-tpl"),
            "top-level template must not survive a round trip: {unknown:?}"
        );
        assert!(
            unknown.contains(&"dns.x-dns-tpl")
                && unknown.contains(&"foo")
                && unknown.contains(&long_key.as_str())
        );
    }
}
