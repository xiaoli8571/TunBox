//! The payload text a connection record shows for a rule.

use std::borrow::Cow;

use concord_config::rule::{Cond, NetworkKind, RuleDef, UidRange};

use crate::kind::RuleKind;

/// The payload field of a rule line, split the way mihomo splits it. Only a
/// `SUB-RULE` line reaches it with a payload that holds commas.
fn raw_payload(text: &str) -> Cow<'_, str> {
    let mut items = text.split(',').map(|part| part.trim_matches(' '));
    let first = items.next().unwrap_or_default();
    let upper;
    let kind = if first.is_ascii() {
        first
    } else {
        upper = first.to_uppercase();
        &upper
    };
    if kind.eq_ignore_ascii_case("MATCH") {
        return Cow::Borrowed("");
    }
    if kind.eq_ignore_ascii_case("SUB-RULE") {
        items.next_back();
        return Cow::Owned(items.collect::<Vec<_>>().join(","));
    }
    Cow::Borrowed(items.next().unwrap_or_default())
}

fn uids(list: &[UidRange]) -> String {
    list.iter()
        .map(|r| {
            if r.start == r.end {
                r.start.to_string()
            } else {
                format!("{}-{}", r.start, r.end)
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn part(cond: &Cond) -> String {
    format!(
        "({},{})",
        RuleKind::of(cond, false).name(),
        cond_payload(cond)
    )
}

/// The canonical payload of a condition: the top-level domain tables, the lone match
/// nodes and the children of a logic rule all read this one value.
pub(crate) fn cond_payload(cond: &Cond) -> String {
    match cond {
        Cond::GeoIp(p) | Cond::SrcGeoIp(p) => p.to_lowercase(),
        Cond::Domain(p)
        | Cond::DomainSuffix(p)
        | Cond::DomainKeyword(p)
        | Cond::DomainWildcard(p)
        | Cond::DomainRegex(p)
        | Cond::GeoSite(p)
        | Cond::IpAsn(p)
        | Cond::SrcIpAsn(p)
        | Cond::ProcessName(p)
        | Cond::ProcessPath(p)
        | Cond::ProcessNameRegex(p)
        | Cond::ProcessPathRegex(p)
        | Cond::ProcessNameWildcard(p)
        | Cond::ProcessPathWildcard(p)
        | Cond::UrlRegex(p)
        | Cond::UserAgent(p)
        | Cond::RuleSet(p)
        | Cond::Script { name: p, .. } => p.clone(),
        Cond::IpCidr(c)
        | Cond::IpCidr6(c)
        | Cond::SrcIpCidr(c)
        | Cond::IpSuffix(c)
        | Cond::SrcIpSuffix(c) => c.to_string(),
        Cond::SrcPort(r) | Cond::DstPort(r) | Cond::InPort(r) | Cond::Dscp(r) => r.text.clone(),
        Cond::Network(NetworkKind::Tcp) => "tcp".to_string(),
        Cond::Network(NetworkKind::Udp) => "udp".to_string(),
        Cond::Uid(r) => uids(r),
        Cond::InType(list) | Cond::InUser(list) | Cond::InName(list) | Cond::RematchName(list) => {
            list.join("/")
        }
        Cond::And(children) => logic(children, " && "),
        Cond::Or(children) => logic(children, " || "),
        Cond::Not(child) => format!("(!{})", part(child)),
        Cond::SubRule(child) => part(child),
        Cond::Match => String::new(),
        Cond::Flagged { cond, .. } => cond_payload(cond),
    }
}

fn logic(children: &[Cond], separator: &str) -> String {
    let parts: Vec<String> = children.iter().map(part).collect();
    format!("({})", parts.join(separator))
}

/// What `Payload()` returns for a top-level rule.
pub(crate) fn rule_payload(def: &RuleDef) -> Cow<'_, str> {
    match &def.cond {
        Cond::GeoIp(_) | Cond::SrcGeoIp(_) => raw_payload(&def.text).to_lowercase().into(),
        Cond::InType(_) => raw_payload(&def.text).to_uppercase().into(),
        Cond::IpCidr(c) | Cond::IpCidr6(c) | Cond::SrcIpCidr(c) => c.to_string().into(),
        Cond::Network(_)
        | Cond::UrlRegex(_)
        | Cond::UserAgent(_)
        | Cond::And(_)
        | Cond::Or(_)
        | Cond::Not(_)
        | Cond::Domain(_)
        | Cond::DomainSuffix(_)
        | Cond::DomainKeyword(_)
        | Cond::DomainWildcard(_)
        | Cond::DomainRegex(_)
        | Cond::ProcessNameRegex(_)
        | Cond::ProcessPathRegex(_)
        | Cond::Match => cond_payload(&def.cond).into(),
        _ => Some(raw_payload(&def.text))
            .filter(|raw| !raw.is_empty())
            .unwrap_or_else(|| cond_payload(&def.cond).into()),
    }
}

#[cfg(test)]
mod tests {
    use concord_config::rule::parse_rule;

    use super::*;

    fn payload(line: &str) -> String {
        rule_payload(&parse_rule(line).unwrap()).into_owned()
    }

    #[test]
    fn borrowed_payloads_match_split_and_join() {
        for kind in [
            "",
            "mAtCh",
            " SUB-Rule ",
            "ſUB-RULE",
            "PROCESS-NAME",
            "RULE-SET",
        ] {
            for rest in ["", ",", ", ,", ", A ", ", a , b , c ", ",\t例\t,x,,"] {
                let line = format!("{kind}{rest}");
                let items: Vec<_> = line.split(',').map(|s| s.trim_matches(' ')).collect();
                let expected = match kind.trim_matches(' ').to_uppercase().as_str() {
                    "MATCH" => String::new(),
                    "SUB-RULE" => items.get(1..items.len() - 1).unwrap_or_default().join(","),
                    _ => items.get(1).copied().unwrap_or_default().to_string(),
                };
                assert_eq!(raw_payload(&line), expected, "{line}");
            }
        }
        let mut def = parse_rule("PROCESS-NAME,Curl,DIRECT").unwrap();
        assert!(matches!(rule_payload(&def), Cow::Borrowed("Curl")));
        def.text = "UNKNOWN,,target".into();
        assert_eq!(rule_payload(&def), "Curl");
    }

    #[test]
    fn leaf_payloads_follow_mihomo() {
        assert_eq!(payload("DOMAIN,Example.COM,PROXY"), "example.com");
        assert_eq!(payload("GEOIP,CN,DIRECT,no-resolve"), "cn");
        assert_eq!(payload("GEOSITE,Category-Ads,REJECT"), "Category-Ads");
        assert_eq!(payload("IP-CIDR,192.168.1.5/24,DIRECT"), "192.168.1.5/24");
        assert_eq!(payload("IP-SUFFIX,0.0.0.1/8,DIRECT"), "0.0.0.1/8");
        assert_eq!(payload("DST-PORT,80/443,PROXY"), "80/443");
        assert_eq!(payload("NETWORK,UDP,DIRECT"), "udp");
        assert_eq!(payload("IN-TYPE,http/socks,DIRECT"), "HTTP/SOCKS");
        assert_eq!(
            payload("DOMAIN-REGEX,^a{1,3}\\.com$,DIRECT"),
            "^a{1,3}\\.com$"
        );
        assert_eq!(payload("RULE-SET,ads,REJECT"), "ads");
        assert_eq!(payload("MATCH,PROXY"), "");
        assert_eq!(payload("PROCESS-NAME,Curl,DIRECT"), "Curl");
    }

    #[test]
    fn a_classical_entry_shows_its_whole_regex() {
        use concord_config::rule::parse_entry;
        for kind in ["DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"] {
            let def = parse_entry(&format!("{kind},^a{{1,3}}$")).unwrap();
            assert_eq!(rule_payload(&def), "^a{1,3}$", "{kind}");
        }
    }

    #[test]
    fn logic_payloads_nest() {
        assert_eq!(
            payload("AND,((DOMAIN,baidu.com),(NETWORK,UDP)),DIRECT"),
            "((Domain,baidu.com) && (Network,udp))"
        );
        assert_eq!(
            payload("OR,((DOMAIN,a.com),(AND,((DOMAIN-KEYWORD,b),(NOT,((GEOIP,CN)))))),PROXY"),
            "((Domain,a.com) || (AND,((DomainKeyword,b) && (NOT,(!(GeoIP,cn))))))"
        );
        assert_eq!(payload("NOT,((DOMAIN,x.com)),REJECT"), "(!(Domain,x.com))");
    }

    #[test]
    fn sub_rule_keeps_its_condition_text() {
        assert_eq!(payload("SUB-RULE,(NETWORK,tcp),inner"), "(NETWORK,tcp)");
    }
}
