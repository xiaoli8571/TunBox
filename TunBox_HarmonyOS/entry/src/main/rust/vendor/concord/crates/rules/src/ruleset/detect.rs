//! What a rule provider leaves out of its declaration, read from the content.

use std::borrow::Cow;

use concord_common::cidr::IpCidrSet;

use super::convert::{BareLine, YamlDocument};
use super::{
    Behavior, Body, CompileSetError, Format, ParsedRuleSet, RuleSet, RuleSetError, SetInfo,
    convert, insert_domain, lines,
};
use crate::domain_set::DomainSetBuilder;
use crate::mrs::{self, MrsPayload};
use crate::program::CompileEnv;

/// The format of the content, with the entries when telling it took reading them all.
fn read_format(bytes: &[u8]) -> Result<(Format, Option<Vec<String>>), RuleSetError> {
    if mrs::is_zstd(bytes) {
        return Ok((Format::Mrs, None));
    }
    let first = first_line(bytes);
    // An error page must not replace a working set.
    if first.as_ref().is_some_and(|line| line.starts_with('<')) {
        return Err(RuleSetError::InvalidFormat);
    }
    if lines::has_head(bytes) {
        if lines::yaml_items(bytes)?.next().is_some() {
            return Ok((Format::Yaml, None));
        }
        // A flow sequence on the lines under the head has no item lines.
        return Ok(match convert::yaml_document(bytes) {
            YamlDocument::Entries(entries) => (Format::Yaml, Some(entries)),
            _ => (Format::Yaml, None),
        });
    }
    let maps = first.is_some_and(|line| {
        line.starts_with('{')
            || line.contains(": ")
            || (line.ends_with(':') && !line.contains("::"))
    });
    if !maps {
        return Ok((Format::Text, None));
    }
    // A text list can look like a mapping too, by a `: ` in a comment mihomo does not know.
    match convert::yaml_document(bytes) {
        YamlDocument::Entries(entries) => Ok((Format::Yaml, Some(entries))),
        YamlDocument::OtherMapping => Err(RuleSetError::NoPayload),
        YamlDocument::NotMapping => Ok((Format::Text, None)),
    }
}

fn first_line(bytes: &[u8]) -> Option<Cow<'_, str>> {
    bytes
        .split(|b| *b == b'\n')
        .map(|line| {
            let line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
            line.trim_ascii()
        })
        .find(|line| {
            !(line.is_empty()
                || line.starts_with(b"#")
                || line.starts_with(b"//")
                || line.starts_with(b"---"))
        })
        .map(String::from_utf8_lossy)
}

pub(super) fn rule_set_entries(bytes: &[u8]) -> Result<(Format, Vec<String>), CompileSetError> {
    let (format, entries) = read_format(bytes).map_err(|_| CompileSetError::Invalid)?;
    if let Some(entries) = entries {
        return Ok((format, entries));
    }
    let entries = match format {
        Format::Mrs => Vec::new(),
        Format::Yaml => lines::yaml_items(bytes)
            .map_err(|_| CompileSetError::Invalid)?
            .map(Cow::into_owned)
            .collect(),
        Format::DomainSet => lines::domain_set_items(&String::from_utf8_lossy(bytes))
            .map(Cow::into_owned)
            .collect(),
        Format::Text => lines::text_items(&String::from_utf8_lossy(bytes))
            .map(str::to_string)
            .collect(),
    };
    Ok((format, entries))
}

/// Builds whichever sets the bare lines call for as it reads them; `None` at a rule line.
fn of_bare(entries: impl Iterator<Item = impl AsRef<str>>) -> Option<ParsedRuleSet> {
    let mut domains = DomainSetBuilder::new();
    let mut ips = IpCidrSet::new();
    let (mut has_domains, mut has_ips) = (false, false);
    let mut warnings = Vec::new();
    let mut count = 0usize;
    for entry in entries {
        let entry = entry.as_ref();
        match BareLine::of(entry) {
            BareLine::Rule => return None,
            BareLine::Range(ip, bits) => {
                ips.add_prefix(ip, bits);
                has_ips = true;
                count += 1;
            }
            BareLine::Domain => {
                has_domains = true;
                match insert_domain(&mut domains, entry) {
                    Some(warning) => warnings.push(warning),
                    None => count += 1,
                }
            }
        }
    }
    ips.merge();
    let body = match (has_domains, has_ips) {
        (true, false) => Body::Domain(domains.build()),
        (false, true) => Body::Ip(ips),
        (true, true) => Body::Mixed {
            domains: domains.build(),
            ips,
        },
        (false, false) => RuleSet::empty(Behavior::Classical).body,
    };
    Some(ParsedRuleSet {
        set: RuleSet {
            body,
            count,
            format: None,
        },
        warnings,
        geo_faults: Vec::new(),
    })
}

/// Reads `entries` again rather than holding them: a list can be hundreds of thousands of
/// lines.
fn of_entries<I>(entries: impl Fn() -> I, env: &CompileEnv) -> ParsedRuleSet
where
    I: Iterator,
    I::Item: AsRef<str>,
{
    of_bare(entries()).unwrap_or_else(|| match convert::classify_classical(&entries) {
        (Behavior::Classical, _) => RuleSet::from_entries(Behavior::Classical, entries(), env),
        (behavior, keys) => RuleSet::from_entries(behavior, keys, env),
    })
}

impl RuleSet {
    /// As `from_entries`; without a behavior the entries decide it.
    pub fn from_provider_entries(
        behavior: Option<Behavior>,
        entries: &[String],
        env: &CompileEnv,
    ) -> ParsedRuleSet {
        let mut parsed = match behavior {
            Some(behavior) => Self::from_entries(behavior, entries, env),
            None => of_entries(|| entries.iter(), env),
        };
        parsed.set.format = Some(Format::Yaml);
        parsed
    }

    /// As `parse_bounded`; whatever the provider did not declare is read from the content.
    pub fn parse_provider(
        behavior: Option<Behavior>,
        format: Option<Format>,
        bytes: &[u8],
        env: &CompileEnv,
        mrs_inflate_limit: u64,
    ) -> Result<ParsedRuleSet, RuleSetError> {
        let (format, entries) = match format {
            Some(format) => (format, None),
            None => read_format(bytes)?,
        };
        let behavior = behavior.or((format == Format::DomainSet).then_some(Behavior::Domain));
        let mut parsed = match (behavior, entries) {
            (Some(behavior), Some(entries)) => Self::from_entries(behavior, &entries, env),
            (Some(behavior), None) => {
                Self::parse_bounded(behavior, format, bytes, env, mrs_inflate_limit)?
            }
            (None, Some(entries)) => of_entries(|| entries.iter(), env),
            (None, None) if format == Format::Mrs => {
                let file = mrs::decode_any_bounded(bytes, mrs_inflate_limit)?;
                Self::from_mrs(file)
            }
            (None, None) if format == Format::Yaml => {
                // Finds the head once, so a missing one is reported here.
                lines::yaml_items(bytes).map(drop)?;
                of_entries(|| lines::yaml_items(bytes).into_iter().flatten(), env)
            }
            (None, None) => {
                let text = String::from_utf8_lossy(bytes);
                of_entries(|| lines::text_items(&text), env)
            }
        };
        parsed.set.format = Some(format);
        Ok(parsed)
    }

    /// The `.mrs` form of a domain set; `None` too when `from_compiled` could not read it back
    /// under `mrs_inflate_limit`.
    pub fn to_compiled(&self, mrs_inflate_limit: u64) -> Option<Vec<u8>> {
        let Body::Domain(Some(set)) = &self.body else {
            return None;
        };
        let compiled = mrs::encode(self.count as u64, &MrsPayload::Domain(set.clone()));
        mrs::decode_bounded(&compiled, mrs::MrsBehavior::Domain, mrs_inflate_limit).ok()?;
        Some(compiled)
    }

    /// What `to_compiled` wrote for `source`, standing in for a parse of it.
    pub fn from_compiled(
        compiled: &[u8],
        format: Option<Format>,
        source: &[u8],
        mrs_inflate_limit: u64,
    ) -> Option<ParsedRuleSet> {
        let format = match format {
            Some(format) => format,
            None => read_format(source).ok()?.0,
        };
        let file =
            mrs::decode_bounded(compiled, mrs::MrsBehavior::Domain, mrs_inflate_limit).ok()?;
        let mut parsed = Self::from_mrs(file);
        parsed.set.format = Some(format);
        Some(parsed)
    }
}

/// The behavior and format a provider that declares neither gets for `bytes`.
pub fn inspect_rule_set(bytes: &[u8], allow_empty: bool) -> Result<SetInfo, CompileSetError> {
    let (format, entries) = rule_set_entries(bytes)?;
    if format == Format::Mrs {
        return convert::inspect_mrs(bytes);
    }
    match convert::compile_entries(format, &entries, allow_empty) {
        Ok(compiled) => Ok(compiled.info),
        Err(CompileSetError::Mixed) => Ok(SetInfo {
            behavior: Behavior::Classical,
            format,
        }),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_common::budget::DEFAULT_MRS_INFLATE_LIMIT as LIMIT;

    use super::super::RuleSetStore;
    use super::*;
    use crate::geo::GeoStore;

    fn env() -> CompileEnv {
        CompileEnv::new(
            Arc::new(GeoStore::new(
                std::env::temp_dir().join("concord-rules-no-geo"),
            )),
            Arc::new(RuleSetStore::new()),
        )
    }

    fn read(
        behavior: Option<Behavior>,
        format: Option<Format>,
        bytes: &[u8],
    ) -> Result<ParsedRuleSet, RuleSetError> {
        RuleSet::parse_provider(behavior, format, bytes, &env(), LIMIT)
    }

    fn matches(set: &RuleSet, query: &str) -> bool {
        let geo = GeoStore::new(".");
        match query.parse() {
            Ok(ip) => set.match_ip(ip, &geo),
            Err(_) => set.match_domain(query, &geo),
        }
    }

    fn mrs_of(source: &[u8]) -> Vec<u8> {
        convert::compile_rule_set(source, false)
            .unwrap()
            .mrs
            .unwrap()
    }

    #[test]
    fn compiling_preserves_yaml_entry_boundaries() {
        let source = br#"payload:
  - kept.test
  - "bad/entry\nb.test"
"#;
        let loaded = read(None, None, source).unwrap().set;
        let compiled = read(None, None, &mrs_of(source)).unwrap().set;
        assert_eq!(loaded.count(), 1);
        assert_eq!(compiled.count(), loaded.count());
        assert!(matches(&compiled, "kept.test"));
        assert!(!matches(&compiled, "b.test"));
    }

    #[test]
    fn compilation_preserves_whitespace_in_quoted_yaml_items() {
        for item in [
            r#""\nb.test""#,
            r#""b.test\n""#,
            "' b.test'",
            "'b.test '",
            "' b.test '",
        ] {
            let source = format!("payload:\n  - kept.test\n  - {item}\n");
            let source = source.as_bytes();
            let loaded = read(None, None, source).unwrap().set;
            let compiled = read(None, None, &mrs_of(source)).unwrap().set;
            assert_eq!(loaded.count(), 1, "{item}");
            assert_eq!(compiled.count(), loaded.count(), "{item}");
            assert!(matches(&compiled, "kept.test"));
            assert!(!matches(&compiled, "b.test"));
        }
    }

    #[test]
    fn content_decides_what_a_provider_leaves_out() {
        use Behavior::{Classical, Domain, IpCidr};
        use Format::{Mrs, Text, Yaml};
        let domain_mrs = mrs_of(b"a.test\n+.b.test\n");
        let ip_mrs = mrs_of(b"10.0.0.0/8\n");
        type Case<'a> = (&'a [u8], Behavior, Format, &'a [&'a str], &'a [&'a str]);
        let cases: [Case<'_>; 18] = [
            (
                b"a.test\n+.b.test\n",
                Domain,
                Text,
                &["a.test", "x.b.test"],
                &["x.a.test"],
            ),
            (
                b"# note\n10.0.0.0/8\n1.1.1.1\n",
                IpCidr,
                Text,
                &["10.1.2.3", "1.1.1.1"],
                &["8.8.8.8"],
            ),
            (b"fe80::\n", IpCidr, Text, &["fe80::"], &["fe80::1"]),
            (b"payload:\n  - a.test\n", Domain, Yaml, &["a.test"], &[]),
            (
                b"# note\n\npayload: [a.test, b.test]\n",
                Domain,
                Yaml,
                &["a.test", "b.test"],
                &[],
            ),
            (
                br#"{"payload": ["10.0.0.0/8"]}"#,
                IpCidr,
                Yaml,
                &["10.1.1.1"],
                &[],
            ),
            (
                b"rules:\n  - DOMAIN,a.test\n  - DOMAIN-SUFFIX,b.test\n",
                Domain,
                Yaml,
                &["a.test", "x.b.test"],
                &["x.a.test"],
            ),
            (
                b"IP-CIDR,10.0.0.0/8\n",
                IpCidr,
                Text,
                &["10.1.1.1"],
                &["11.1.1.1"],
            ),
            (
                b"DOMAIN-KEYWORD,ads\nIP-CIDR,10.0.0.0/8\n",
                Classical,
                Text,
                &["my-ads.test", "10.1.1.1"],
                &["a.test", "11.1.1.1"],
            ),
            (
                b"a.test\n10.0.0.0/8\n::1\n",
                Classical,
                Text,
                &["a.test", "10.2.2.2", "::1"],
                &["b.test", "8.8.8.8"],
            ),
            (&domain_mrs, Domain, Mrs, &["x.b.test"], &["c.test"]),
            (&ip_mrs, IpCidr, Mrs, &["10.1.1.1"], &["11.1.1.1"]),
            (b"", Classical, Text, &[], &["a.test"]),
            (
                b"\xEF\xBB\xBF10.0.0.0/8\r\n1.1.1.1\r\n",
                IpCidr,
                Text,
                &["10.1.1.1", "1.1.1.1"],
                &["8.8.8.8"],
            ),
            (
                b"\xEF\xBB\xBFpayload:\r\n  - a.test\r\n",
                Domain,
                Yaml,
                &["a.test"],
                &[],
            ),
            (
                b"%YAML 1.2\n---\npayload:\n  - a.test\n",
                Domain,
                Yaml,
                &["a.test"],
                &[],
            ),
            (
                b"rules:\t# note\n  - DOMAIN,a.test\n",
                Domain,
                Yaml,
                &["a.test"],
                &[],
            ),
            (
                b"payload:\n  [a.test, b.test]\n",
                Domain,
                Yaml,
                &["a.test", "b.test"],
                &[],
            ),
        ];
        for (source, behavior, format, hits, misses) in cases {
            let shown = String::from_utf8_lossy(source);
            let set = read(None, None, source).unwrap().set;
            assert_eq!(
                (set.behavior(), set.format()),
                (behavior, Some(format)),
                "{shown}"
            );
            for query in hits {
                assert!(matches(&set, query), "{shown}: {query}");
            }
            for query in misses {
                assert!(!matches(&set, query), "{shown}: {query}");
            }
            assert_eq!(
                inspect_rule_set(source, true),
                Ok(SetInfo { behavior, format }),
                "{shown}"
            );
        }
    }

    #[test]
    fn a_list_whose_first_line_looks_like_yaml_is_still_read_as_text() {
        for source in [
            &b"; updated: 2026-01-01\nDOMAIN-SUFFIX,a.test\n"[..],
            b"DOMAIN-SUFFIX,b.test // note: x\nDOMAIN-SUFFIX,a.test\n",
        ] {
            let set = read(None, None, source).unwrap().set;
            assert_eq!(set.format(), Some(Format::Text));
            assert!(matches(&set, "x.a.test"));
            assert_eq!(
                inspect_rule_set(source, false).map(|info| info.format),
                Ok(Format::Text)
            );
        }
    }

    #[test]
    fn a_byte_order_mark_costs_a_declared_list_no_entry() {
        let set = read(
            Some(Behavior::IpCidr),
            Some(Format::Text),
            b"\xEF\xBB\xBF10.0.0.0/8\r\n",
        )
        .unwrap()
        .set;
        assert!(matches(&set, "10.1.1.1"));
    }

    #[test]
    fn a_list_with_no_usable_entry_is_reported_empty() {
        for source in [
            &b"a/b\nc/d\n"[..],
            b"payload:\n  - a/b\n",
            br#"payload:
  - "bad/entry\nb.test"
"#,
        ] {
            assert_eq!(
                convert::compile_rule_set(source, false).err(),
                Some(CompileSetError::Empty)
            );
            assert_eq!(inspect_rule_set(source, true), Err(CompileSetError::Empty));
        }
    }

    #[test]
    fn what_is_no_rule_set_is_refused() {
        for (source, error) in [
            (
                &b"<!DOCTYPE html>\n<html></html>\n"[..],
                RuleSetError::InvalidFormat,
            ),
            (br#"{"error": "not found"}"#, RuleSetError::NoPayload),
            (b"message: rate limited\n", RuleSetError::NoPayload),
            (
                b"!!merge '<<': {payload: [a.example, b.example]}",
                RuleSetError::NoPayload,
            ),
        ] {
            assert_eq!(read(None, None, source).err(), Some(error));
            assert_eq!(
                convert::compile_rule_set(source, false).err(),
                Some(CompileSetError::Invalid)
            );
            assert_eq!(
                inspect_rule_set(source, false),
                Err(CompileSetError::Invalid)
            );
        }
        assert_eq!(inspect_rule_set(b"", false), Err(CompileSetError::Empty));
    }

    #[test]
    fn a_declared_value_is_kept_and_the_other_is_read() {
        let yaml = read(Some(Behavior::Domain), None, b"payload:\n  - a.test\n").unwrap();
        assert_eq!(yaml.set.format(), Some(Format::Yaml));
        assert!(matches(&yaml.set, "a.test"));
        let text = read(Some(Behavior::Classical), None, b"DOMAIN,a.test\n").unwrap();
        assert_eq!(
            (text.set.behavior(), text.set.format()),
            (Behavior::Classical, Some(Format::Text))
        );
        let surge = read(None, Some(Format::DomainSet), b".a.test\n").unwrap();
        assert_eq!(surge.set.behavior(), Behavior::Domain);
        assert!(matches(&surge.set, "a.test"));
        let domains = mrs_of(b"a.test\n");
        assert_eq!(
            read(Some(Behavior::Classical), None, &domains).err(),
            Some(RuleSetError::InvalidFormat)
        );
        assert!(read(Some(Behavior::IpCidr), None, &domains).is_err());
    }

    #[test]
    fn a_compiled_domain_set_reads_back() {
        let source = b"+.a.test\nb.test\n";
        let parsed = read(None, None, source).unwrap();
        let compiled = parsed.set.to_compiled(LIMIT).unwrap();
        assert!(parsed.set.to_compiled(16).is_none());
        let back = RuleSet::from_compiled(&compiled, None, source, LIMIT)
            .unwrap()
            .set;
        assert_eq!(
            (back.behavior(), back.format(), back.count()),
            (Behavior::Domain, Some(Format::Text), 2)
        );
        assert!(matches(&back, "x.a.test") && matches(&back, "b.test"));
        assert!(!matches(&back, "x.b.test"));
        assert!(RuleSet::from_compiled(b"torn", None, source, LIMIT).is_none());
        assert!(
            read(None, None, b"10.0.0.0/8\n")
                .unwrap()
                .set
                .to_compiled(LIMIT)
                .is_none()
        );
    }

    #[test]
    fn an_undeclared_handle_follows_its_content() {
        let store = RuleSetStore::new();
        let handle = store.declare("any", None);
        assert!(handle.store(read(None, None, b"a.test\n").unwrap().set));
        assert!(handle.store(read(None, None, b"10.0.0.0/8\n").unwrap().set));
        assert_eq!(handle.load().behavior(), Behavior::IpCidr);
        let next = RuleSetStore::new();
        assert!(next.declare("any", None).take_from(&handle));
        assert!(!next.declare("ips", Behavior::IpCidr).take_from(&handle));
    }

    #[test]
    fn a_classical_set_cannot_name_a_set_of_undeclared_behavior() {
        let env = env();
        env.rule_sets.declare("any", None);
        env.rule_sets.declare("names", Behavior::Domain);
        let parsed = RuleSet::from_entries(
            Behavior::Classical,
            [
                "AND,((RULE-SET,any),(DOMAIN,a.test))",
                "AND,((RULE-SET,names),(DOMAIN,a.test))",
            ],
            &env,
        );
        assert_eq!(parsed.set.count(), 1);
        assert!(
            parsed.warnings[0].contains("declares behavior domain or ipcidr"),
            "{:?}",
            parsed.warnings
        );
    }
}
