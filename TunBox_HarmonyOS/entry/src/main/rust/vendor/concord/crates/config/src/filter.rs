use std::ops::Range;

use concord_common::budget::ByteBudget;

use crate::error::{ConfigError, Result};

#[derive(Clone, Debug)]
pub enum Matcher {
    Plain(regex::Regex),
    Fancy(fancy_regex::Regex),
}

impl Matcher {
    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Matcher::Plain(re) => re.is_match(text),
            Matcher::Fancy(re) => re.is_match(text).unwrap_or(false),
        }
    }

    pub(crate) fn compile_replacement(&self, template: &str) -> Result<CompiledReplacement> {
        let names: Vec<Option<&str>> = match self {
            Matcher::Plain(re) => re.capture_names().collect(),
            Matcher::Fancy(re) => re.capture_names().collect(),
        };
        let mut slot_map: Vec<usize> = names
            .iter()
            .enumerate()
            .filter_map(|(i, n)| n.is_none().then_some(i))
            .collect();
        let named: Vec<(&str, usize)> = names
            .into_iter()
            .enumerate()
            .filter_map(|(i, n)| n.map(|n| (n, i)))
            .collect();
        slot_map.extend(named.iter().map(|(_, i)| *i));
        let parts = parse_replacement(template, &slot_map, |name| {
            named.iter().find_map(|(n, i)| (*n == name).then_some(*i))
        })?;
        Ok(CompiledReplacement { parts })
    }

    /// Expands `replacement`, compiled from `template`, at every match in `text`.
    pub(crate) fn replace_compiled(
        &self,
        text: &str,
        template: &str,
        replacement: &CompiledReplacement,
        limit: u64,
    ) -> Result<String> {
        match self {
            Matcher::Plain(re) => replace_captures(
                text,
                template,
                &replacement.parts,
                limit,
                |start| {
                    Ok(re
                        .captures_at(text, start)
                        .and_then(|c| c.get(0).map(|m| (m.range(), c))))
                },
                |c, i| c.get(i).map(|m| m.as_str()),
            ),
            Matcher::Fancy(re) => replace_captures(
                text,
                template,
                &replacement.parts,
                limit,
                |start| match re.captures_from_pos(text, start) {
                    Ok(Some(c)) => {
                        let m = c.get(0).ok_or_else(|| ConfigError::new("missing match"))?;
                        Ok(Some((m.range(), c)))
                    }
                    Ok(None) => Ok(None),
                    Err(err) => Err(ConfigError::new(err.to_string())),
                },
                |c, i| c.get(i).map(|m| m.as_str()),
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CompiledReplacement {
    parts: Vec<ReplacePart>,
}

#[derive(Clone, Debug)]
enum ReplacePart {
    Literal(Range<usize>),
    Group(usize),
    Before,
    After,
    WholeInput,
}

fn parse_group_digits(digits: &str, slot_map: &[usize]) -> Result<Option<usize>> {
    let number: i32 = digits
        .parse()
        .map_err(|_| ConfigError::new("capture group out of range"))?;
    Ok(usize::try_from(number)
        .ok()
        .and_then(|i| slot_map.get(i).copied()))
}

fn parse_replacement(
    template: &str,
    slot_map: &[usize],
    group_by_name: impl Fn(&str) -> Option<usize>,
) -> Result<Vec<ReplacePart>> {
    let mut parts = Vec::new();
    let mut pos = 0;
    while let Some(found) = template.get(pos..).and_then(|rest| rest.find('$')) {
        let dollar = pos + found;
        if found > 0 {
            parts.push(ReplacePart::Literal(pos..dollar));
        }
        let tail = template.get(dollar + 1..).unwrap_or_default();
        let next = if let Some(braced) = tail.strip_prefix('{') {
            match braced.chars().next() {
                Some(c) if c.is_ascii_digit() => {
                    let (d, after) =
                        braced.split_at(braced.bytes().take_while(u8::is_ascii_digit).count());
                    let group = parse_group_digits(d, slot_map)?;
                    after
                        .strip_prefix('}')
                        .and_then(|r| group.map(|i| (ReplacePart::Group(i), r)))
                }
                Some(c) if c.is_alphanumeric() || c == '_' => {
                    let len = braced
                        .chars()
                        .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
                        .map(char::len_utf8)
                        .sum();
                    let (name, after) = braced.split_at(len);
                    after
                        .strip_prefix('}')
                        .and_then(|r| group_by_name(name).map(|i| (ReplacePart::Group(i), r)))
                }
                _ => None,
            }
        } else if tail.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            let (d, r) = tail.split_at(tail.bytes().take_while(u8::is_ascii_digit).count());
            parse_group_digits(d, slot_map)?.map(|i| (ReplacePart::Group(i), r))
        } else {
            tail.split_at_checked(1).and_then(|(first, rest)| {
                let part = match first {
                    "$" => ReplacePart::Literal(dollar + 1..dollar + 2),
                    "&" => ReplacePart::Group(*slot_map.first()?),
                    "`" => ReplacePart::Before,
                    "'" => ReplacePart::After,
                    "+" => ReplacePart::Group(*slot_map.last()?),
                    "_" => ReplacePart::WholeInput,
                    _ => return None,
                };
                Some((part, rest))
            })
        };
        let (part, rest) = next.unwrap_or((ReplacePart::Literal(dollar..dollar + 1), tail));
        parts.push(part);
        pos = template.len() - rest.len();
    }
    if pos < template.len() {
        parts.push(ReplacePart::Literal(pos..template.len()));
    }
    Ok(parts)
}

struct Replacement {
    budget: ByteBudget,
    text: String,
}

impl Replacement {
    fn append(&mut self, text: &str) -> Result<()> {
        self.budget
            .charge_usize(text.len())
            .map_err(|err| ConfigError::new(err.to_string()))?;
        self.text
            .try_reserve(text.len())
            .map_err(|err| ConfigError::new(err.to_string()))?;
        self.text.push_str(text);
        Ok(())
    }
}

fn replace_captures<'t, C>(
    text: &'t str,
    template: &str,
    parts: &[ReplacePart],
    limit: u64,
    mut next_match: impl FnMut(usize) -> Result<Option<(Range<usize>, C)>>,
    by_index: impl Fn(&C, usize) -> Option<&'t str>,
) -> Result<String> {
    let mut out = Replacement {
        budget: ByteBudget::new(limit),
        text: String::new(),
    };
    let (mut start, mut end) = (0, 0);
    while let Some((matched, caps)) = next_match(start)? {
        out.append(text.get(end..matched.start).unwrap_or_default())?;
        end = matched.end;
        for part in parts {
            let piece = match *part {
                ReplacePart::Literal(ref range) => template.get(range.clone()).unwrap_or_default(),
                ReplacePart::Group(i) => by_index(&caps, i).unwrap_or(""),
                ReplacePart::Before => text.get(..matched.start).unwrap_or_default(),
                ReplacePart::After => text.get(matched.end..).unwrap_or_default(),
                ReplacePart::WholeInput => text,
            };
            if !piece.is_empty() {
                out.append(piece)?;
            }
        }
        start = if matched.is_empty() {
            let Some(ch) = text.get(matched.end..).and_then(|s| s.chars().next()) else {
                break;
            };
            matched.end + ch.len_utf8()
        } else {
            matched.end
        };
    }
    out.append(text.get(end..).unwrap_or_default())?;
    Ok(out.text)
}

pub fn compile_pattern(pattern: &str, ignore_case: bool) -> Result<Matcher> {
    compile_as_written(pattern, ignore_case).or_else(|err| {
        escape_class_literals(pattern)
            .and_then(|escaped| compile_as_written(&escaped, ignore_case).ok())
            .ok_or(err)
    })
}

fn compile_as_written(pattern: &str, ignore_case: bool) -> Result<Matcher> {
    let translated = translate_class_subtraction(pattern);
    let plain = regex::RegexBuilder::new(&translated)
        .case_insensitive(ignore_case)
        .size_limit(10 << 20)
        .build();
    match plain {
        Ok(re) => Ok(Matcher::Plain(re)),
        Err(_) => {
            let source = if ignore_case {
                format!("(?i){translated}")
            } else {
                translated
            };
            fancy_regex::Regex::new(&source)
                .map(Matcher::Fancy)
                .map_err(|err| {
                    ConfigError::new(format!("error parsing regexp: {err} in `{pattern}`"))
                })
        }
    }
}

/// regexp2 v1.12.0 `syntax/parser.go::scanCharSet` reads a `-` after a class escape and a `[` that
/// opens no subtraction as literals, which `regex` rejects.
fn escape_class_literals(pattern: &str) -> Option<String> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        if c == '[' {
            out.push(c);
            i = escape_class(&chars, i + 1, &mut out);
        } else {
            let item = item_at(&chars, i);
            out.extend(item);
            i += item.len();
        }
    }
    (out != pattern).then_some(out)
}

fn escape_class(chars: &[char], mut i: usize, out: &mut String) -> usize {
    if chars.get(i) == Some(&'^') {
        out.push('^');
        i += 1;
    }
    let mut first = true;
    let mut in_range = false;
    while let Some(&c) = chars.get(i) {
        if c == ']' && !first {
            out.push(c);
            return i + 1;
        }
        let item = item_at(chars, i);
        i += item.len();
        if is_set_escape(item) {
            out.extend(item);
        } else if in_range {
            in_range = false;
            if item == ['['] {
                out.push('[');
                i = escape_class(chars, i, out);
            } else {
                push_class_item(item, out);
            }
        } else if chars.get(i) == Some(&'-') && chars.get(i + 1).is_some_and(|&next| next != ']') {
            push_class_item(item, out);
            out.push('-');
            i += 1;
            in_range = true;
        } else if item == ['-'] && chars.get(i) == Some(&'[') && !first {
            out.push_str("-[");
            i = escape_class(chars, i + 1, out);
        } else {
            push_class_item(item, out);
        }
        first = false;
    }
    i
}

fn push_class_item(item: &[char], out: &mut String) {
    if let [c @ ('[' | ']' | '-' | '^' | '&' | '~')] = item {
        out.push('\\');
        out.push(*c);
    } else {
        out.extend(item);
    }
}

fn item_at(chars: &[char], i: usize) -> &[char] {
    let rest = chars.get(i..).unwrap_or_default();
    let len = match rest {
        ['\\', 'p' | 'P' | 'x', '{', ..] => rest
            .iter()
            .position(|&c| c == '}')
            .map_or(rest.len(), |end| end + 1),
        ['\\', 'p' | 'P', _, ..] => 3,
        ['\\', _, ..] => 2,
        _ => 1,
    };
    rest.get(..len).unwrap_or(rest)
}

/// A class escape, or `\-`: regexp2 adds it whole and never starts a range from it.
fn is_set_escape(item: &[char]) -> bool {
    matches!(item, ['\\', c, ..] if "dDsSwWpP-".contains(*c))
}

fn translate_class_subtraction(pattern: &str) -> String {
    if !pattern.contains("-[") {
        return pattern.to_string();
    }
    let mut out = String::with_capacity(pattern.len() + 2);
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    while let Some(c) = chars.next() {
        if escaped {
            escaped = false;
            out.push(c);
            prev = Some(c);
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                out.push(c);
            }
            '[' if !in_class => {
                in_class = true;
                out.push(c);
            }
            ']' if in_class => {
                in_class = false;
                out.push(c);
            }
            '-' if in_class && chars.peek() == Some(&'[') && prev != Some('[') => {
                out.push_str("--");
            }
            _ => out.push(c),
        }
        prev = Some(c);
    }
    out
}

#[derive(Clone, Debug, Default)]
pub struct CompiledFilter {
    parts: Vec<Matcher>,
}

impl CompiledFilter {
    pub fn compile(filter: &str) -> Result<CompiledFilter> {
        let mut parts = Vec::new();
        for part in filter.split('`') {
            parts.push(compile_pattern(part, false)?);
        }
        Ok(CompiledFilter { parts })
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.parts.iter().any(|part| part.is_match(text))
    }

    pub(crate) fn parts(&self) -> &[Matcher] {
        &self.parts
    }

    pub fn len(&self) -> usize {
        self.parts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
}

pub fn validate(filter: &str) -> Result<()> {
    CompiledFilter::compile(filter).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replace_all(matcher: &Matcher, text: &str, replacement: &str, limit: u64) -> Result<String> {
        let compiled = matcher.compile_replacement(replacement)?;
        matcher.replace_compiled(text, replacement, &compiled, limit)
    }

    #[test]
    fn each_backtick_part_must_compile() {
        let cases = [
            ("", true),
            ("(?i)港|(?<![a-z])hk(?![a-z])", true),
            ("hk`jp", true),
            ("[a-z-[aeiou]]", true),
            ("(abc", false),
            ("hk`(", false),
        ];
        for (filter, valid) in cases {
            assert_eq!(validate(filter).is_ok(), valid, "filter {filter:?}");
        }
    }

    #[test]
    fn any_part_may_match() {
        let filter = CompiledFilter::compile("hk`jp").unwrap();
        assert!(filter.is_match("JP-hk-01"));
        assert!(filter.is_match("jp 1"));
        assert!(!filter.is_match("us 1"));
    }

    #[test]
    fn lookaround_survives_the_fallback() {
        let filter = CompiledFilter::compile("(?i)(?<![a-z])hk(?![a-z])").unwrap();
        assert!(filter.is_match("HK 01"));
        assert!(!filter.is_match("CHKS 1"));
    }

    #[test]
    fn replacement_follows_regexp2_template_and_empty_match_semantics() {
        for pattern in [r"(?<word>blue|red)", r"(?=blue|red)(?<word>blue|red)"] {
            let matcher = compile_pattern(pattern, false).unwrap();
            assert_eq!(
                replace_all(
                    &matcher,
                    "blue and red",
                    r"${word}/$1x/$$/$missing/${missing}/$9",
                    128
                )
                .unwrap(),
                "blue/bluex/$/$missing/${missing}/$9 and red/redx/$/$missing/${missing}/$9"
            );
        }

        // .NET/regexp2 numbers unnamed capture groups before named capture groups.
        for pattern in [r"(?<n>a)(b)", r"(?=ab)(?<n>a)(b)"] {
            let matcher = compile_pattern(pattern, false).unwrap();
            assert_eq!(
                replace_all(&matcher, "ab", "$1/$2/${n}/$+", 32).unwrap(),
                "b/a/a/a"
            );
        }

        // Defined optional group that did not participate expands to empty string.
        let optional = compile_pattern(r"(a)?(b)", false).unwrap();
        assert_eq!(
            replace_all(&optional, "b", "[$1][$2]", 32).unwrap(),
            "[][b]"
        );

        // Adjacent empty match after a non-empty match matches regexp2 (e.g. `.*` -> `XX`).
        for pattern in [r".*", r"(?=.*).*"] {
            let matcher = compile_pattern(pattern, false).unwrap();
            assert_eq!(replace_all(&matcher, "abc", "X", 32).unwrap(), "XX");
        }
        let a_star = compile_pattern(r"a*", false).unwrap();
        assert_eq!(replace_all(&a_star, "ab", "X", 32).unwrap(), "XXbX");
        let unicode_caret = compile_pattern(r"^", false).unwrap();
        assert_eq!(replace_all(&unicode_caret, "é", "X", 32).unwrap(), "Xé");

        // Unclosed `${` scans linearly without quadratic blowup.
        let unclosed = "${".repeat(20_000);
        let matcher = compile_pattern(r"(a)", false).unwrap();
        assert_eq!(
            replace_all(&matcher, "a", &unclosed, 128 * 1024).unwrap(),
            unclosed
        );
    }

    #[test]
    fn replacement_looks_up_only_in_range_capture_indices() {
        let template = "$0/${1}/$2/${2}";
        let parts = parse_replacement(template, &[0, 1], |_| None).unwrap();
        let mut called = false;
        let out = replace_captures(
            "blue",
            template,
            &parts,
            64,
            |start| {
                if called || start > 0 {
                    Ok(None)
                } else {
                    called = true;
                    Ok(Some((0..4, ())))
                }
            },
            |_, index| Some(["match", "group"][index]),
        )
        .unwrap();
        assert_eq!(out, "match/group/$2/${2}");

        // Out-of-i32-range group numbers fail cleanly at template parse time without calling get().
        let half_plus_one = usize::MAX / 2 + 1;
        for template in [
            "$2147483648".to_string(),
            "${2147483648}".to_string(),
            format!("$1/${half_plus_one}"),
            format!("${{{half_plus_one}}}"),
            format!("${}", usize::MAX),
        ] {
            for pattern in [r"(blue)", r"(?=blue)(blue)"] {
                let matcher = compile_pattern(pattern, false).unwrap();
                assert!(
                    replace_all(&matcher, "blue", &template, 128).is_err(),
                    "expected out-of-range error for {template:?}"
                );
            }
        }
    }

    #[test]
    fn go_replacement_expansions_work_in_both_matchers() {
        for pattern in [r"(blue)", r"(?=blue)(blue)"] {
            let matcher = compile_pattern(pattern, false).unwrap();
            assert_eq!(
                replace_all(&matcher, "a blue b", "$&/$`/$'/$+/$_/$$", 128).unwrap(),
                "a blue/a / b/blue/a blue b/$ b",
            );
        }
    }

    #[test]
    fn fancy_capture_errors_are_returned() {
        let re = fancy_regex::RegexBuilder::new(r"(?=a)(a+)\1b")
            .backtrack_limit(0)
            .build()
            .unwrap();
        let matcher = Matcher::Fancy(re);
        let error = replace_all(&matcher, "aaaa", "color", 64).unwrap_err();
        assert!(
            error.message().to_ascii_lowercase().contains("backtrack"),
            "{error}"
        );
    }

    #[test]
    fn dotnet_class_subtraction_is_translated() {
        let filter = CompiledFilter::compile("^[a-z-[aeiou]]+$").unwrap();
        assert!(filter.is_match("xyz"));
        assert!(!filter.is_match("abc"));
    }

    // Outcomes of `regexp2.Compile(pattern, regexp2.IgnoreCase)` and `MatchString` in regexp2 v1.12.0, the call
    // behind mihomo's DOMAIN-REGEX.
    #[test]
    fn class_literals_read_as_regexp2_reads_them() {
        let accepted: &[(&str, &[&str], &[&str])] = &[
            (
                r"^https?:\/\/int[\w-\.]+iqiyi\.com",
                &["https://int-a.b.iqiyi.com", "HTTP://INT.IQIYI.COM"],
                &["https://int/iqiyi.com"],
            ),
            (r"^[\w-\.]+$", &["a-b.c_d"], &["a/b"]),
            (r"^[\d-z]$", &["5", "-", "z", "Z"], &["a"]),
            (r"^[\s-x]$", &[" ", "-", "x"], &["a"]),
            (r"^[\W-a]$", &["!", "-", "a"], &["b"]),
            (r"^[\p{L}-1]$", &["é", "-", "1"], &["2"]),
            (r"^[\P{L}-x]$", &["1", "-", "x"], &["a"]),
            (r"^[\w-\d]$", &["-", "_", "7"], &["."]),
            (r"^[\w-.]$", &["-", "."], &["/"]),
            (r"^[\w-^]$", &["^", "-"], &["."]),
            (r"^[\w-\]]$", &["]", "-"], &["."]),
            (r"^[[]$", &["["], &["]"]),
            (r"^[a[b]$", &["a", "[", "b"], &["]"]),
            (r"^[\w-&&]$", &["&", "-", "a"], &["."]),
            (r"^[\s-~~]$", &["~", " ", "-"], &["a"]),
            (r"^[\w-[a]]$", &["b"], &["a", "-"]),
            (r"^[\p{L}-[a]]$", &["b"], &["a", "-"]),
        ];
        for (pattern, hits, misses) in accepted {
            let matcher =
                compile_pattern(pattern, true).unwrap_or_else(|err| panic!("{pattern}: {err}"));
            for text in *hits {
                assert!(matcher.is_match(text), "{pattern} should match {text:?}");
            }
            for text in *misses {
                assert!(
                    !matcher.is_match(text),
                    "{pattern} should not match {text:?}"
                );
            }
        }
        for pattern in [r"[a-\w]", r"^[\x{41}-\w]$", r"[\w-\.", r"^[\w-[[]$"] {
            assert!(compile_pattern(pattern, true).is_err(), "{pattern}");
        }
    }

    #[test]
    fn a_pattern_that_compiles_as_written_keeps_its_reading() {
        let matcher = compile_pattern(r"^[a[b]]$", true).unwrap();
        assert!(matcher.is_match("a") && matcher.is_match("b"));
        assert!(!matcher.is_match("a]"));
    }

    #[test]
    fn a_pattern_neither_reading_compiles_is_refused_naming_it() {
        for pattern in [r"(?n)a", r"[a-\w]", r"[\w-\."] {
            for ignore_case in [false, true] {
                let error = compile_pattern(pattern, ignore_case)
                    .unwrap_err()
                    .to_string();
                assert!(error.starts_with("error parsing regexp: "), "{error}");
                assert!(error.ends_with(&format!(" in `{pattern}`")), "{error}");
            }
        }
    }

    #[test]
    fn the_app_presets_match_their_names_only() {
        let hong_kong = CompiledFilter::compile("(?i)港|\\bhk\\b|hong ?kong|🇭🇰").unwrap();
        assert!(hong_kong.is_match("🇭🇰 HK 01"));
        assert!(hong_kong.is_match("Hong Kong-02"));
        assert!(!hong_kong.is_match("Japan 01"));
    }

    fn presets() -> Option<Vec<(String, String)>> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../lib/models/config.dart");
        let source = std::fs::read_to_string(path).ok()?;
        let body = source.split_once("const defaultFilters = [")?.1;
        let body = body.split_once("\n];")?.0;
        let entry = regex::Regex::new(
            r"Filter\(\s*label:\s*'([^']*)',\s*regex:\s*((?:r'[^']*'\s*)+),?\s*\)",
        )
        .ok()?;
        let raw = regex::Regex::new(r"r'([^']*)'").ok()?;
        Some(
            entry
                .captures_iter(body)
                .map(|cap| {
                    let pattern: String = raw
                        .captures_iter(&cap[2])
                        .map(|part| part[1].to_string())
                        .collect();
                    (cap[1].to_string(), pattern)
                })
                .collect(),
        )
    }

    #[test]
    fn the_dart_presets_match_their_names_only() {
        let matches: &[(&str, &[&str])] = &[
            ("Hong Kong", &["🇭🇰 HK 01", "香港 IPLC", "Hong Kong-02"]),
            ("Taiwan", &["🇹🇼 TW", "台湾 家宽", "Taiwan 03"]),
            ("Japan", &["JP01", "日本 东京", "Tokyo 2"]),
            ("Singapore", &["SG-1", "新加坡", "Singapore"]),
            ("United States", &["US 01", "USA", "美国 洛杉矶", "美西"]),
            ("South Korea", &["KR 1", "韩国", "South Korea"]),
            ("United Kingdom", &["UK-London", "英国", "GB 2"]),
            (
                "Remaining Traffic",
                &[
                    "剩余流量：10 GB",
                    "剩餘流量: 1.2 TB",
                    "已用流量 20%",
                    "流量：10G / 100G",
                    "Traffic: 10 GB",
                    "Remaining 1 TB",
                ],
            ),
            (
                "Expiry Date",
                &[
                    "套餐到期：2026-12-31",
                    "过期时间：2026-01-01",
                    "Expire: 2026-12-31",
                    "Expiration 2026-12-31",
                ],
            ),
            (
                "Traffic Reset",
                &["距离下次重置剩余：12 天", "Next Reset: 12 days"],
            ),
            (
                "Website & Notices",
                &[
                    "官网：example.com",
                    "最新网址 example.com",
                    "公告：请更新订阅",
                    "当前套餐：Pro",
                    "Telegram 群组",
                    "TG 频道",
                    "Website: example.com",
                ],
            ),
        ];
        let misses: &[(&str, &[&str])] = &[
            ("Hong Kong", &["CHKS 1", "Japan 01"]),
            ("United States", &["Russia 01", "Australia", "Plus"]),
            ("United Kingdom", &["Ukraine 01"]),
            ("Remaining Traffic", &["香港 01", "US 大带宽", "HK 大流量"]),
            ("Expiry Date", &["香港 01", "Japan 01"]),
            ("Traffic Reset", &["香港 01", "US Reserved"]),
            (
                "Website & Notices",
                &["香港 01", "US Montgomery", "Taiwan 01"],
            ),
        ];
        let Some(presets) = presets() else {
            return;
        };
        assert!(
            !presets.is_empty(),
            "found no presets; the parser lost track of defaultFilters"
        );
        for (name, pattern) in &presets {
            let samples = matches.iter().find(|(n, _)| n == name).map(|(_, s)| *s);
            let samples =
                samples.unwrap_or_else(|| panic!("preset {name} has no sample names here"));
            let matcher = compile_pattern(pattern, false).unwrap();
            for sample in samples {
                assert!(matcher.is_match(sample), "preset {name} misses {sample:?}");
            }
            for (n, bad) in misses {
                if n == name {
                    for sample in *bad {
                        assert!(
                            !matcher.is_match(sample),
                            "preset {name} matches {sample:?}"
                        );
                    }
                }
            }
        }
        for (name, _) in matches {
            assert!(
                presets.iter().any(|(n, _)| n == name),
                "preset {name} is gone from defaultFilters"
            );
        }
    }
}
