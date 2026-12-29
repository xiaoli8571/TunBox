//! The line readers for text and YAML rule-set files.

use std::borrow::Cow;

use super::RuleSetError;

/// mihomo reads a YAML rule set one line at a time: a `payload:` or `rules:`
/// head, then each `- item` line decoded on its own. A line that is not an
/// item is skipped.
pub(crate) fn yaml_items(buf: &[u8]) -> Result<impl Iterator<Item = Cow<'_, str>>, RuleSetError> {
    let mut lines = buf.split_inclusive(|b| *b == b'\n');
    for line in lines.by_ref() {
        if !line.ends_with(b"\n") {
            return Err(RuleSetError::NoPayload);
        }
        if head_line(line) {
            break;
        }
    }
    Ok(lines.filter_map(item_in))
}

pub(crate) fn has_head(buf: &[u8]) -> bool {
    buf.split_inclusive(|b| *b == b'\n')
        .any(|line| line.ends_with(b"\n") && head_line(line))
}

fn head_line(line: &[u8]) -> bool {
    // Spares the decoding of every line of a long list that has no head.
    matches!(
        line.trim_ascii_start().first(),
        Some(b'p' | b'r' | b'"' | b'\'' | 0xEF)
    ) && is_head(unmarked(&String::from_utf8_lossy(line)).trim())
}

/// A byte order mark is no part of the line it opens.
pub(crate) fn unmarked(line: &str) -> &str {
    line.strip_prefix('\u{feff}').unwrap_or(line)
}

fn item_in(line: &[u8]) -> Option<Cow<'_, str>> {
    let item = match String::from_utf8_lossy(line) {
        Cow::Borrowed(text) => item_of(text.trim())?,
        Cow::Owned(text) => Cow::Owned(item_of(text.trim())?.into_owned()),
    };
    (!item.is_empty()).then_some(item)
}

pub(crate) fn text_items(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n')
        .map(|line| unmarked(line).trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
}

/// Surge's DOMAIN-SET lines as Clash domain patterns: a leading dot covers the domain itself
/// as well as what is under it, which Clash writes `+.`.
pub(crate) fn domain_set_items(text: &str) -> impl Iterator<Item = Cow<'_, str>> {
    text_items(text).map(|item| match item.strip_prefix('.') {
        Some(rest) => Cow::Owned(["+.", rest].concat()),
        None => Cow::Borrowed(item),
    })
}

fn is_head(line: &str) -> bool {
    let Some((key, after)) = line.split_once(':') else {
        return false;
    };
    let key = key.trim().trim_matches(['"', '\'']);
    if key != "payload" && key != "rules" {
        return false;
    }
    let after = after.trim();
    after.is_empty() || after.starts_with('#')
}

/// The scalar of a `- item` line, or `None` when the line holds anything else.
fn item_of(line: &str) -> Option<Cow<'_, str>> {
    let body = line.strip_prefix('-')?;
    if !body.is_empty() && !body.starts_with([' ', '\t']) {
        return None;
    }
    let body = body.trim_start();
    if body.is_empty() {
        return Some(Cow::Borrowed(""));
    }
    let first = body.chars().next()?;
    match first {
        '\'' => single_quoted(body),
        '"' => double_quoted(body),
        '[' | '{' | '*' | '&' | '!' | '|' | '>' | '%' | '@' | '`' | '#' => None,
        _ => plain(body),
    }
}

fn after_scalar(rest: &str) -> bool {
    let rest = rest.trim_start();
    rest.is_empty() || rest.starts_with('#')
}

fn single_quoted(body: &str) -> Option<Cow<'_, str>> {
    let (head, rest) = body.get(1..)?.split_once('\'')?;
    if !rest.starts_with('\'') {
        return after_scalar(rest).then_some(Cow::Borrowed(head));
    }
    unfold_quotes(body).map(Cow::Owned)
}

fn unfold_quotes(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = body.get(1..)?.char_indices().peekable();
    let inner = body.get(1..)?;
    while let Some((at, c)) = chars.next() {
        if c != '\'' {
            out.push(c);
            continue;
        }
        if matches!(chars.peek(), Some((_, '\''))) {
            out.push('\'');
            chars.next();
            continue;
        }
        return after_scalar(inner.get(at + 1..)?).then_some(out);
    }
    None
}

fn double_quoted(body: &str) -> Option<Cow<'_, str>> {
    let inner = body.get(1..)?;
    let (head, rest) = inner.split_at_checked(inner.find(['"', '\\'])?)?;
    match rest.strip_prefix('"') {
        Some(after) => after_scalar(after).then_some(Cow::Borrowed(head)),
        None => unescape(inner).map(Cow::Owned),
    }
}

fn unescape(inner: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = inner.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return after_scalar(inner.get(at + 1..)?).then_some(out),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '0' => out.push('\0'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                ' ' => out.push(' '),
                'x' => out.push(hex_char(&mut chars, 2)?),
                'u' => out.push(hex_char(&mut chars, 4)?),
                _ => return None,
            },
            other => out.push(other),
        }
    }
    None
}

fn hex_char(chars: &mut std::str::CharIndices<'_>, digits: usize) -> Option<char> {
    let mut value = 0u32;
    for _ in 0..digits {
        value = value * 16 + chars.next()?.1.to_digit(16)?;
    }
    char::from_u32(value)
}

fn plain(body: &str) -> Option<Cow<'_, str>> {
    let mut end = body.len();
    for (at, _) in body.match_indices('#') {
        if body
            .get(..at)
            .is_some_and(|before| before.ends_with([' ', '\t']))
        {
            end = at;
            break;
        }
    }
    let value = body.get(..end)?.trim_end();
    if value.ends_with(':') || value.contains(": ") || value.contains(":\t") {
        return None;
    }
    if matches!(value, "~" | "null" | "Null" | "NULL") {
        return Some(Cow::Borrowed(""));
    }
    Some(Cow::Borrowed(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(text: &str) -> Vec<String> {
        yaml_items(text.as_bytes())
            .unwrap()
            .map(Cow::into_owned)
            .collect()
    }

    #[test]
    fn items_follow_the_head() {
        assert_eq!(
            yaml("payload:\n  - '+.example.com'\n  - \"a.com\"\n  - b.com # note\n"),
            ["+.example.com", "a.com", "b.com"]
        );
        assert_eq!(yaml("# c\nrules:\n- DOMAIN,a.com\n"), ["DOMAIN,a.com"]);
    }

    #[test]
    fn lines_that_are_not_items_are_skipped() {
        let items = yaml("payload:\n  - a.com\n  key: value\n  - [x]\n  - 'b.com'\n  -\n  - ~\n");
        assert_eq!(items, ["a.com", "b.com"]);
        assert_eq!(yaml("name: x\npayload:\n  - a.com\n"), ["a.com"]);
    }

    #[test]
    fn quoting_is_decoded() {
        assert_eq!(
            yaml("payload:\n  - 'it''s.com'\n  - \"a\\x41.com\"\n"),
            ["it's.com", "aA.com"]
        );
    }

    #[test]
    fn nothing_but_a_comment_may_follow_a_quoted_item() {
        assert_eq!(
            yaml(
                "payload:\n  - 'a.com' # one\n  - \"b.com\" # two\n  - 'c.com' d\n  - \"e.com\" f\n  - 'g.com\n  - \"h.com\n"
            ),
            ["a.com", "b.com"]
        );
    }

    #[test]
    fn nothing_but_a_comment_may_follow_an_escaped_item() {
        assert_eq!(
            yaml(
                "payload:\n  - 'a''b' # one\n  - \"a\\x41\" # two\n  - 'a''b' c\n  - \"a\\x41\" c\n"
            ),
            ["a'b", "aA"]
        );
    }

    #[test]
    fn a_missing_head_is_an_error_only_on_an_unterminated_last_line() {
        assert!(yaml_items(b"- a.com").is_err());
        assert!(yaml_items(b"payload:").is_err());
        assert!(yaml("").is_empty());
        assert!(yaml("- a.com\n").is_empty());
        assert!(yaml_items(b"payload:\n  - a.com").is_ok());
    }

    #[test]
    fn text_skips_comments_and_blanks() {
        let items: Vec<&str> = text_items("# x\n\n  a.com  \n// y\nb.com").collect();
        assert_eq!(items, ["a.com", "b.com"]);
    }
}
