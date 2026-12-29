//! Domain pattern validation and wildcard matching in mihomo's syntax.

use std::fmt;

/// Why a domain pattern is refused, in mihomo's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Empty,
    TrailingDot,
    LeadingWhitespace,
    TrailingWhitespace,
    EmptyLabel(usize),
    PlusNotWholeLabel(usize),
    PlusNotFirst,
    PlusAlone,
    StarNotWholeLabel(usize),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Empty => f.write_str("domain is empty"),
            Fault::TrailingDot => f.write_str("trailing dot is not allowed"),
            Fault::LeadingWhitespace => f.write_str("leading whitespace is not allowed"),
            Fault::TrailingWhitespace => f.write_str("trailing whitespace is not allowed"),
            Fault::EmptyLabel(label) => write!(f, "label {label} is empty"),
            Fault::PlusNotWholeLabel(label) => {
                write!(f, "\"+\" wildcard must occupy the entire label {label}")
            }
            Fault::PlusNotFirst => f.write_str("\"+\" wildcard is only allowed in the first label"),
            Fault::PlusAlone => f.write_str("\"+\" wildcard must be followed by another label"),
            Fault::StarNotWholeLabel(label) => {
                write!(f, "\"*\" wildcard must occupy the entire label {label}")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidDomain {
    pub domain: String,
    pub reason: Fault,
}

impl fmt::Display for InvalidDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid domain {:?}: {}", self.domain, self.reason)
    }
}

impl std::error::Error for InvalidDomain {}

/// Checks a pattern, or a name a pattern is matched against, without allocating. Lower-casing
/// changes no dot, `+`, `*` or whitespace, so a name may be checked before or after it.
pub fn check(domain: &str) -> Result<(), Fault> {
    if domain.is_empty() {
        return Err(Fault::Empty);
    }
    if domain.ends_with('.') {
        return Err(Fault::TrailingDot);
    }
    if domain.starts_with(char::is_whitespace) {
        return Err(Fault::LeadingWhitespace);
    }
    if domain.ends_with(char::is_whitespace) {
        return Err(Fault::TrailingWhitespace);
    }
    if let Some(index) = domain.split('.').skip(1).position(str::is_empty) {
        return Err(Fault::EmptyLabel(index + 2));
    }
    let single = !domain.contains('.');
    for (index, label) in domain.split('.').enumerate() {
        if label.contains('+') {
            if label != "+" {
                return Err(Fault::PlusNotWholeLabel(index + 1));
            }
            if index != 0 {
                return Err(Fault::PlusNotFirst);
            }
            if single {
                return Err(Fault::PlusAlone);
            }
        }
        if label.contains('*') && label != "*" {
            return Err(Fault::StarNotWholeLabel(index + 1));
        }
    }
    Ok(())
}

/// `*` matches any run of bytes, `?` exactly one byte. With `fold` the text is
/// compared ASCII-lowercased against a pattern that is already lowercase.
pub fn wildcard_match(pattern: &[u8], text: &[u8], fold: bool) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    if pattern == b"*" {
        return true;
    }
    let at = |s: usize| {
        let byte = text.get(s).copied().unwrap_or(0);
        if fold {
            byte.to_ascii_lowercase()
        } else {
            byte
        }
    };
    let mut p = 0usize;
    let mut s = 0usize;
    let mut last_star = 0usize;
    let mut star: Option<usize> = None;
    loop {
        if s >= text.len() {
            while pattern.get(p) == Some(&b'*') {
                p += 1;
            }
            return p == pattern.len();
        }
        let Some(&pc) = pattern.get(p) else {
            match star {
                Some(at_star) => {
                    p = at_star + 1;
                    last_star += 1;
                    s = last_star;
                    continue;
                }
                None => return false,
            }
        };
        match pc {
            b'?' => {}
            b'*' => {
                star = Some(p);
                last_star = s;
                p += 1;
                continue;
            }
            _ => {
                if pc != at(s) {
                    match star {
                        Some(at_star) => {
                            p = at_star + 1;
                            last_star += 1;
                            s = last_star;
                            continue;
                        }
                        None => return false,
                    }
                }
            }
        }
        p += 1;
        s += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn faults_follow_mihomo() {
        for (bad, fault) in [
            ("", Fault::Empty),
            ("a.com.", Fault::TrailingDot),
            (" a.com", Fault::LeadingWhitespace),
            ("a.com ", Fault::TrailingWhitespace),
            ("a..com", Fault::EmptyLabel(2)),
            ("a+.com", Fault::PlusNotWholeLabel(1)),
            ("x.+.com", Fault::PlusNotFirst),
            ("+", Fault::PlusAlone),
            ("a*b.com", Fault::StarNotWholeLabel(1)),
        ] {
            assert_eq!(check(bad), Err(fault), "{bad:?}");
        }
    }

    fn m(pattern: &str, text: &str) -> bool {
        wildcard_match(pattern.as_bytes(), text.as_bytes(), false)
    }

    #[test]
    fn wildcard_cases_from_the_go_suite() {
        assert!(m("", ""));
        assert!(m("*", ""));
        assert!(m("**", ""));
        assert!(!m("?", ""));
        assert!(!m("?*", ""));
        assert!(!m("*?", ""));
        assert!(!m("", "a"));
        assert!(m("a", "a"));
        assert!(m("?*", "a"));
        assert!(m("*?", "a"));
        assert!(m("match a string *", "match a string with a *"));
        assert!(m(
            "* at the beginning",
            "match a string with a * at the beginning"
        ));
        assert!(m("match * with *", "match a string with two *"));
        assert!(!m(
            "do not match a string * with more",
            "do not match a string with extra and a *"
        ));
        assert!(m("match ? string with a ?", "match a string with a ?"));
        assert!(!m(
            "do not match a string with extra ??",
            "do not match a string with extra ?"
        ));
        assert!(m("abc.*.hjg", "abc.edf.hjg"));
        assert!(!m("abc.*.hjq", "abc.edf.hjg"));
        assert!(m("abc*hjg", "abc.edf.hjg"));
        assert!(m("a*g", "abc.edf.hjg"));
        assert!(!m("a*q", "abc.edf.hjg"));
        assert!(m("ab?.edf.hjg", "abc.edf.hjg"));
        assert!(m("??c.edf.hjg", "abc.edf.hjg"));
        assert!(m("?b?.edf.hjg", "abc.edf.hjg"));
        assert!(!m("ab??.edf.hjg", "abc.edf.hjg"));
        assert!(!m("??.edf.hjg", "abc.edf.hjg"));
    }

    #[test]
    fn folded_text_matches_a_lowercase_pattern() {
        assert!(wildcard_match(b"cur*", b"CURL.exe", true));
        assert!(!wildcard_match(b"cur*", b"wget", true));
    }
}
