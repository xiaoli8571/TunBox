//! Keeps published third-party modules out of the repository. The marks their headers carry fail in
//! every tracked file, its name included, and in commit messages, and so does a link to a module or
//! script file, or to a repository's raw file, unless `xtask/mitm-links.txt` lists its prefix.
//! `vendor/` apart from the project's own `PATCHES.md`, the content of files that are not UTF-8
//! (binary data), the CA bundle, and this file and `module_marks.rs`, which spell both out, are not
//! read.
//!
//! MITM and module sources, tests and fixtures, the tracked files whose path has `mitm` or `module`
//! in it, are also held to names nobody owns: a host there must be a reserved name (`a.test`,
//! `example.com`) unless `xtask/mitm-hosts.txt` lists the path, the host and the reason (in Rust only
//! string literals and comments are read), and their test data carries no third-party notice
//! (`SOURCES.md`, `LICENSE-*`).

use std::path::Path;

use crate::module_marks::{ALLOWED_LINKS, LINK_RULE, MARK_RULE, is_reserved, marks, module_links};
use crate::public_tree::tracked;

const SPELLED_OUT: &[&str] = &["xtask/src/mitm_fixtures.rs", "xtask/src/module_marks.rs"];
/// Tracked empty; a release build downloads Mozilla's bundle, links and all, over it.
const CA_BUNDLE: &str = "assets/ca-certificates.crt";
const ALLOW_FILE: &str = "xtask/mitm-hosts.txt";
const LINK_FILE: &str = "xtask/mitm-links.txt";

const TLDS: &[&str] = &[
    "com", "net", "org", "cn", "io", "tv", "me", "co", "cc", "info", "biz", "app", "dev", "xyz",
    "top", "site", "online", "jp", "hk", "tw", "kr", "uk", "de", "ru", "fr", "sg", "us", "ca",
    "au", "im", "gg", "link", "cloud", "fun", "live", "shop", "club", "tech", "store", "ws", "la",
    "edu", "gov", "asia", "pro", "ink", "work", "art", "wang", "ltd", "xin", "eu",
];

struct Allowed {
    path: String,
    host: String,
}

fn is_scoped(path: &str) -> bool {
    path != ALLOW_FILE
        && path != LINK_FILE
        && path.split('/').any(|part| {
            let part = part.to_ascii_lowercase();
            part.contains("mitm") || part.contains("module")
        })
}

fn is_read(path: &str) -> bool {
    path != CA_BUNDLE
        && !SPELLED_OUT.contains(&path)
        && (!path.starts_with("vendor/") || path == "vendor/PATCHES.md")
}

fn is_notice(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.contains("tests/data/") && (name == "SOURCES.md" || name.starts_with("LICENSE"))
}

fn read_allowed(text: &str) -> Result<Vec<Allowed>, String> {
    let mut allowed = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (entry, why) = line.split_once('#').unwrap_or((line, ""));
        let mut words = entry.split_whitespace();
        match (words.next(), words.next(), words.next(), why.trim()) {
            (Some(path), Some(host), None, why) if !why.is_empty() => allowed.push(Allowed {
                path: path.to_string(),
                host: host.to_ascii_lowercase(),
            }),
            _ => {
                return Err(format!(
                    "{ALLOW_FILE}:{}: write `<path> <host> # why`",
                    index + 1
                ));
            }
        }
    }
    Ok(allowed)
}

/// The string literals and comments of Rust `source`, each with the byte it starts at.
fn rust_texts(source: &str) -> Vec<(usize, &str)> {
    let bytes = source.as_bytes();
    let mut texts = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &source[i..];
        if rest.starts_with("//") {
            let end = rest.find('\n').map_or(source.len(), |n| i + n);
            texts.push((i, &source[i..end]));
            i = end;
        } else if let Some(body) = rest.strip_prefix("/*") {
            let end = body.find("*/").map_or(source.len(), |n| i + 2 + n);
            texts.push((i, &source[i..end]));
            i = end + 2;
        } else if let Some(hashes) = raw_string_hashes(source, i) {
            let open = i + 2 + hashes;
            let close = format!("\"{}", "#".repeat(hashes));
            let end = source[open..]
                .find(&close)
                .map_or(source.len(), |n| open + n);
            texts.push((i, &source[open..end]));
            i = end + close.len();
        } else if bytes[i] == b'"' {
            let mut end = i + 1;
            while end < bytes.len() && bytes[end] != b'"' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            let end = end.min(bytes.len());
            texts.push((i, &source[i + 1..end]));
            i = end + 1;
        } else if bytes[i] == b'\'' {
            i += char_literal_len(rest).unwrap_or(1);
        } else {
            i += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    texts
}

/// The `#`s of a raw string `r#"…"#` that starts at `at`, if one does.
fn raw_string_hashes(source: &str, at: usize) -> Option<usize> {
    let rest = source[at..].strip_prefix('r')?;
    let before = source[..at].chars().next_back();
    if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let hashes = rest.len() - rest.trim_start_matches('#').len();
    rest[hashes..].starts_with('"').then_some(hashes)
}

/// The length of a char literal at the start of `rest`; a lifetime is not one.
fn char_literal_len(rest: &str) -> Option<usize> {
    let body = &rest[1..];
    let len = if let Some(escaped) = body.strip_prefix('\\') {
        let first = escaped.chars().next()?.len_utf8();
        1 + first + escaped[first..].find('\'')?
    } else {
        body.chars().next()?.len_utf8()
    };
    (body.as_bytes().get(len) == Some(&b'\'')).then_some(len + 2)
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
}

/// A dotted name ending in a top-level domain, from a run of name characters.
fn host_of(run: &str) -> Option<String> {
    let name = run.trim_matches('.');
    let labels: Vec<&str> = name.split('.').collect();
    let valid = labels.len() > 1
        && labels.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    (valid && TLDS.contains(labels.last()?)).then(|| name.to_string())
}

/// Each host in `text`, with regex and string escapes before its dots undone, and each one a
/// regex group of labels such as `(api|cdn)\.a\.com` spells out.
fn hosts_in(text: &str) -> Vec<String> {
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && matches!(chars.peek(), Some('\\' | '.')) {
            continue;
        }
        plain.push(c.to_ascii_lowercase());
    }
    let plain = plain.replace("[.]", ".");
    let bytes = plain.as_bytes();
    let mut hosts = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        if !is_name_byte(bytes[start]) {
            start += 1;
            continue;
        }
        let mut end = start;
        while end < bytes.len() && is_name_byte(bytes[end]) {
            end += 1;
        }
        let braced = (start > 0 && matches!(bytes[start - 1], b'{' | b'}'))
            || bytes.get(end).is_some_and(|b| matches!(b, b'{' | b'}'));
        if !braced && let Some(host) = host_of(&plain[start..end]) {
            hosts.push(host);
        }
        start = end;
    }
    for (at, _) in plain.match_indices(").") {
        let Some(open) = plain[..at].rfind('(') else {
            continue;
        };
        let group = plain[open + 1..at].trim_start_matches("?:");
        if group.is_empty()
            || !group
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"|-".contains(&b))
        {
            continue;
        }
        let tail = &plain[at + 2..];
        let len = tail.bytes().take_while(|b| is_name_byte(*b)).count();
        let Some(suffix) = host_of(&format!("x.{}", &tail[..len])) else {
            continue;
        };
        for label in group.split('|') {
            hosts.push(format!("{label}{}", &suffix[1..]));
        }
    }
    hosts
}

fn passes(host: &str, path: &str, allowed: &[Allowed]) -> bool {
    is_reserved(host)
        || allowed.iter().any(|entry| {
            entry.path == path
                && (host == entry.host || host.ends_with(&format!(".{}", entry.host)))
        })
}

fn file_problems(path: &str, source: &str, allowed: &[Allowed]) -> Vec<String> {
    let mut problems: Vec<String> = marks(source)
        .into_iter()
        .map(|(line, marker)| {
            format!("{path}:{line}: `{marker}` marks a published third-party module; {MARK_RULE}")
        })
        .collect();
    problems.extend(module_links(source).into_iter().map(|(line, url)| {
        format!("{path}:{line}: `{url}` links a module or script; {LINK_RULE}")
    }));
    if is_scoped(path) {
        problems.extend(host_problems(path, source, allowed));
    }
    problems
}

fn host_problems(path: &str, source: &str, allowed: &[Allowed]) -> Vec<String> {
    let mut problems = Vec::new();
    let texts = if path.ends_with(".rs") {
        rust_texts(source)
    } else {
        vec![(0, source)]
    };
    for (start, text) in texts {
        let first = source[..start].matches('\n').count() + 1;
        for (index, line) in text.lines().enumerate() {
            for host in hosts_in(line) {
                if !passes(&host, path, allowed) {
                    problems.push(format!(
                        "{path}:{}: `{host}` is a real host; use a reserved name such as a.test or \
                         example.com, or list it in {ALLOW_FILE} with the reason",
                        first + index
                    ));
                }
            }
        }
    }
    problems
}

/// `read` returns `None` for a file that is not text.
fn scan(
    paths: impl IntoIterator<Item = String>,
    read: impl Fn(&str) -> Option<String>,
    allowed: &[Allowed],
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut held = Vec::new();
    for path in paths {
        if !is_read(&path) {
            continue;
        }
        problems.extend(marks(&path).into_iter().map(|(_, marker)| {
            format!(
                "{path}: the name has `{marker}`, a published third-party module's; {MARK_RULE}"
            )
        }));
        if is_scoped(&path) && is_notice(&path) {
            problems.push(format!("{path}: test data carries no third-party notices"));
            continue;
        }
        let Some(source) = read(&path) else {
            continue;
        };
        problems.extend(file_problems(&path, &source, allowed));
        if is_scoped(&path) {
            held.push(path);
        }
    }
    for entry in allowed {
        if !held.contains(&entry.path) {
            problems.push(format!(
                "{ALLOW_FILE} names {}, which the check does not read",
                entry.path
            ));
        }
    }
    problems
}

fn check(root: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(root.join(ALLOW_FILE))
        .map_err(|err| format!("{ALLOW_FILE}: {err}"))?;
    let allowed = read_allowed(&text)?;
    let read = |path: &str| std::fs::read_to_string(root.join(path)).ok();
    let problems = scan(tracked(root), read, &allowed);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problems(source: &str) -> Vec<String> {
        file_problems("crates/mitm/src/x.rs", source, &[])
    }

    #[test]
    fn the_tracked_tree_carries_no_published_module() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if let Err(problems) = check(&root) {
            panic!("{problems}");
        }
    }

    #[test]
    fn reserved_hosts_and_code_that_only_looks_like_one_pass() {
        let source = r##"
            let app = self.app; let c = 'a'; fn f<'a>(x: &'a str) {}
            let module = r#"hostname = a.test, *.example.com, api.example.net, b.localhost
            ^https?:\/\/a\.test\/ad reject"#;
            let url = format!("https://www.site{n}.test/");
        "##;
        assert_eq!(problems(source), Vec::<String>::new());
    }

    #[test]
    fn a_real_host_is_reported_in_a_string_a_regex_or_a_comment() {
        assert_eq!(
            problems(r#"let a = "DOMAIN,ads.real.com,REJECT";"#).len(),
            1
        );
        assert_eq!(
            problems(r#"let a = r"^https:\/\/api\.real\.cn\/ad";"#).len(),
            1
        );
        assert_eq!(
            problems(r#"let a = "^https:\\/\\/api\\.real\\.cn";"#).len(),
            1
        );
        assert_eq!(problems("// from https://raw.real.io/x").len(), 1);
        assert_eq!(
            problems(r#"let a = "always-real-ip = *.srv.real.net";"#).len(),
            1
        );
        let grouped = problems(r#"let a = r"^https:\/\/(api|cdn)\.real\.com\/";"#).join("\n");
        assert!(grouped.contains("`api.real.com`") && grouped.contains("`cdn.real.com`"));
    }

    #[test]
    fn a_listed_host_passes_in_its_path_with_its_subdomains() {
        let allowed = read_allowed("crates/mitm/src/x.rs real.ws # a reason\n").unwrap();
        let source = r#"let a = "https://link.real.ws/x";"#;
        assert!(file_problems("crates/mitm/src/x.rs", source, &allowed).is_empty());
        assert_eq!(
            file_problems("crates/mitm/src/y.rs", source, &allowed).len(),
            1
        );
        assert!(read_allowed("crates/mitm/src/x.rs real.ws\n").is_err());
    }

    #[test]
    fn a_published_module_mark_or_notice_is_reported() {
        assert_eq!(problems(r##"let a = "#!author=fmz200";"##).len(), 1);
        assert!(is_notice("crates/config/tests/data/modules/LICENSE-x"));
        assert!(is_notice("crates/config/tests/data/modules/SOURCES.md"));
        assert!(is_scoped("crates/config/tests/data/modules/x.sgmodule"));
        assert!(!is_read("vendor/mitm/x.rs"));
    }

    #[test]
    fn a_module_link_is_reported_in_any_file() {
        for url in [
            "https://real.io/a/x.sgmodule",
            "https://real.io/x.plugin?v=2",
            "http://real.io/x.snippet#top",
            "https://real.io/x.conf",
            "https://real.io/X.StOverride",
            "https://real.io:8443/x.js",
            "https://real.io:abc/x.js",
            "https://real.io:{port}/x.js",
            "https://raw.githubusercontent.com/someone/repo/main/x",
            "https://raw.githubusercontent.com./someone/repo/main/x",
            "https://github.com/someone/repo/raw/main/x",
        ] {
            for line in [
                url.to_string(),
                format!("[x]({url})."),
                format!("装 <{url}>，或 `surge:///install-module?url={url}`"),
                format!("https://a.test/add?url={url}"),
            ] {
                let found = file_problems("docs/usage.md", &line, &[]);
                assert!(!found.is_empty(), "{line}");
                assert!(
                    found.iter().all(|p| p.contains("links a module")),
                    "{line}: {found:?}"
                );
            }
        }
        for path in ["crates/dns/src/lib.rs", ".github/workflows/ci.yml", "a.txt"] {
            let found = file_problems(path, "https://real.io/x.sgmodule", &[]);
            assert_eq!(found.len(), 1, "{path}: {found:?}");
        }
    }

    #[test]
    fn a_module_link_is_reported_when_text_follows_the_file_name() {
        for line in [
            "script-path=https://real.io/x.js,requires-body=true",
            "surge:///install-module?url=https://real.io/x.sgmodule&name=a",
            "[https://real.io/x.sgmodule](https://a.test/p)",
            "https://real.io/x.js;a",
            "https://real.io/x.js)and",
            r#""script-path=https://real.io/x.js\n""#,
            r#"\"https://real.io/x.js\""#,
            r"https://real\.io/x\.js",
        ] {
            assert_eq!(module_links(line).len(), 1, "{line}");
        }
    }

    #[test]
    fn other_links_and_listed_references_pass() {
        for url in [
            "https://a.test/x.sgmodule",
            "https://a.test./x.js",
            "https://cdn.example.com/s.js",
            "http://127.0.0.1:1/s.js",
            "http://[::1]:8/s.js",
            r"pattern=https://a\.test,script-path=https://cdn.test/s.js",
            r"pattern=https://example\.com/b,script-path=https://example.com/s.js",
            "[https://a.test](https://a.test/x.js)",
            "https://real.io,https://a.test/x.js",
            "https://real.io/manual.html",
            "https://real.io/x.json",
            "https://real.io/a.js/readme",
            "https://real.conf",
            "https://github.com/someone/repo",
            "https://github.com/someone/repo/blob/main/raw/x",
            "https://raw.githubusercontent.com/crossutility/Quantumult-X/master/sample.conf",
            "https://github.com/crossutility/Quantumult-X/raw/master/sample.conf",
            "https://manual.nssurge.com/scripting/sample.js",
        ] {
            assert_eq!(module_links(url), [], "{url}");
        }
    }

    #[test]
    fn the_scan_reads_names_and_the_patch_notes_but_no_upstream_source_or_ca_bundle() {
        let paths = [
            "docs/fmz200/a.txt",
            "assets/FMZ200.png",
            "vendor/PATCHES.md",
            "vendor/quinn/src/lib.rs",
            "xtask/src/module_marks.rs",
            CA_BUNDLE,
        ];
        let read = |path: &str| match path {
            "assets/FMZ200.png" => None,
            "docs/fmz200/a.txt" => Some("neutral".to_string()),
            _ => Some("by fmz200".to_string()),
        };
        let found = scan(paths.map(String::from), read, &[]);
        let at: Vec<&str> = found
            .iter()
            .filter_map(|problem| problem.split(": ").next())
            .collect();
        assert_eq!(
            at,
            [
                "docs/fmz200/a.txt",
                "assets/FMZ200.png",
                "vendor/PATCHES.md:1"
            ],
            "{found:?}"
        );
    }

    #[test]
    fn each_listed_link_gives_its_reason() {
        for line in ALLOWED_LINKS.lines().filter(|l| !l.starts_with('#')) {
            let (prefix, why) = line.split_once(" # ").expect(line);
            assert!(
                prefix.starts_with("https://") && prefix.ends_with('/'),
                "{line}"
            );
            assert!(!why.trim().is_empty(), "{line}");
        }
    }

    #[test]
    fn a_mark_is_reported_in_any_file_and_a_real_host_only_in_the_mitm_ones() {
        let source = "see https://real.com\nby FMZ200\n";
        for path in ["README.md", ".agents/rules.md", "crates/dns/src/lib.rs"] {
            assert!(is_read(path), "{path}");
            let found = file_problems(path, source, &[]);
            assert_eq!(found.len(), 1, "{path}: {found:?}");
            assert!(
                found[0].starts_with(&format!("{path}:2: `fmz200`")),
                "{path}: {found:?}"
            );
        }
        assert_eq!(file_problems("docs/mitm.md", source, &[]).len(), 2);
    }
}
