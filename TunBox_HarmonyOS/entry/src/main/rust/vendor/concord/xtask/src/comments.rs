//! `xtask check-comments [git diff revisions]`: holds the Rust a change adds to `rules.md`, Comments And
//! Docs. A file that adds at least `MIN_LINES` non-blank lines fails when more than `MAX_PERCENT` of them are
//! standalone comment lines, doc comments included. Lint directives (the `// SAFETY:` that clippy's
//! `undocumented_unsafe_blocks` asks for), license headers, files whose first lines mark them generated and
//! vendored crates are exempt.

use std::collections::BTreeMap;
use std::process::Command;

const DEFAULT_RANGE: &str = "dev...HEAD";
const MAX_PERCENT: usize = 5;
const MIN_LINES: usize = 20;
const EXEMPT_MARKS: &[&str] = &[
    "SAFETY:",
    "Copyright",
    "SPDX-License-Identifier",
    "Licensed under",
];
const GENERATED_MARK: &str = "@generated";
const GENERATED_HEAD: usize = 5;

pub fn check(revisions: &[String]) -> Result<(), String> {
    let default = [DEFAULT_RANGE.to_string()];
    let revisions = if revisions.is_empty() {
        &default[..]
    } else {
        revisions
    };
    let output = Command::new("git")
        .args([
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ])
        .args(["-M", "-U0"])
        .args(revisions)
        .args(["--", "*.rs"])
        .output()
        .map_err(|err| format!("git: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git diff {}: {}",
            revisions.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let files = added_lines(&String::from_utf8_lossy(&output.stdout));
    println!(
        "checked {} changed .rs files in {}",
        files.len(),
        revisions.join(" ")
    );
    let findings: Vec<String> = files
        .iter()
        .filter_map(|(path, lines)| finding(path, lines))
        .collect();
    if findings.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{}\nA comment carries only what the code cannot say (.agents/rules.md, Comments And Docs): drop the \
         ones that restate the code, narrate the change or annotate step by step, and move a fact that belongs \
         in a test or an .agents/ entry there.",
        findings.join("\n")
    ))
}

#[derive(Debug)]
struct Line {
    number: usize,
    text: String,
    comment: bool,
}

/// The added lines of each file in a `-U0` diff, classified as they are read: whether a line sits in a
/// block comment depends on the added lines before it in the same hunk.
fn added_lines(diff: &str) -> BTreeMap<String, Vec<Line>> {
    let mut files: BTreeMap<String, Vec<Line>> = BTreeMap::new();
    let mut path: Option<String> = None;
    let mut in_header = false;
    let mut next = 0;
    let mut state = State::default();
    for raw in diff.lines() {
        if raw.starts_with("diff --git ") {
            in_header = true;
            path = None;
        } else if in_header && let Some(target) = raw.strip_prefix("+++ ") {
            path = target.strip_prefix("b/").map(str::to_owned);
        } else if let Some(hunk) = raw.strip_prefix("@@ ") {
            in_header = false;
            next = hunk_start(hunk);
            state = State::default();
        } else if !in_header && let (Some(path), Some(text)) = (&path, raw.strip_prefix('+')) {
            if !text.trim().is_empty() {
                let comment = state.is_comment(text);
                files.entry(path.clone()).or_default().push(Line {
                    number: next,
                    text: text.trim().to_owned(),
                    comment,
                });
            }
            next += 1;
        }
    }
    files.retain(|path, lines| {
        !path.split('/').any(|part| part == "vendor")
            && !lines.iter().any(|line| {
                line.comment && line.number <= GENERATED_HEAD && line.text.contains(GENERATED_MARK)
            })
    });
    files
}

fn hunk_start(hunk: &str) -> usize {
    hunk.split(' ')
        .find_map(|part| part.strip_prefix('+'))
        .and_then(|range| range.split(',').next())
        .and_then(|start| start.parse().ok())
        .unwrap_or(0)
}

#[derive(Default)]
struct State {
    in_block: bool,
    in_exempt: bool,
}

impl State {
    /// An exempt line exempts the `//` lines that follow it: a license header or a `SAFETY:` reason runs on.
    fn is_comment(&mut self, text: &str) -> bool {
        let text = text.trim_start();
        let comment = if self.in_block || text.starts_with("/*") {
            self.in_block = !text.contains("*/");
            true
        } else {
            text.starts_with("//")
        };
        if !comment {
            self.in_exempt = false;
            return false;
        }
        if EXEMPT_MARKS.iter().any(|mark| text.contains(mark)) {
            self.in_exempt = true;
        }
        !self.in_exempt
    }
}

fn finding(path: &str, lines: &[Line]) -> Option<String> {
    let comments: Vec<&Line> = lines.iter().filter(|line| line.comment).collect();
    if lines.len() < MIN_LINES || comments.len() * 100 <= lines.len() * MAX_PERCENT {
        return None;
    }
    let mut report = format!(
        "{path}: {} of {} added lines are standalone comments ({:.1}%, the cap is {MAX_PERCENT}%)",
        comments.len(),
        lines.len(),
        comments.len() as f64 * 100.0 / lines.len() as f64
    );
    for line in comments {
        report.push_str(&format!("\n  {path}:{}: {}", line.number, line.text));
    }
    Some(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diff(path: &str, lines: &[&str]) -> String {
        let mut text = format!(
            "diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n@@ -0,0 +1,{} @@\n",
            lines.len()
        );
        for line in lines {
            text.push_str(&format!("+{line}\n"));
        }
        text
    }

    fn code(count: usize) -> Vec<String> {
        (0..count).map(|i| format!("    let x{i} = {i};")).collect()
    }

    fn findings_for(path: &str, extra: &[&str], code_lines: usize) -> Vec<String> {
        let mut lines: Vec<String> = extra.iter().map(|line| line.to_string()).collect();
        lines.extend(code(code_lines));
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        added_lines(&diff(path, &lines))
            .iter()
            .filter_map(|(path, lines)| finding(path, lines))
            .collect()
    }

    #[test]
    fn a_file_over_the_cap_is_reported_with_its_comment_lines() {
        let found = findings_for(
            "crates/tun/src/queue.rs",
            &[
                "/// Reads the queue.",
                "    // Loop over the items.",
                "/*",
                " * Step one.",
                " */",
            ],
            20,
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("crates/tun/src/queue.rs: 5 of 25 added lines"),
            "{found:?}"
        );
        assert!(
            found[0].contains("crates/tun/src/queue.rs:2: // Loop over the items."),
            "{found:?}"
        );
        assert!(
            found[0].contains("crates/tun/src/queue.rs:4: * Step one."),
            "{found:?}"
        );
    }

    #[test]
    fn a_file_at_the_cap_or_under_the_minimum_passes() {
        assert!(findings_for("crates/tun/src/a.rs", &["// One reason."], 19).is_empty());
        assert!(findings_for("crates/tun/src/b.rs", &["// One reason.", "// Two."], 17).is_empty());
        assert!(
            !findings_for("crates/tun/src/c.rs", &["// One reason.", "// Two."], 18).is_empty()
        );
    }

    #[test]
    fn exempt_lines_and_files_pass() {
        let exempt = [
            "// Copyright 2024 The Authors.",
            "// Permission is granted under the terms below.",
            "// SPDX-License-Identifier: MIT",
            "    // SAFETY: the pointer outlives the call,",
            "    // and nothing else writes through it.",
            "    let total = base",
            "        * factor;",
        ];
        assert!(findings_for("crates/tun/src/ffi.rs", &exempt, 20).is_empty());
        let comments = ["// One.", "// Two.", "// Three."];
        assert!(findings_for("vendor/h2/src/frame.rs", &comments, 20).is_empty());
        assert!(findings_for("plugins/easytier/vendor/proto/src/lib.rs", &comments, 20).is_empty());
        let generated = ["// @generated by the schema tool", "// One.", "// Two."];
        assert!(findings_for("crates/config/src/schema.rs", &generated, 20).is_empty());
    }

    #[test]
    fn a_generated_mark_outside_the_head_comment_exempts_nothing() {
        let mut lines: Vec<String> = code(6);
        lines.extend(
            [
                "// @generated by the schema tool",
                "// One.",
                "    let mark = \"@generated\";",
            ]
            .map(String::from),
        );
        lines.extend(code(20));
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        let files = added_lines(&diff("crates/config/src/schema.rs", &lines));
        assert!(
            finding(
                "crates/config/src/schema.rs",
                &files["crates/config/src/schema.rs"]
            )
            .is_some()
        );
    }

    #[test]
    fn a_comment_after_an_exempt_line_and_code_counts_again() {
        let lines = [
            "    // SAFETY: the pointer outlives the call.",
            "    unsafe { read(p) };",
            "    // One.",
            "    // Two.",
        ];
        assert!(!findings_for("crates/tun/src/ffi.rs", &lines, 20).is_empty());
    }

    #[test]
    fn hunks_carry_their_new_line_numbers_and_skip_removed_lines() {
        let text = "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n\
                    @@ -3,0 +4,2 @@ fn a() {\n+    // Why.\n+    go();\n@@ -9 +11 @@\n-    old();\n+    new();\n";
        let files = added_lines(text);
        let numbers: Vec<(usize, bool)> = files["src/a.rs"]
            .iter()
            .map(|line| (line.number, line.comment))
            .collect();
        assert_eq!(numbers, [(4, true), (5, false), (11, false)]);
    }
}
