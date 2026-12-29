//! Holds the repository paths the docs name in backticks to files and directories that exist, and a
//! `path:line` to a line the file has. A path may also start at a crate's directory, as `tls/src/lib.rs`
//! names `crates/tls/src/lib.rs`. A path that names an upstream project's file is listed in `UPSTREAM`.

use std::path::Path;
use std::process::Command;

const ROOTS: &[&str] = &[
    ".agents/", ".github/", "assets/", "bins/", "cmake/", "crates/", "docs/", "fuzz/", "schema/",
    "tools/", "vendor/", "xtask/",
];
// A crate-relative path counts only with Cargo's package layout after the crate's name: the Go trees the
// docs cite share names like `dns/` and `tunnel/`.
const CRATE_LAYOUT: &[&str] = &[
    "src/",
    "tests/",
    "benches/",
    "examples/",
    "build.rs",
    "Cargo.toml",
];
const EXTRA_DOCS: &[&str] = &["xtask/tunables.txt"];
const PRIVATE: &str = "docs/private/";
const SKIPPED: &[&str] = &["vendor/", PRIVATE];
const UPSTREAM: &[&str] = &[
    // shadowsocks-rust's local service, cited in `reference-choices.md`.
    "crates/shadowsocks-service/src/local/utils.rs",
];

fn check(root: &Path) -> Result<(), String> {
    let output = Command::new("git")
        .args(["ls-files", "-z", "--", "*.md"])
        .current_dir(root)
        .output()
        .map_err(|err| format!("git: {err}"))?;
    let mut docs: Vec<String> = output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| String::from_utf8_lossy(path).into_owned())
        .filter(|path| !SKIPPED.iter().any(|skip| path.starts_with(skip)))
        .collect();
    docs.extend(EXTRA_DOCS.iter().map(|path| path.to_string()));
    let crates = crates(root)?;
    let mut problems = Vec::new();
    for doc in docs {
        let text =
            std::fs::read_to_string(root.join(&doc)).map_err(|err| format!("{doc}: {err}"))?;
        for (number, line) in text.lines().enumerate() {
            for (path, at) in references(line, &crates) {
                if let Some(problem) = problem(root, &path, at) {
                    problems.push(format!("{doc}:{}: {problem}", number + 1));
                }
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

fn crates(root: &Path) -> Result<Vec<String>, String> {
    let entries = std::fs::read_dir(root.join("crates")).map_err(|err| format!("crates: {err}"))?;
    let mut crates = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("crates: {err}"))?;
        if entry.path().is_dir() {
            crates.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    Ok(crates)
}

/// Each backticked span that is a plain path from a repository root or a crate's directory, as a path from
/// the repository root, with its `:line` if any.
fn references(line: &str, crates: &[String]) -> Vec<(String, Option<usize>)> {
    line.split('`')
        .skip(1)
        .step_by(2)
        .filter_map(|span| {
            let path = if ROOTS.iter().any(|root| span.starts_with(root)) {
                span.to_string()
            } else {
                let (name, rest) = span.split_once('/')?;
                let in_crate = crates.iter().any(|crate_dir| crate_dir == name)
                    && CRATE_LAYOUT.iter().any(|part| rest.starts_with(part));
                in_crate.then(|| format!("crates/{span}"))?
            };
            let (path, at) = match path.rsplit_once(':') {
                Some((path, number)) => (path.to_string(), Some(number.parse().ok()?)),
                None => (path, None),
            };
            let plain = path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c));
            plain.then_some((path, at))
        })
        .collect()
}

fn problem(root: &Path, path: &str, at: Option<usize>) -> Option<String> {
    if UPSTREAM.contains(&path) || path.starts_with(PRIVATE) {
        return None;
    }
    let full = root.join(path);
    if !full.exists() {
        return Some(format!("`{path}` does not exist"));
    }
    let at = at?;
    let lines = std::fs::read_to_string(&full).ok()?.lines().count();
    (at == 0 || at > lines).then(|| format!("`{path}:{at}` is past the file's {lines} lines"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_docs_name_paths_that_exist() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if let Err(problems) = check(&root) {
            panic!("{problems}");
        }
    }

    #[test]
    fn references_keep_paths_and_lines_and_skip_the_rest() {
        let line = "see `crates/tun/src/lib.rs:12`, `crates/*/src`, `cargo xtask`, `xtask/src` and \
                    `crates/a.rs::copy`";
        assert_eq!(
            references(line, &[]),
            vec![
                ("crates/tun/src/lib.rs".to_string(), Some(12)),
                ("xtask/src".to_string(), None)
            ]
        );
    }

    #[test]
    fn a_path_from_a_crate_directory_is_read_under_crates() {
        let crates = ["tls".to_string(), "dns".to_string()];
        let line = "`tls/src/reality/schedule.rs:3`, `tls/Cargo.toml`, `dns/server.go`, \
                    `rustls/src/lib.rs` and `tls/src/*.rs`";
        assert_eq!(
            references(line, &crates),
            vec![
                ("crates/tls/src/reality/schedule.rs".to_string(), Some(3)),
                ("crates/tls/Cargo.toml".to_string(), None)
            ]
        );
    }

    #[test]
    fn a_missing_path_and_a_line_past_the_end_are_reported() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        assert!(problem(&root, "crates/no-such-crate/src/lib.rs", None).is_some());
        assert!(problem(&root, "xtask/Cargo.toml", Some(100_000)).is_some());
        assert!(problem(&root, "xtask/Cargo.toml", Some(1)).is_none());
    }
}
