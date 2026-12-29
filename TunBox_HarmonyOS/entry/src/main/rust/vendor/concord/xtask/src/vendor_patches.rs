//! Holds `vendor/` to `vendor/PATCHES.md`: every file that differs from the pinned crates.io
//! package, by the hashes in `vendor/UPSTREAM.sha256`, is named in its crate's section, and every
//! file a section names does differ. Every change in the "Upstream route" table has one row in
//! "Need and proof" whose proof names regular files and functions their file's code declares, and
//! every crates.io package's section records its package archive checksum.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use sha2::{Digest, Sha256};

const MANIFEST: &str = "vendor/UPSTREAM.sha256";
const PATCHES: &str = "vendor/PATCHES.md";
const ROUTE: &str = "Upstream route";
const ROUTE_HEADER: [&str; 4] = ["Crate", "Change", "Upstream", "Route"];
const NEED: &str = "Need and proof";
const NEED_HEADER: [&str; 6] = ["Crate", "Change", "Fixes", "Serves", "Numbers", "Proof"];

pub(crate) fn check(root: &Path) -> Result<(), String> {
    let manifest =
        std::fs::read_to_string(root.join(MANIFEST)).map_err(|err| format!("{MANIFEST}: {err}"))?;
    let patches =
        std::fs::read_to_string(root.join(PATCHES)).map_err(|err| format!("{PATCHES}: {err}"))?;
    let upstream = parse_manifest(&manifest)?;
    let blocks = blocks(&patches);
    let sections = sections(&blocks)?;
    let mut problems = Vec::new();
    let crates: BTreeSet<&str> = upstream
        .keys()
        .filter_map(|path| path.split_once('/').map(|(name, _)| name))
        .collect();
    for name in crates {
        let mut vendored = BTreeMap::new();
        hash_tree(&root.join("vendor").join(name), "", &mut vendored)?;
        let pinned: BTreeMap<String, String> = upstream
            .iter()
            .filter_map(|(path, hash)| {
                let rest = path.strip_prefix(name)?.strip_prefix('/')?;
                Some((rest.to_string(), hash.clone()))
            })
            .collect();
        let changed = differences(&pinned, &vendored);
        let Some(section) = sections.get(name) else {
            problems.push(format!("{PATCHES}: no section for `{name}`"));
            continue;
        };
        problems.extend(
            coverage_problems(&changed, &section.files)
                .into_iter()
                .map(|problem| format!("vendor/{name}: {problem}")),
        );
        let go_module = root.join("vendor").join(name).join("go.mod").is_file();
        problems.extend(checksum_problem(section, go_module));
    }
    problems.extend(need_problems(root, &blocks)?);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

fn parse_manifest(text: &str) -> Result<BTreeMap<String, String>, String> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            line.split_once("  ")
                .map(|(hash, path)| (path.to_string(), hash.to_string()))
                .ok_or_else(|| format!("{MANIFEST}: `{line}` is not `<sha256>  <crate>/<path>`"))
        })
        .collect()
}

fn hash_tree(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let relative = format!("{prefix}{name}");
        let path = entry.path();
        if path.is_dir() {
            hash_tree(&path, &format!("{relative}/"), out)?;
        } else {
            let bytes = std::fs::read(&path).map_err(|err| format!("{}: {err}", path.display()))?;
            out.insert(relative, hex(&Sha256::digest(&bytes)));
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Paths changed, added or removed against the pinned package.
fn differences(
    pinned: &BTreeMap<String, String>,
    vendored: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut changed: Vec<String> = pinned
        .iter()
        .filter(|(path, hash)| vendored.get(*path) != Some(*hash))
        .map(|(path, _)| path.clone())
        .collect();
    changed.extend(
        vendored
            .keys()
            .filter(|path| !pinned.contains_key(*path))
            .cloned(),
    );
    changed.sort();
    changed
}

/// One `## <crate> <version>` section of PATCHES.md.
#[derive(Debug, Default)]
struct Section {
    heading: String,
    /// The backticked names that open a bullet, before its first colon.
    files: Vec<String>,
    /// Whether a line states the SHA-256 of the package archive.
    checksum: bool,
}

/// The `## <crate> <version>` sections by crate. Two sections for one crate are an error, so one cannot lend the
/// other its files or its checksum.
fn sections(blocks: &[Block<'_>]) -> Result<BTreeMap<String, Section>, String> {
    let mut out: BTreeMap<String, Section> = BTreeMap::new();
    let mut repeated = Vec::new();
    for block in blocks.iter().filter(|block| block.level == 2) {
        let name = block.title.split_whitespace().next().unwrap_or_default();
        let slot = match out.entry(name.to_string()) {
            Entry::Occupied(first) => {
                repeated.push(format!(
                    "{PATCHES}: `## {}` and `## {}` both describe `{name}`; a package has one section",
                    first.get().heading,
                    block.title
                ));
                continue;
            }
            Entry::Vacant(slot) => slot,
        };
        let mut section = Section {
            heading: block.title.to_string(),
            ..Section::default()
        };
        for &(_, line) in &block.lines {
            let hash = line.split('`').nth(1).unwrap_or_default();
            section.checksum |= line.contains("archive checksum")
                && hash.len() == 64
                && hash.bytes().all(|byte| byte.is_ascii_hexdigit());
            let Some(bullet) = line.strip_prefix("- `") else {
                continue;
            };
            let lead = bullet.split("`:").next().unwrap_or_default();
            section.files.extend(
                format!("`{lead}`")
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .map(str::to_string),
            );
        }
        slot.insert(section);
    }
    match repeated.is_empty() {
        true => Ok(out),
        false => Err(repeated.join("\n")),
    }
}

/// A crates.io package's section states the SHA-256 of the `.crate` it unpacks; a Go module is
/// pinned by `go.sum` instead.
fn checksum_problem(section: &Section, go_module: bool) -> Option<String> {
    (!go_module && !section.checksum).then(|| {
        format!(
            "{PATCHES}: `## {}` does not state its package archive checksum",
            section.heading
        )
    })
}

/// A listed name covers a path when it is the path, a trailing part of it after a `/`, a
/// suffix starting with `*` (such as `*_test.go`), or a directory (ending in `/`) the path is
/// under.
fn covers(listed: &str, path: &str) -> bool {
    if let Some(dir) = listed.strip_suffix('/') {
        return path.starts_with(&format!("{dir}/"));
    }
    if let Some(suffix) = listed.strip_prefix('*') {
        return path.ends_with(suffix);
    }
    path == listed || path.ends_with(&format!("/{listed}"))
}

fn coverage_problems(changed: &[String], listed: &[String]) -> Vec<String> {
    let mut problems: Vec<String> = changed
        .iter()
        .filter(|path| !listed.iter().any(|name| covers(name, path)))
        .map(|path| {
            format!("`{path}` differs from the pinned package but {PATCHES} does not list it")
        })
        .collect();
    problems.extend(
        listed
            .iter()
            .filter(|name| !changed.iter().any(|path| covers(name, path)))
            .map(|name| {
                format!("{PATCHES} lists `{name}`, which does not differ from the pinned package")
            }),
    );
    problems
}

/// The rows of the one table under `### <heading>`. Prose may come before the table; the first line that starts
/// with `|` must be `header`, the next a separator row, and the rows follow without a break, each with as many
/// cells as the header. A `|` line after the rows and before the next heading of the same or a higher level, a
/// missing or repeated heading, or a table without rows is an error, so a table cannot drop out of the comparison.
fn table(blocks: &[Block<'_>], heading: &str, header: &[&str]) -> Result<Vec<Vec<String>>, String> {
    enum At {
        Prose,
        Separator,
        Rows,
        After,
    }
    let title = format!("### {heading}");
    let found: Vec<&Block<'_>> = blocks
        .iter()
        .filter(|block| block.level == 3 && block.title == heading)
        .collect();
    let fail = |line: Option<usize>, problem: String| {
        let at = line.map_or_else(String::new, |index| format!(":{}", index + 1));
        Err(format!("{PATCHES}{at}: \"{heading}\" {problem}"))
    };
    let [block] = found.as_slice() else {
        return fail(
            None,
            format!("needs one `{title}` heading, found {}", found.len()),
        );
    };
    let mut at = At::Prose;
    let mut rows = Vec::new();
    for &(index, line) in &block.lines {
        let is_row = line.trim_start().starts_with('|');
        let cells = cells(line);
        match at {
            At::Prose if is_row => {
                if cells != header {
                    return fail(
                        Some(index),
                        format!("has the header `{line}`, not `| {} |`", header.join(" | ")),
                    );
                }
                at = At::Separator;
            }
            At::Prose => {}
            At::Separator => {
                if !is_row || cells.len() != header.len() || !cells.iter().all(|c| separator(c)) {
                    return fail(
                        Some(index),
                        format!("has `{line}` where its header's separator row belongs"),
                    );
                }
                at = At::Rows;
            }
            At::Rows if is_row => {
                if cells.len() != header.len() {
                    return fail(
                        Some(index),
                        format!(
                            "has the row `{line}`, which does not have {} cells",
                            header.len()
                        ),
                    );
                }
                rows.push(cells);
            }
            At::Rows => at = At::After,
            At::After if is_row => {
                return fail(
                    Some(index),
                    format!(
                        "has `{line}` after its table ended; a table's rows go without a break"
                    ),
                );
            }
            At::After => {}
        }
    }
    match at {
        At::Prose => fail(Some(block.at), "has no table".to_string()),
        At::Separator => fail(
            Some(block.at),
            "has a header but no separator row".to_string(),
        ),
        _ if rows.is_empty() => fail(Some(block.at), "has no rows".to_string()),
        _ => Ok(rows),
    }
}

/// A heading of PATCHES.md with every line after it up to the next heading of the same or a higher level,
/// subheadings included. Fenced code, fences included, stands as empty lines: nothing in it is a heading, a row, a
/// checksum or a file list.
struct Block<'a> {
    level: usize,
    title: &'a str,
    /// The heading's line index.
    at: usize,
    lines: Vec<(usize, &'a str)>,
}

fn blocks(patches: &str) -> Vec<Block<'_>> {
    let mut blocks: Vec<Block<'_>> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut fenced: Option<(u8, usize)> = None;
    for (index, line) in patches.lines().enumerate() {
        let code = match fenced {
            Some((mark, length)) => {
                if fence(line)
                    .is_some_and(|(m, n, info)| m == mark && n >= length && info.trim().is_empty())
                {
                    fenced = None;
                }
                true
            }
            None => {
                fenced = fence(line)
                    .filter(|&(mark, _, info)| mark == b'~' || !info.contains('`'))
                    .map(|(mark, length, _)| (mark, length));
                fenced.is_some()
            }
        };
        let line = if code { "" } else { line };
        let heading = atx_heading(line);
        if let Some((level, _)) = heading {
            open.retain(|&block| blocks[block].level < level);
        }
        for &block in &open {
            blocks[block].lines.push((index, line));
        }
        if let Some((level, title)) = heading {
            open.push(blocks.len());
            blocks.push(Block {
                level,
                title,
                at: index,
                lines: Vec::new(),
            });
        }
    }
    blocks
}

/// A CommonMark code fence's character, length and info string: up to three spaces, then three or more backticks
/// or tildes.
fn fence(line: &str) -> Option<(u8, usize, &str)> {
    let rest = line.trim_start_matches(' ');
    if line.len() - rest.len() > 3 {
        return None;
    }
    let mark = *rest.as_bytes().first()?;
    let length = rest.bytes().take_while(|&byte| byte == mark).count();
    ((mark == b'`' || mark == b'~') && length >= 3).then(|| (mark, length, &rest[length..]))
}

/// A CommonMark ATX heading's level and text: up to three spaces, one to six `#`, then a space, a tab or the end
/// of the line. The text drops a closing run of `#` that follows a space. Four spaces make an indented code line,
/// not a heading.
fn atx_heading(line: &str) -> Option<(usize, &str)> {
    let rest = line.trim_start_matches(' ');
    if line.len() - rest.len() > 3 {
        return None;
    }
    let level = rest.bytes().take_while(|&byte| byte == b'#').count();
    let rest = &rest[level..];
    if !(1..=6).contains(&level) || !(rest.is_empty() || rest.starts_with([' ', '\t'])) {
        return None;
    }
    let text = rest.trim_matches([' ', '\t']);
    let open = text.trim_end_matches('#');
    let text = match open.is_empty() || open.ends_with([' ', '\t']) {
        true => open.trim_end_matches([' ', '\t']),
        false => text,
    };
    Some((level, text))
}

fn cells(line: &str) -> Vec<String> {
    let inner = line.trim();
    let inner = inner.strip_prefix('|').unwrap_or(inner);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner
        .split('|')
        .map(|cell| cell.trim().to_string())
        .collect()
}

/// A separator cell: `---`, with an optional `:` at either end.
fn separator(cell: &str) -> bool {
    let dashes = cell.strip_prefix(':').unwrap_or(cell);
    let dashes = dashes.strip_suffix(':').unwrap_or(dashes);
    dashes.len() >= 3 && dashes.bytes().all(|byte| byte == b'-')
}

fn need_problems(root: &Path, blocks: &[Block<'_>]) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let mut routed = BTreeSet::new();
    for row in table(blocks, ROUTE, &ROUTE_HEADER)? {
        let key = change_key(&row);
        if !routed.insert(key.clone()) {
            problems.push(format!("{PATCHES}: {key} appears twice in \"{ROUTE}\""));
        }
    }
    let mut proven = BTreeSet::new();
    for row in table(blocks, NEED, &NEED_HEADER)? {
        let key = change_key(&row);
        if !proven.insert(key.clone()) {
            problems.push(format!("{PATCHES}: {key} appears twice in \"{NEED}\""));
        }
        if !routed.contains(&key) {
            problems.push(format!(
                "{PATCHES}: \"{NEED}\" has {key}, which \"{ROUTE}\" does not"
            ));
        }
        for (name, cell) in [
            ("Fixes", &row[2]),
            ("Serves", &row[3]),
            ("Numbers", &row[4]),
        ] {
            if cell.is_empty() {
                problems.push(format!("{PATCHES}: {key} has no {name}"));
            }
        }
        problems.extend(
            proof_problems(root, &row[5])
                .into_iter()
                .map(|problem| format!("{PATCHES}: {key} {problem}")),
        );
    }
    problems.extend(
        routed
            .difference(&proven)
            .map(|key| format!("{PATCHES}: {key} has no row in \"{NEED}\"")),
    );
    Ok(problems)
}

/// A change is named by its crate and its description, the first two cells of both tables.
fn change_key(row: &[String]) -> String {
    format!("`{} | {}`", row[0], row[1])
}

/// A proof names tests as backticked `<file>::<function>`, declared in that Rust or Go file's code rather than in a
/// string or comment, and files as backticked paths to regular files, or says `none:` and why.
fn proof_problems(root: &Path, proof: &str) -> Vec<String> {
    if let Some(reason) = proof.strip_prefix("none:") {
        return match reason.trim().is_empty() {
            true => vec!["says `none:` without a reason".to_string()],
            false => Vec::new(),
        };
    }
    let named: Vec<&str> = proof.split('`').skip(1).step_by(2).collect();
    if named.is_empty() {
        return vec!["names no test or file and does not say `none:` and why".to_string()];
    }
    named
        .into_iter()
        .filter_map(|name| {
            let Some((file, function)) = name.rsplit_once("::") else {
                return (!root.join(name).is_file())
                    .then(|| format!("names `{name}`, which is not a file"));
            };
            let extension = Path::new(file).extension().and_then(|ext| ext.to_str());
            if !matches!(extension, Some("rs" | "go")) {
                return Some(format!(
                    "names `{name}`, but `{file}` is not a Rust or Go file"
                ));
            }
            let Ok(text) = std::fs::read_to_string(root.join(file)) else {
                return Some(format!("names `{name}`, but `{file}` does not exist"));
            };
            let declared = match extension {
                Some("rs") => match syn::parse_file(&text) {
                    Ok(parsed) => rust_declares(&parsed.items, function),
                    Err(err) => {
                        return Some(format!(
                            "names `{name}`, but `{file}` does not parse: {err}"
                        ));
                    }
                },
                _ => go_declares(&text, function),
            };
            (!declared).then(|| format!("names `{name}`, but `{file}` declares no `{function}`"))
        })
        .collect()
}

/// Whether `items` declare a function or method `function`, in a module or an `impl` block included.
fn rust_declares(items: &[syn::Item], function: &str) -> bool {
    items.iter().any(|item| match item {
        syn::Item::Fn(item) => item.sig.ident == function,
        syn::Item::Mod(item) => item
            .content
            .as_ref()
            .is_some_and(|(_, items)| rust_declares(items, function)),
        syn::Item::Impl(item) => item
            .items
            .iter()
            .any(|item| matches!(item, syn::ImplItem::Fn(method) if method.sig.ident == function)),
        _ => false,
    })
}

/// Whether a line of Go code, not of a comment or raw string, opens with `func function` or with a method
/// `func (receiver) function`.
fn go_declares(text: &str, function: &str) -> bool {
    go_code_lines(text).into_iter().any(|line| {
        let Some(rest) = line.strip_prefix("func ") else {
            return false;
        };
        let rest = match rest.strip_prefix('(') {
            Some(receiver) => receiver.split_once(") ").map_or("", |(_, name)| name),
            None => rest,
        };
        rest.strip_prefix(function)
            .is_some_and(|after| after.starts_with(['(', '[']))
    })
}

/// The lines of Go source that begin as code, outside a block comment or a raw string.
fn go_code_lines(text: &str) -> Vec<&str> {
    let (mut comment, mut raw) = (false, false);
    let mut code = Vec::new();
    for line in text.lines() {
        if !comment && !raw {
            code.push(line);
        }
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if comment {
                comment = !(c == '*' && chars.next_if_eq(&'/').is_some());
                continue;
            }
            if raw {
                raw = c != '`';
                continue;
            }
            match c {
                '/' if chars.next_if_eq(&'/').is_some() => break,
                '/' if chars.next_if_eq(&'*').is_some() => comment = true,
                '`' => raw = true,
                '"' | '\'' => {
                    while let Some(d) = chars.next() {
                        if d == '\\' {
                            chars.next();
                        } else if d == c {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vendored_crates_differ_only_where_patches_says() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if let Err(problems) = check(&root) {
            panic!("{problems}");
        }
    }

    fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(path, hash)| (path.to_string(), hash.to_string()))
            .collect()
    }

    #[test]
    fn changed_added_and_removed_files_are_differences() {
        let pinned = map(&[("a.rs", "1"), ("b.rs", "2"), ("gone.rs", "3")]);
        let vendored = map(&[("a.rs", "1"), ("b.rs", "9"), ("new.rs", "4")]);
        assert_eq!(
            differences(&pinned, &vendored),
            ["b.rs", "gone.rs", "new.rs"]
        );
    }

    #[test]
    fn a_bullet_lists_the_files_before_its_colon() {
        let patches = "## shadowsocks 1.25.0\n\n- `src/x/aead.rs`, `crypto_io.rs`: seals `caller` frames.\n\
                       - `Cargo.toml`, `tests/`: removed.\n- Prose naming `src/other.rs` is not a list.\n\
                       ## quinn 0.11.12\n- `src/connection.rs`:\n  - nested\n";
        let found = sections(&blocks(patches)).unwrap();
        assert_eq!(
            found["shadowsocks"].files,
            ["src/x/aead.rs", "crypto_io.rs", "Cargo.toml", "tests/"]
        );
        assert_eq!(found["quinn"].files, ["src/connection.rs"]);
    }

    #[test]
    fn unlisted_and_stale_entries_are_reported() {
        let listed: Vec<String> = ["crypto_io.rs", "tests/", "src/stale.rs"]
            .map(String::from)
            .to_vec();
        let changed: Vec<String> = ["src/relay/crypto_io.rs", "tests/a.rs", "src/aead.rs"]
            .map(String::from)
            .to_vec();
        let found = coverage_problems(&changed, &listed);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("`src/aead.rs` differs"));
        assert!(found[1].contains("lists `src/stale.rs`"));
    }

    #[test]
    fn a_short_name_matches_only_at_a_path_boundary() {
        assert!(covers("crypto_io.rs", "src/relay/crypto_io.rs"));
        assert!(!covers("io.rs", "src/relay/crypto_io.rs"));
        assert!(covers("benches/", "benches/send.rs"));
        assert!(!covers("benches/", "src/benches.rs"));
        assert!(covers("*_test.go", "net/dns/manager_test.go"));
        assert!(!covers("*_test.go", "net/dns/manager.go"));
    }

    const TABLES: &str = "### Upstream route\n\nProse.\n\n| Crate | Change | Upstream | Route |\n|---|---|---|---|\n\
                          | x | one | None | PR |\n| x | two | None | PR |\n\n### Need and proof\n\n\
                          | Crate | Change | Fixes | Serves | Numbers | Proof |\n|---|---|---|---|---|---|\n\
                          | x | one | F1 | latency | none | `crates/lib.rs::real` |\n\
                          | x | three | F2 | CPU | none | none: no harness |\n\n## x 1.0\n";

    #[test]
    fn a_table_is_read_below_its_heading_without_header_rows() {
        let rows = table(&blocks(TABLES), ROUTE, &ROUTE_HEADER).unwrap();
        assert_eq!(
            rows,
            [["x", "one", "None", "PR"], ["x", "two", "None", "PR"]]
        );
    }

    #[test]
    fn a_table_that_cannot_be_read_is_an_error_not_an_empty_table() {
        let demoted = TABLES.replace("### ", "#### ");
        for heading in [ROUTE, NEED] {
            let header: &[&str] = if heading == ROUTE {
                &ROUTE_HEADER
            } else {
                &NEED_HEADER
            };
            let found = table(&blocks(&demoted), heading, header).unwrap_err();
            assert!(
                found.contains(&format!("\"{heading}\" needs one")),
                "{found}"
            );
        }
        assert!(need_problems(Path::new("."), &blocks(&demoted)).is_err());
        let fails = |patches: &str, line: usize, problem: &str| {
            let found = table(&blocks(patches), ROUTE, &ROUTE_HEADER).unwrap_err();
            assert!(
                found.contains(&format!("{PATCHES}:{line}: \"{ROUTE}\""))
                    && found.contains(problem),
                "{found}"
            );
        };
        let broken = TABLES.replace("| x | one | None | PR |\n", "| x | one | None | PR |\n\n");
        fails(&broken, 9, "after its table ended");
        let twice = table(
            &blocks(&format!("{TABLES}### Upstream route\n")),
            ROUTE,
            &ROUTE_HEADER,
        )
        .unwrap_err();
        assert!(twice.contains("found 2"), "{twice}");
        fails(
            &TABLES.replace("| Upstream | Route |", "| Upstream | Plan |"),
            5,
            "has the header",
        );
        let empty =
            "### Upstream route\n\n| Crate | Change | Upstream | Route |\n|---|---|---|---|\n";
        fails(empty, 1, "has no rows");
        fails(
            &TABLES.replace("| x | two | None | PR |", "| x | two | None |"),
            8,
            "4 cells",
        );
        fails(
            &TABLES.replace("|---|---|---|---|", "|---|:|---|---|"),
            6,
            "separator row",
        );
        fails(
            &TABLES.replace("|---|---|---|---|", "|---|--|---|---|"),
            6,
            "separator row",
        );
        let quoted = TABLES.replace(
            "Prose.\n",
            "Prose.\n| Crate | Change | Upstream | Route |\nmore prose\n",
        );
        fails(&quoted, 5, "separator row");
        fails(
            &TABLES.replace("Prose.\n", "Prose.\n| a quoted line\n"),
            4,
            "has the header",
        );
    }

    #[test]
    fn a_table_with_an_indented_last_row_still_counts_that_row() {
        let indented = TABLES.replace("| x | two | None | PR |", "  | x | two | None | PR |");
        let rows = table(&blocks(&indented), ROUTE, &ROUTE_HEADER).unwrap();
        assert_eq!(rows.len(), 2, "{rows:?}");
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("crates")).unwrap();
        std::fs::write(root.path().join("crates/lib.rs"), "fn real() {}").unwrap();
        let found = need_problems(root.path(), &blocks(&indented)).unwrap();
        assert!(
            found
                .iter()
                .any(|problem| problem.contains("`x | two` has no row")),
            "{found:?}"
        );
    }

    #[test]
    fn a_section_ends_at_a_heading_of_its_level_or_higher() {
        let found = blocks("# A\none\n## B\ntwo\n#### C\nthree\n### D\nfour\n## E\n    ## code\n");
        let spans: Vec<(usize, &str, Vec<&str>)> = found
            .iter()
            .map(|block| {
                (
                    block.level,
                    block.title,
                    block.lines.iter().map(|&(_, line)| line).collect(),
                )
            })
            .collect();
        assert_eq!(
            spans,
            [
                (
                    1,
                    "A",
                    vec![
                        "one",
                        "## B",
                        "two",
                        "#### C",
                        "three",
                        "### D",
                        "four",
                        "## E",
                        "    ## code"
                    ]
                ),
                (2, "B", vec!["two", "#### C", "three", "### D", "four"]),
                (4, "C", vec!["three"]),
                (3, "D", vec!["four"]),
                (2, "E", vec!["    ## code"]),
            ]
        );
        let nested = TABLES.replace("\n\n### Need and proof", "\n\n#### Need and proof");
        assert!(
            table(&blocks(&nested), ROUTE, &ROUTE_HEADER)
                .unwrap_err()
                .contains("after its table ended")
        );
    }

    #[test]
    fn every_routed_change_has_exactly_one_need_row() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("crates")).unwrap();
        std::fs::write(root.path().join("crates/lib.rs"), "fn real() {}").unwrap();
        let found = need_problems(root.path(), &blocks(TABLES)).unwrap();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("has `x | three`, which"), "{found:?}");
        assert!(found[1].contains("`x | two` has no row"), "{found:?}");
    }

    #[test]
    fn a_proof_names_functions_in_the_file_it_names() {
        let root = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(root.path().join(name), text).unwrap();
        write(
            "lib.rs",
            "#[test]\nfn real() {}\nfn realer() {}\nmod tests { fn inner() {} }\n\
             struct S;\nimpl S { fn method(&self) {} }\n\
             const TEXT: &str = \"fn quoted() {}\";\n// fn commented() {}\n/* fn blocked() {} */\n",
        );
        write("other.rs", "fn elsewhere() {}\n");
        write("broken.rs", "fn real( {\n");
        write(
            "node_test.go",
            "func TestReal(t *testing.T) {}\nfunc (s *Server) Logout() {}\nfunc Map[K comparable]() {}\n\
             // func Commented() {}\n/*\nfunc Blocked() {}\n*/\nvar s = `\nfunc Raw() {}\n`\n\
             var t = \"/*\"\nfunc AfterQuote() {}\n",
        );
        write("notes.md", "");
        std::fs::create_dir(root.path().join("tests")).unwrap();
        let check = |proof: &str| proof_problems(root.path(), proof);
        assert!(check("`lib.rs::real`, `lib.rs::inner`, `lib.rs::method`, `notes.md`").is_empty());
        assert!(
            check("`node_test.go::TestReal`, `node_test.go::Logout`, `node_test.go::Map`")
                .is_empty()
        );
        assert!(check("`node_test.go::AfterQuote`").is_empty());
        assert!(check("none: needs a Windows handle no test can forge").is_empty());
        for missing in ["quoted", "commented", "blocked", "rea"] {
            let found = check(&format!("`lib.rs::{missing}`"));
            assert!(
                found[0].contains(&format!("`lib.rs` declares no `{missing}`")),
                "{found:?}"
            );
        }
        for missing in ["Commented", "Blocked", "Raw", "Test"] {
            let found = check(&format!("`node_test.go::{missing}`"));
            assert!(found[0].contains("declares no"), "{found:?}");
        }
        assert!(check("`other.rs::real`")[0].contains("`other.rs` declares no `real`"));
        assert!(check("`broken.rs::real`")[0].contains("does not parse"));
        assert!(check("`gone.rs::real`")[0].contains("`gone.rs` does not exist"));
        assert!(check("`notes.md::real`")[0].contains("is not a Rust or Go file"));
        assert!(check("`missing.rs`")[0].contains("is not a file"));
        assert!(check("`tests`")[0].contains("`tests`, which is not a file"));
        assert!(check("none:")[0].contains("without a reason"));
        assert!(check("covered by review")[0].contains("names no test"));
    }

    #[test]
    fn a_package_has_one_section_so_an_old_one_lends_nothing() {
        let hash = "a".repeat(64);
        let patches = format!(
            "## mio 1.2.3\n\nThe package archive checksum is `{hash}`.\n\n- `src/old.rs`: y\n\n\
             ## mio 1.2.4\n\n- `src/new.rs`: y\n"
        );
        let found = sections(&blocks(&patches)).unwrap_err();
        assert!(
            found.contains("`## mio 1.2.3` and `## mio 1.2.4` both describe `mio`"),
            "{found}"
        );
    }

    #[test]
    fn a_heading_is_what_commonmark_reads_as_one() {
        assert_eq!(atx_heading("## mio 1.2.4"), Some((2, "mio 1.2.4")));
        assert_eq!(atx_heading("   ## mio 1.2.5"), Some((2, "mio 1.2.5")));
        assert_eq!(
            atx_heading("### Need and proof ###"),
            Some((3, "Need and proof"))
        );
        assert_eq!(atx_heading("##\tmio 1.2.4 #"), Some((2, "mio 1.2.4")));
        assert_eq!(atx_heading("## C#"), Some((2, "C#")));
        assert_eq!(atx_heading("#"), Some((1, "")));
        assert_eq!(atx_heading("    ## mio 1.2.5"), None);
        assert_eq!(atx_heading("##mio"), None);
        assert_eq!(atx_heading("####### seven"), None);
        assert_eq!(atx_heading("- `src/x.rs`: y"), None);
        let indented = TABLES.replace("### Upstream route", "  ### Upstream route");
        assert_eq!(
            table(&blocks(&indented), ROUTE, &ROUTE_HEADER)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn an_indented_heading_still_opens_its_own_package_section() {
        let hash = "a".repeat(64);
        let old = format!("## mio 1.2.4\n\nThe package archive checksum is `{hash}`.\n");
        for indent in [" ", "  ", "   "] {
            let patches = format!("{old}{indent}## mio 1.2.5\n\n- `src/new.rs`: y\n");
            let found = sections(&blocks(&patches)).unwrap_err();
            assert!(
                found.contains("`## mio 1.2.4` and `## mio 1.2.5` both describe `mio`"),
                "{indent:?}: {found}"
            );
        }
        let code = format!("{old}    ## mio 1.2.5\n\n- `src/new.rs`: y\n");
        let found = sections(&blocks(&code)).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found["mio"].checksum);
        assert_eq!(found["mio"].files, ["src/new.rs"]);
    }

    #[test]
    fn a_higher_heading_or_a_code_fence_takes_lines_out_of_a_package_section() {
        let hash = "a".repeat(64);
        let mio = format!(
            "## mio 1.2.4\n\nThe package archive checksum is `{hash}`.\n\n- `src/a.rs`: y\n"
        );
        let found = sections(&blocks(&mio.replace("\n\nThe", "\n# Archive notes\n\nThe"))).unwrap();
        assert!(!found["mio"].checksum && found["mio"].files.is_empty());
        assert!(checksum_problem(&found["mio"], false).is_some());
        for (open, close) in [("```", "```"), ("~~~~ text", "~~~~"), ("  ```rust", "````")] {
            let fenced = mio
                .replace("The package", &format!("{open}\nThe package"))
                .replace("`.\n", &format!("`.\n{close}\n"));
            let found = sections(&blocks(&fenced)).unwrap();
            assert!(!found["mio"].checksum, "{fenced}");
            assert_eq!(found["mio"].files, ["src/a.rs"], "{fenced}");
        }
        let unclosed = mio
            .replace("The package", "```\nThe package")
            .replace("`.\n", "`.\n``\n");
        let found = sections(&blocks(&unclosed)).unwrap();
        assert!(!found["mio"].checksum && found["mio"].files.is_empty());
        let subheading = mio.replace("\n\n- `src/a.rs`", "\n\n### Windows\n\n- `src/a.rs`");
        let found = sections(&blocks(&subheading)).unwrap();
        assert!(found["mio"].checksum && found["mio"].files == ["src/a.rs"]);
    }

    #[test]
    fn a_table_inside_a_code_fence_is_no_table() {
        let whole = TABLES
            .replace("### Need and proof", "```\n### Need and proof")
            .replace("\n\n## x 1.0", "\n```\n\n## x 1.0");
        let found = table(&blocks(&whole), NEED, &NEED_HEADER).unwrap_err();
        assert!(
            found.contains("needs one `### Need and proof` heading, found 0"),
            "{found}"
        );
        assert!(need_problems(Path::new("."), &blocks(&whole)).is_err());
        let body = TABLES
            .replace(
                "\n\n| Crate | Change | Fixes",
                "\n\n```\n| Crate | Change | Fixes",
            )
            .replace("\n\n## x 1.0", "\n```\n\n## x 1.0");
        let found = table(&blocks(&body), NEED, &NEED_HEADER).unwrap_err();
        assert!(found.contains("has no table"), "{found}");
    }

    #[test]
    fn a_crates_io_section_states_its_own_archive_checksum() {
        let hash = "a".repeat(64);
        let patches = format!(
            "## stated 1.0\n\nThe package archive checksum is `{hash}`.\n\n## missing 2.0\n\n- `x.rs`: y\n\n\
             ## short 3.0\n\nThe package archive checksum is `abc`.\n\n\
             ## mio 1.2.4\n\nGo module `m`, wired into `go.mod`.\n\n## tailscale v0\n\nGo module `m`.\n"
        );
        let found = sections(&blocks(&patches)).unwrap();
        assert_eq!(checksum_problem(&found["stated"], false), None);
        assert!(
            checksum_problem(&found["missing"], false)
                .unwrap()
                .contains("## missing 2.0")
        );
        assert!(
            checksum_problem(&found["short"], false)
                .unwrap()
                .contains("## short 3.0")
        );
        assert!(
            checksum_problem(&found["mio"], false)
                .unwrap()
                .contains("## mio 1.2.4")
        );
        assert_eq!(checksum_problem(&found["tailscale"], true), None);
    }
}
