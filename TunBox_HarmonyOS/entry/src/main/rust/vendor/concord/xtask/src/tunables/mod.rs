//! Holds every numeric or `Duration` `const` and `static` in non-test code under `crates/` and
//! `bins/` to the tunables rule in `.agents/rules.md`. Each item is registered once: as a tunable
//! with its basis in a "Tunables" table under `.agents/reference-choices/`, as a wire or format
//! constant under "Wire And Format Constants" there, or in `xtask/tunables.txt`, the ratchet of
//! tunables still without a basis, which only shrinks except when retracting an unsupported basis
//! (values unchanged, naming the retracted items in the same change). A table row or ratchet line
//! also records the value, so a change of value fails until its row is updated. Whether a citation
//! supports the value is the reviewer's to open.

mod scan;
mod value;

pub(crate) use scan::{TestCfg, test_only};

use std::collections::BTreeMap;
use std::path::Path;

use crate::reference_choices::Doc;
use scan::{Item, scan};
use value::{parse_values, render_values, values_match};

const DOC: &str = ".agents/reference-choices";
const RATCHET: &str = "xtask/tunables.txt";
const TUNABLES: &str = "## Tunables";
const WIRE: &str = "## Wire And Format Constants";
const TUNABLE_COLUMNS: &[&str] = &["Item", "Value", "Basis", "Citation or derivation"];
const WIRE_COLUMNS: &[&str] = &["Item or module", "Spec"];
/// Entries in `xtask/tunables.txt`. Only shrinks, except when retracting an unsupported basis
/// (values unchanged, naming the retracted items in the same change).
const RATCHET_CEILING: usize = 44;

pub(crate) fn check(root: &Path) -> Result<(), String> {
    let items = scan(root)?;
    let docs = crate::reference_choices::read(root).map_err(|err| err.to_string())?;
    let ratchet =
        std::fs::read_to_string(root.join(RATCHET)).map_err(|err| format!("{RATCHET}: {err}"))?;
    let problems = problems(&items, &docs, &ratchet, RATCHET_CEILING);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

struct Row {
    at: String,
    items: Vec<String>,
    value: String,
    basis: String,
    citation: String,
}

struct Exemption {
    at: String,
    pattern: String,
    spec: String,
}

struct Ratcheted {
    line: usize,
    path: String,
    value: String,
}

/// A `## ` section's table: its header, and each row's line number and cells.
type Table = (Vec<String>, Vec<(usize, Vec<String>)>);

fn table(doc: &str, heading: &str) -> Option<Table> {
    let mut lines = doc
        .lines()
        .enumerate()
        .skip_while(|(_, l)| l.trim_end() != heading);
    lines.next()?;
    let mut header = None;
    let mut rows = Vec::new();
    for (index, line) in lines {
        if line.starts_with("## ") {
            break;
        }
        if !line.starts_with('|') {
            continue;
        }
        let cells = crate::reference_choices::cells(line);
        if header.is_none() {
            header = Some(cells);
        } else if !cells
            .iter()
            .all(|c| c.chars().all(|c| c == '-' || c == ':'))
        {
            rows.push((index + 1, cells));
        }
    }
    Some((header.unwrap_or_default(), rows))
}

fn item_names(cell: &str) -> Vec<String> {
    cell.split('`')
        .enumerate()
        .filter(|(index, _)| index % 2 == 1)
        .map(|(_, name)| name.trim().to_string())
        .collect()
}

/// Every file's table under `heading`, each row with its `file:line`. A table split over files is one table.
fn rows_under(
    docs: &[Doc],
    heading: &str,
    columns: &[&str],
    problems: &mut Vec<String>,
) -> Vec<(String, Vec<String>)> {
    let mut rows = Vec::new();
    let mut found = false;
    for doc in docs {
        let Some((header, cells)) = table(&doc.text, heading) else {
            continue;
        };
        found = true;
        let path = &doc.path;
        if header != columns {
            problems.push(format!("{path}: `{heading}` columns are not {columns:?}"));
            continue;
        }
        for (line, cells) in cells {
            let at = format!("{path}:{line}");
            if cells.len() == columns.len() {
                rows.push((at, cells));
            } else {
                problems.push(format!("{at}: expected {} cells", columns.len()));
            }
        }
    }
    if !found {
        problems.push(format!("{DOC}: section `{heading}` is missing"));
    }
    rows
}

fn parse_doc(docs: &[Doc], problems: &mut Vec<String>) -> (Vec<Row>, Vec<Exemption>) {
    let mut rows = Vec::new();
    for (at, cells) in rows_under(docs, TUNABLES, TUNABLE_COLUMNS, problems) {
        if let [items, value, basis, citation] = cells.as_slice() {
            rows.push(Row {
                at,
                items: item_names(items),
                value: value.clone(),
                basis: basis.clone(),
                citation: citation.clone(),
            });
        }
    }
    let mut exemptions = Vec::new();
    for (at, cells) in rows_under(docs, WIRE, WIRE_COLUMNS, problems) {
        if let [patterns, spec] = cells.as_slice() {
            for pattern in item_names(patterns) {
                exemptions.push(Exemption {
                    at: at.clone(),
                    pattern,
                    spec: spec.clone(),
                });
            }
        }
    }
    (rows, exemptions)
}

fn parse_ratchet(text: &str, problems: &mut Vec<String>) -> Vec<Ratcheted> {
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_no = index + 1;
        let body = line.split_once('#').map_or(line, |(body, _)| body).trim();
        if body.is_empty() {
            continue;
        }
        match body.split_once(' ') {
            Some((path, value)) => entries.push(Ratcheted {
                line: line_no,
                path: path.to_string(),
                value: value.trim().to_string(),
            }),
            None => problems.push(format!("{RATCHET}:{line_no}: expected `<item> <value>`")),
        }
    }
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    if paths.windows(2).any(|pair| pair[0] >= pair[1]) {
        problems.push(format!("{RATCHET}: keep the items sorted and unique"));
    }
    entries
}

/// A basis is `A` (a spec), `B` (the reference's value), `C` (a runtime mechanism) or `O` (a
/// requirement of a feature only Concord has), and its citation names where to open it.
fn basis_problem(row: &Row) -> Option<String> {
    let citation = &row.citation;
    let cited = crate::reference_choices::has_citation(citation);
    match row.basis.as_str() {
        "A" if cited || has_spec(citation) => None,
        "A" => Some(
            "basis A cites no spec (an RFC, a draft, a `file:line`, or a URL and its section)"
                .to_string(),
        ),
        "B" if cited && crate::reference_choices::names_reference(citation) => {
            not_a_mitm_reference(row)
        }
        "B" => {
            Some("basis B cites no `file:line` in a reference named under References".to_string())
        }
        "C" if cited => None,
        "C" => Some("basis C cites no `file:line` or `file::symbol` for the mechanism".to_string()),
        "O" if cited => None,
        "O" => Some("basis O cites no `file:line` for the requirement".to_string()),
        other => Some(format!("basis `{other}` is not A, B, C or O")),
    }
}

/// Items of the MITM engine; mihomo, sing-box and the Go library have no MITM, so a value of
/// theirs is no reference for one of these.
const MITM_ITEMS: &[&str] = &[
    "mitm::",
    "engine::engine::mitm::",
    "config::mitm::",
    "api::control::mitm::",
];
const NOT_MITM_REFERENCES: &[&str] =
    &["mihomo", "sing-box", "sing", "Go", "net/http", "crypto/tls"];

fn not_a_mitm_reference(row: &Row) -> Option<String> {
    if !row
        .items
        .iter()
        .any(|item| MITM_ITEMS.iter().any(|prefix| item.starts_with(prefix)))
    {
        return None;
    }
    let named = NOT_MITM_REFERENCES
        .iter()
        .find(|name| crate::reference_choices::has_word(&row.citation, name))?;
    Some(format!(
        "basis B of a MITM item cites `{named}`, which has no MITM; cite the Surge manual (A) or \
         derive the value from its use (O)"
    ))
}

fn has_spec(text: &str) -> bool {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .any(|pair| pair[0] == "RFC" && pair[1].starts_with(|c: char| c.is_ascii_digit()))
        || text.contains("draft-")
        || text.contains("https://")
}

fn exempts(pattern: &str, path: &str) -> bool {
    match pattern.strip_suffix("::*") {
        Some(module) => path.starts_with(&format!("{module}::")),
        None => pattern == path,
    }
}

fn problems(items: &[Item], docs: &[Doc], ratchet: &str, ceiling: usize) -> Vec<String> {
    let mut problems = Vec::new();
    let (rows, exemptions) = parse_doc(docs, &mut problems);
    let ratcheted = parse_ratchet(ratchet, &mut problems);
    let by_path: BTreeMap<&str, &Item> = items.iter().map(|i| (i.path.as_str(), i)).collect();
    let mut claims = Claims::default();
    for row in &rows {
        row_problems(row, &by_path, &mut claims, &mut problems);
    }
    ratchet_problems(&ratcheted, ceiling, &by_path, &mut claims, &mut problems);
    for exemption in &exemptions {
        let at = &exemption.at;
        if exemption.spec.trim().is_empty() || exemption.spec.trim() == "—" {
            problems.push(format!("{at}: `{}` names no spec", exemption.pattern));
        }
        let module = exemption.pattern.ends_with("::*");
        let mut matched = false;
        for item in items
            .iter()
            .filter(|item| exempts(&exemption.pattern, &item.path))
        {
            matched = true;
            if !(module && claims.0.contains_key(&item.path)) {
                claims.claim(&item.path, at, &mut problems);
            }
        }
        if !matched {
            problems.push(format!(
                "{at}: `{}` matches no numeric const or static; fix it or delete it",
                exemption.pattern
            ));
        }
    }
    for item in items {
        if !claims.0.contains_key(&item.path) {
            problems.push(format!(
                "{}:{}: `{}` = {} has no basis. A tunable gets a row in {DOC}/tunables/ under its crate \
                 (value, basis A/B/C/O and its citation; `.agents/rules.md`, \"Tunables\"); a wire \
                 or format constant gets a line under `{WIRE}` with its spec",
                item.file,
                item.line,
                item.path,
                render_values(&item.values)
            ));
        }
    }
    problems
}

#[derive(Default)]
struct Claims(BTreeMap<String, String>);

impl Claims {
    fn claim(&mut self, path: &str, by: &str, problems: &mut Vec<String>) {
        match self.0.get(path) {
            Some(first) => {
                problems.push(format!(
                    "`{path}` is registered twice: {first} and {by}; keep one"
                ));
            }
            None => {
                self.0.insert(path.to_string(), by.to_string());
            }
        }
    }
}

fn row_problems(
    row: &Row,
    by_path: &BTreeMap<&str, &Item>,
    claims: &mut Claims,
    problems: &mut Vec<String>,
) {
    let at = &row.at;
    if row.items.is_empty() {
        problems.push(format!(
            "{at}: name the item in backticks, `crate::module::NAME`"
        ));
    }
    if let Some(problem) = basis_problem(row) {
        problems.push(format!("{at}: {problem}"));
    }
    let Some(written) = parse_values(&row.value) else {
        problems.push(format!(
            "{at}: value `{}` is not a number, a number with a unit (B, KiB, MiB, GiB, ns, µs, \
             ms, s, min, h), `source text`, or `cfg` variants joined by ` / `",
            row.value
        ));
        return;
    };
    for path in &row.items {
        let Some(item) = by_path.get(path.as_str()) else {
            problems.push(format!(
                "{at}: `{path}` is not a numeric or `Duration` const or static in non-test code; \
                 fix the path or delete the row"
            ));
            continue;
        };
        claims.claim(path, at, problems);
        if !values_match(&item.values, &written) {
            problems.push(format!(
                "{at}: `{path}` is {} in {}:{}, the row says {}; update the row and its basis",
                render_values(&item.values),
                item.file,
                item.line,
                row.value
            ));
        }
    }
}

fn ratchet_problems(
    ratcheted: &[Ratcheted],
    ceiling: usize,
    by_path: &BTreeMap<&str, &Item>,
    claims: &mut Claims,
    problems: &mut Vec<String>,
) {
    if ratcheted.len() > ceiling {
        problems.push(format!(
            "{RATCHET}: {} entries, above the ceiling of {ceiling}; the ratchet only shrinks \
             (raise it only when retracting an unsupported basis with values unchanged, naming \
             the retracted items in the same change): give a new tunable its basis in \
             {DOC}/tunables/",
            ratcheted.len()
        ));
    } else if ratcheted.len() < ceiling {
        problems.push(format!(
            "{RATCHET}: {} entries; lower `RATCHET_CEILING` in xtask/src/tunables/mod.rs from \
             {ceiling} to {}",
            ratcheted.len(),
            ratcheted.len()
        ));
    }
    for entry in ratcheted {
        let at = format!("{RATCHET}:{}", entry.line);
        let Some(item) = by_path.get(entry.path.as_str()) else {
            problems.push(format!(
                "{at}: `{}` is no longer a numeric const or static; delete its line",
                entry.path
            ));
            continue;
        };
        claims.claim(&entry.path, &at, problems);
        if !parse_values(&entry.value).is_some_and(|written| values_match(&item.values, &written)) {
            problems.push(format!(
                "{at}: `{}` is {} in {}:{}, the ratchet says {}; a tunable without a basis keeps \
                 its value: give it a basis in {DOC}/tunables/ and delete this line",
                entry.path,
                render_values(&item.values),
                item.file,
                item.line,
                entry.value
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::scan::*;
    use super::value::*;
    use super::*;

    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
    }

    #[test]
    fn every_tunable_has_a_basis() {
        if let Err(problems) = check(&root()) {
            panic!("{problems}");
        }
    }

    #[test]
    #[ignore = "prints every unregistered item as a ratchet line; for an author, not the gate"]
    fn list_unregistered() {
        let items = scan(&root()).unwrap();
        let docs = crate::reference_choices::read(&root()).unwrap();
        let ratchet = std::fs::read_to_string(root().join(RATCHET)).unwrap_or_default();
        let problems = problems(&items, &docs, &ratchet, usize::MAX);
        for item in &items {
            if problems
                .iter()
                .any(|p| p.contains(&format!("`{}` = ", item.path)))
            {
                println!(
                    "{} {}  # {}:{}",
                    item.path,
                    render_values(&item.values),
                    item.file,
                    item.line
                );
            }
        }
    }

    fn items(file: &str, source: &str) -> Vec<Item> {
        scan_source(file, source).unwrap()
    }

    fn value(source: &str) -> Vec<Value> {
        items("crates/a/src/b.rs", source).remove(0).values
    }

    const DOC_HEAD: &str = "## Tunables\n\n| Item | Value | Basis | Citation or derivation |\n\
                            |---|---|---|---|\n";
    const WIRE_HEAD: &str =
        "\n## Wire And Format Constants\n\n| Item or module | Spec |\n|---|---|\n";

    fn file(path: &str, text: String) -> Doc {
        Doc {
            path: path.to_string(),
            text,
        }
    }

    fn doc(rows: &str, wire: &str) -> Vec<Doc> {
        let text = format!("{DOC_HEAD}{rows}{WIRE_HEAD}{wire}\n## Next\n");
        vec![file("doc.md", text)]
    }

    const SOURCE: &str = "use std::time::Duration;\n\
        const BATCH: usize = 64;\n\
        pub(crate) const IDLE: Duration = Duration::from_secs(60);\n\
        const VERSION: u8 = 5;\n\
        const NAME: &str = \"x\";\n\
        #[cfg(test)]\nmod tests { const T: usize = 1; }\n\
        #[cfg(any(test, windows))]\nconst WINDOWS: u16 = 23;\n\
        #[cfg(all(test, unix))]\nconst UNIX_TEST: u16 = 1;\n\
        fn f() { const LOCAL: u32 = 2 * BATCH as u32; }\n";

    #[test]
    fn items_are_found_with_their_paths_and_values() {
        let found = items("crates/net/src/relay/mod.rs", SOURCE);
        let names: Vec<(&str, String)> = found
            .iter()
            .map(|i| (i.path.as_str(), render_values(&i.values)))
            .collect();
        assert_eq!(
            names,
            [
                ("net::relay::BATCH", "64".to_string()),
                ("net::relay::IDLE", "60 s".to_string()),
                ("net::relay::VERSION", "5".to_string()),
                ("net::relay::WINDOWS", "23".to_string()),
                ("net::relay::f::LOCAL", "128".to_string()),
            ]
        );
        assert_eq!(module_of("bins/android/src/core.rs"), "android::core");
        assert_eq!(module_of("crates/net/src/lib.rs"), "net");
        assert_eq!(module_of("bins/android/build.rs"), "android::build");
    }

    #[test]
    fn values_evaluate_or_keep_their_text() {
        assert_eq!(
            value("const A: usize = 64 * 1024;"),
            [Value::Known(Quantity::Plain(Num::Int(65_536)))]
        );
        assert_eq!(
            value("const A: Duration = Duration::from_millis(1500);"),
            [Value::Known(Quantity::Duration(Num::Int(1_500_000_000)))]
        );
        assert_eq!(
            value("const A: f64 = 1.25;"),
            [Value::Known(Quantity::Plain(Num::Float(1.25)))]
        );
        assert_eq!(
            value("const A: usize = u16::MAX as usize + 1;"),
            [Value::Known(Quantity::Plain(Num::Int(65_536)))]
        );
        assert_eq!(
            value("const A: NonZeroUsize = NonZeroUsize::new(8).unwrap();"),
            [Value::Known(Quantity::Plain(Num::Int(8)))]
        );
        assert_eq!(
            value("const A: usize = other::B * 2;"),
            [Value::Text("other::B * 2".to_string())]
        );
        assert_eq!(
            value("const A: Duration = Duration::from_secs(other::SECS);"),
            [Value::Text("Duration::from_secs(other::SECS)".to_string())]
        );
        assert_eq!(
            value("#[cfg(unix)]\nconst A: usize = 4;\n#[cfg(not(unix))]\nconst A: usize = 8;"),
            [
                Value::Known(Quantity::Plain(Num::Int(4))),
                Value::Known(Quantity::Plain(Num::Int(8)))
            ]
        );
    }

    #[test]
    fn cells_parse_with_units() {
        let parse = |cell: &str| parse_written(cell).unwrap();
        assert_eq!(
            parse("64 KiB"),
            Written::Quantity(Quantity::Plain(Num::Int(65_536)))
        );
        assert_eq!(
            parse("65,536"),
            Written::Quantity(Quantity::Plain(Num::Int(65_536)))
        );
        assert_eq!(
            parse("100 ms"),
            Written::Quantity(Quantity::Duration(Num::Int(100_000_000)))
        );
        assert!(Value::Known(Quantity::Duration(Num::Int(1_500_000_000))).matches(&parse("1.5 s")));
        assert_eq!(parse("`a::B * 2`"), Written::Text("a::B * 2".to_string()));
        assert!(parse_written("64 bytes per round").is_none());
        assert!(parse_values("4 / 8").is_some_and(|v| v.len() == 2));
    }

    fn found(source: &str, rows: &str, wire: &str, ratchet: &str, ceiling: usize) -> Vec<String> {
        problems(
            &items("crates/net/src/relay.rs", source),
            &doc(rows, wire),
            ratchet,
            ceiling,
        )
    }

    const ROWS: &str = "| `net::relay::BATCH` | 64 | C | Tokio budget (`coop/mod.rs:100`) |\n\
                        | `net::relay::IDLE` | 60 s | B | mihomo `tunnel/tunnel.go:63` |\n";
    const WIRE_ROWS: &str = "| `net::relay::VERSION`, `net::relay::WINDOWS` | RFC 1928 |\n";
    const RATCHET_LINES: &str = "# header\nnet::relay::f::LOCAL 128  # no basis yet\n";

    #[test]
    fn a_fully_registered_tree_passes() {
        assert_eq!(
            found(SOURCE, ROWS, WIRE_ROWS, RATCHET_LINES, 1),
            Vec::<String>::new()
        );
        let module = "| `net::relay::*` | RFC 1928 |\n";
        assert_eq!(
            found(SOURCE, ROWS, module, RATCHET_LINES, 1),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_new_item_without_a_basis_fails() {
        let source = format!("{SOURCE}const QUEUE: usize = 128;\n");
        let problems = found(&source, ROWS, WIRE_ROWS, RATCHET_LINES, 1);
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(problems[0].contains("`net::relay::QUEUE` = 128 has no basis"));
    }

    #[test]
    fn a_changed_value_fails_in_the_table_and_the_ratchet() {
        let source = SOURCE
            .replace("= 64;", "= 32;")
            .replace("2 * BATCH", "3 * BATCH");
        let problems = found(&source, ROWS, WIRE_ROWS, RATCHET_LINES, 1);
        assert_eq!(problems.len(), 2, "{problems:#?}");
        assert!(problems[0].contains("`net::relay::BATCH` is 32"));
        assert!(problems[1].contains("the ratchet says 128"));
    }

    #[test]
    fn the_ratchet_only_shrinks() {
        let problems = found(SOURCE, ROWS, WIRE_ROWS, RATCHET_LINES, 0);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("above the ceiling of 0"))
        );
        let problems = found(SOURCE, ROWS, WIRE_ROWS, RATCHET_LINES, 2);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("lower `RATCHET_CEILING`"))
        );
    }

    #[test]
    fn a_basis_needs_its_class_and_citation() {
        let rows = ROWS.replace(
            "| C | Tokio budget (`coop/mod.rs:100`)",
            "| C | screened best",
        );
        let problems = found(SOURCE, &rows, WIRE_ROWS, RATCHET_LINES, 1);
        assert!(problems.iter().any(|p| p.contains("basis C cites no")));
        let rows = ROWS.replace("| B | mihomo", "| D | mihomo");
        let problems = found(SOURCE, &rows, WIRE_ROWS, RATCHET_LINES, 1);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("basis `D` is not A, B, C or O"))
        );
        let rows = ROWS.replace(
            "| C | Tokio budget (`coop/mod.rs:100`)",
            "| O | a round number",
        );
        let problems = found(SOURCE, &rows, WIRE_ROWS, RATCHET_LINES, 1);
        assert!(problems.iter().any(|p| p.contains("basis O cites no")));
        let rows = ROWS.replace(
            "| C | Tokio budget (`coop/mod.rs:100`)",
            "| A | the vendor manual",
        );
        let problems = found(SOURCE, &rows, WIRE_ROWS, RATCHET_LINES, 1);
        assert!(problems.iter().any(|p| p.contains("basis A cites no")));
        let rows = ROWS.replace(
            "| C | Tokio budget (`coop/mod.rs:100`)",
            "| A | the manual (`https://example.org/manual.html`, \"Limits\")",
        );
        assert!(found(SOURCE, &rows, WIRE_ROWS, RATCHET_LINES, 1).is_empty());
        let rows = ROWS.replace(
            "mihomo `tunnel/tunnel.go:63`",
            "upstream `tunnel/tunnel.go:63`",
        );
        let problems = found(SOURCE, &rows, WIRE_ROWS, RATCHET_LINES, 1);
        assert!(problems.iter().any(|p| p.contains("basis B cites no")));
    }

    #[test]
    fn a_mitm_item_cannot_rest_on_mihomo_sing_box_or_go() {
        let source = "const WAIT: usize = 5;\n";
        let mitm = |citation: &str| {
            problems(
                &items("crates/mitm/src/engine.rs", source),
                &doc(
                    &format!("| `mitm::engine::WAIT` | 5 | B | {citation} |\n"),
                    "",
                ),
                "# header\n",
                0,
            )
        };
        for citation in [
            "mihomo `component/sniffer/dispatcher.go:226`",
            "sing-box `constant/timeout.go:9`",
            "sing `common/buf/buffer_standard.go:6`",
            "Go's `DefaultTransport` (`net/http/transport.go:56`)",
        ] {
            assert!(
                mitm(citation)
                    .iter()
                    .any(|p| p.contains("which has no MITM")),
                "{citation}"
            );
        }
        assert!(
            mitm("Rust regex-syntax 0.8.11 parsing (`src/hir/literal.rs:163`)").is_empty(),
            "a Rust library's default is a reference, and `parsing` is not `sing`"
        );
        let elsewhere = problems(
            &items("crates/net/src/relay.rs", source),
            &doc(
                "| `net::relay::WAIT` | 5 | B | mihomo `tunnel/tunnel.go:63` |\n",
                "",
            ),
            "# header\n",
            0,
        );
        assert!(elsewhere.is_empty(), "{elsewhere:#?}");
    }

    #[test]
    fn a_new_number_in_a_mitm_module_needs_its_own_row() {
        let mut all = scan(&root()).unwrap();
        for module in ["gzip", "hostlist", "target"] {
            all.extend(items(
                &format!("crates/mitm/src/{module}.rs"),
                "const NEW_LIMIT: usize = 7;\n",
            ));
        }
        let docs = crate::reference_choices::read(&root()).unwrap();
        let ratchet = std::fs::read_to_string(root().join(RATCHET)).unwrap();
        let problems = problems(&all, &docs, &ratchet, RATCHET_CEILING);
        for module in ["gzip", "hostlist", "target"] {
            let unregistered = format!("`mitm::{module}::NEW_LIMIT` = 7 has no basis");
            assert!(
                problems.iter().any(|p| p.contains(&unregistered)),
                "{module}: {problems:#?}"
            );
        }
    }

    #[test]
    fn an_item_registered_in_two_files_fails() {
        let row = "| `net::relay::WAIT` | 5 | B | mihomo `tunnel/tunnel.go:63` |\n";
        let mut docs = doc(row, "");
        let items = items("crates/net/src/relay.rs", "const WAIT: usize = 5;\n");
        assert!(problems(&items, &docs, "# header\n", 0).is_empty());
        docs.push(file("other.md", format!("{DOC_HEAD}{row}")));
        assert_eq!(
            problems(&items, &docs, "# header\n", 0),
            ["`net::relay::WAIT` is registered twice: doc.md:5 and other.md:5; keep one"]
        );
    }

    #[test]
    fn stale_and_double_registrations_fail() {
        let rows = format!("{ROWS}| `net::relay::GONE` | 1 | A | RFC 1 |\n");
        let problems = found(SOURCE, &rows, WIRE_ROWS, RATCHET_LINES, 1);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("`net::relay::GONE` is not a numeric"))
        );
        let wire = format!("{WIRE_ROWS}| `net::relay::BATCH` | RFC 1 |\n");
        let problems = found(SOURCE, ROWS, &wire, RATCHET_LINES, 1);
        assert!(
            problems
                .iter()
                .any(|p| p.contains("`net::relay::BATCH` is registered twice"))
        );
        let wire = format!("{WIRE_ROWS}| `other::*` | RFC 1 |\n");
        let problems = found(SOURCE, ROWS, &wire, RATCHET_LINES, 1);
        assert!(problems.iter().any(|p| p.contains("`other::*` matches no")));
    }
}
