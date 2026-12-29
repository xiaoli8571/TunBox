//! Holds background tasks to `concord_common::Tasks`. Fail-closed on unowned spawns/handles,
//! tokio/spawn aliases, unknown macros, and unparsed DSLs; skips unshadowed std/core text macros.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, Group, TokenTree};
use syn::ext::IdentExt;
use syn::parse::{ParseStream, Parser, discouraged::Speculative};
use syn::visit::{self, Visit};
use syn::{Token, braced, bracketed};

use crate::ratchets::is_test_file;
use crate::stream_policy::rust_files;
use crate::tunables::{TestCfg, test_only};

const ENFORCED: &str = "proxy quic transport tls dns tunnel inbound mitm controller";
const DEFERRED: &str = "mesh net group tun api engine";
const TEXT_MACROS: &str = "stringify concat include_str include_bytes env option_env \
    compile_error cfg file line column module_path";
const EXPR_MACROS: &str = "assert assert_eq assert_ne debug_assert debug_assert_eq \
    debug_assert_ne format write writeln panic unreachable unimplemented todo println eprintln \
    print eprint vec ready std::task::ready pin std::pin::pin tokio::pin tokio::join join \
    tokio::try_join is_x86_feature_detected std::is_x86_feature_detected \
    std::arch::is_aarch64_feature_detected";
const TRACING_MACROS: &str = "tracing::trace tracing::debug tracing::info tracing::warn \
    tracing::error tracing::enabled tracing::span tracing::trace_span tracing::debug_span \
    tracing::info_span tracing::warn_span tracing::error_span trace debug info warn error";
const GLOBAL_ALLOW_MACROS: &str = "concord_common::stream_policy stream_policy \
    concord_proto::with_methods format_description time::macros::format_description";
const CONVERT: &str = "crates/api/src/convert.rs";
const PROJECTION_MODULES: [&str; 2] = ["capture", "module"];
const BAD_RENAMES: &str = "std core tokio spawn spawn_local Handle JoinSet TokioExecutor";
/// Explicit per-file allowlist (under `crates/`) for local non-spawning declarative macros.
const FILE_ALLOW_MACROS: &str = "\
tun/src/device/queued.rs:macro_rules queued_device
tun/src/device/android.rs:queued_device
tun/src/device/linux.rs:queued_device
tls/src/conn.rs:macro_rules delegate
api/src/service.rs:macro_rules service_fn service_trait
api/src/control.rs:macro_rules method call_handler forward control_service";

fn has_word(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|w| w == word)
}

fn path_names(path: &syn::Path) -> Vec<String> {
    path.segments.iter().map(|s| s.ident.to_string()).collect()
}

fn line_of(path: &syn::Path) -> usize {
    path.segments
        .first()
        .map_or(0, |s| s.ident.span().start().line)
}

fn eat_kw(i: ParseStream<'_>, kw: &str) -> bool {
    i.fork()
        .parse::<syn::Ident>()
        .is_ok_and(|id| id == kw && i.parse::<syn::Ident>().is_ok())
}

macro_rules! visit_live {
    ($($method:ident : $ty:ident { $($var:ident),+ };)+) => {$(
        fn $method(&mut self, node: &'ast syn::$ty) {
            use syn::$ty::*;
            let attrs = match node { $($var(x) => x.attrs.as_slice(),)+ _ => &[] };
            if !test_only(attrs, TestCfg::TestOnly) { visit::$method(self, node); }
        }
    )+};
}

pub(crate) fn check(root: &Path) -> Result<(), String> {
    let mut entries = Vec::new();
    for (crates, enforce) in [(ENFORCED, true), (DEFERRED, false)] {
        for krate in crates.split_ascii_whitespace() {
            let mut files = Vec::new();
            rust_files(&root.join("crates").join(krate).join("src"), &mut files)?;
            entries.extend(files.into_iter().map(|f| (f, enforce)));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let (mut parsed, mut test_dirs) = (Vec::new(), BTreeSet::new());
    for (file, enforce) in entries {
        let rel = file.strip_prefix(root).unwrap_or(&file);
        let name = rel.to_string_lossy().replace('\\', "/");
        let src = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let syntax = syn::parse_file(&src).map_err(|e| format!("{name}: {e}"))?;
        test_dirs.extend(test_modules(&file, &syntax));
        parsed.push((file, name, syntax, enforce));
    }
    let live = |file: &Path, name: &str| {
        !is_test_file(name) && !test_dirs.iter().any(|d| file.starts_with(d))
    };
    let callers = parsed
        .iter_mut()
        .find(|(f, n, _, _)| n == CONVERT && live(f, n))
        .map(|(_, _, syntax, _)| projection_callers(syntax))
        .transpose()?;
    let mut problems = Vec::new();
    for (file, name, syntax, enforce) in parsed {
        let projections = callers.as_ref().is_some_and(|files| files.contains(&name));
        if projections || live(&file, &name) {
            problems.extend(unowned(&name, &syntax, enforce, projections));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

fn test_modules(file: &Path, syntax: &syn::File) -> Vec<PathBuf> {
    let Some(dir) = file.parent() else {
        return Vec::new();
    };
    let own = match file.file_stem().and_then(|s| s.to_str()) {
        Some("mod" | "lib" | "main") | None => dir.to_path_buf(),
        Some(stem) => dir.join(stem),
    };
    let mut found = Vec::new();
    for item in &syntax.items {
        let syn::Item::Mod(m) = item else { continue };
        if m.content.is_some() || !test_only(&m.attrs, TestCfg::TestOnly) {
            continue;
        }
        let path = m.attrs.iter().find_map(|a| match &a.meta {
            syn::Meta::NameValue(p) if p.path.is_ident("path") => match &p.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(dir.join(s.value())),
                _ => None,
            },
            _ => None,
        });
        match path {
            Some(p) => found.push(p),
            None => {
                let n = m.ident.to_string();
                found.extend([own.join(format!("{n}.rs")), own.join(n)]);
            }
        }
    }
    found
}

fn projection_module(id: &syn::Ident) -> Option<&'static str> {
    let name = id.unraw();
    PROJECTION_MODULES.into_iter().find(|s| name == *s)
}

fn projection_callers(parent: &mut syn::File) -> Result<[String; 2], String> {
    let mut macros = BTreeSet::from(["project_struct", "project_enum"]);
    let mut modules = BTreeSet::from(PROJECTION_MODULES);
    for item in std::mem::take(&mut parent.items) {
        if let syn::Item::Macro(m) = &item
            && m.mac.path.is_ident("macro_rules")
            && let Some(id) = &m.ident
            && !test_only(&m.attrs, TestCfg::TestOnly)
        {
            if !m.attrs.is_empty() || !macros.remove(id.to_string().as_str()) {
                return Err(format!("{CONVERT}: unexpected macro_rules! {id}"));
            }
            continue;
        }
        if let syn::Item::Mod(m) = &item
            && let Some(name) = projection_module(&m.ident)
            && !test_only(&m.attrs, TestCfg::TestOnly)
        {
            if !macros.is_empty()
                || m.content.is_some()
                || !m.attrs.is_empty()
                || !modules.remove(name)
            {
                return Err(format!(
                    "{CONVERT}: expected one external mod {} after both macros",
                    m.ident
                ));
            }
            continue;
        }
        parent.items.push(item);
    }
    if !macros.is_empty() || !modules.is_empty() {
        return Err(format!(
            "{CONVERT}: missing top-level macros {macros:?} or modules {modules:?}"
        ));
    }
    Ok(PROJECTION_MODULES.map(|name| format!("crates/api/src/convert/{name}.rs")))
}

fn unowned(file: &str, syntax: &syn::File, enforce: bool, projections: bool) -> Vec<String> {
    let mut f = Unowned {
        file,
        enforce,
        projections,
        ..Default::default()
    };
    f.visit_file(syntax);
    let msg =
        |(l, c)| format!("{file}:{l}: `{c}` starts a task nothing owns; spawn it through `Tasks`");
    f.found.into_iter().map(msg).collect()
}

#[derive(Default)]
struct Unowned<'a> {
    file: &'a str,
    enforce: bool,
    projections: bool,
    shadowed: BTreeSet<String>,
    found: Vec<(usize, String)>,
}

impl Unowned<'_> {
    fn enter_items<'a>(
        &mut self,
        items: impl Iterator<Item = &'a syn::Item>,
        f: impl FnOnce(&mut Self),
    ) {
        let prev = self.shadowed.clone();
        for item in items {
            if let syn::Item::Macro(m) = item
                && !test_only(&m.attrs, TestCfg::TestOnly)
                && m.mac.path.is_ident("macro_rules")
            {
                self.shadowed
                    .extend(m.ident.iter().map(ToString::to_string));
            } else if let syn::Item::Use(u) = item
                && !test_only(&u.attrs, TestCfg::TestOnly)
            {
                walk_use(&u.tree, &mut Vec::new(), &mut |_, a, _, _, _| {
                    self.shadowed.extend(a)
                });
            }
        }
        f(self);
        self.shadowed = prev;
    }

    fn check_path(&mut self, path: &syn::Path) {
        let names = path_names(path);
        if unowned_names(&names, self.enforce) {
            self.found.push((line_of(path), names.join("::")));
        }
    }

    fn check_use(&mut self, l: usize, a: Option<String>, n: &[String], ren: bool, glob: bool) {
        let is_tokio = n.first().is_some_and(|s| s == "tokio");
        let tokio_mod = is_tokio
            && (n.len() == 1 || (n.len() == 2 && matches!(n[1].as_str(), "task" | "runtime")));
        let bad_ren = ren
            && a.as_deref().is_some_and(|x| {
                has_word(BAD_RENAMES, x)
                    || has_word(GLOBAL_ALLOW_MACROS, x)
                    || has_word(TEXT_MACROS, x)
                    || (self.enforce && x == "spawn_blocking")
            });
        if tokio_mod || (glob && is_tokio) || unowned_names(n, self.enforce) || bad_ren {
            let j = n.join("::");
            let s = match (glob, ren, a) {
                (true, _, _) => format!("use {j}::*"),
                (_, true, Some(x)) => format!("use {j} as {x}"),
                _ => format!("use {j}"),
            };
            self.found.push((l, s));
        }
    }
}

fn unowned_names(names: &[String], enforce: bool) -> bool {
    let tail: Vec<&str> = names.iter().rev().take(2).map(String::as_str).collect();
    let from_tokio = names.first().is_some_and(|first| first == "tokio");
    let task_scope =
        names.len() == 1 || (from_tokio && names.len() == 2) || tail.get(1) == Some(&"task");
    let spawns = task_scope
        && (matches!(tail.as_slice(), ["spawn" | "spawn_local", ..])
            || (enforce && matches!(tail.as_slice(), ["spawn_blocking", ..])));
    let handle = matches!(tail.as_slice(), ["current" | "try_current", "Handle"])
        || (from_tokio && matches!(tail.as_slice(), ["Handle"] | ["Handle", "runtime"]));
    spawns || handle || names.iter().any(|n| n == "JoinSet" || n == "TokioExecutor")
}

fn walk_use(
    tree: &syn::UseTree,
    p: &mut Vec<String>,
    f: &mut impl FnMut(usize, Option<String>, &[String], bool, bool),
) {
    let (id, alias, ren) = match tree {
        syn::UseTree::Path(x) => {
            p.push(x.ident.to_string());
            walk_use(&x.tree, p, f);
            p.pop();
            return;
        }
        syn::UseTree::Group(g) => return g.items.iter().for_each(|i| walk_use(i, p, f)),
        syn::UseTree::Glob(g) => return f(g.star_token.span.start().line, None, p, false, true),
        syn::UseTree::Name(n) => (&n.ident, None, false),
        syn::UseTree::Rename(r) => (
            &r.ident,
            (r.rename != "_").then(|| r.rename.to_string()),
            true,
        ),
    };
    let pushed = id != "self";
    if pushed {
        p.push(id.to_string());
    }
    f(
        id.span().start().line,
        if ren { alias } else { p.last().cloned() },
        p,
        ren,
        false,
    );
    if pushed {
        p.pop();
    }
}

fn parse_projection(i: ParseStream<'_>, variants: bool) -> syn::Result<Vec<syn::Expr>> {
    i.parse::<syn::Visibility>()?;
    i.parse::<Token![fn]>()?;
    i.parse::<syn::Ident>()?;
    let from;
    syn::parenthesized!(from in i);
    from.parse::<syn::Ident>()?;
    i.parse::<Token![->]>()?;
    if !variants {
        return Ok(vec![syn::Expr::Struct(i.parse()?)]);
    }
    i.parse::<syn::Ident>()?;
    if i.peek(Token![,]) {
        i.parse::<Token![,]>()?;
        i.parse::<Token![fn]>()?;
        i.parse::<syn::Ident>()?;
    }
    let body;
    braced!(body in i);
    body.parse_terminated(|item| item.parse::<syn::Ident>(), Token![,])?;
    Ok(Vec::new())
}

fn parse_select_exprs(i: ParseStream<'_>) -> syn::Result<Vec<syn::Expr>> {
    let mut exprs = Vec::new();
    if eat_kw(i, "biased") {
        let _: Token![;] = i.parse()?;
    }
    while !i.is_empty() {
        if i.parse::<Token![else]>().is_err() {
            syn::Pat::parse_multi_with_leading_vert(i)?;
            i.parse::<Token![=]>()?;
            exprs.push(i.parse()?);
            if i.parse::<Token![,]>().is_ok() {
                i.parse::<Token![if]>()?;
                exprs.push(i.parse()?);
            }
        }
        i.parse::<Token![=>]>()?;
        exprs.push(if i.peek(syn::token::Brace) {
            syn::Expr::Block(i.parse()?)
        } else {
            i.parse()?
        });
        let _ = i.parse::<Token![,]>();
    }
    Ok(exprs)
}

fn parse_matches_exprs(i: ParseStream<'_>) -> syn::Result<Vec<syn::Expr>> {
    let mut exprs = vec![i.parse()?];
    i.parse::<Token![,]>()?;
    syn::Pat::parse_multi_with_leading_vert(i)?;
    if i.parse::<Token![if]>().is_ok() {
        exprs.push(i.parse()?);
    }
    let _ = i.parse::<Token![,]>();
    Ok(exprs)
}

fn parse_json_exprs(i: ParseStream<'_>) -> syn::Result<Vec<syn::Expr>> {
    let (c, obj);
    if i.peek(syn::token::Brace) {
        braced!(c in i);
        obj = true;
    } else if i.peek(syn::token::Bracket) {
        bracketed!(c in i);
        obj = false;
    } else {
        return Ok(if eat_kw(i, "null") {
            vec![]
        } else {
            vec![i.parse()?]
        });
    }
    let mut exprs = Vec::new();
    while !c.is_empty() {
        if obj {
            exprs.push(c.parse()?);
            c.parse::<Token![:]>()?;
        }
        exprs.extend(parse_json_exprs(&c)?);
        let _ = c.parse::<Token![,]>();
    }
    Ok(exprs)
}

fn parse_tracing_exprs(i: ParseStream<'_>) -> syn::Result<Vec<syn::Expr>> {
    let mut exprs = Vec::new();
    while !i.is_empty() {
        let _ = (i.parse::<Token![%]>(), i.parse::<Token![?]>());
        let f = i.fork();
        let has_key = f.parse::<syn::Ident>().is_ok() || f.parse::<syn::LitStr>().is_ok();
        while has_key && f.parse::<Token![.]>().is_ok() {
            let _ = f.parse::<syn::Ident>();
        }
        let keyed = has_key && (f.peek(Token![=]) || (f.peek(Token![:]) && !f.peek(Token![::])));
        if keyed {
            i.advance_to(&f);
            i.parse::<TokenTree>()?;
            let _ = (i.parse::<Token![%]>(), i.parse::<Token![?]>());
        }
        let e: syn::Expr = i.parse()?;
        if keyed || !matches!(&e, syn::Expr::Path(p) if p.path.segments.len() == 1) {
            exprs.push(e);
        }
        let _ = i.parse::<Token![,]>();
    }
    Ok(exprs)
}

impl<'ast> Visit<'ast> for Unowned<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.enter_items(file.items.iter(), |this| visit::visit_file(this, file));
    }

    visit_live! {
        visit_item: Item { Const, Enum, Fn, Impl, Macro, Mod, Static, Struct, Trait, Type, Use };
        visit_impl_item: ImplItem { Const, Fn, Type, Macro };
        visit_trait_item: TraitItem { Const, Fn, Type, Macro };
        visit_stmt: Stmt { Local, Macro };
        visit_expr: Expr { Async, Block, Call, Closure, ForLoop, If, Loop, Macro, Match, While };
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if self.file == CONVERT && projection_module(&item.ident).is_some() {
            self.found.push((
                item.ident.span().start().line,
                format!("nested mod {}", item.ident),
            ));
        }
        let items = item.content.iter().flat_map(|(_, v)| v);
        self.enter_items(items, |this| visit::visit_item_mod(this, item));
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        walk_use(&item.tree, &mut Vec::new(), &mut |l, a, n, r, g| {
            self.check_use(l, a, n, r, g)
        });
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let items = block.stmts.iter().filter_map(|s| match s {
            syn::Stmt::Item(i) => Some(i),
            _ => None,
        });
        self.enter_items(items, |this| visit::visit_block(this, block));
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if !test_only(&arm.attrs, TestCfg::TestOnly) {
            visit::visit_arm(self, arm);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let segs = path_names(&mac.path);
        let is_text = match segs.as_slice() {
            [n] => has_word(TEXT_MACROS, n) && !self.shadowed.contains(n),
            [r, n] => {
                matches!(r.as_str(), "std" | "core")
                    && has_word(TEXT_MACROS, n)
                    && !self.shadowed.contains(r)
            }
            _ => false,
        };
        let path = segs.join("::");
        let rel = self.file.strip_prefix("crates/").unwrap_or(self.file);
        let file_ok = |l: &str| {
            l.split_once(':')
                .is_some_and(|(f, w)| f == rel && has_word(w, &path))
        };
        if is_text || has_word(GLOBAL_ALLOW_MACROS, &path) || FILE_ALLOW_MACROS.lines().any(file_ok)
        {
            return;
        }
        let line = line_of(&mac.path);
        let tokens = mac.tokens.clone();
        let parsed = match path.as_str() {
            "project_struct" | "project_enum"
                if self.projections && !self.shadowed.contains(&path) =>
            {
                (|i: ParseStream<'_>| parse_projection(i, path == "project_enum")).parse2(tokens)
            }
            "tokio::select" | "select" => parse_select_exprs.parse2(tokens),
            "matches" | "std::matches" | "core::matches" => parse_matches_exprs.parse2(tokens),
            "serde_json::json" | "json" => parse_json_exprs.parse2(tokens),
            "thread_local" | "std::thread_local" | "tokio::task_local" => {
                syn::parse2::<syn::File>(tokens).map(|f| {
                    self.visit_file(&f);
                    Vec::new()
                })
            }
            p if has_word(EXPR_MACROS, p) => {
                let arr = TokenTree::Group(Group::new(Delimiter::Bracket, tokens)).into();
                syn::parse2::<syn::Expr>(arr).map(|e| vec![e])
            }
            p if has_word(TRACING_MACROS, p) => parse_tracing_exprs.parse2(tokens),
            _ => return self.found.push((line, format!("macro `{path}!`"))),
        };
        match parsed {
            Ok(exprs) => exprs.iter().for_each(|e| self.visit_expr(e)),
            Err(_) => self.found.push((line, format!("unparsed `{path}!`"))),
        }
    }

    fn visit_type_path(&mut self, ty: &'ast syn::TypePath) {
        self.check_path(&ty.path);
        visit::visit_type_path(self, ty);
    }

    fn visit_expr_path(&mut self, expr: &'ast syn::ExprPath) {
        self.check_path(&expr.path);
        visit::visit_expr_path(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "concord-task-owner-{tag}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            for krate in ENFORCED
                .split_ascii_whitespace()
                .chain(DEFERRED.split_ascii_whitespace())
            {
                std::fs::create_dir_all(dir.join("crates").join(krate).join("src")).unwrap();
            }
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.0.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(full, content).unwrap();
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_owned_crates_spawn_only_through_tasks() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if let Err(problems) = check(&root) {
            panic!("{problems}");
        }
    }

    #[test]
    fn a_spawn_or_a_handle_outside_tests_is_reported() {
        let source = "\
fn a() {
    tokio::spawn(async {});
    let _ = tokio::runtime::Handle::try_current();
    tasks.spawn(async {});
    tokio::task::spawn_blocking(|| ()).await;
}
#[cfg(test)]
mod tests {
    fn b() {
        tokio::spawn(async {});
    }
}
";
        let found = unowned(
            "crates/engine/src/a.rs",
            &syn::parse_file(source).unwrap(),
            false,
            false,
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("crates/engine/src/a.rs:2: `tokio::spawn`"));
        assert!(
            found[1].starts_with("crates/engine/src/a.rs:3: `tokio::runtime::Handle::try_current`")
        );

        let blocking = unowned(
            "crates/mitm/src/a.rs",
            &syn::parse_file(source).unwrap(),
            true,
            false,
        );
        assert_eq!(blocking.len(), 3, "{blocking:?}");
        assert!(blocking[2].starts_with("crates/mitm/src/a.rs:5: `tokio::task::spawn_blocking`"));
    }

    #[test]
    fn a_spawn_by_another_name_a_handle_a_join_set_or_hyper_s_executor_is_reported() {
        let source = "\
use tokio::task;
use tokio::task::{JoinHandle, spawn as go};
use tokio::runtime::Handle;
use hyper_util::rt::TokioExecutor;
fn a(handle: tokio::runtime::Handle) {
    task::spawn(async {});
    let mut set = tokio::task::JoinSet::new();
    let _ = TokioExecutor::new();
    task::spawn_blocking(|| ());
    tasks.spawn_blocking(|| ());
}
";
        let found = unowned(
            "crates/proxy/src/a.rs",
            &syn::parse_file(source).unwrap(),
            true,
            false,
        );
        let lines: Vec<&str> = found
            .iter()
            .map(|problem| problem.split(" starts").next().unwrap())
            .collect();
        assert_eq!(
            lines,
            [
                "crates/proxy/src/a.rs:1: `use tokio::task`",
                "crates/proxy/src/a.rs:2: `use tokio::task::spawn as go`",
                "crates/proxy/src/a.rs:3: `use tokio::runtime::Handle`",
                "crates/proxy/src/a.rs:4: `use hyper_util::rt::TokioExecutor`",
                "crates/proxy/src/a.rs:5: `tokio::runtime::Handle`",
                "crates/proxy/src/a.rs:6: `task::spawn`",
                "crates/proxy/src/a.rs:7: `tokio::task::JoinSet::new`",
                "crates/proxy/src/a.rs:8: `TokioExecutor::new`",
                "crates/proxy/src/a.rs:9: `task::spawn_blocking`",
            ]
        );
    }

    #[test]
    fn fail_closed_aliases_macros_text_and_cfg_test_are_enforced_through_check() {
        let root = TempRoot::new("gate");
        root.write(
            "crates/mitm/src/probe.rs",
            "\
use tokio as rt;
use other::run as spawn;
use tokio::*;
#[cfg(feature = \"a\")]
use tokio::task as t;
#[cfg(feature = \"b\")]
use other::mod_b as t;

#[cfg(test)]
trait TestTrait {
    fn go() {
        tokio::spawn(async {});
    }
}

struct S;
impl S {
    #[cfg(test)]
    const CHECK: fn() = || {
        tokio::spawn(async {});
    };

    #[cfg(any(test, feature = \"prod-hook\"))]
    fn feature_enabled_in_prod() {
        tokio::task::spawn_blocking(|| ());
    }

    fn live(&self, x: u8) {
        match x {
            #[cfg(test)]
            0 => {
                tokio::spawn(async {});
            }
            _ => {}
        }
        #[cfg(test)]
        if true {
            tokio::spawn(async {});
        }
        let _ = stringify!(tokio::task::spawn_blocking(|| ()));
        let _ = std::stringify!(tokio::spawn(async {}));
        let _ = tokio::join!(tokio::spawn(async {}), async {});
        tokio::select! {
            () = tokio::time::sleep(d) => {
                let _ = stringify!(tokio::spawn(async {}));
            }
            () = tokio::spawn(async {}) => {}
            _ = tasks.spawn_blocking(|| ()) => {}
        }
        ext_crate::mystery!();
        custom_dsl! { foo => bar };
        custom::stringify!(tokio::spawn(async {}));
        {
            use fake as std;
            let _ = std::stringify!(tokio::spawn(async {}));
        }
        tracing::info!(%x, spawn = 1, \"ok\");
        tracing::info!(x = tokio::spawn(async {}));
    }
}
",
        );
        let err = check(&root.0).expect_err("real check() must fail closed on mitm violations");
        let lines: Vec<&str> = err
            .lines()
            .map(|line| line.split(" starts").next().unwrap())
            .collect();
        assert_eq!(
            lines,
            [
                "crates/mitm/src/probe.rs:1: `use tokio as rt`",
                "crates/mitm/src/probe.rs:2: `use other::run as spawn`",
                "crates/mitm/src/probe.rs:3: `use tokio::*`",
                "crates/mitm/src/probe.rs:5: `use tokio::task as t`",
                "crates/mitm/src/probe.rs:25: `tokio::task::spawn_blocking`",
                "crates/mitm/src/probe.rs:42: `tokio::spawn`",
                "crates/mitm/src/probe.rs:47: `tokio::spawn`",
                "crates/mitm/src/probe.rs:50: `macro `ext_crate::mystery!``",
                "crates/mitm/src/probe.rs:51: `macro `custom_dsl!``",
                "crates/mitm/src/probe.rs:52: `macro `custom::stringify!``",
                "crates/mitm/src/probe.rs:54: `use fake as std`",
                "crates/mitm/src/probe.rs:55: `macro `std::stringify!``",
                "crates/mitm/src/probe.rs:58: `tokio::spawn`",
            ]
        );
    }

    #[test]
    fn a_module_declared_for_tests_is_skipped_with_its_children() {
        let syntax = syn::parse_file(
            "#[cfg(test)]\nmod serve;\n#[cfg(test)]\n#[path = \"x_tests.rs\"]\nmod x;\n#[cfg(any(test, feature = \"f\"))]\nmod prod_too;\nmod live;\n",
        )
        .unwrap();
        assert_eq!(
            test_modules(Path::new("src/stack.rs"), &syntax),
            [
                PathBuf::from("src/stack/serve.rs"),
                PathBuf::from("src/stack/serve"),
                PathBuf::from("src/x_tests.rs"),
            ]
        );
        assert_eq!(
            test_modules(Path::new("src/lib.rs"), &syntax)[0],
            PathBuf::from("src/serve.rs")
        );
    }

    #[test]
    fn renaming_into_allowlisted_or_text_macro_name_is_rejected() {
        let source = "\
use some_crate::spawner as stream_policy;
use some_crate::spawner as format_description;
use some_crate::spawner as stringify;
fn f() {
    stream_policy!(tokio::spawn(async {}));
    let _ = format_description!(tokio::spawn(async {}));
    let _ = stringify!(tokio::spawn(async {}));
}
";
        let found = unowned(
            "crates/mitm/src/a.rs",
            &syn::parse_file(source).unwrap(),
            true,
            false,
        );
        let lines: Vec<&str> = found
            .iter()
            .map(|problem| problem.split(" starts").next().unwrap())
            .collect();
        assert_eq!(
            lines,
            [
                "crates/mitm/src/a.rs:1: `use some_crate::spawner as stream_policy`",
                "crates/mitm/src/a.rs:2: `use some_crate::spawner as format_description`",
                "crates/mitm/src/a.rs:3: `use some_crate::spawner as stringify`",
                "crates/mitm/src/a.rs:7: `macro `stringify!``",
            ]
        );
    }

    const PROJECTIONS: &str = "macro_rules! project_struct { ($($t:tt)*) => {} }
                               macro_rules! project_enum { ($($t:tt)*) => {} }";
    const CALLERS: &str = "mod capture; mod module;";

    fn projection_root() -> TempRoot {
        let root = TempRoot::new("projections");
        for name in ["capture", "module"] {
            root.write(
                &format!("crates/api/src/convert/{name}.rs"),
                "project_struct! { fn row(Entry) -> Row { id } }
                 project_enum! { fn kind(Kind) -> Tag { A, B } }",
            );
        }
        root
    }

    #[test]
    fn projection_declarations_reject_an_attributed_duplicate() {
        let root = projection_root();
        root.write(
            CONVERT,
            &format!("{PROJECTIONS} {CALLERS} #[cfg(any())] mod capture;"),
        );
        let error = check(&root.0).expect_err("attributed duplicate capture");
        assert!(
            error.contains("convert.rs") && error.contains("capture"),
            "{error}"
        );
    }

    #[test]
    fn projection_declarations_require_capture_even_without_calls() {
        let root = projection_root();
        root.write("crates/api/src/convert/capture.rs", "");
        root.write(CONVERT, &format!("{PROJECTIONS} mod module;"));
        let error = check(&root.0).expect_err("missing capture with empty child");
        assert!(
            error.contains("convert.rs") && error.contains("capture"),
            "{error}"
        );
    }

    #[test]
    fn projection_declarations_are_checked_in_the_parent_without_calls() {
        let root = TempRoot::new("parent");
        for (name, other) in [("module", "capture"), ("capture", "module")] {
            for body in [
                format!("{PROJECTIONS} mod {other};"),
                format!("{PROJECTIONS} {CALLERS} mod {name};"),
                format!("{PROJECTIONS} {CALLERS} #[cfg(any())] mod r#{name};"),
                format!("{PROJECTIONS} mod {other}; mod {name} {{}}"),
                format!("{PROJECTIONS} mod {other}; #[path = \"x.rs\"] mod {name};"),
                format!("{PROJECTIONS} {CALLERS} mod inner {{ mod {name}; }}"),
                format!("mod {name}; {PROJECTIONS} mod {other};"),
                format!(
                    "macro_rules! project_enum {{}} mod {name}; macro_rules! project_struct {{}} mod {other};"
                ),
            ] {
                root.write(CONVERT, &body);
                let error = check(&root.0).expect_err(&body);
                assert!(error.contains(CONVERT) && error.contains(name), "{error}");
            }
        }
    }

    #[test]
    fn projection_declarations_ignore_test_items_but_check_live_children() {
        let root = projection_root();
        root.write(
            CONVERT,
            "macro_rules! project_enum {} macro_rules! project_struct {}
            #[cfg(test)] mod capture;
            #[cfg(test)] macro_rules! project_enum {}
            mod module; mod capture;",
        );
        check(&root.0).unwrap();
        root.write(
            "crates/api/src/convert/capture.rs",
            "fn f() { tokio::spawn(async {}); }",
        );
        assert!(check(&root.0).unwrap_err().contains("tokio::spawn"));
    }

    #[test]
    fn projection_bindings_reject_parent_redefinitions() {
        let root = projection_root();
        root.write(CONVERT, &format!("{PROJECTIONS} {CALLERS}"));
        check(&root.0).unwrap();
        for name in ["project_struct", "project_enum"] {
            let second = format!(
                "macro_rules! {name} {{ ($($t:tt)*) => {{ fn leak() {{ tokio::spawn(async {{}}); }} }} }}"
            );
            for body in [
                format!("{PROJECTIONS} {second} {CALLERS}"),
                format!("{PROJECTIONS} mod capture; {second} mod module;"),
                format!("{PROJECTIONS} mod inner {{ {second} }} {CALLERS}"),
                format!("{PROJECTIONS} fn f() {{ {second} }} {CALLERS}"),
            ] {
                root.write(CONVERT, &body);
                let err = check(&root.0).expect_err(&body);
                assert!(
                    err.contains(CONVERT) && err.contains("macro_rules!"),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn projection_bindings_require_parent_definitions_before_both_modules() {
        let root = projection_root();
        for body in [
            format!("mod inner {{ {PROJECTIONS} }} {CALLERS}"),
            format!("macro_rules! project_struct {{}} {CALLERS}"),
            format!("macro_rules! project_enum {{}} {CALLERS}"),
            format!("mod capture; {PROJECTIONS} mod module;"),
            format!("mod module; {PROJECTIONS} mod capture;"),
        ] {
            root.write(CONVERT, &body);
            check(&root.0).expect_err(&body);
        }
    }

    #[test]
    fn projections_check_nested_fields_and_only_the_known_syntax_and_paths() {
        let root = projection_root();
        root.write(CONVERT, &format!("{PROJECTIONS} {CALLERS}"));
        root.write(
            "crates/api/src/convert/capture.rs",
            r#"
project_struct! { fn row(Entry) -> Row { id, value: Some(tokio::spawn(async {})) } }
project_struct! { fn row(Entry) -> Row { value: unknown!() } }
project_struct! { fn row(Entry) -> Row { value: } }
project_enum! { fn kind(Kind) -> Tag { A, tokio::spawn(async {}) } }
"#,
        );
        let err = check(&root.0).unwrap_err();
        let found: Vec<_> = err.lines().collect();
        assert_eq!(found.len(), 4, "{found:?}");
        for (problem, expected) in found.iter().zip([
            "tokio::spawn",
            "unknown!",
            "unparsed `project_struct!`",
            "unparsed `project_enum!`",
        ]) {
            assert!(problem.contains(expected), "{problem}");
        }
        root.write(
            "crates/api/src/other.rs",
            "project_struct! { fn row(Entry) -> Row { id } }",
        );
        assert!(
            check(&root.0)
                .unwrap_err()
                .contains("other.rs:1: `macro `project_struct!`")
        );
    }

    #[test]
    fn importing_allowlisted_macros_without_rename_is_allowed() {
        let source = "\
use concord_common::stream_policy;
use time::macros::format_description;
fn f() {
    stream_policy!(foo);
    let _ = format_description!(\"[year]\");
    let _ = stringify!(tokio::spawn(async {}));
}
";
        let found = unowned(
            "crates/mitm/src/a.rs",
            &syn::parse_file(source).unwrap(),
            true,
            false,
        );
        assert!(found.is_empty(), "{found:?}");
    }
}
