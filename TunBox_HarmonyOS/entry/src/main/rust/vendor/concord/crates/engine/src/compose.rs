use std::path::Path;
use std::sync::Arc;

use md5::Md5;
use serde_json::Value;
use sha2::{Digest, Sha256};

use concord_config::compose::{
    ProfileDocument, apply_patch, profile_document, read_document, restrict_source,
    withhold_host_effects,
};
use concord_config::yaml::ParsedDocument;
use concord_config::{ConfigError, Map};
use concord_platform::{CallerScope, HomeDir};

pub use concord_config::compose::{
    Edit, PatchEntry, Pointer, Projection, Recipe, RecipeUpdate, Report as ComposeReport,
};

use crate::error::Failure;
use crate::ops::{PROFILE_FILE_LIMIT, on_parse_stack};

pub fn update_in_file(home: &HomeDir, path: &Path) -> Result<RecipeUpdate, ConfigError> {
    let fail = |err: &dyn std::fmt::Display| ConfigError::new(format!("{}: {err}", path.display()));
    let bytes = home
        .read_caller(path, PROFILE_FILE_LIMIT)
        .map_err(|err| fail(&err))?;
    let ProfileDocument::Recipe(value) = profile_document(&bytes).map_err(|err| fail(&err))? else {
        return Err(fail(&"the file holds no compose"));
    };
    let update: RecipeUpdate = serde_json::from_value(value).map_err(|err| fail(&err))?;
    Ok(update.relative_to(path.parent().unwrap_or(Path::new(""))))
}

pub type Section = Result<Value, ConfigError>;

#[cfg(feature = "script")]
const CACHE_DIR: &str = "cache/compose";

#[cfg(feature = "script")]
const BUILD: &str = match option_env!("CONCORD_BUILD_ID") {
    Some(build) => build,
    None => crate::VERSION,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Source,
    Script,
    Patch,
    Load,
}

impl Stage {
    pub fn code(self) -> &'static str {
        match self {
            Stage::Source => "compose_source",
            Stage::Script => "compose_script",
            Stage::Patch => "compose_patch",
            Stage::Load => "compose_load",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", match .stage { Stage::Source => "the source", Stage::Script => "the script", Stage::Patch => "the patch", Stage::Load => "the profile made" })]
pub struct ComposeError {
    pub stage: Stage,
    pub error: ConfigError,
}

impl ComposeError {
    pub(crate) fn at(stage: Stage) -> impl FnOnce(ConfigError) -> ComposeError {
        move |error| ComposeError { stage, error }
    }
}

/// The recipe a config was made from, and whether a request at run time set it, which a reload
/// of the file the core started from then keeps.
#[derive(Clone, Debug, PartialEq)]
pub struct InForce {
    pub recipe: Recipe,
    pub runtime: bool,
}

pub struct Preview {
    pub projection: Projection,
    pub report: ComposeReport,
    pub document: Option<String>,
    pub digest: Option<String>,
}

pub(crate) struct Made {
    pub(crate) document: ParsedDocument,
    pub(crate) report: ComposeReport,
}

pub(crate) enum Document {
    Profile(ParsedDocument),
    Composed(Result<Made, ComposeError>, InForce),
}

impl Document {
    pub(crate) fn recipe(&self) -> Option<&InForce> {
        match self {
            Document::Profile(_) => None,
            Document::Composed(_, in_force) => Some(in_force),
        }
    }
}

/// Where a make reads its files; with `keep`, where a script's output is kept.
pub(crate) struct Reads<'a> {
    pub(crate) scope: &'a CallerScope,
    #[cfg(feature = "script")]
    pub(crate) keep: Option<&'a HomeDir>,
}

/// What `make` does with the files a recipe names read as the engine reads a caller's file in
/// `home`, relative paths from there, and a script's output kept there.
pub(crate) fn in_home<T>(home: &Arc<HomeDir>, make: impl FnOnce(&Reads<'_>) -> T) -> T {
    let scope = CallerScope::embedded(Some(Arc::clone(home)), false);
    make(&Reads {
        scope: &scope,
        #[cfg(feature = "script")]
        keep: Some(home),
    })
}

/// Reads `bytes`, the text of `file` or of a request, as a profile or a recipe, whose relative
/// paths are read from `dir`. `update` sets the recipe in part over the file's, or over one whose
/// source is the file, made then from `bytes` as they were read.
pub(crate) fn document_of(
    reads: &Reads<'_>,
    (bytes, file, dir): (&[u8], Option<&Path>, &Path),
    update: Option<&RecipeUpdate>,
) -> Result<Document, ConfigError> {
    let (recipe, read) = match (profile_document(bytes)?, file, update) {
        (ProfileDocument::Recipe(value), _, _) => {
            (Recipe::from_value(value)?.relative_to(dir), None)
        }
        (ProfileDocument::Profile(document), Some(file), Some(_)) => {
            (Recipe::of_source(file.to_string_lossy()), Some(*document))
        }
        (ProfileDocument::Profile(document), _, _) => return Ok(Document::Profile(*document)),
    };
    let recipe = match update {
        Some(update) => recipe.updated(update.clone()),
        None => recipe,
    };
    let read = read.filter(|_| {
        file.is_some_and(|file| HomeDir::same_scoped(reads.scope, &recipe.source.path, file))
    });
    let made = compose(reads, &recipe, read.map(|document| (bytes, document)));
    Ok(Document::Composed(
        made,
        InForce {
            recipe,
            runtime: false,
        },
    ))
}

impl crate::Engine {
    pub async fn preview(
        &self,
        recipe: Recipe,
        sections: Vec<String>,
        whole: bool,
    ) -> Result<Preview, Failure> {
        let home = self
            .home()
            .ok_or_else(|| Failure::core("the engine is not initialized"))?;
        let recipe = recipe.relative_to(home.root());
        on_parse_stack(move || {
            let made =
                in_home(&home, |reads| compose(reads, &recipe, None)).map_err(Failure::Compose)?;
            let projection = concord_config::compose::project(&made.document, &sections);
            let document = whole.then(|| preview_yaml(&made.document));
            let digest = match concord_config::RawConfig::from_document(made.document) {
                Ok(raw) => Some(crate::apply::profile_digest(&crate::apply::host_text(&raw))),
                Err(err) if whole => {
                    return Err(Failure::Compose(ComposeError::at(Stage::Load)(err)));
                }
                Err(_) => None,
            };
            Ok(Preview {
                projection,
                report: made.report,
                document,
                digest,
            })
        })
        .await?
    }

    pub fn set_started_from(&self, from: crate::StartedFrom) {
        *concord_common::sync::lock(&self.started_from) = from;
    }
}

fn preview_yaml(document: &ParsedDocument) -> String {
    let mut out = String::new();
    for (key, value) in &document.root {
        concord_config::yaml::write_entry(&mut out, key, value);
    }
    if let Some(rules) = &document.rules {
        concord_config::yaml::write_rules(&mut out, "rules", rules);
    }
    if out.is_empty() {
        out.push_str("{}\n");
    }
    out
}

fn open(path: &str, err: std::io::Error) -> ConfigError {
    ConfigError::new(format!("open {path}: {err}"))
}

pub(crate) fn compose(
    reads: &Reads<'_>,
    recipe: &Recipe,
    source: Option<(&[u8], ParsedDocument)>,
) -> Result<Made, ComposeError> {
    let path = &recipe.source.path;
    let at_source =
        |err: ConfigError| ComposeError::at(Stage::Source)(err.with_path("/source/path"));
    let read;
    let (bytes, document) = match source {
        Some((bytes, document)) => (bytes, Some(document)),
        None => {
            read = HomeDir::read_scoped(reads.scope, path, PROFILE_FILE_LIMIT)
                .map_err(|err| at_source(open(path, err)))?;
            (&read[..], None)
        }
    };
    if bytes.is_empty() {
        return Err(at_source(ConfigError::new("the profile is empty")));
    }
    let mut document = match document {
        Some(document) => document,
        None => read_document(bytes).map_err(ComposeError::at(Stage::Source))?,
    };
    let mut report = ComposeReport::default();
    if let Some(script) = &recipe.script {
        let source = Sha256::digest(bytes);
        document = scripted(reads, recipe, script, document, &source)
            .map_err(|err| ComposeError::at(Stage::Script)(err.with_path("/script")))?;
    }
    let losses = restrict_source(&mut document.root, &recipe.source, &mut report);
    if let Some(dir) = &recipe.providers {
        confine_providers(&mut document.root, dir);
    }
    apply_patch(&mut document, &recipe.patch, losses, &mut report)
        .map_err(ComposeError::at(Stage::Patch))?;
    if !recipe.host_effects {
        withhold_host_effects(&mut document.root, &mut report);
    }
    Ok(Made { document, report })
}

#[cfg(feature = "script")]
fn scripted(
    reads: &Reads<'_>,
    recipe: &Recipe,
    script: &str,
    document: ParsedDocument,
    source: &[u8],
) -> Result<ParsedDocument, ConfigError> {
    use concord_config::compose::{script_input, script_output};
    let code = HomeDir::read_scoped(reads.scope, script, PROFILE_FILE_LIMIT)
        .map_err(|err| open(script, err))?;
    let key = cache_key(source, &code);
    let slot = cache_slot(&recipe.source.path);
    let home = reads.keep;
    if let Some(kept) = home.and_then(|home| cached(home, &slot, &key)) {
        return match kept {
            Some(made) => Ok(made),
            None => Ok(document),
        };
    }
    let input = script_input(&document)?;
    let output = concord_mitm::run_profile_script(script, &code, &input)
        .map_err(|err| ConfigError::new(err.0))?;
    drop(input);
    if let Some(home) = home {
        store(home, &slot, &key, output.as_deref());
    }
    let made = output.as_deref().map(script_output).transpose()?;
    Ok(made.unwrap_or(document))
}

#[cfg(not(feature = "script"))]
fn scripted(
    _: &Reads<'_>,
    _: &Recipe,
    _: &str,
    _: ParsedDocument,
    _: &[u8],
) -> Result<ParsedDocument, ConfigError> {
    Err(ConfigError::new("this build of the core runs no scripts"))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(feature = "script")]
fn cache_key(source: &[u8], code: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source);
    hasher.update(Sha256::digest(code));
    hasher.update(BUILD.as_bytes());
    hex(&hasher.finalize())
}

#[cfg(feature = "script")]
fn cache_slot(source: &str) -> String {
    let name = hex(&Sha256::digest(source.as_bytes()));
    format!("{CACHE_DIR}/{}.json", name.get(..32).unwrap_or(&name))
}

/// The output kept under `key`: its first line is the key, and an empty rest is a script that
/// kept its input. One that no longer reads is not kept.
#[cfg(feature = "script")]
fn cached(home: &HomeDir, slot: &str, key: &str) -> Option<Option<ParsedDocument>> {
    let bytes = home
        .read_bounded(home.join(slot), PROFILE_FILE_LIMIT)
        .ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (line, body) = text.split_once('\n')?;
    if line != key {
        return None;
    }
    if body.is_empty() {
        return Some(None);
    }
    concord_config::compose::script_output(body).ok().map(Some)
}

#[cfg(feature = "script")]
fn store(home: &HomeDir, slot: &str, key: &str, output: Option<&str>) {
    let mut text = String::with_capacity(key.len() + 1 + output.map_or(0, str::len));
    text.push_str(key);
    text.push('\n');
    text.push_str(output.unwrap_or_default());
    let written = home
        .create_dir_all(home.join(CACHE_DIR))
        .and_then(|()| home.write_private(home.join(slot), text.as_bytes()));
    if let Err(err) = written {
        tracing::warn!("the script's output was not kept for the next apply: {err}");
    }
}

/// Points every provider read from a file or a URL at a file of its own under `dir`, named for
/// the provider and its URL, so a source cannot make the core write where it chooses.
fn confine_providers(root: &mut Map, dir: &str) {
    for (section, kind) in [("proxy-providers", "proxies"), ("rule-providers", "rules")] {
        let Some(Value::Object(providers)) = root.get_mut(section) else {
            continue;
        };
        for (name, provider) in providers.iter_mut() {
            let Value::Object(provider) = provider else {
                continue;
            };
            if provider.get("type").and_then(Value::as_str) == Some("inline") {
                continue;
            }
            let key = match provider.get("url").and_then(Value::as_str) {
                Some(url) if !url.is_empty() => format!("{name}@{url}"),
                _ => format!("{section}/{name}"),
            };
            let file = hex(&Md5::digest(key.as_bytes()));
            provider.insert("path".into(), Value::String(format!("{dir}/{kind}/{file}")));
        }
    }
}

#[cfg(test)]
#[path = "compose_tests.rs"]
mod tests;
