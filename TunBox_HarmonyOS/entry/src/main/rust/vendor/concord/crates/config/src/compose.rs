//! A recipe: how one config is made from a source file, an optional script over it and a patch,
//! read the same way from a config file, the command line and the control API.

mod entry;
mod outbound;
mod patch;
mod pointer;
mod project;
mod restrict;
mod script_io;
#[cfg(test)]
mod tests;

use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::error::{ConfigError, Result};
use crate::yaml::ParsedDocument;

pub use entry::{Condition, Edit, PatchEntry};
pub use patch::apply_patch;
pub use pointer::{Pointer, text_of};
pub use project::{Projection, project};
pub use restrict::{restrict_source, withhold_host_effects};
pub use script_io::{script_input, script_output};

fn enabled() -> bool {
    true
}

fn is_enabled(value: &bool) -> bool {
    *value
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Recipe {
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patch: Vec<PatchEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub providers: Option<String>,
    #[serde(default = "enabled", skip_serializing_if = "is_enabled")]
    pub host_effects: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Source {
    pub path: String,
    #[serde(default = "enabled", skip_serializing_if = "is_enabled")]
    pub inbounds: bool,
    #[serde(default = "enabled", skip_serializing_if = "is_enabled")]
    pub system: bool,
}

/// Absent keeps the value in force; `null` clears an optional one.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SourceUpdate {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub inbounds: Option<bool>,
    #[serde(default)]
    pub system: Option<bool>,
}

/// A recipe in part: each field given replaces the one in force, the patch as a whole list.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RecipeUpdate {
    #[serde(default)]
    pub source: Option<SourceUpdate>,
    #[serde(default, deserialize_with = "present")]
    pub script: Option<Option<String>>,
    #[serde(default)]
    pub patch: Option<Vec<PatchEntry>>,
    #[serde(default, deserialize_with = "present")]
    pub providers: Option<Option<String>>,
    #[serde(default)]
    pub host_effects: Option<bool>,
}

impl Recipe {
    pub fn updated(mut self, update: RecipeUpdate) -> Recipe {
        if let Some(source) = update.source {
            self.source.path = source.path.unwrap_or(self.source.path);
            self.source.inbounds = source.inbounds.unwrap_or(self.source.inbounds);
            self.source.system = source.system.unwrap_or(self.source.system);
        }
        self.script = update.script.unwrap_or(self.script);
        self.patch = update.patch.unwrap_or(self.patch);
        self.providers = update.providers.unwrap_or(self.providers);
        self.host_effects = update.host_effects.unwrap_or(self.host_effects);
        self
    }

    pub fn of_source(path: impl Into<String>) -> Recipe {
        Recipe {
            source: Source {
                path: path.into(),
                inbounds: true,
                system: true,
            },
            script: None,
            patch: Vec::new(),
            providers: None,
            host_effects: true,
        }
    }

    /// Reads the recipe's relative paths from `dir`, the directory of the file that held it.
    pub fn relative_to(mut self, dir: &Path) -> Recipe {
        self.source.path = joined(dir, self.source.path);
        self.script = self.script.map(|script| joined(dir, script));
        self.providers = self.providers.map(|providers| joined(dir, providers));
        self
    }

    pub fn from_value(value: Value) -> Result<Recipe> {
        serde_json::from_value(value).map_err(|err| ConfigError::new(format!("compose: {err}")))
    }
}

type Losses = Vec<(&'static [&'static str], usize)>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub inbounds: usize,
    pub removed: Vec<String>,
    pub host_effects: Vec<String>,
    pub unresolved: Vec<String>,
}

fn note(list: &mut Vec<String>, pointer: String) {
    if !list.contains(&pointer) {
        list.push(pointer);
    }
}

/// The document of a source file, with what it defines only as anchors left out.
pub fn read_document(bytes: &[u8]) -> Result<ParsedDocument> {
    let mut document = crate::raw::parse_encrypted_document(bytes, None)?;
    crate::raw::strip_anchored_templates(&mut document.root, &document.anchored);
    document.anchored.clear();
    Ok(document)
}

fn joined(dir: &Path, path: String) -> String {
    if Path::new(&path).is_absolute() {
        return path;
    }
    dir.join(path).to_string_lossy().into_owned()
}

impl RecipeUpdate {
    pub fn relative_to(mut self, dir: &Path) -> RecipeUpdate {
        if let Some(source) = &mut self.source {
            source.path = source.path.take().map(|path| joined(dir, path));
        }
        self.script = self
            .script
            .map(|script| script.map(|script| joined(dir, script)));
        self.providers = self
            .providers
            .map(|given| given.map(|providers| joined(dir, providers)));
        self
    }
}

/// A config file read once: a profile, or a recipe when `compose` is its only top-level key. A
/// file with `compose` beside other keys is refused rather than read as either.
pub enum ProfileDocument {
    Profile(Box<ParsedDocument>),
    Recipe(Value),
}

pub fn profile_document(bytes: &[u8]) -> Result<ProfileDocument> {
    let mut document = crate::raw::parse_encrypted_document(bytes, None)?;
    let Some(recipe) = document.root.shift_remove("compose") else {
        return Ok(ProfileDocument::Profile(Box::new(document)));
    };
    if !document.root.is_empty() || document.rules.is_some() {
        return Err(ConfigError::new(
            "compose must be the only top-level key of its file",
        ));
    }
    Ok(ProfileDocument::Recipe(recipe))
}
