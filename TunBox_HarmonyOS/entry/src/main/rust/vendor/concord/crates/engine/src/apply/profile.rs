use std::sync::Arc;

use concord_config::mitm::modules::{ModuleTexts, Unreadable};
use concord_config::{ConfigError, LoadOptions, Profile, RawConfig};
use concord_platform::{HomeDir, ReplaceError};

use sha2::Digest as _;

use super::{ApplyError, Shared, capabilities};
use crate::compose::{ComposeError, ComposeReport, Document, Made, Stage};
use crate::error::Failure;
use crate::ops::{LoadContext, PROFILE_FILE_LIMIT, on_parse_stack};

#[path = "tunbox_ohos.rs"]
mod tunbox_ohos;

type Staged = Result<(RawConfig, Saves), ApplyError>;

/// What of a source an apply saves once it is installed.
enum Saves {
    Nothing,
    /// The text as its caller gave it, which a core that owns its profile keeps.
    Given(Vec<u8>),
    /// The text the parsed profile writes.
    Parsed,
}

/// A [`ProfileSource`](crate::ProfileSource) once every file its caller names has been read.
pub(crate) enum Source {
    Working,
    Replacement {
        document: Document,
        text: Vec<u8>,
    },
    /// A host's whole profile; one that does not read or load leaves the built-in default.
    Whole(Result<Document, ConfigError>, Vec<u8>),
    Started(Document),
    Composed(Result<Made, ComposeError>),
    /// The body of the home's saved apply.
    Saved {
        profile: Vec<u8>,
        modules: ModuleTexts,
    },
}

/// What a profile that replaces the working one saves: the text, and each module it read by a
/// path or why it could not. Under a host the text is the profile as parsed, without the keys a
/// host owns.
pub(crate) type ToSave = (Vec<u8>, ModuleTexts);

/// A profile as an apply read it.
pub(crate) struct Read {
    pub(crate) profile: Profile,
    pub(crate) limits: concord_mitm::Limits,
    pub(crate) save: Option<ToSave>,
    pub(crate) report: Option<ComposeReport>,
    pub(crate) digest: Option<String>,
}

fn working(home: &HomeDir, path: &std::path::Path) -> Staged {
    let read = home.read_bounded(path, PROFILE_FILE_LIMIT);
    let bytes = read.map_err(|err| ApplyError::Open {
        path: path.display().to_string(),
        source: err,
    })?;
    Ok((concord_config::parse_raw(&bytes)?, Saves::Nothing))
}

/// A document a recipe made: one that is not made or does not load is an `ApplyError`, whatever
/// asked for it, so the built-in default or the config in force stands in for it.
fn composed(
    made: Result<Made, ComposeError>,
    saves: Saves,
    report: &mut Option<ComposeReport>,
) -> Staged {
    let made = made.map_err(ApplyError::Compose)?;
    *report = Some(made.report);
    let raw = RawConfig::from_document(made.document).map_err(not_loaded)?;
    Ok((raw, saves))
}

fn not_loaded(error: ConfigError) -> ApplyError {
    ApplyError::Compose(ComposeError::at(Stage::Load)(error))
}

pub(crate) fn profile_digest(text: &[u8]) -> String {
    crate::compose::hex(&sha2::Sha256::digest(text))
}

/// The profile a host's apply saves: as the core parsed it, with no key a host owns.
pub(crate) fn host_text(raw: &RawConfig) -> Vec<u8> {
    let mut kept = raw.clone();
    let general = kept.general_mut();
    for key in crate::views::HOST_OWNED_KEYS {
        general.remove(key);
    }
    concord_config::raw_to_yaml(&kept).into_bytes()
}

/// The profile, and what to save once it is installed. A profile that replaces the working one
/// and does not load is a `Failure`; the built-in default may stand in for one rejected with an
/// `ApplyError`. `host` saves the text a host's apply keeps.
pub(crate) async fn read_profile(
    shared: &Shared,
    home: &Arc<HomeDir>,
    source: Source,
    host: bool,
) -> Result<Result<Read, ApplyError>, Failure> {
    let platform = shared.host.platform;
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        let mut saved_modules = None;
        let mut report = None;
        let parsed = |document| RawConfig::from_document(document).map_err(Failure::Config);
        let (staged, replaces) = match source {
            // Under a host the working profile is saved as an apply of it parsed it.
            Source::Working => {
                let saves = if host { Saves::Parsed } else { Saves::Nothing };
                let staged = working(&home, &path).map(|(raw, _)| (raw, saves));
                (staged, false)
            }
            Source::Whole(Err(err), _) => (Err(ApplyError::from(err)), false),
            Source::Whole(Ok(Document::Profile(document)), text) => {
                let raw = RawConfig::from_document(document).map_err(ApplyError::from);
                (raw.map(|raw| (raw, Saves::Given(text))), false)
            }
            Source::Whole(Ok(Document::Composed(made, _)), _) | Source::Composed(made) => {
                let saves = if host { Saves::Parsed } else { Saves::Nothing };
                (composed(made, saves, &mut report), false)
            }
            Source::Replacement { document, text } => match document {
                Document::Profile(document) => (Ok((parsed(document)?, Saves::Given(text))), true),
                Document::Composed(made, _) => {
                    (composed(made, Saves::Given(text), &mut report), false)
                }
            },
            Source::Started(Document::Profile(document)) => {
                (Ok((parsed(document)?, Saves::Nothing)), true)
            }
            Source::Started(Document::Composed(made, _)) => {
                (composed(made, Saves::Nothing, &mut report), false)
            }
            Source::Saved { profile, modules } => {
                saved_modules = Some(modules);
                let raw = concord_config::parse_raw(&profile).map_err(ApplyError::from);
                (raw.map(|raw| (raw, Saves::Nothing)), false)
            }
        };
        let (mut raw, saves) = match staged {
            Ok(staged) => staged,
            Err(err) => return Ok(Err(err)),
        };
        if platform == concord_config::Platform::Ohos {
            tunbox_ohos::restrict(&mut raw);
            saved_modules = None;
        }
        let text = match saves {
            Saves::Nothing => None,
            _ if host => Some(host_text(&raw)),
            Saves::Given(bytes) => Some(bytes),
            Saves::Parsed => Some(concord_config::raw_to_yaml(&raw).into_bytes()),
        };
        let digest = text.as_deref().filter(|_| host).map(profile_digest);
        let modules = saved_modules.unwrap_or_else(|| module_texts(&home, &raw.mitm));
        let save = text.map(|text| (text, modules.clone()));
        let context = LoadContext {
            home: Some(home.clone()),
            platform,
        };
        let profile = match load_profile(raw, &context, modules) {
            Ok(profile) => profile,
            Err(err) if replaces => return Err(Failure::Config(err)),
            Err(err) if report.is_some() => return Ok(Err(not_loaded(err))),
            Err(err) => return Ok(Err(ApplyError::from(err))),
        };
        let limits = match limits_of(&profile) {
            Ok(limits) => limits,
            Err(err) if report.is_some() => return Ok(Err(not_loaded(err))),
            Err(err) => return Err(Failure::InvalidArguments(err.to_string())),
        };
        Ok(Ok(Read {
            profile,
            limits,
            save,
            report,
            digest,
        }))
    })
    .await?
}

/// Loads `raw` as an apply does, with the modules the MITM section names read from the context's
/// home when it has one.
pub(crate) fn load(mut raw: RawConfig, context: &LoadContext) -> Result<Loaded, ConfigError> {
    if context.platform == concord_config::Platform::Ohos {
        tunbox_ohos::restrict(&mut raw);
    }
    let modules = context
        .home
        .as_deref()
        .map(|home| module_texts(home, &raw.mitm))
        .unwrap_or_default();
    load_with(raw, context, modules)
}

pub(crate) type Loaded = (Profile, concord_mitm::Limits);

fn load_with(
    raw: RawConfig,
    context: &LoadContext,
    modules: ModuleTexts,
) -> Result<Loaded, ConfigError> {
    let profile = load_profile(raw, context, modules)?;
    let limits = limits_of(&profile)?;
    Ok((profile, limits))
}

fn load_profile(
    raw: RawConfig,
    context: &LoadContext,
    modules: ModuleTexts,
) -> Result<Profile, ConfigError> {
    let options = LoadOptions {
        capabilities: capabilities(),
        platform: context.platform,
        age_secret_key: None,
        modules,
    };
    concord_config::load_raw(raw, &options)
}

fn limits_of(profile: &Profile) -> Result<concord_mitm::Limits, ConfigError> {
    concord_mitm::resolve_limits(profile.mitm.limits)
        .map_err(|err| ConfigError::new(err.to_string()))
}

pub(crate) async fn save_profile(home: &Arc<HomeDir>, bytes: Vec<u8>) -> Result<(), Failure> {
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        match home.replace_private(&path, &bytes) {
            Ok(()) => Ok(()),
            Err(ReplaceError::Unsynced(err)) => {
                tracing::warn!("the profile was saved and may not survive a power loss: {err}");
                Ok(())
            }
            Err(ReplaceError::Kept(err)) => Err(Failure::core(ApplyError::Save(err).to_string())),
        }
    })
    .await?
}

/// The text of each module the `mitm` section names by a path in the MITM directory, or why
/// it cannot be read.
fn module_texts(home: &HomeDir, section: &concord_config::Map) -> ModuleTexts {
    let dir = home.join(concord_config::mitm::modules::MITM_DIR);
    concord_config::mitm::modules::module_paths(section)
        .into_iter()
        .map(|(name, path)| {
            let inside = std::path::Path::new(&path)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
            let text = if inside {
                home.read(dir.join(&path))
                    .map_err(|err| Unreadable(err.to_string()))
                    .and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|err| Unreadable(err.to_string()))
                    })
            } else {
                Err(Unreadable(format!(
                    "{path} is not a path inside the MITM directory"
                )))
            };
            (name, text)
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn a_save_that_replaced_the_profile_succeeds_without_a_directory_sync() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        // Write and search permission let the rename through and refuse the open that syncs
        // the directory.
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o300)).unwrap();
        let sync_open = std::fs::File::open(dir.path()).map(drop);
        assert_eq!(
            sync_open.map_err(|err| err.kind()),
            Err(std::io::ErrorKind::PermissionDenied),
            "this user bypasses file modes, so the save would never miss its sync"
        );
        let saved = save_profile(&home, b"mode: rule\n".to_vec()).await;
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        saved.unwrap();
        let written = std::fs::read(dir.path().join("config.yaml")).unwrap();
        assert_eq!(written, b"mode: rule\n");
    }

    #[tokio::test]
    async fn a_save_that_kept_the_old_profile_fails() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        std::fs::create_dir_all(dir.path().join("config.yaml/occupied")).unwrap();
        assert!(save_profile(&home, b"mode: rule\n".to_vec()).await.is_err());
    }
}
