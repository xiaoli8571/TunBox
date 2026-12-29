use std::path::{Component, Path};
use std::sync::Arc;

use concord_config::ConfigError;
use concord_config::general::General;
use concord_platform::HomeDir;
use concord_platform::file_server::ServedDir;

/// The directory the controller serves for `external-ui`: any inside the home directory, as
/// mihomo's `IsSafePath` takes it, the home directory itself included.
pub(crate) fn check(
    home: &Arc<HomeDir>,
    general: &General,
) -> Result<Option<ServedDir>, ConfigError> {
    let name = &general.external_ui_name;
    if !name.is_empty() && !is_local(Path::new(name)) {
        return Err(ConfigError::new(format!(
            "external-ui-name: not a path inside external-ui: {name}"
        )));
    }
    let dir = &general.external_ui;
    if dir.is_empty() {
        return Ok(None);
    }
    let served = ServedDir::of_profile(home, dir)
        .map_err(|err| ConfigError::new(format!("external-ui: {err}: {dir}")))?;
    Ok(Some(served))
}

/// Go's `filepath.IsLocal`, mihomo's check of the name.
fn is_local(name: &Path) -> bool {
    let mut depth = 0usize;
    for component in name.components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => match depth.checked_sub(1) {
                Some(above) => depth = above,
                None => return false,
            },
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}
