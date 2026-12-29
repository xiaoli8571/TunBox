//! Two `easytier` nodes on one `state-dir` would join as the same node. Only nodes loaded
//! together are compared, as in mihomo.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use concord_config::proxy::{ProxyDef, ProxyKind};
use concord_platform::HomeDir;

#[derive(Debug)]
pub(crate) struct SharedStateDir {
    first: String,
    second: String,
    written: String,
}

impl std::fmt::Display for SharedStateDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let SharedStateDir {
            first,
            second,
            written,
        } = self;
        write!(
            f,
            "easytier nodes {first} and {second} use the same state-dir {written}; give each its own"
        )
    }
}

#[derive(Default)]
pub(crate) struct StateDirs(HashMap<String, String>);

impl StateDirs {
    /// Leaves the directory as resolved here in `def`, which is what the node is built from.
    pub(crate) fn claim(
        &mut self,
        home: &HomeDir,
        def: &mut ProxyDef,
    ) -> Result<(), SharedStateDir> {
        let ProxyKind::EasyTier(opts) = &mut def.kind else {
            return Ok(());
        };
        let written = opts.state_dir_or_default(&def.name);
        // A directory outside the home quarantines the node when it is built.
        let Ok((dir, key)) = home.profile_subdir_identity(&written) else {
            return Ok(());
        };
        match self.0.entry(key) {
            Entry::Occupied(taken) => Err(SharedStateDir {
                first: taken.get().clone(),
                second: def.name.clone(),
                written,
            }),
            Entry::Vacant(free) => {
                free.insert(def.name.clone());
                if let Ok(dir) = dir.into_os_string().into_string() {
                    opts.state_dir = dir;
                }
                Ok(())
            }
        }
    }
}
