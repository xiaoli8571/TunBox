//! The target a host's config was accepted as, bound to the home that saves it.

use std::sync::Arc;

use concord_platform::HomeDir;

use super::{Header, read_profile_section, save_header};
use crate::error::Failure;

/// What the config in force was accepted as, and how later changes moved it; a change that
/// saves commits a header of this first, in the home it was accepted in.
#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) header: Header,
    pub(crate) kept: Kept,
}

/// Where a target's config is, in the home it was accepted in.
#[derive(Clone, Debug)]
pub(crate) enum Kept {
    /// The home's saved apply: the header there names its body.
    Saved(Arc<HomeDir>),
    /// A host's legacy setup over the home's `config.yaml`; nothing of it is saved.
    Legacy(Arc<HomeDir>),
}

impl Target {
    /// Commits `header` as this target's next: saved in its home first, or only held for a
    /// legacy setup. One that could not be saved leaves the target as it was.
    pub(crate) async fn commit(&mut self, header: Header) -> Result<(), Failure> {
        if header == self.header {
            return Ok(());
        }
        if let Kept::Saved(home) = &self.kept {
            let (home, saved) = (home.clone(), header.clone());
            crate::ops::on_parse_stack(move || save_header(&home, &saved)).await??;
        }
        self.header = header;
        Ok(())
    }

    /// The definition of the node `name` in the profile this target was accepted with, read
    /// where the target keeps it.
    pub(crate) fn proxy_named(&self, name: &str) -> Result<Option<concord_config::Map>, Failure> {
        match &self.kept {
            Kept::Saved(home) => match &self.header.body {
                Some(body) => crate::ops::proxy_named(&read_profile_section(home, body)?, name),
                None => Ok(None),
            },
            Kept::Legacy(home) => {
                crate::ops::configured_proxy(home, &home.join("config.yaml"), name)
            }
        }
    }
}
