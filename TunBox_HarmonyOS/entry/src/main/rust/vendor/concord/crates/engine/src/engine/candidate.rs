use std::sync::Arc;

use concord_common::CoreOptions;
use concord_config::Profile;
use concord_group::SelectionStore;
use concord_platform::HomeDir;

use super::{Engine, peer_ports};
use crate::accepted::GeneralPatch;
use crate::apply::{self, Applied};
use crate::error::Failure;

/// What an apply installs: the profile its request asked for, or the built-in default in place
/// of one it rejected or a host could not make.
pub(super) struct Candidate {
    pub(super) built: apply::Built,
    pub(super) limits: concord_mitm::Limits,
    pub(super) save: Option<apply::ToSave>,
    pub(super) fallback: Option<Fallback>,
    pub(super) report: Option<crate::compose::ComposeReport>,
    pub(super) digest: Option<String>,
}

/// The built-in default standing in for a profile.
pub(super) struct Fallback {
    /// Why, as a saved apply keeps it.
    pub(super) reason: String,
    /// How the request fails; `None` for a fallback the host asked for.
    pub(super) rejected: Option<Failure>,
}

/// What a candidate is built with besides its profile.
struct Base<'a> {
    patch: &'a GeneralPatch,
    selections: &'a Arc<SelectionStore>,
    options: &'a CoreOptions,
    previous: Option<&'a Applied>,
}

/// Where a candidate's profile comes from.
pub(super) enum Input {
    Profile(Box<apply::Source>),
    /// The built-in default, for a profile a host could not make.
    Default(String),
}

impl Engine {
    /// Reads and builds the request's profile in `home`, with `patch` set over it. A core that owns its profile keeps the config it runs over a rejected one, as
    /// mihomo does; a host, or a core running nothing, gets the built-in default.
    #[expect(
        clippy::too_many_arguments,
        reason = "one apply's inputs, read once under the config guard"
    )]
    pub(super) async fn candidate(
        &self,
        home: &Arc<HomeDir>,
        input: Input,
        patch: &GeneralPatch,
        ports: &peer_ports::Source<'_>,
        selections: &Arc<SelectionStore>,
        options: &CoreOptions,
        previous: Option<&Applied>,
    ) -> Result<Candidate, Failure> {
        let standalone = matches!(ports, peer_ports::Source::Profile);
        let keep_running = standalone && previous.is_some();
        let source = match input {
            Input::Profile(source) => *source,
            Input::Default(reason) => {
                self.ensure_bootstrap(home).await?;
                let base = Base {
                    patch,
                    selections,
                    options,
                    previous,
                };
                return self.fallback(home, base, reason, None).await;
            }
        };
        let loaded = match apply::read_profile(&self.shared, home, source, !standalone).await? {
            Ok(apply::Read {
                mut profile,
                limits,
                save,
                report,
                digest,
            }) => {
                set_over(patch, &mut profile);
                Ok((limits, profile, (save, report, digest)))
            }
            Err(err) => Err(err),
        };
        self.ensure_bootstrap(home).await?;
        let build =
            |profile| apply::build(&self.shared, previous, home, profile, selections, options);
        let loaded = loaded.and_then(|(limits, profile, read)| {
            let external_ui = match ports {
                peer_ports::Source::Profile => apply::external_ui::check(home, &profile.general)?,
                _ => None,
            };
            let peers = (ports.ports(&profile)?, ports.ignored(&profile));
            Ok((limits, profile, read, external_ui, peers))
        });
        let err = match loaded {
            Ok((limits, profile, (save, report, digest), external_ui, (peer_ports, ignored))) => {
                match build(profile).await {
                    Ok(mut built) => {
                        built.applied.external_ui = external_ui;
                        built.applied.peer_ports = peer_ports;
                        built.warnings.settled.extend(ignored);
                        return Ok(Candidate {
                            built,
                            limits,
                            save,
                            fallback: None,
                            report,
                            digest,
                        });
                    }
                    Err(err) => err,
                }
            }
            Err(err) => err,
        };
        let at = err.rejection();
        if keep_running {
            return Err(Failure::config_kept(err).rejected_at(at));
        }
        tracing::error!(
            "config apply failed, falling back to the built-in default - every connection is refused: {err}"
        );
        let reason = err.to_string();
        let rejected = Some(Failure::config_rejected(err).rejected_at(at));
        let base = Base {
            patch,
            selections,
            options,
            previous,
        };
        self.fallback(home, base, reason, rejected).await
    }

    /// The built-in default with `patch` set over it, as a profile takes it.
    async fn fallback(
        &self,
        home: &Arc<HomeDir>,
        base: Base<'_>,
        reason: String,
        rejected: Option<Failure>,
    ) -> Result<Candidate, Failure> {
        let mut profile = Profile::rejected_empty();
        set_over(base.patch, &mut profile);
        let built = apply::build(
            &self.shared,
            base.previous,
            home,
            profile,
            base.selections,
            base.options,
        )
        .await;
        let Ok(mut built) = built else {
            return Err(rejected.unwrap_or_else(|| Failure::core(reason)));
        };
        built.restore_selections = false;
        Ok(Candidate {
            built,
            limits: concord_mitm::Limits::defaults(),
            save: None,
            fallback: Some(Fallback { reason, rejected }),
            report: None,
            digest: None,
        })
    }
}

/// Sets what `patch` saves over `profile`, before anything is built from it.
fn set_over(patch: &GeneralPatch, profile: &mut Profile) {
    super::update::assign(&mut profile.general, &mut profile.tun, patch);
    crate::resources::GeoUrls::set_over(&mut profile.geo, &patch.geox_url);
}
