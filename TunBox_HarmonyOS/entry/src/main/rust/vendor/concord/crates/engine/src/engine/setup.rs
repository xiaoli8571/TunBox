use super::source::{OwnProfile, Requested};
use super::*;
use crate::accepted::GeneralPatch;
use crate::compose::InForce;

/// What an apply installs, settled under the config guard.
struct Plan {
    input: candidate::Input,
    recipe: Option<Arc<InForce>>,
    selected: BTreeMap<String, String>,
    options: CoreOptions,
    inbound: concord_common::mesh::InboundPorts,
    /// What patches set over the profile since it was accepted.
    patch: GeneralPatch,
    accept: Accept,
}

/// How an apply's config is accepted.
enum Accept {
    /// A core that owns its profile accepts it as its working profile.
    Own,
    /// A host's own profile, saved as `header` once the candidate says what was accepted;
    /// a fallback keeps `controller`, the one in force.
    Fresh {
        header: crate::accepted::Header,
        controller: crate::accepted::SavedController,
    },
    /// What the home saved, installed again with the resources it pinned, or a host's legacy
    /// setup over the home's `config.yaml`, which pins none.
    Replay(crate::accepted::Target, Arc<concord_mitm::Pins>),
}

impl Accept {
    /// Puts where a host's controller listens in `applied`: a fresh header's, or `kept`'s when it
    /// fell back; nowhere for a replay that fell back, whose header keeps what restores it.
    fn listen(&mut self, applied: &mut Applied, fell_back: bool, kept: Option<&Applied>) {
        let live = match self {
            Accept::Own => return,
            Accept::Fresh { header, controller } if fell_back => {
                header.settings.controller = controller.clone();
                keep_controller(applied, kept);
                return;
            }
            Accept::Fresh { header, .. } => header.settings.controller.clone(),
            Accept::Replay(_, _) if fell_back => crate::accepted::SavedController::closed(),
            Accept::Replay(target, _) => target.header.settings.controller.clone(),
        };
        live.listen_in(&mut applied.general);
    }
}

impl Plan {
    /// Writes what the host gets into the header: `host-effects: false` leaves TUN off, no
    /// controller and no tailnet port. Returns what a core on its own keeps its controller from.
    fn settle<'p>(
        &mut self,
        previous: Option<&'p Applied>,
        standalone: bool,
        loads: bool,
    ) -> Option<Option<&'p Applied>> {
        let withheld = withheld(self.recipe.as_deref());
        if withheld {
            self.inbound = Default::default();
            self.patch.withhold_tun();
        }
        let header = match &mut self.accept {
            Accept::Own => None,
            Accept::Fresh { header, controller } => {
                if withheld {
                    *controller = crate::accepted::SavedController::closed();
                }
                Some(header)
            }
            Accept::Replay(target, _) => Some(&mut target.header),
        };
        if let Some(header) = header {
            if withheld {
                header.settings.controller = crate::accepted::SavedController::closed();
            }
            header.settings.general = self.patch.clone();
            header.inbound = self.inbound.clone();
        }
        (standalone && (withheld || !loads)).then(|| previous.filter(|_| !withheld))
    }
}

/// The target's lock, held by a replay from the header it reads to its commit.
pub(super) type HeldTarget = tokio::sync::OwnedMutexGuard<Option<crate::accepted::Target>>;

/// What a host's request says of the ports peers may reach and of its controller.
type Host<'a> = (
    &'a concord_common::mesh::InboundPorts,
    &'a crate::accepted::ControllerPatch,
);

/// What a commit writes before its config is in force.
pub(crate) enum Save {
    Nothing,
    /// The working profile of a core that owns it.
    Working(Vec<u8>),
    /// A host's apply, its body already durable.
    Header(Box<crate::accepted::Header>),
}

/// What a commit writes, what the config is accepted as, and the resources pinned for it.
type Saving = (
    Save,
    Option<crate::accepted::Target>,
    Arc<concord_mitm::Pins>,
);

impl Engine {
    pub fn home(&self) -> Option<Arc<HomeDir>> {
        self.mitm.current_home()
    }

    pub fn host(&self) -> &crate::HostProfile {
        &self.shared.host
    }

    pub async fn setup(self: &Arc<Self>, request: SetupRequest) -> Result<(), Failure> {
        self.setup_as(Origin::Host, request).await
    }

    pub(crate) async fn setup_as(
        self: &Arc<Self>,
        origin: Origin,
        request: SetupRequest,
    ) -> Result<(), Failure> {
        let ticket = self.life_ticket()?;
        self.setup_with(ticket, origin, request, None, None)
            .await
            .map(drop)
    }

    /// Returns the warnings of the profile it installed. `host_credential` takes effect with
    /// the request's own profile, before its listeners start.
    pub(crate) async fn setup_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
    ) -> Result<Vec<crate::views::WarningView>, Failure> {
        let admission = PeerAdmission::default();
        self.setup_admitting(
            ticket,
            origin,
            request,
            host_credential,
            on_committed,
            admission,
        )
        .await
        .map(|installed| installed.warnings)
    }

    /// As `setup_with`, for a request that also says what tailnet peers may reach.
    pub async fn setup_admitting(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
        admission: PeerAdmission,
    ) -> Result<Installed, Failure> {
        let SetupRequest {
            source,
            selected,
            options,
        } = request;
        let loads = loads_its_profile(origin, &source);
        let (requested, read_in) = self.read_source(ticket, source).await?;
        let (state, requested, read_in) = self.admitted_remade(ticket, requested, read_in).await?;
        let mitm_term = self.mitm.snapshot_active()?;
        let home = Arc::clone(mitm_term.home());
        if read_in.is_some_and(|read_in| !Arc::ptr_eq(&read_in, &home)) {
            return Err(Failure::core("the home changed after the profile was read"));
        }
        let standalone = self.profile_controller.load(Ordering::Relaxed);
        let previous = state.as_ref();
        let replay = matches!(requested, Requested::Replay(_));
        let host = (&admission.host_ports, &admission.host_controller);
        let request = (requested, selected, &options, host);
        let (mut plan, held) = self.plan_held(&home, standalone, request).await?;
        let controller = plan.settle(previous, standalone, loads);
        let selections = Arc::new(SelectionStore::new());
        if !standalone {
            selections.replace_all(plan.selected.clone());
        }
        let ports = peer_ports::Source::of(standalone, &plan.inbound);
        let candidate::Candidate {
            mut built,
            limits: mitm_limits,
            save,
            fallback,
            report,
            digest,
        } = self
            .candidate(
                &home,
                plan.input,
                &plan.patch,
                &ports,
                &selections,
                &plan.options,
                previous,
            )
            .await?;
        (built.applied.recipe, built.applied.patch) = (plan.recipe.clone(), plan.patch);
        let accepted = fallback.is_none();
        // A replay replaces the loopback credential whatever it installs; a request's own
        // credential takes effect only with its own profile.
        let host_credential = host_credential.filter(|_| replay || accepted);
        let listeners = previous.filter(|_| admission.keep_listener_settings && accepted);
        shape(&mut built, standalone, listeners, controller);
        let kept = previous.filter(|_| !withheld(plan.recipe.as_deref()));
        plan.accept.listen(&mut built.applied, !accepted, kept);
        let applied = &built.applied;
        let controller = &applied.general.external_controller;
        peer_ports::refuse_own_ports(applied, &applied.general, controller)?;
        #[cfg(any(test, feature = "test-support"))]
        self.pause_after_setup_read().await;
        let (save, target, pins) = self
            .saving(
                &home,
                &mitm_term,
                &built,
                save,
                fallback.as_ref(),
                plan.accept,
            )
            .await?;
        let prepared_mitm = self
            .mitm
            .prepare_apply(
                mitm_term,
                &built.mitm,
                std::mem::take(&mut built.modules),
                mitm_limits,
                built.trust.clone(),
                pins,
                self.shared.proxy_tasks.tasks(),
            )
            .await?;

        let engine = Arc::clone(self);
        let returned = Installed {
            warnings: built.warnings.read(),
            compose: report,
            digest,
        };
        self.hand_over(async move {
            let committed = Arc::clone(&engine)
                .commit_prepared_setup(
                    state,
                    home,
                    origin,
                    plan.options,
                    selections,
                    built,
                    prepared_mitm,
                    super::update::Accepting { save, target, held },
                    host_credential,
                    on_committed,
                )
                .await;
            engine.lifecycle_changed();
            committed
        })
        .await?;
        match fallback.and_then(|fallback| fallback.rejected) {
            Some(rejected) => Err(rejected),
            None => Ok(returned),
        }
    }

    /// [`Self::plan`] against the target in force. A replay reads the saved header and installs
    /// it under the target's lock, held from here, so no pick is saved between the two; another
    /// apply takes the lock only to commit.
    async fn plan_held(
        &self,
        home: &Arc<HomeDir>,
        standalone: bool,
        request: (Requested, BTreeMap<String, String>, &CoreOptions, Host<'_>),
    ) -> Result<(Plan, Option<HeldTarget>), Failure> {
        if let Requested::Replay(_) = request.0 {
            let held = self.accepted.clone().lock_owned().await;
            let plan = self.plan(home, standalone, request, &held).await?;
            return Ok((plan, Some(held)));
        }
        let current = self.accepted.lock().await.clone();
        Ok((self.plan(home, standalone, request, &current).await?, None))
    }

    /// What an apply installs and how it is accepted, settled under the config guard against
    /// `current`, the target in force.
    async fn plan(
        &self,
        home: &Arc<HomeDir>,
        standalone: bool,
        (requested, selected, options, host): (
            Requested,
            BTreeMap<String, String>,
            &CoreOptions,
            Host<'_>,
        ),
        current: &Option<crate::accepted::Target>,
    ) -> Result<Plan, Failure> {
        match requested {
            Requested::Profile(own)
                if standalone && matches!(own.input, candidate::Input::Default(_)) =>
            {
                Err(Failure::InvalidArguments(
                    "a core that owns its profile falls back on its own".into(),
                ))
            }
            Requested::Replay(_) if standalone => Err(Failure::InvalidArguments(
                "a core that owns its profile saves no apply to replay".into(),
            )),
            Requested::Profile(own) => {
                let request = (selected, options, host);
                self.plan_profile(own, standalone, request, current.as_ref())
            }
            Requested::Replay(legacy) => {
                let secret = host.1.secret.clone();
                self.plan_replay(home, legacy, options, secret).await
            }
            Requested::Update(_) | Requested::Started => {
                unreachable!("a remake is made once admitted")
            }
        }
    }

    /// A request's own profile: under a host, accepted as the target the request and the
    /// controller in force make.
    fn plan_profile(
        &self,
        own: OwnProfile,
        standalone: bool,
        (selected, options, (host_ports, host_controller)): (
            BTreeMap<String, String>,
            &CoreOptions,
            Host<'_>,
        ),
        current: Option<&crate::accepted::Target>,
    ) -> Result<Plan, Failure> {
        let OwnProfile {
            input,
            recipe,
            patch,
        } = own;
        let mut plan = Plan {
            input,
            recipe: recipe.map(Arc::new),
            selected,
            options: self.merge_options(options),
            inbound: host_ports.clone(),
            patch,
            accept: Accept::Own,
        };
        if standalone {
            return Ok(plan);
        }
        let in_force = current
            .map(|target| target.header.settings.controller.clone())
            .unwrap_or_default();
        let mut controller = in_force.clone();
        host_controller.fold(&mut controller);
        let mut header =
            crate::accepted::Header::new(&plan.options, controller, plan.selected.clone());
        header.recipe = plan.recipe.as_ref().map(|in_force| in_force.recipe.clone());
        plan.accept = Accept::Fresh {
            header,
            controller: in_force,
        };
        Ok(plan)
    }

    /// The home's saved apply, or `legacy` while the home holds none that reads.
    async fn plan_replay(
        &self,
        home: &Arc<HomeDir>,
        legacy: Option<Legacy>,
        options: &CoreOptions,
        secret: Option<String>,
    ) -> Result<Plan, Failure> {
        use crate::accepted::{Kept, Saved, Target};
        let reader = home.clone();
        let read = ops::on_parse_stack(move || -> Result<_, crate::accepted::Unreadable> {
            let header = crate::accepted::read_header(&reader)?;
            let body = match &header.body {
                Some(body) => Some(crate::accepted::read_body(&reader, body)?),
                None => None,
            };
            Ok((header, body))
        })
        .await?;
        let (header, body) = match read {
            Ok(read) => read,
            Err(unreadable) => {
                let Some(legacy) = legacy else {
                    return Err(unreadable.failure());
                };
                return self.plan_legacy(home, legacy, unreadable, secret).await;
            }
        };
        let mut header = header;
        header.settings.controller.secret = secret;
        let (input, pins) = match (&header.outcome, body) {
            (_, Some(loaded)) => (
                candidate::Input::Profile(Box::new(apply::Source::Saved {
                    profile: loaded.profile,
                    modules: loaded.modules,
                })),
                loaded.pins,
            ),
            (Saved::Fallback { reason }, None) => (
                candidate::Input::Default(reason.clone()),
                Default::default(),
            ),
            (Saved::Accepted, None) => unreachable!("a checked header has a body"),
        };
        let settings = &header.settings;
        let recipe = header.recipe.clone().map(|recipe| {
            Arc::new(InForce {
                recipe: recipe.relative_to(home.root()),
                runtime: true,
            })
        });
        Ok(Plan {
            input,
            recipe,
            selected: header.selection.clone(),
            options: CoreOptions {
                mitm_trusted_ca: options.mitm_trusted_ca.clone(),
                ..settings.options.clone()
            },
            inbound: header.inbound.clone(),
            patch: settings.general.clone(),
            accept: Accept::Replay(
                Target {
                    header,
                    kept: Kept::Saved(home.clone()),
                },
                Arc::new(pins),
            ),
        })
    }

    /// The working profile with the parameters a host kept for it, saved nowhere; only while
    /// the home's `config.yaml` opens, and refused as `unreadable` otherwise.
    async fn plan_legacy(
        &self,
        home: &Arc<HomeDir>,
        legacy: Legacy,
        unreadable: crate::accepted::Unreadable,
        secret: Option<String>,
    ) -> Result<Plan, Failure> {
        use crate::accepted::{Header, Kept, SavedController};
        let opener = home.clone();
        let opens = ops::on_parse_stack(move || opener.open_read("config.yaml").is_ok()).await?;
        if !opens {
            return Err(unreadable.failure());
        }
        let (tcp, udp) = &legacy.tailscale_inbound;
        let inbound = crate::inbound_table("legacy.tailscaleInbound", tcp, udp)
            .map_err(|err| Failure::InvalidArguments(err.to_string()))?;
        if let crate::accepted::Unreadable::Damaged(reason) = unreadable {
            tracing::warn!("the saved apply cannot be read, so the legacy setup runs: {reason}");
        }
        let options = self.merge_options(&legacy.options);
        let mut controller = SavedController::default();
        legacy.controller.fold(&mut controller);
        controller.secret = secret;
        let header = Header::new(&options, controller, legacy.selected.clone());
        Ok(Plan {
            input: candidate::Input::Profile(Box::new(apply::Source::Working)),
            recipe: None,
            selected: legacy.selected,
            options,
            inbound,
            patch: Default::default(),
            accept: Accept::Replay(
                crate::accepted::Target {
                    header,
                    kept: Kept::Legacy(home.clone()),
                },
                Arc::default(),
            ),
        })
    }

    /// What the commit saves. A host's own profile is saved with every file it read, in a
    /// body made durable here; the header the commit writes names it. A replay and a legacy
    /// setup save nothing.
    async fn saving(
        &self,
        home: &Arc<HomeDir>,
        mitm_term: &mitm::ActiveTerm,
        built: &apply::Built,
        save: Option<apply::ToSave>,
        fallback: Option<&candidate::Fallback>,
        accept: Accept,
    ) -> Result<Saving, Failure> {
        use crate::accepted::{Kept, Saved, Target};
        let mut header = match accept {
            Accept::Own => {
                let save = save.map_or(Save::Nothing, |(text, _)| Save::Working(text));
                return Ok((save, None, Arc::default()));
            }
            Accept::Replay(target, pins) => return Ok((Save::Nothing, Some(target), pins)),
            Accept::Fresh { header, .. } => header,
        };
        let pins = match (fallback, save) {
            (Some(fallback), _) => {
                header.outcome = Saved::Fallback {
                    reason: fallback.reason.clone(),
                };
                Arc::default()
            }
            (None, Some((profile, modules))) => {
                let read = mitm_term.pin_reader(&built.mitm, &built.modules);
                let home = home.clone();
                let (body, pins) = ops::on_parse_stack(move || {
                    let content = crate::accepted::Content {
                        profile,
                        modules,
                        resources: read(),
                    };
                    crate::accepted::write_body(&home, content)
                })
                .await??;
                header.body = Some(body);
                Arc::new(pins)
            }
            (None, None) => return Err(Failure::core("a host's profile left nothing to save")),
        };
        let save = Save::Header(Box::new(header.clone()));
        let target = Target {
            header,
            kept: Kept::Saved(home.clone()),
        };
        Ok((save, Some(target), pins))
    }
}

fn loads_its_profile(origin: Origin, source: &ProfileSource) -> bool {
    let reload = matches!(
        source,
        ProfileSource::Started | ProfileSource::Text(_) | ProfileSource::File(_)
    );
    origin == Origin::Host && reload
}

pub(super) fn withheld(recipe: Option<&InForce>) -> bool {
    recipe.is_some_and(|in_force| !in_force.recipe.host_effects)
}

/// Keeps the controller `current` listens with, as mihomo's `ApplyConfig` does, or none.
fn keep_controller(next: &mut Applied, current: Option<&Applied>) {
    let general = &mut next.general;
    let Some(current) = current else {
        general.external_controller.clear();
        general.secret.clear();
        general.external_controller_cors = Default::default();
        next.external_ui = None;
        return;
    };
    let kept = &current.general;
    general
        .external_controller
        .clone_from(&kept.external_controller);
    general.secret.clone_from(&kept.secret);
    general
        .external_controller_cors
        .clone_from(&kept.external_controller_cors);
    next.external_ui.clone_from(&current.external_ui);
}

/// Settles what `built` takes from the core's mode, and from the configs whose listener settings
/// and controller it keeps.
fn shape(
    built: &mut apply::Built,
    standalone: bool,
    listeners: Option<&Applied>,
    controller: Option<Option<&Applied>>,
) {
    built.restore_selections &= standalone;
    built.applied.inbound_tls = reconcile::InboundTls::from_trust(built.trust.clone());
    if let Some(kept) = listeners {
        keep_listener_settings(&mut built.applied.general, &kept.general);
    }
    if let Some(kept) = controller {
        keep_controller(&mut built.applied, kept);
    }
    if !standalone {
        let settled = &mut built.warnings.settled;
        crate::views::host_owns_controller(&mut built.applied.general, settled);
    }
}
