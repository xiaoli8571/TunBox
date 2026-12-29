use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_common::{Change, CoreOptions, Origin};
use concord_config::general::General;

use super::{Engine, Outcome};
use crate::LifeTicket;
use crate::accepted::{GeneralPatch, TunPatch};
use crate::apply::Applied;
use crate::error::Failure;

#[derive(Default)]
pub struct UpdateRequest {
    pub general: GeneralPatch,
    /// `user:pass`; empty clears it.
    pub host_credential: Option<String>,
    pub options: Option<CoreOptions>,
    /// Where a host's controller listens; only saved here, the controller is the host's.
    pub controller: crate::accepted::ControllerPatch,
}

impl From<GeneralPatch> for UpdateRequest {
    fn from(general: GeneralPatch) -> Self {
        UpdateRequest {
            general,
            ..UpdateRequest::default()
        }
    }
}

/// Sets what `patch` changes of a config's general settings and TUN, as a patch and a replay
/// of patches both do. The `geox-url` links are the resources' to set.
pub(crate) fn assign(
    general: &mut General,
    tun: &mut concord_config::tun::TunConfig,
    patch: &GeneralPatch,
) {
    let GeneralPatch {
        tun: tun_patch,
        allow_lan,
        bind_address,
        lan_allowed_ips,
        lan_disallowed_ips,
        mixed_port,
        find_process_mode,
        mode,
        log_level,
        ipv6,
        tcp_concurrent,
        unified_delay,
        authentication,
        geo_auto_update,
        geo_update_interval,
        geox_url: _,
    } = patch;
    if let Some(TunPatch {
        enable,
        device,
        auto_route,
    }) = tun_patch
    {
        tun.enable = *enable;
        if let Some(auto_route) = auto_route {
            tun.auto_route = *auto_route;
        }
        if let Some(device) = device {
            tun.device.clone_from(device);
        }
    }
    let set = |value: &Option<bool>, into: &mut bool| {
        if let Some(value) = value {
            *into = *value;
        }
    };
    set(allow_lan, &mut general.allow_lan);
    set(ipv6, &mut general.ipv6);
    set(tcp_concurrent, &mut general.tcp_concurrent);
    set(unified_delay, &mut general.unified_delay);
    set(geo_auto_update, &mut general.geo_auto_update);
    if let Some(bind) = bind_address {
        general.bind_address.clone_from(bind);
    }
    if let Some(allowed) = lan_allowed_ips {
        general.lan_allowed_ips.clone_from(allowed);
    }
    if let Some(disallowed) = lan_disallowed_ips {
        general.lan_disallowed_ips.clone_from(disallowed);
    }
    if let Some(port) = mixed_port {
        general.mixed_port = *port;
    }
    if let Some(mode) = find_process_mode {
        general.find_process_mode = *mode;
    }
    if let Some(mode) = mode {
        general.mode = *mode;
    }
    if let Some(level) = log_level {
        general.log_level = *level;
    }
    if let Some(lines) = authentication {
        general.authentication = lines
            .iter()
            .filter_map(|line| line.split_once(':'))
            .map(|(user, pass)| concord_config::general::Credential {
                user: user.to_string(),
                pass: pass.to_string(),
            })
            .collect();
    }
    if let Some(hours) = geo_update_interval.and_then(|hours| u32::try_from(hours).ok()) {
        general.geo_update_interval = hours;
    }
}

/// `current` with what `options` sets: an empty test URL or a zero timeout, and an absent
/// watchdog value, keep what `current` has.
pub(crate) fn merge_onto(mut current: CoreOptions, options: &CoreOptions) -> CoreOptions {
    if options.test_url.is_some() {
        current.test_url.clone_from(&options.test_url);
    }
    if options.delay_test_timeout != 0 {
        current.delay_test_timeout = options.delay_test_timeout;
    }
    current.skip_cert_verify = options.skip_cert_verify;
    current.mitm_capture = options.mitm_capture;
    current.mitm_trusted_ca.clone_from(&options.mitm_trusted_ca);
    if options.memory_watchdog.is_some() {
        current.memory_watchdog = options.memory_watchdog;
    }
    if options.memory_limit.is_some() {
        current.memory_limit = options.memory_limit;
    }
    if options.memory_safety_margin.is_some() {
        current.memory_safety_margin = options.memory_safety_margin;
    }
    if options.memory_report_only.is_some() {
        current.memory_report_only = options.memory_report_only;
    }
    current
}

impl Engine {
    fn commit_init_home(&self, home: Arc<concord_platform::HomeDir>, sdk: i32) {
        self.sdk_version.store(sdk, Ordering::SeqCst);
        self.shared.geo.set_home(home.clone());
        self.shared.geo.reopen();
        self.shared.geo.store.set_dir(home.root());
        home.reclaim();
        self.initialized.store(true, Ordering::SeqCst);
    }

    async fn start_mitm(
        &self,
        home: Arc<concord_platform::HomeDir>,
    ) -> Result<Arc<concord_platform::HomeDir>, Failure> {
        if let Some(current) = self.home()
            && same_directory(current.root(), home.root())
        {
            if !current.same_access(&home) {
                return Err(Failure::core(
                    "cannot re-initialize same home directory with a different access policy",
                ));
            }
            return Ok(current);
        }
        self.mitm
            .start(
                &home,
                &self.shared.tunnel,
                self.shared.proxy_tasks.tasks(),
                &self.pressure,
            )
            .await?;
        if let Some(hooks) = self.mitm.script_hooks() {
            self.shared.scripts.set(hooks);
        }
        Ok(home)
    }

    /// Holds the config guard so no commit runs across the switch of home.
    pub(super) async fn run_init_switch(
        self: Arc<Self>,
        _state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        mut home: concord_platform::HomeDir,
        sdk: i32,
    ) -> Result<(), Failure> {
        home.validate_root()?;
        let previous = self.home();
        let home = self.start_mitm(Arc::new(home)).await?;
        if previous.is_none_or(|previous| !Arc::ptr_eq(&previous, &home)) {
            self.selected_file.close().await;
        }
        // Before the first init this engine has no TUN, and later ones remove their own rules.
        if !self.initialized.load(Ordering::SeqCst) {
            concord_tun::remove_stale_redirect().await;
        }
        self.commit_init_home(home, sdk);
        Ok(())
    }

    pub fn set_cli_watchdog_options(&self, options: &concord_common::CoreOptions) {
        self.cli_watchdog
            .store(Arc::new(concord_common::CoreOptions {
                memory_watchdog: options.memory_watchdog,
                memory_limit: options.memory_limit,
                memory_safety_margin: options.memory_safety_margin,
                memory_report_only: options.memory_report_only,
                ..Default::default()
            }));
    }

    pub(super) fn merge_options(
        &self,
        options: &concord_common::CoreOptions,
    ) -> concord_common::CoreOptions {
        merge_onto((**self.shared.options.current.load()).clone(), options)
    }

    /// Installs what an apply does not publish with its MITM section.
    pub(super) fn install_merged_options(&self, merged: concord_common::CoreOptions) {
        self.mitm.set_capture(merged.mitm_capture);
        self.shared.options.current.store(Arc::new(merged));
    }

    /// Hands the watchdog over around the install, as a reload does: the one in force never
    /// samples once options it was not started from are in.
    fn patch_options(&self, options: &concord_common::CoreOptions, applied: &Applied) {
        let merged = self.merge_options(options);
        let config = self
            .is_running()
            .then(|| self.watchdog_config_for_options(&merged, applied));
        let watchdog = self.watchdog.prepare(config);
        self.watchdog.retire(&watchdog);
        self.mitm.set_trusted_ca(merged.mitm_trusted_ca.clone());
        self.install_merged_options(merged);
        self.watchdog.start(watchdog);
    }

    pub(super) fn watchdog_config_for_options(
        &self,
        options: &concord_common::CoreOptions,
        applied: &Applied,
    ) -> crate::oom::WatchdogConfig {
        crate::oom::WatchdogConfig::from_sources(
            options,
            &self.cli_watchdog.load(),
            &applied.general,
        )
    }

    pub(super) fn watchdog_config_for(&self, applied: &Applied) -> crate::oom::WatchdogConfig {
        self.watchdog_config_for_options(&self.shared.options.current.load(), applied)
    }

    pub(super) fn sync_watchdog(&self, applied: &Applied) {
        let config = self.is_running().then(|| self.watchdog_config_for(applied));
        self.watchdog.apply(config);
    }

    pub async fn update(self: &Arc<Self>, request: UpdateRequest) -> Result<(), Failure> {
        self.update_as(Origin::Host, request).await.map(|_| ())
    }

    pub(crate) async fn update_as(
        self: &Arc<Self>,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<u64, Failure> {
        let ticket = self.life_ticket()?;
        self.update_with(ticket, origin, request, None).await
    }

    /// Returns the change it made, or the last change when it made none. Once the request is
    /// read, the update is the commit task's: a caller that goes away leaves it to finish.
    pub async fn update_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let state = self.admitted(ticket).await?;
        if state.is_none() {
            return Err(Failure::core("config is not applied"));
        }
        let mut request = request;
        request.general.geox_url = crate::resources::GeoUrls::changes(&request.general.geox_url);
        let engine = Arc::clone(self);
        self.hand_over(async move {
            engine
                .commit_update(state, origin, request, on_committed)
                .await
        })
        .await
    }

    /// Checks the patched config against the ports peers may reach, then saves what `request`
    /// changes of the target the config in force was accepted as, in that target's home: a
    /// patch that is refused or could not be saved changes nothing. Answers the controller
    /// the target leaves in force.
    async fn save_update(
        &self,
        applied: &Applied,
        (general, patch): (&concord_config::general::General, &GeneralPatch),
        request: &UpdateRequest,
    ) -> Result<Option<crate::accepted::SavedController>, Failure> {
        let withheld = super::setup::withheld(applied.recipe.as_deref());
        if withheld && patch.tun_on() {
            return Err(Failure::HostEffectsOff);
        }
        let mut accepted = self.accepted.lock().await;
        let next = accepted.as_ref().map(|target| {
            let mut header = target.header.clone();
            let settings = &mut header.settings;
            settings.general = patch.clone();
            if let Some(options) = &request.options {
                settings.options = CoreOptions {
                    mitm_trusted_ca: None,
                    ..merge_onto(settings.options.clone(), options)
                };
            }
            request.controller.fold(&mut settings.controller);
            header
        });
        let listens = next
            .as_ref()
            .and_then(|header| header.settings.controller.listens());
        if withheld && listens.is_some() {
            return Err(Failure::HostEffectsOff);
        }
        let controller = match next.as_ref().filter(|_| request.controller.touches()) {
            Some(_) => listens.map_or("", |(address, _)| address),
            None => &general.external_controller,
        };
        super::peer_ports::refuse_own_ports(applied, general, controller)?;
        let (Some(target), Some(header)) = (accepted.as_mut(), next) else {
            return Ok(None);
        };
        target.commit(header).await?;
        Ok(Some(target.header.settings.controller.clone()))
    }

    async fn commit_update(
        &self,
        mut state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let applied = state.as_mut().expect("checked before the hand-over");
        let (mut general, mut tun) = (applied.general.clone(), applied.tun.clone());
        assign(&mut general, &mut tun, &request.general);
        let mut patch = applied.patch.clone();
        patch.merge(&request.general);
        let saved = self.save_update(applied, (&general, &patch), &request);
        let saved_controller = match saved.await {
            Ok(saved) => saved,
            Err(Failure::HostEffectsOff) => return Err(Failure::HostEffectsOff),
            Err(failure) => {
                if let Some(on_committed) = on_committed {
                    on_committed(Outcome::Failed(&failure));
                }
                return Err(failure);
            }
        };
        if let Some(saved) = saved_controller.filter(|_| request.controller.touches()) {
            saved.listen_in(&mut general);
        }
        let before = self.settings(applied);
        let (mode, ipv6) = (applied.general.mode, applied.general.ipv6);
        let tun_on = request.general.tun.as_ref().is_some_and(|tun| tun.enable);
        (applied.general, applied.tun, applied.patch) = (general, tun, patch);
        let general = &applied.general;
        let mut live = self.shared.tunnel.live();
        if request.general.find_process_mode.is_some() {
            live.find_process_mode = general.find_process_mode;
        }
        if request.general.mode.is_some() {
            live.mode = general.mode;
        }
        self.shared.tunnel.set_live(live);
        if request.general.unified_delay.is_some() {
            self.shared
                .options
                .unified_delay
                .store(general.unified_delay, Ordering::Relaxed);
        }
        let (moved, reset) = (general.mode != mode, general.ipv6 != ipv6);
        if let Some(runtime) = self.runtime() {
            runtime.dns.set_ipv6(general.ipv6);
            runtime
                .outbounds
                .set_dial_flags(general.tcp_concurrent, general.ipv6);
        }
        if let Some(line) = request.host_credential {
            self.set_host_credential(&line);
        }
        match &request.options {
            Some(options) => self.patch_options(options, applied),
            None => self.sync_watchdog(applied),
        }
        self.reconcile_listeners(applied).await;
        // The fault is the service's to report; what was asked for stays saved.
        if tun_on && self.tun_fault().is_some() {
            applied.tun.enable = false;
        }
        let general = &applied.general;
        let urls = (**self.shared.geo.urls.load()).clone();
        let urls = urls.with(&request.general.geox_url);
        self.shared.geo.urls.store(Arc::new(urls));
        self.shared.geo.sync_auto(
            general.geo_auto_update,
            general.geo_update_interval,
            self.shared.fetcher.clone(),
        );
        if reset {
            self.route.reset(self.is_running());
        } else if moved {
            self.route.moved();
        }
        let changed = before != self.settings(applied);
        // The controller takes what the patch left in force before the patch is announced.
        if let Some(on_committed) = on_committed {
            on_committed(Outcome::Installed {
                general: &applied.general,
                external_ui: applied.external_ui.as_ref(),
            });
        }
        let mut seq = self.intent.lock().await;
        if changed {
            // `publish_change` gives the change the next `seq`.
            let general = Box::new(self.general_view(applied, *seq + 1));
            self.publish_change(&mut seq, origin, Change::General(general));
        }
        Ok(*seq)
    }

    /// Takes effect on the listeners at the next reconcile, which every apply and patch runs.
    pub fn set_host_credential(&self, line: &str) {
        *lock(&self.host_credential) = concord_inbound::parse_credential(line);
    }
}

/// What an apply's commit saves and what its config is accepted as.
pub(super) struct Accepting {
    pub(super) save: super::Save,
    pub(super) target: Option<crate::accepted::Target>,
    /// A replay's hold on the target, taken before it read the header it installs.
    pub(super) held: Option<super::setup::HeldTarget>,
}

/// Writes what a commit saves before its config is in force; a saved header comes back with
/// whether it outlasts a power loss.
async fn write_save(
    home: &Arc<concord_platform::HomeDir>,
    save: super::Save,
) -> Result<Option<(crate::accepted::Durable, crate::accepted::Header)>, Failure> {
    match save {
        super::Save::Nothing => Ok(None),
        super::Save::Working(bytes) => {
            crate::apply::save_profile(home, bytes).await?;
            Ok(None)
        }
        super::Save::Header(header) => {
            let home = home.clone();
            let saved = crate::ops::on_parse_stack(move || {
                crate::accepted::save_header(&home, &header).map(|durable| (durable, *header))
            })
            .await??;
            Ok(Some(saved))
        }
    }
}

/// Whether an [`UpdateRequest`] takes a URL under this `geox-url` key.
pub fn is_geox_key(key: &str) -> bool {
    crate::resources::GeoUrls::default().set(key, String::new())
}

/// Whether `a` and `b` are one home: one directory under one access policy, as an init
/// tells them apart.
pub(crate) fn same_home(a: &concord_platform::HomeDir, b: &concord_platform::HomeDir) -> bool {
    same_directory(a.root(), b.root()) && a.same_access(b)
}

/// Whether the two paths lead to one directory, however each is spelled: a second resource
/// store on a directory would sweep the files of the first.
fn same_directory(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    let identity = |dir: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).map(|meta| (meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let identity = |dir: &Path| std::fs::canonicalize(dir);
    a == b || matches!((identity(a), identity(b)), (Ok(a), Ok(b)) if a == b)
}

impl Engine {
    #[expect(
        clippy::too_many_arguments,
        reason = "non-cancellable setup handover owning prepared state, gates, and services"
    )]
    pub(super) async fn commit_prepared_setup(
        self: Arc<Self>,
        mut state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        home: Arc<concord_platform::HomeDir>,
        origin: Origin,
        merged_options: CoreOptions,
        selections: Arc<concord_group::SelectionStore>,
        built: crate::apply::Built,
        prepared_mitm: super::mitm::PreparedApply,
        accepting: Accepting,
        host_credential: Option<String>,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<(), Failure> {
        let crate::apply::Built {
            runtime,
            applied,
            outbounds,
            rule_providers,
            deferred_geo,
            warnings,
            globals,
            restore_selections,
            ..
        } = built;
        let mut on_committed = on_committed;
        let committed = async {
            let mesh = self
                .plan_mesh_for_setup(&applied)
                .await
                .map_err(|concord_mesh::Stale| Failure::core("mesh candidate is stale"))?;
            let next_watchdog = self
                .is_running()
                .then(|| self.watchdog_config_for_options(&merged_options, &applied));
            let watchdog = self.watchdog.prepare(next_watchdog);
            let Accepting { save, target, held } = accepting;
            // Held until the config is announced, so no pick is saved onto the target it replaces.
            let mut accepted = match held {
                Some(held) => held,
                None => self.accepted.clone().lock_owned().await,
            };
            let durable = write_save(&home, save).await?;
            let selected = if restore_selections {
                self.selected_file.open(&home).await
            } else {
                None
            };
            let mut seq = self.intent.lock().await;
            Self::apply_mesh(mesh);
            // The old watchdog goes before the install and the new one starts after it, so
            // neither samples or sheds a runtime it was not configured for.
            self.watchdog.retire(&watchdog);
            let post_commit = self
                .mitm
                .commit_apply_locked(prepared_mitm, merged_options.mitm_trusted_ca.clone());
            self.install_merged_options(merged_options);
            let retiring = state.as_ref().map(|old| old.stop.clone());
            globals.put_in_force(&self.shared);
            if let Some(old) = state.as_ref() {
                old.carried.retire_untaken(&applied.carried);
            }
            self.warnings.store(Arc::new(warnings));
            self.selected_file.install(selected, &outbounds);
            let refuses_all = applied.fell_back;
            self.install_committed_state(&mut state, &runtime, applied);
            if refuses_all {
                self.close_all_connections();
            }
            *accepted = target;
            self.watchdog.start(watchdog);
            if let Some(line) = &host_credential {
                self.set_host_credential(line);
            }
            let applied_ref = state.as_ref().expect("applied installed in commit");
            // What the config admits is in force on the listeners and the controller before it
            // is announced, so a credential or port it drops admits no one after that.
            self.shared
                .tunnel
                .set_status(concord_tunnel::TunnelStatus::Running);
            self.hand_over_listeners(applied_ref).await;
            if let Some(settle) = on_committed.take() {
                settle(Outcome::Installed {
                    general: &applied_ref.general,
                    external_ui: applied_ref.external_ui.as_ref(),
                });
            }
            self.publish_change(&mut seq, origin, Change::Applied);
            drop(seq);
            drop(accepted);
            // Only a header known to outlast a power loss lets what it replaced go.
            if let Some((crate::accepted::Durable::Yes, header)) = durable {
                let sweeper = home.clone();
                crate::ops::on_parse_stack(move || {
                    crate::accepted::sweep(&sweeper, header.body.as_ref());
                })
                .await?;
            }
            self.start_applied_services(
                &home,
                applied_ref,
                retiring,
                post_commit,
                &runtime,
                outbounds,
                selections,
                deferred_geo,
                rule_providers,
            )
            .await;
            Ok(())
        }
        .await;
        if let (Err(failure), Some(on_committed)) = (&committed, on_committed) {
            on_committed(Outcome::Failed(failure));
        }
        drop(state);
        self.own
            .spawn_blocking(concord_platform::release_free_memory);
        committed
    }

    fn install_committed_state(
        &self,
        state: &mut Option<Applied>,
        runtime: &Arc<concord_tunnel::Runtime>,
        applied: Applied,
    ) {
        self.install_runtime(runtime);
        self.set_applied(state, Some(applied));
    }

    /// Puts `runtime` in force with the host settings that arrived before it did.
    pub(super) fn install_runtime(&self, runtime: &Arc<concord_tunnel::Runtime>) {
        let settings = lock(&self.runtime_settings);
        if let Some(servers) = settings.system_dns.clone() {
            runtime.dns.set_system_servers(servers);
        }
        runtime.program.set_stats_enabled(settings.rule_stats);
        self.shared.tunnel.install(runtime.clone());
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "activates post-commit profile services from destructured apply::Built"
    )]
    pub(super) async fn start_applied_services(
        &self,
        home: &Arc<concord_platform::HomeDir>,
        applied: &super::Applied,
        retiring: Option<tokio_util::sync::CancellationToken>,
        post_commit: super::mitm::PostCommitWork,
        runtime: &Arc<concord_tunnel::Runtime>,
        outbounds: Arc<concord_group::Outbounds>,
        selections: Arc<concord_group::SelectionStore>,
        deferred_geo: Vec<concord_rules::geo::GeoFile>,
        rule_providers: Arc<crate::resources::RuleProviders>,
    ) {
        // Before the TUN is reconciled: its route address sets are resolved against these.
        self.shared
            .rule_providers
            .store(Some(Arc::clone(&rule_providers)));
        // The old config's DNS is handed over before the MITM index is written and before its
        // saver is told to stop: a query its resolver took after the last snapshot would hand out
        // an address no file holds.
        self.sync_dns_server(applied, runtime).await;
        if self.is_running() && self.shared.host.tun == crate::TunOwner::Core {
            self.reconcile_tun(applied).await;
        }
        self.mitm.finish_post_commit(post_commit).await;
        if let Some(old) = retiring {
            old.cancel();
        }
        self.shared.fake_ip_store.retire().await;
        if applied.store_fake_ip {
            crate::fake_ip_store::start(
                self.shared.fake_ip_store.clone(),
                &self.own,
                home.clone(),
                runtime.dns.clone(),
                applied.stop.clone(),
            );
        }
        self.start_ntp(applied, &outbounds);
        let answered = concord_common::sync::lock(&self.answered).clone();
        outbounds.start_background(applied.stop.clone(), answered.clone());
        self.own
            .spawn_to_end(super::proxies::report_selection_changes(
                selections,
                outbounds.clone(),
                self.shared.tunnel.clone(),
                self.intent.clone(),
                self.ordered_events.clone(),
                applied.stop.clone(),
            ));
        self.shared.geo.fetch_deferred(
            &deferred_geo,
            self.shared.fetcher.clone(),
            &applied.stop,
            &answered,
        );
        rule_providers.start(applied.stop.clone(), answered, &self.tasks);
        self.route.rule_sets_changed();
        self.route.reset(self.is_running());
        self.shared.geo.sync_auto(
            applied.general.geo_auto_update,
            applied.general.geo_update_interval,
            self.shared.fetcher.clone(),
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::same_directory;

    /// A firmlink, like a bind mount, keeps its own canonical path.
    #[test]
    fn a_directory_is_known_by_its_identity_whatever_its_path() {
        // Not under `TMPDIR`, which may already be spelled through the firmlink.
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let mut firmlink = std::ffi::OsString::from("/System/Volumes/Data");
        firmlink.push(&canonical);
        let firmlink = std::path::PathBuf::from(firmlink);
        assert_ne!(std::fs::canonicalize(&firmlink).unwrap(), canonical);
        assert!(same_directory(&canonical, &firmlink));
        assert!(!same_directory(&canonical, &canonical.join("new")));
    }
}
