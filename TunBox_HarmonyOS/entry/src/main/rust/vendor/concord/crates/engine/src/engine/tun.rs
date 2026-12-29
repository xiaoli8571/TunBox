use std::io;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use concord_common::sync::lock;
use concord_config::tun::TunConfig;
use concord_tun::{
    Congestion, DeviceSource, Finished, Prefix, Redirect, Refusal, SelfExclusion, StartError,
    Starting, TunOptions, TunRunner,
};
use tokio::task::JoinError;

use super::Engine;
use crate::apply::Applied;
#[cfg(unix)]
use crate::error::Failure;
use crate::faults::{Service, ServiceFault};
use crate::tun::redirect::{self, RouteSets};
use crate::tun::{
    Hooks, KeepOffDevice, announce, congestion_of, host_has_ipv6, options_of, start_runner,
};
#[cfg(unix)]
use crate::tun::{InheritedTun, TunStartError, vpn_options};

/// What a running TUN is compared by and started from.
#[derive(Debug, PartialEq)]
pub(super) struct DesiredTun {
    config: TunConfig,
    inet4: Option<Prefix>,
    ipv6: bool,
    redirect: Result<Option<Redirect>, Refusal>,
}

impl DesiredTun {
    fn of(
        tun: &TunConfig,
        inet4: Option<Prefix>,
        ipv6: bool,
        redirect: Result<Option<Redirect>, Refusal>,
    ) -> Self {
        let mut config = tun.clone();
        config.auto_redirect = matches!(redirect, Ok(Some(_)));
        config.auto_redirect_input_mark = 0;
        config.auto_redirect_output_mark = 0;
        config.auto_redirect_iproute2_fallback_rule_index = 0;
        if !matches!(&redirect, Ok(Some(settled)) if settled.marks().is_some()) {
            config.route_address_set.clear();
            config.route_exclude_address_set.clear();
        }
        DesiredTun {
            config,
            inet4,
            ipv6,
            redirect,
        }
    }
}

/// Every start registers its receipt before awaiting anything, and every close waits for it.
#[derive(Default)]
pub(crate) struct TunSlot {
    owner: Weak<Engine>,
    runner: Option<TunRunner>,
    last: Option<Finished>,
}

impl TunSlot {
    pub(super) fn new(owner: Weak<Engine>) -> Self {
        Self {
            owner,
            ..Self::default()
        }
    }

    pub(super) fn stats(&self) -> Option<concord_tun::StatsSnapshot> {
        let stats = self.runner.as_ref()?.stats().snapshot();
        self.running().then_some(stats)
    }

    fn running(&self) -> bool {
        self.runner
            .as_ref()
            .is_some_and(|runner| !runner.is_finished())
    }

    pub(crate) async fn close(&mut self) {
        if let Some(runner) = self.runner.take() {
            if let Some(owner) = self.owner.upgrade() {
                owner.faults.set_tun(None);
            }
            runner.stop().await;
        }
        if let Some(last) = &self.last {
            last.wait().await;
        }
    }

    pub(crate) async fn admit(&mut self, starting: Starting) -> Result<(), StartError> {
        self.last = Some(starting.finished());
        let runner = starting.wait().await?;
        announce(&runner);
        if let Some(engine) = self.owner.upgrade() {
            let owner = self.owner.clone();
            let mut exit = runner.stack_exit();
            engine.own.spawn(async move {
                let error = exit.wait().await;
                let Some(engine) = owner.upgrade() else {
                    return;
                };
                let slot = engine.tun.lock().await;
                let Some(runner) = slot
                    .runner
                    .as_ref()
                    .filter(|runner| exit.belongs_to(runner))
                else {
                    return;
                };
                tracing::error!(%error, "tun stack stopped");
                engine.faults.set_tun(Some(ServiceFault {
                    service: Service::Tun,
                    address: runner.device_name().to_owned(),
                    kind: error.kind(),
                    message: error.to_string(),
                }));
                drop(slot);
                engine.lifecycle_changed();
            });
        }
        self.runner = Some(runner);
        Ok(())
    }
}

impl Engine {
    fn begin_tun(
        &self,
        options: &TunOptions,
        source: DeviceSource,
        congestion: Congestion,
        exclusion: Option<Arc<dyn SelfExclusion>>,
        sets: RouteSets,
    ) -> Starting {
        let tasks = self.shared.proxy_tasks.tasks();
        start_runner(
            &self.shared.tunnel,
            &self.shared.sockets,
            options,
            source,
            congestion,
            Hooks {
                exclusion,
                address_sets: sets.watch(&self.shared.rule_providers, &self.route, &tasks),
            },
            tasks,
        )
    }

    /// `listener.ReCreateTun`: a running device with the same settings is left alone,
    /// and a start that failed is tried again by the next call.
    pub(super) async fn reconcile_tun(&self, applied: &Applied) {
        let ipv6 = applied.general.ipv6 && host_has_ipv6(&concord_platform::interface_addrs());
        let redirect = redirect::resolved(&applied.tun, applied.general.routing_mark);
        let desired = DesiredTun::of(&applied.tun, applied.tun_inet4, ipv6, redirect);
        let mut slot = self.tun.lock().await;
        let same = lock(&self.tun_config).as_ref() == Some(&desired);
        if same && slot.running() {
            return;
        }
        slot.close().await;
        self.faults.set_tun(None);
        let asked = concord_tun::AUTO_REDIRECT && applied.tun.enable && applied.tun.auto_redirect;
        let options = TunOptions {
            auto_redirect: desired.redirect.clone().unwrap_or_default(),
            ..options_of(
                &desired.config,
                desired.inet4,
                desired.ipv6,
                &self.shared.host.resources,
            )
        };
        if asked && desired.redirect == Ok(None) {
            tracing::warn!("{}", concord_tun::REDIRECT_OFF);
            if let Some(message) = options.mac_filter_warning() {
                tracing::warn!("{message}");
            }
        }
        let providers = self.shared.rule_providers.load();
        let sets = RouteSets::of(&desired.config, providers.as_deref());
        drop(providers);
        let refused = desired.redirect.clone().err();
        {
            let mut held = lock(&self.tun_config);
            *held = Some(desired);
        }
        if !applied.tun.enable {
            return;
        }
        if let Some(refusal) = refused {
            return self.tun_failed(applied, io::ErrorKind::InvalidInput, &refusal);
        }
        let sets = match sets {
            Ok(sets) => sets,
            Err(err) => return self.tun_failed(applied, io::ErrorKind::InvalidInput, &err),
        };
        let congestion = congestion_of(&applied.tun.congestion_controller);
        let exclusion = Arc::new(KeepOffDevice {
            platform: self.shared.platform.clone(),
            sockets: self.shared.sockets.clone(),
            tunnel: self.shared.tunnel.clone(),
            auto_detect: applied.tun.auto_detect_interface,
        });
        let starting = self.begin_tun(
            &options,
            DeviceSource::Create,
            congestion,
            Some(exclusion),
            sets,
        );
        if let Err(err) = slot.admit(starting).await {
            self.tun_failed(applied, err.kind, &err);
        }
    }

    fn tun_failed(&self, applied: &Applied, kind: io::ErrorKind, err: &dyn std::fmt::Display) {
        let message = format!("Start TUN listening error: {err}");
        tracing::error!("{message}");
        self.faults.set_tun(Some(ServiceFault {
            service: Service::Tun,
            address: applied.tun.device.clone(),
            kind,
            message,
        }));
    }

    #[cfg(unix)]
    async fn replace_inherited_tun(
        &self,
        fd: OwnedFd,
        tun: InheritedTun,
    ) -> Result<(), TunStartError> {
        let mut slot = self.tun.lock().await;
        slot.close().await;
        let (mut options, congestion) = vpn_options(&tun, &self.shared.host.resources)?;
        if self.host().platform == concord_config::Platform::Ohos {
            // The host VPN installs the system sentinel, but explicit TCP and
            // UDP DNS on port 53 must also pass through the native DNS handler.
            options.dns_hijack.push("any:53".into());
        }
        let starting = self.begin_tun(
            &options,
            DeviceSource::Adopt(fd),
            congestion,
            None,
            RouteSets::default(),
        );
        slot.admit(starting).await?;
        Ok(())
    }

    /// `handleStartTun`: runs TUN on a descriptor the host opened. Takes the
    /// descriptor: it is closed on every failing path. `state` is held throughout, so a
    /// shutdown or stop comes wholly before or wholly after the device and its listeners.
    /// Once admitted, the caller only waits for the outcome.
    /// A request from a lifetime that has ended, or before init, is refused.
    #[cfg(unix)]
    pub async fn start_inherited_tun(
        self: &Arc<Self>,
        fd: OwnedFd,
        tun: InheritedTun,
    ) -> Result<(), TunStartError> {
        let refused = |failure: Failure| TunStartError::Unavailable(failure.to_string());
        let ticket = self.life_ticket().map_err(refused)?;
        self.shared.sockets.protect_held().await;
        let state = self.admitted(ticket).await.map_err(refused)?;
        let engine = Arc::clone(self);
        let started = self.own.spawn_to_end_join(async move {
            let result = engine.replace_inherited_tun(fd, tun).await;
            if result.is_ok() {
                if !engine.running.load(Ordering::SeqCst) {
                    engine.start_admitted(&state).await;
                    return Ok(());
                }
                engine.reset_resolver_connections();
                engine.route.reset(engine.is_running());
            }
            // Even a failed replacement removed the previous device and its fault.
            drop(state);
            engine.lifecycle_changed();
            result
        });
        started
            .await
            .map_err(rethrow_panic)
            .unwrap_or_else(|_| Err(refused(Failure::core("engine task aborted"))))
    }

    pub async fn stop_vpn_tun(self: &Arc<Self>) {
        let state = self.state.clone().lock_owned().await;
        let engine = Arc::clone(self);
        let stopped = self.own.spawn_to_end_join(async move {
            engine.tun.lock().await.close().await;
            if engine.running.load(Ordering::SeqCst) {
                engine.stop_admitted().await;
            }
            drop(state);
        });
        if let Err(cancelled) = stopped.await.map_err(rethrow_panic) {
            tracing::warn!("stop vpn tun: {cancelled}");
        }
    }
}

fn rethrow_panic(err: JoinError) -> JoinError {
    match err.try_into_panic() {
        Ok(payload) => std::panic::resume_unwind(payload),
        Err(cancelled) => cancelled,
    }
}

#[cfg(test)]
mod tests {
    use concord_tun::Marks;

    use super::*;

    type Edit = fn(&mut TunConfig);

    const MARK_KEYS: [Edit; 3] = [
        |tun| tun.auto_redirect_input_mark = 7,
        |tun| tun.auto_redirect_output_mark = 7,
        |tun| tun.auto_redirect_iproute2_fallback_rule_index = 7,
    ];
    const SETS: [Edit; 2] = [
        |tun| tun.route_address_set = vec!["only".into()],
        |tun| tun.route_exclude_address_set = vec!["bypass".into()],
    ];

    use concord_tun::RedirectOptions;

    fn settled(requested: RedirectOptions) -> Option<Redirect> {
        let nftables = || concord_tun::Backend::Nftables;
        concord_tun::settle(true, 0, nftables, || Ok(requested)).unwrap()
    }

    fn target(tun: &TunConfig, redirect: Option<Redirect>) -> DesiredTun {
        DesiredTun::of(tun, None, true, Ok(redirect))
    }

    fn redirecting() -> TunConfig {
        TunConfig {
            auto_redirect: true,
            ..TunConfig::default()
        }
    }

    #[test]
    fn a_tun_that_does_not_redirect_is_the_same_whatever_the_redirect_keys_say() {
        let plain = target(&TunConfig::default(), None);
        for edit in MARK_KEYS.iter().chain(&SETS) {
            let mut tun = redirecting();
            edit(&mut tun);
            assert_eq!(target(&tun, None), plain);
        }
    }

    #[test]
    fn a_tun_that_redirects_by_device_is_the_same_whatever_the_marks_say() {
        let device = settled(RedirectOptions::Device);
        let running = target(&redirecting(), device.clone());
        assert_ne!(running, target(&TunConfig::default(), None));
        for edit in MARK_KEYS {
            let mut tun = redirecting();
            edit(&mut tun);
            assert_eq!(target(&tun, device.clone()), running);
        }
    }

    #[test]
    fn a_tun_that_redirects_by_mark_is_compared_by_its_settled_marks_and_its_sets() {
        let marked = |marks| settled(RedirectOptions::Mark(marks));
        let defaults = marked(Marks::default());
        let mut tun = redirecting();
        SETS[1](&mut tun);
        let running = target(&tun, defaults.clone());
        let written_out = TunConfig {
            auto_redirect_input_mark: 0x2023,
            auto_redirect_output_mark: 0x2024,
            auto_redirect_iproute2_fallback_rule_index: 32768,
            ..tun.clone()
        };
        assert_eq!(target(&written_out, defaults.clone()), running);
        for (input, output, fallback) in [(7, 0, 0), (0, 7, 0), (0, 0, 7)] {
            let marks = Marks::new(input, output, fallback).unwrap();
            assert_ne!(target(&tun, marked(marks)), running);
        }
        SETS[0](&mut tun);
        assert_ne!(target(&tun, defaults), running);
    }
}
