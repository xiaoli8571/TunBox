use std::sync::Arc;

use concord_common::PacketBuf;
use concord_common::RouteView;
use concord_common::stream_buffer::StreamBuffer;
use concord_common::sync::lock;
use concord_tun::Congestion;

use super::{Applied, Engine};
use crate::apply;
use crate::faults::ServiceFault;
use crate::lan;
use crate::probe::{OutboundIpResult, ServiceItem};
use crate::views::{
    Capabilities, Features, GeneralView, MemoryDetail, MemoryStats, RuleView, TunView, WarningView,
};

impl Engine {
    pub fn memory_stats(&self) -> MemoryStats {
        MemoryStats {
            rss: concord_platform::resident_memory(),
            ..Default::default()
        }
    }

    pub async fn extended_memory_stats(self: &Arc<Self>, detail: bool) -> Option<MemoryStats> {
        let ticket = self.life_ticket().ok()?;
        if !self.is_initialized() {
            return None;
        }
        let engine = self.clone();
        let stats = self
            .own
            .spawn_blocking(move || {
                engine.lifetime.still(ticket).ok()?;
                Some(engine.sample_memory(detail))
            })
            .await
            .ok()??;
        self.lifetime.still(ticket).ok()?;
        Some(stats)
    }

    fn sample_memory(&self, detail: bool) -> MemoryStats {
        let runtime = self.runtime();
        let (rss, process) = if detail {
            concord_platform::process_memory()
        } else {
            (concord_platform::resident_memory(), Default::default())
        };
        let shared_idle_bytes = PacketBuf::shared_bytes()
            .and_then(|packet| packet.checked_add(StreamBuffer::shared_bytes()?));
        MemoryStats {
            rss,
            shared_idle_bytes,
            program_estimated_bytes: runtime.as_ref().map(|r| r.program.memory_estimate()),
            tailscale_bytes: concord_mesh::tailscale_runtime_bytes(),
            main_table_bytes: runtime.as_ref().and_then(|r| r.program.main_table_bytes()),
            mitm: self.mitm.memory_usage(detail),
            detail: detail.then(|| {
                let metrics = self.own.metrics();
                MemoryDetail {
                    main_rules: runtime.as_ref().map(|r| r.program.len()),
                    process: (process != Default::default()).then_some(process),
                    providers: runtime.as_ref().and_then(|r| r.program.provider_memory()),
                    geo: runtime
                        .as_ref()
                        .map(|r| r.geo.memory_usage())
                        .filter(|geo| *geo != Default::default()),
                    dns: runtime.as_ref().map(|r| r.dns.memory_usage()),
                    connections: self.shared.tunnel.connection_memory(),
                    tun: self.tun.try_lock().ok().and_then(|slot| slot.stats()),
                    workers: metrics.num_workers(),
                    alive_tasks: metrics.num_alive_tasks(),
                    global_queue_depth: metrics.global_queue_depth(),
                }
            }),
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        let config = apply::capabilities();
        Capabilities {
            implementation: concord_common::CORE_NAME,
            version: crate::VERSION,
            proxy_types: config.proxy_types,
            transports: config.transports,
            rule_types: config.rule_types,
            ss_plugins: config.ss_plugins,
            congestion_controllers: Congestion::NAMES.to_vec(),
            features: Features {
                mitm: self.shared.host.mitm,
                ech: config.ech,
                system_stack: false,
            },
        }
    }

    pub async fn general(&self) -> Option<GeneralView> {
        let state = self.state.lock().await;
        let applied = state.as_ref()?;
        let seq = *self.intent.lock().await;
        Some(self.general_view(applied, seq))
    }

    pub(super) fn general_view(&self, applied: &Applied, seq: u64) -> GeneralView {
        GeneralView {
            seq,
            selections: self
                .outbounds()
                .map(|outbounds| outbounds.selections())
                .unwrap_or_default(),
            ..self.settings(applied)
        }
    }

    /// The settings alone, for telling whether a patch moved one: no `seq` and no picks, which
    /// change without it.
    pub(super) fn settings(&self, applied: &Applied) -> GeneralView {
        let general = &applied.general;
        let urls = self.shared.geo.urls.load();
        GeneralView {
            seq: 0,
            port: general.port,
            socks_port: general.socks_port,
            redir_port: general.redir_port,
            tproxy_port: general.tproxy_port,
            mixed_port: general.mixed_port,
            allow_lan: general.allow_lan,
            bind_address: general.bind_address.clone(),
            lan_allowed_ips: lan::texts(&general.lan_allowed_ips),
            lan_disallowed_ips: lan::texts(&general.lan_disallowed_ips),
            users: users_of(general),
            skip_auth_prefixes: general
                .skip_auth_prefixes
                .iter()
                .map(ToString::to_string)
                .collect(),
            mode: general.mode,
            log_level: general.log_level,
            ipv6: general.ipv6,
            tcp_concurrent: general.tcp_concurrent,
            unified_delay: general.unified_delay,
            find_process_mode: general.find_process_mode,
            interface_name: general.interface_name.clone(),
            routing_mark: general.routing_mark,
            sniffing: applied.sniffing,
            global_ua: general.global_ua.clone(),
            keep_alive_idle: general.keep_alive_idle,
            keep_alive_interval: general.keep_alive_interval,
            disable_keep_alive: general.disable_keep_alive,
            geo_auto_update: general.geo_auto_update,
            geo_update_interval: general.geo_update_interval,
            geox_url: urls
                .entries()
                .map(|(key, url)| (key, url.to_string()))
                .to_vec(),
            tun: TunView {
                enable: applied.tun.enable,
                device: applied.tun.device.clone(),
                auto_route: applied.tun.auto_route,
                auto_detect_interface: applied.tun.auto_detect_interface,
                dns_hijack: applied.tun.dns_hijack.clone(),
                mtu: applied.tun.mtu,
            },
            selections: Vec::new(),
            fell_back: applied.fell_back,
        }
    }

    pub fn rules(&self) -> Vec<RuleView> {
        let Some(runtime) = self.runtime() else {
            return Vec::new();
        };
        let activity = runtime.program.rules_activity();
        runtime
            .program
            .rules()
            .zip(activity)
            .map(|((rule, target), stats)| RuleView {
                kind: rule.type_name.to_string(),
                payload: rule.payload.to_string(),
                target: target.to_string(),
                disabled: stats.disabled,
                hit_count: stats.hit_count,
                hit_at: stats.hit_at,
                miss_count: stats.miss_count,
                miss_at: stats.miss_at,
            })
            .collect()
    }

    pub fn set_rule_stats_enabled(&self, enabled: bool) {
        let mut settings = lock(&self.runtime_settings);
        settings.rule_stats = enabled;
        let moved = self
            .runtime()
            .is_some_and(|runtime| runtime.program.set_stats_enabled(enabled));
        drop(settings);
        if moved {
            self.route.moved();
        }
    }

    pub fn disable_rules(&self, updates: &[(usize, bool)]) {
        if let Some(runtime) = self.runtime()
            && runtime.program.set_disabled(updates.iter().copied())
        {
            self.route.moved();
        }
    }

    pub fn warnings(&self) -> Vec<WarningView> {
        self.warnings.load().read()
    }

    pub fn route_view(&self) -> RouteView {
        self.route.view()
    }

    /// Services asked to run that did not start, as of the last apply, update, start or stop,
    /// and the mesh node in service while it has failed.
    pub fn faults(&self) -> Vec<ServiceFault> {
        let mut faults = self.faults.list();
        faults.extend(self.shared.mesh.error().map(ServiceFault::mesh));
        faults
    }

    pub fn tun_fault(&self) -> Option<ServiceFault> {
        self.faults.tun()
    }

    pub async fn probe_outbound_ip(
        &self,
        proxy: String,
        urls: Vec<String>,
        timeout: i64,
        reuse: Option<String>,
    ) -> OutboundIpResult {
        let reuse = reuse.as_deref();
        self.prober.outbound_ip(&proxy, &urls, timeout, reuse).await
    }

    pub async fn probe_services(
        &self,
        proxy: String,
        names: Vec<String>,
        timeout: i64,
    ) -> Vec<ServiceItem> {
        self.prober.services(&proxy, &names, timeout).await
    }
}

fn users_of(general: &concord_config::general::General) -> Vec<String> {
    general
        .authentication
        .iter()
        .map(|credential| credential.user.clone())
        .collect()
}
