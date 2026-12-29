use std::sync::{Arc, Weak};

pub use concord_common::{GeneralView, TunView};
pub use concord_config::Warning as WarningView;
use concord_config::tun::TunConfig;
use concord_config::{Level, Platform, Profile};
use concord_group::Outbounds;
use concord_tun::{Congestion, TunDevice};

#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryStats {
    pub rss: u64,
    pub shared_idle_bytes: Option<u64>,
    pub tailscale_bytes: Option<u64>,
    pub main_table_bytes: Option<usize>,
    pub program_estimated_bytes: Option<usize>,
    pub mitm: Option<concord_mitm::MemoryUsage>,
    pub detail: Option<MemoryDetail>,
}

#[derive(Clone, Copy, Debug)]
pub struct MemoryDetail {
    pub main_rules: Option<usize>,
    pub process: Option<concord_platform::ProcessMemory>,
    pub providers: Option<(usize, u64)>,
    pub geo: Option<concord_rules::geo::GeoMemory>,
    pub dns: Option<concord_dns::DnsMemory>,
    pub connections: concord_tunnel::ConnectionMemory,
    pub tun: Option<concord_tun::StatsSnapshot>,
    pub workers: usize,
    pub alive_tasks: usize,
    pub global_queue_depth: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Capabilities {
    pub implementation: &'static str,
    pub version: &'static str,
    pub proxy_types: Vec<&'static str>,
    pub transports: Vec<&'static str>,
    pub rule_types: Vec<&'static str>,
    pub ss_plugins: Vec<&'static str>,
    pub congestion_controllers: Vec<&'static str>,
    pub features: Features,
}

#[derive(Clone, Debug, Default)]
pub struct Features {
    pub mitm: bool,
    pub ech: bool,
    pub system_stack: bool,
}

/// `seq` is the change this select made, or the last change when it made none.
#[derive(Clone, Copy, Debug, Default)]
pub struct Selected {
    pub changed: bool,
    pub seq: u64,
}

/// One rule of the route program in force, in match order.
#[derive(Clone, Debug)]
pub struct RuleView {
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub disabled: bool,
    pub hit_count: u64,
    pub hit_at: i64,
    pub miss_count: u64,
    pub miss_at: i64,
}

#[derive(Clone, Debug)]
pub struct ValidationIssue {
    pub index: usize,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct RuleSetInfo {
    pub behavior: &'static str,
    pub format: &'static str,
}

#[derive(Clone, Debug)]
pub struct ProviderView {
    pub name: String,
    pub kind: &'static str,
    pub vehicle_type: &'static str,
    pub count: usize,
    pub path: String,
    pub update_at: String,
    pub subscription_info: Option<SubscriptionInfo>,
    /// Proxy providers: the health check's URL and expected statuses.
    pub test_url: String,
    pub expected_status: String,
    /// Rule providers: `domain`, `ipcidr` or `classical`, and `yaml`, `text` or `mrs`.
    pub behavior: &'static str,
    pub format: &'static str,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

/// A config's warnings: those its load settled, then those of the nodes its proxy providers hold
/// at the time of reading.
#[derive(Default)]
pub(crate) struct ConfigWarnings {
    pub settled: Vec<WarningView>,
    outbounds: Weak<Outbounds>,
}

impl ConfigWarnings {
    pub fn new(profile: &Profile, outbounds: &Arc<Outbounds>) -> Self {
        ConfigWarnings {
            settled: settled_warnings(profile),
            outbounds: Arc::downgrade(outbounds),
        }
    }

    pub fn read(&self) -> Vec<WarningView> {
        let mut warnings = self.settled.clone();
        if let Some(outbounds) = self.outbounds.upgrade() {
            warnings.extend(outbounds.provider_warnings());
        }
        warnings
    }
}

/// Everything `concord -t` reports about `profile`: what an apply of it warns about before any
/// provider has read its source.
pub(crate) fn warning_views(profile: &Profile) -> Vec<WarningView> {
    let mut warnings = settled_warnings(profile);
    warnings.extend(profile.report.read_provider_nodes(profile.platform));
    warnings
}

fn settled_warnings(profile: &Profile) -> Vec<WarningView> {
    let mut warnings = profile.report.read_without_provider_nodes(profile.platform);
    warnings.extend(tun_congestion_note(&profile.tun, profile.platform));
    warnings.extend(tun_offload_note(&profile.tun, TunDevice::OFFLOADS));
    warnings
}

pub(crate) fn log_warnings(warnings: &[WarningView]) {
    for warning in warnings {
        let (path, message) = (warning.path(), warning.message());
        match warning.level() {
            Level::Info => tracing::info!("[Config] {path}: {message}"),
            Level::Warning => tracing::warn!("[Config] {path}: {message}"),
        }
    }
}

/// A host-owned TUN takes the congestion control from the host's VPN options, not the profile.
fn tun_congestion_note(tun: &TunConfig, platform: Platform) -> Option<WarningView> {
    let name = &tun.congestion_controller;
    if !tun.enable || platform.host_owns_tun() || Congestion::parse(name).1 {
        return None;
    }
    Some(WarningView::info(
        "not_applied",
        "tun.congestion-controller",
        format!("{name} is not available, so cubic runs instead"),
    ))
}

/// The Linux device asks for offload whatever `gso` says, where sing-tun enables it only when
/// asked (`tun_linux.go`); no other platform has it, in either core.
fn tun_offload_note(tun: &TunConfig, offloads: bool) -> Option<WarningView> {
    (tun.enable && offloads && tun.gso == Some(false)).then(|| {
        WarningView::info(
            "not_applied",
            "tun.gso",
            "offload is used whenever the device supports it",
        )
    })
}

/// The keys only a host sets on a core it drives: a profile's own are ignored, and a host's
/// saved apply never keeps them.
pub(crate) const HOST_OWNED_KEYS: [&str; 5] = [
    "external-controller",
    "secret",
    "external-controller-cors",
    "external-ui",
    "external-ui-name",
];

pub(crate) fn host_owns_controller(
    general: &mut concord_config::general::General,
    warnings: &mut Vec<WarningView>,
) {
    const MESSAGE: &str = "the host sets this; the profile's value is ignored";
    let [controller, secret, cors, ui, ui_name] = HOST_OWNED_KEYS;
    let written = [
        (
            controller,
            !std::mem::take(&mut general.external_controller).is_empty(),
        ),
        (secret, !std::mem::take(&mut general.secret).is_empty()),
        (
            cors,
            std::mem::take(&mut general.external_controller_cors)
                != concord_config::general::ControllerCors::default(),
        ),
        (ui, !std::mem::take(&mut general.external_ui).is_empty()),
        (
            ui_name,
            !std::mem::take(&mut general.external_ui_name).is_empty(),
        ),
    ];
    for (key, _) in written.into_iter().filter(|(_, written)| *written) {
        tracing::info!("[Config] {key}: {MESSAGE}");
        warnings.push(WarningView::info("host_owned_key", key, MESSAGE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unavailable_tun_congestion_control_is_reported() {
        let mut tun = TunConfig {
            enable: true,
            congestion_controller: "bbr3".into(),
            ..TunConfig::default()
        };
        let warning = tun_congestion_note(&tun, Platform::Linux).unwrap();
        assert_eq!(
            (warning.level(), warning.code(), warning.path()),
            (Level::Info, "not_applied", "tun.congestion-controller")
        );
        for platform in [Platform::Android, Platform::Ios, Platform::Ohos] {
            assert!(tun_congestion_note(&tun, platform).is_none());
        }
        for name in ["", "cubic", "Reno", "bbr"] {
            tun.congestion_controller = name.into();
            assert!(
                tun_congestion_note(&tun, Platform::Linux).is_none(),
                "{name}"
            );
        }
        tun.congestion_controller = "bbr3".into();
        tun.enable = false;
        assert!(tun_congestion_note(&tun, Platform::Linux).is_none());
    }

    #[test]
    fn a_key_the_host_owns_is_only_noted() {
        let mut general = concord_config::general::General {
            secret: "s".into(),
            ..Default::default()
        };
        let mut warnings = Vec::new();
        host_owns_controller(&mut general, &mut warnings);
        let noted: Vec<_> = warnings
            .iter()
            .map(|w| (w.level(), w.code(), w.path()))
            .collect();
        assert_eq!(noted, [(Level::Info, "host_owned_key", "secret")]);
        assert!(general.secret.is_empty());
    }

    #[test]
    fn each_external_ui_key_of_a_profile_is_cleared_for_a_host() {
        use concord_config::general::General;
        let dir = General {
            external_ui: "ui".into(),
            ..Default::default()
        };
        let name = General {
            external_ui_name: "zash".into(),
            ..Default::default()
        };
        for (key, mut general) in [("external-ui", dir), ("external-ui-name", name)] {
            let mut warnings = Vec::new();
            host_owns_controller(&mut general, &mut warnings);
            assert_eq!(general.external_ui, "", "{key}");
            assert_eq!(general.external_ui_name, "", "{key}");
            let noted: Vec<_> = warnings.iter().map(WarningView::path).collect();
            assert_eq!(noted, [key]);
        }
    }

    #[test]
    fn only_turning_linux_offload_off_is_reported() {
        let mut tun = TunConfig {
            enable: true,
            gso: Some(false),
            ..TunConfig::default()
        };
        let warning = tun_offload_note(&tun, true).unwrap();
        assert_eq!(
            (warning.level(), warning.code(), warning.path()),
            (Level::Info, "not_applied", "tun.gso")
        );
        assert!(tun_offload_note(&tun, false).is_none());
        for gso in [None, Some(true)] {
            tun.gso = gso;
            assert!(tun_offload_note(&tun, true).is_none(), "{gso:?}");
        }
    }
}
