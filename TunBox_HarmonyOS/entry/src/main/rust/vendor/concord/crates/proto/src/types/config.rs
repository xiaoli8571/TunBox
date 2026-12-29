use std::collections::BTreeMap;

use super::{
    EngineStatus, FindProcessMode, Issue, Json, LogLevel, Output, ProfileRef, TunnelMode, Warning,
};

dto! {
    pub struct ClientInfo {
        pub name: String,
        pub version: String,
    }

    pub struct ProtocolRange {
        pub min: u32,
        pub max: u32,
    }

    pub struct HelloParams {
        pub protocol: ProtocolRange,
        pub client: ClientInfo,
        /// `debug` unlocks the debug methods on a build that has them.
        #[serde(default)]
        pub capabilities: Vec<String>,
    }

    pub struct ServerInfo {
        pub implementation: String,
        pub version: String,
        pub build: String,
    }

    pub struct PlatformInfo {
        pub os: String,
        pub privileged: bool,
        /// What the host lets the core do, such as `tun.inherited`. Clients test
        /// these, never the operating system name.
        pub capabilities: Vec<String>,
    }

    pub struct Limits {
        pub max_message: u64,
        pub max_batch_bytes: u32,
    }

    pub struct Features {
        pub mitm: bool,
        pub ech: bool,
        pub system_stack: bool,
    }

    pub struct HelloResult {
        pub protocol: u32,
        pub server: ServerInfo,
        pub platform: PlatformInfo,
        pub limits: Limits,
        pub methods: Vec<String>,
        pub features: Features,
        pub engine: EngineStatus,
    }

    pub struct CoreInitParams {
        pub home: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sdk_int: Option<i32>,
    }

    pub struct SetPressureParams {
        pub level: i32,
    }

    pub struct Capabilities {
        pub implementation: String,
        pub version: String,
        pub proxy_types: Vec<String>,
        pub transports: Vec<String>,
        pub rule_types: Vec<String>,
        pub ss_plugins: Vec<String>,
        pub congestion_controllers: Vec<String>,
        pub features: Features,
    }

    /// What `core.lastWarnings` answers: the warnings of the config in force. Those about a proxy
    /// provider's nodes are those of the content it holds now, so read again after its
    /// `resourceUpdate` says `updated`.
    pub struct WarningList {
        pub warnings: Vec<Warning>,
    }

    #[derive(Default)]
    pub struct Options {
        /// An empty value keeps the URL in force.
        #[serde(default)]
        pub test_url: String,
        #[serde(default)]
        pub skip_cert_verify: bool,
        /// Milliseconds; zero keeps the timeout in force.
        #[serde(default)]
        pub delay_test_timeout: i64,
        #[serde(default)]
        pub mitm_capture: bool,
        /// The fingerprint of the CA the host has just found the device trusting, empty when it
        /// trusts none. While the profile pins a `ca-fingerprint`, TLS is decrypted only when
        /// this agrees with it. Absent leaves the profile's choice alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mitm_trusted_ca: Option<String>,
        /// Process memory watchdog override: `true` enables it; `false` clears the host override
        /// and falls back to CLI/profile settings; absent keeps what is in force.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub memory_watchdog: Option<bool>,
        /// Process memory limit in bytes: a positive value enables the watchdog and sets the host
        /// override; `0` clears the host override and falls back to CLI/profile settings; absent
        /// keeps what is in force.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub memory_limit: Option<u64>,
        /// Safety margin in bytes: a positive value enables the watchdog and sets the host
        /// override; `0` clears the host override and falls back to CLI/profile settings; absent
        /// keeps what is in force.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub memory_safety_margin: Option<u64>,
        /// Report-only mode override (publishes pressure and runs lossless pool/allocator release
        /// without closing active connections): `true` enables it; `false` clears the host
        /// override and falls back to CLI/profile settings; absent keeps what is in force.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub memory_report_only: Option<bool>,
    }

    pub struct ConfigApplyParams {
        /// Where the profile comes from, with what that source takes besides.
        pub source: ApplySource,
    }

    /// What an apply of a host's own profile takes besides the profile.
    #[derive(Default)]
    pub struct ApplySetup {
        #[serde(default)]
        pub selection: BTreeMap<String, String>,
        #[serde(default)]
        pub options: Options,
        /// Applied with the profile, so a core a host started without patching it holds them
        /// from its first connection on. Absent keeps what is in force, as a patch does.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host: Option<HostSettings>,
        /// The ports tailnet peers may reach on this device's loopback, whole: absent opens
        /// none. A core a host drives takes them from here only, never from the profile.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tailscale_inbound: Option<TailscaleInbound>,
    }

    /// What a replay takes from the platform at this start. Nothing here is saved: an absent or
    /// empty value leaves the controller closed, the loopback credential cleared and no CA
    /// trusted, whatever an earlier apply or replay gave.
    #[derive(Default)]
    pub struct PlatformInput {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host_credential: Option<String>,
        /// As `Options.mitmTrustedCa`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mitm_trusted_ca: Option<String>,
        /// Where the controller listens and which origins may call it, for a host that has
        /// saved nothing yet and starts from its legacy setup; a saved apply keeps its own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub external_controller: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub external_controller_cors: Option<ControllerCorsPatch>,
    }

    /// Ports of the node's own tailnet addresses, each leading to the same port of loopback.
    #[derive(Default)]
    pub struct TailscaleInbound {
        #[serde(default)]
        pub tcp: Vec<i64>,
        #[serde(default)]
        pub udp: Vec<i64>,
    }

    /// The settings only a host gives a core it drives; each means what the field of the
    /// same name in `ConfigPatchParams` means, and an absent one keeps the value in force.
    #[derive(Default)]
    pub struct HostSettings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub external_controller: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub external_controller_cors: Option<ControllerCorsPatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host_credential: Option<String>,
    }

    /// One rule of the main list in force, in match order.
    pub struct RuleEntry {
        #[serde(rename = "type")]
        pub kind: String,
        pub payload: String,
        pub target: String,
    }

    pub struct RuleList {
        pub rules: Vec<RuleEntry>,
    }

    pub struct ConfigApplyResult {
        pub warnings: Vec<Warning>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compose: Option<ComposeReport>,
        /// The SHA-256 of the profile a host's apply saved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub digest: Option<String>,
    }

    #[derive(Default)]
    pub struct ComposeReport {
        /// Inbounds suppressed after the script whose settings the patch did not replace or delete.
        pub inbounds: u64,
        pub removed: Vec<String>,
        pub host_effects: Vec<String>,
        pub unresolved: Vec<String>,
    }

    pub struct ConfigComposeParams {
        pub compose: Json,
        #[serde(flatten)]
        pub setup: ApplySetup,
    }

    pub struct ProfilePreviewParams {
        pub compose: Json,
        #[serde(default)]
        pub sections: Vec<String>,
        #[serde(default)]
        pub document: bool,
    }

    pub struct ProfilePreview {
        pub proxies: Vec<OutboundRef>,
        pub proxy_groups: Vec<OutboundRef>,
        pub rules: u64,
        pub match_rules: Vec<String>,
        pub sections: BTreeMap<String, SectionPreview>,
        pub report: ComposeReport,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<String>,
        /// The `digest` an apply would answer; it covers the profile's text only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub digest: Option<String>,
    }

    pub struct SectionPreview {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<Json>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<Issue>,
    }

    pub struct TunPatch {
        pub enable: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub auto_route: Option<bool>,
    }

    /// Which browser origins may call the external controller. An absent field takes mihomo's
    /// default: every origin, and private-network preflights allowed. No origin refuses them all.
    #[derive(Default)]
    pub struct ControllerCorsPatch {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allow_origins: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allow_private_network: Option<bool>,
    }

    /// An absent field keeps the value in force.
    #[derive(Default)]
    pub struct ConfigPatchParams {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tun: Option<TunPatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allow_lan: Option<bool>,
        /// `*` binds every address; read only while the LAN is allowed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bind_address: Option<String>,
        /// CIDR prefixes admitted to the mixed, HTTP and SOCKS listeners.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lan_allowed_ips: Option<Vec<String>>,
        /// CIDR prefixes refused there even when the allowed list admits them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lan_disallowed_ips: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mixed_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub find_process_mode: Option<FindProcessMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<TunnelMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub log_level: Option<LogLevel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ipv6: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tcp_concurrent: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub external_controller: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub secret: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub external_controller_cors: Option<ControllerCorsPatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unified_delay: Option<bool>,
        /// `user:password` lines.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentication: Option<Vec<String>>,
        /// The `user:password` the host's own requests carry to the mixed, HTTP and SOCKS
        /// listeners over loopback. It passes `authentication`, names no `in-user`, and MITM
        /// never takes those connections. Empty, or without a user or a password, clears it; a
        /// config apply keeps it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host_credential: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub geo_auto_update: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub geo_update_interval: Option<i64>,
        #[serde(default)]
        pub geox_url: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub options: Option<Options>,
    }

    pub struct ConfigValidateParams {
        pub profile: ProfileRef,
    }

    pub struct ConfigValidateResult {
        pub issues: Vec<Issue>,
    }

    pub struct ConfigDecryptParams {
        pub profile: ProfileRef,
        pub key: String,
        #[serde(default)]
        pub output: Output,
    }

    pub struct ProfileParams {
        pub profile: ProfileRef,
    }

    pub struct ProfileInspect {
        pub config: Json,
        pub digest: String,
        pub match_rules: Vec<String>,
        pub proxies: u64,
        pub proxy_groups: u64,
        pub rules: u64,
    }

    pub struct OutboundRef {
        pub name: String,
        #[serde(rename = "type")]
        pub kind: String,
    }

    pub struct ClearEffectParams {
        pub profile_id: i64,
    }
}

/// Where `config.apply` takes its profile. Every source but `replay` takes an [`ApplySetup`]
/// beside its own fields; `replay` takes only what it names, as it applies what the last apply
/// saved.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ApplySource {
    /// A file that is the whole profile, inside the home directory for a core running elevated.
    /// One that does not load leaves the built-in default, reported as rejected.
    Whole {
        path: String,
        #[serde(flatten)]
        setup: ApplySetup,
    },
    Compose {
        compose: Json,
        #[serde(flatten)]
        setup: ApplySetup,
    },
    /// The built-in default, for a profile the host could not make; `reason` says why.
    Fallback {
        reason: String,
        #[serde(flatten)]
        setup: ApplySetup,
    },
    /// What the last apply saved in the home directory, as it was accepted.
    Replay(ReplaySource),
}

/// A replay: what the home's saved apply holds, with the platform's input at this start. A
/// home with no saved apply answers `conflict` `accepted_absent`, one whose saved apply cannot
/// be read `accepted_damaged`; in both, `legacy` with the home's `config.yaml` runs instead.
#[derive(
    Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplaySource {
    #[serde(default)]
    pub platform: PlatformInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy: Option<LegacySetup>,
}

/// The parameters a host kept for `config.yaml` before applies were saved; a replay runs them
/// with that file only while the home holds no saved apply. Credentials are not among them: the
/// replay's `platform` gives those.
#[derive(
    Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacySetup {
    #[serde(default)]
    pub selection: BTreeMap<String, String>,
    #[serde(default)]
    pub options: Options,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_inbound: Option<TailscaleInbound>,
}
