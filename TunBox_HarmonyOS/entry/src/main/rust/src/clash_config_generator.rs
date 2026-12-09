//! Clash / Mihomo YAML Configuration Generator (Phase 2).
//!
//! 1:1 port of `entry/src/main/ets/commons/services/ClashConfigGenerator.ets`
//! (plus its value-level helpers from `RawProxyYaml.ets`, `LatencyTestUrl.ets`,
//! `VpnRecoveryPolicy.ets`, and `RawSubscriptionStore.ets`).
//!
//! Key architectural invariants preserved verbatim:
//! - DNS interception is always enabled (`dns.enable: true` + `tun.dns-hijack: any:53`).
//! - IPv6 dual-stack is gated solely by `ipv6_enabled` (`ipv6: true/false`, `dns.ipv6: true/false`,
//!   and `fake-ip-range6: fdfe:dcba:9876::/64` emitted iff `ipv6_enabled == true`).
//! - `external-controller` binds strictly to `127.0.0.1:<api_port>`.
//! - TUN uses `stack: mips`, `mtu: 1360`, `congestion-controller: bbr3`, `udp-timeout: 300`,
//!   `auto-route: false`, `auto-detect-interface: false`.
//! - `unified-delay: true`, `tcp-concurrent: true`, `keep-alive-idle: 30`,
//!   `keep-alive-interval: 15`, `find-process-mode: "off"`.
//! - HyperADRules (`hyper-adrules`) is gated independently by `hyper_ad_rules_enabled && rule_provider_ready`
//!   (decoupled from `rules_enabled`).
//! - All YAML output is finally sanitized through `sanitize_control_chars`.

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

// ── Constants ────────────────────────────────────────────────────────────────

/// Fixed name of the smart (auto-select) proxy group.
pub const SMART_GROUP_NAME: &str = "♻️ 自动选择";

/// Conservative `exclude-filter` excluding airport metadata pseudo-nodes.
pub const SMART_INFO_NODE_FILTER: &str =
    "(剩余流量|剩余|套餐到期|到期时间|到期|流量重置|距离下次|重置|官网|客服|订阅地址|更新订阅|Expire|Traffic|Reset|Website)";

/// Unified conservative TUN MTU (`VpnRecoveryPolicy.BASE_MTU`).
pub const BASE_MTU: i32 = 1360;

/// Latency test URL single source of truth (`LatencyTestUrl`).
pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const ALT_TEST_URL: &str = "https://cp.cloudflare.com/generate_204";
pub const LEGACY_GSTATIC_HTTP: &str = "http://www.gstatic.com/generate_204";
pub const LEGACY_CLOUDFLARE_HTTP: &str = "http://cp.cloudflare.com/generate_204";
pub const TEST_URL_MAX_LENGTH: usize = 2048;

/// Dual-track raw provider constants (`RawSubscriptionStore`).
pub const RAW_PROVIDER_PATH_MODE: &str = "relative";
pub const RAW_PROVIDER_HEALTH_CHECK_ENABLED: bool = false;
pub const RAW_PROVIDER_HEALTH_CHECK_URL: &str = "https://www.gstatic.com/generate_204";
pub const RAW_PROVIDER_HEALTH_CHECK_INTERVAL: i32 = 300;

/// Exact `ProxyDropReason` enum values from `ClashConfigGenerator.ets`.
pub const DROP_REASON_NONE: &str = "none";
pub const DROP_REASON_UNSUPPORTED_PROTOCOL: &str = "unsupportedProtocol";
pub const DROP_REASON_UNSAFE_TEXT: &str = "unsafeText";
pub const DROP_REASON_MISSING_FIELD: &str = "missingField";
pub const DROP_REASON_MISSING_CREDENTIAL: &str = "missingCredential";
pub const DROP_REASON_INVALID_PORT: &str = "invalidPort";

/// Known mihomo top-level keys (intentionally omits `disable-ipv6`).
const KNOWN_TOP_LEVEL_KEYS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "mixed-port-range",
    "external-controller",
    "external-controller-cors",
    "external-controller-tls",
    "external-ui",
    "external-ui-name",
    "external-ui-url",
    "secret",
    "mode",
    "log-level",
    "ipv6",
    "unified-delay",
    "tcp-concurrent",
    "keep-alive-idle",
    "keep-alive-interval",
    "udp-timeout",
    "find-process-mode",
    "allow-lan",
    "bind-address",
    "disable-keep-alive",
    "authentication",
    "listeners",
    "interface-name",
    "routing-mark",
    "global-client-fingerprint",
    "geodata-mode",
    "geodata-loader",
    "geox-url",
    "geosite-matcher",
    "experimental",
    "iptables",
    "etag-support",
    "cfw-latency-url",
    "cfw-bypass",
    "dns",
    "sniffer",
    "profile",
    "tun",
    "hosts",
    "proxies",
    "proxy-providers",
    "proxy-groups",
    "rule-providers",
    "rules",
    "sub-rules",
];

/// Path-aware whitelist of boolean fields in YAML overrides (C18).
const OVERRIDE_BOOL_PATHS: &[&str] = &[
    "allow-lan",
    "ipv6",
    "unified-delay",
    "tcp-concurrent",
    "disable-keep-alive",
    "dns.enable",
    "dns.ipv6",
    "dns.disable-cache",
    "dns.direct-nameserver-follow-policy",
    "dns.respect-rules",
    "tun.enable",
    "tun.auto-route",
    "tun.auto-detect-interface",
    "tun.strict-route",
    "sniffer.enable",
    "sniffer.override-destination",
    "sniffer.parse-pure-ip",
    "sniffer.force-dns-mapping",
    "profile.store-selected",
    "profile.store-fake-ip",
];

/// Two-label public suffixes for `entry_domain_suffix`.
const TWO_LABEL_SUFFIXES: &[&str] = &[
    "com.cn", "net.cn", "org.cn", "gov.cn", "ac.cn", "co.uk", "org.uk", "ac.uk", "com.tw",
    "org.tw", "com.hk", "com.sg", "co.jp", "co.kr", "com.au", "co.nz", "com.br",
];

/// Default built-in `fake-ip-filter` entries.
const FAKE_IP_FILTER: &[&str] = &[
    "*.lan",
    "*.local",
    "localhost",
    "*.localhost",
    "+.home.arpa",
    "*.msftconnecttest.com",
    "*.msftncsi.com",
    "+.captive.apple.com",
    "localhost.ptlogin2.qq.com",
    "+.market.xiaomi.com",
    "+.srv.nintendo.net",
    "stun.*.*",
    "+.stun.*.*",
    "stun.l.google.com",
    "+.pool.ntp.org",
    "time.*",
    "+.time.*",
    "+.arpa",
    "+.in-addr.arpa",
    "+.ip6.arpa",
];

// ── DTO Structs ──────────────────────────────────────────────────────────────

/// Mirrors `ProxyNode` in `entry/src/main/ets/commons/models/ProxyNode.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyNodeDto {
    pub id: String,
    pub subscription_id: String,
    pub original_name: String,
    pub name: String,
    pub server: String,
    pub port: i32,
    pub password: String,
    pub method: String,
    pub protocol: String,
    pub protocol_param: String,
    pub obfs: String,
    pub obfs_param: String,
    /// `ProxyNodeType`: `"ssr"` | `"ss"` | `"unknown"` (default `"unknown"`).
    #[serde(rename = "type")]
    pub node_type: String,
    pub proxy_type: String,
    pub uuid: String,
    pub alter_id: i32,
    pub udp: bool,
    pub network: String,
    pub tls: bool,
    pub servername: String,
    pub skip_cert_verify: bool,
    pub flow: String,
    pub client_fingerprint: String,
    pub cert_fingerprint: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub ws_path: String,
    pub ws_host: String,
    pub grpc_service_name: String,
    pub hy_up: String,
    pub hy_down: String,
    pub alpn_list: String,
    pub extra_opts: String,
    pub raw_yaml: String,
    pub raw_template: String,
    pub raw_uri: String,
    pub group_name: String,
}

impl Default for ProxyNodeDto {
    fn default() -> Self {
        Self {
            id: String::new(),
            subscription_id: String::new(),
            original_name: String::new(),
            name: String::new(),
            server: String::new(),
            port: 0,
            password: String::new(),
            method: String::new(),
            protocol: String::new(),
            protocol_param: String::new(),
            obfs: String::new(),
            obfs_param: String::new(),
            node_type: "unknown".to_string(),
            proxy_type: String::new(),
            uuid: String::new(),
            alter_id: 0,
            udp: false,
            network: String::new(),
            tls: false,
            servername: String::new(),
            skip_cert_verify: false,
            flow: String::new(),
            client_fingerprint: String::new(),
            cert_fingerprint: String::new(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            ws_path: String::new(),
            ws_host: String::new(),
            grpc_service_name: String::new(),
            hy_up: String::new(),
            hy_down: String::new(),
            alpn_list: String::new(),
            extra_opts: String::new(),
            raw_yaml: String::new(),
            raw_template: String::new(),
            raw_uri: String::new(),
            group_name: String::new(),
        }
    }
}

impl ProxyNodeDto {
    /// Mirrors `ClashConfigGenerator.proxyTypeOf(n)`.
    pub fn effective_type(&self) -> String {
        if self.node_type == "ssr" {
            "ssr".to_string()
        } else if self.node_type == "ss" {
            "ss".to_string()
        } else {
            self.proxy_type.to_lowercase()
        }
    }
}

/// Mirrors `ProxyGroup` in `entry/src/main/ets/commons/models/ProxyGroup.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyGroupDto {
    pub subscription_id: String,
    pub name: String,
    pub group_type: String,
    pub members: Vec<String>,
    pub include_all: bool,
    pub include_all_proxies: bool,
    pub filter_pattern: String,
    pub exclude_filter_pattern: String,
    pub url: String,
    pub interval_sec: i32,
    pub tolerance_ms: i32,
    pub expected_status: String,
}

impl ProxyGroupDto {
    pub fn is_dynamic(&self) -> bool {
        self.include_all
            || self.include_all_proxies
            || !self.filter_pattern.is_empty()
            || !self.exclude_filter_pattern.is_empty()
    }
}

/// Mirrors `CustomRuleSet` in `entry/src/main/ets/commons/models/AppSettings.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct CustomRuleSetDto {
    pub name: String,
    pub url: String,
    pub behavior: String,
    pub format: String,
    pub policy: String,
    pub interval: i32,
}

impl Default for CustomRuleSetDto {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            behavior: "domain".to_string(),
            format: "yaml".to_string(),
            policy: "REJECT".to_string(),
            interval: 86400,
        }
    }
}

/// Mirrors `AppRoutingCustomApp` in `entry/src/main/ets/commons/services/AppRoutingPolicy.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct AppRoutingCustomAppDto {
    pub bundle_name: String,
    pub label: String,
}

/// Mirrors `AppSettings` in `entry/src/main/ets/commons/models/AppSettings.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettingsDto {
    /// 0=system, 1=dark, 2=light
    pub theme_mode: i32,
    pub floating_quick_launch_enabled: bool,
    pub auto_connect_on_boot: bool,
    pub bypass_domestic_apps: bool,
    pub excluded_apps: Vec<String>,
    pub included_apps: Vec<String>,
    pub app_routing_mode: String,
    pub app_routing_needs_review: bool,
    pub app_routing_custom_apps: Vec<AppRoutingCustomAppDto>,
    pub app_routing_removed_presets: Vec<String>,
    pub force_proxy_sites: Vec<String>,
    pub force_direct_sites: Vec<String>,
    pub force_block_sites: Vec<String>,
    pub preferred_node_id: String,
    pub preferred_node_subscription_id: String,
    pub preferred_node_name: String,
    pub preferred_node_names_by_subscription: String,
    pub auto_update_subscription: bool,
    pub subscription_update_interval_minutes: i32,
    pub selected_subscription_id: String,
    pub test_latency_url: String,
    pub delay_test_timeout: i32,
    pub proxy_mode: String,
    pub node_sort_mode: String,
    pub node_list_sort_mode: String,
    pub node_sort_snapshot: String,
    pub proxy_group_selections: String,
    pub auto_reconnect_on_network_change: bool,
    pub failover_enabled: bool,
    pub failover_failure_threshold: i32,
    pub failover_cooldown_sec: i32,
    pub auto_select_mode: String,
    pub health_check_enabled: bool,
    pub health_repair_max_steps: i32,
    pub allow_insecure_subscription_http: bool,
    pub rules_enabled: bool,
    pub hyper_ad_rules_enabled: bool,
    pub custom_rules: Vec<String>,
    pub custom_rule_sets: Vec<CustomRuleSetDto>,
    pub yaml_override: String,
    pub use_raw_provider_config: bool,
    pub provider_off_v6: bool,
    pub smart_policy_priority: String,
    pub sniffing_enabled: bool,
    pub core_log_level: String,
    pub ipv6_enabled: bool,
    pub dns_override_enabled: bool,
    pub quota_notify_enabled: bool,
    pub asset_source: String,
    pub quota_alert_marks: String,
}

impl Default for AppSettingsDto {
    fn default() -> Self {
        Self {
            theme_mode: 0,
            floating_quick_launch_enabled: false,
            auto_connect_on_boot: true,
            bypass_domestic_apps: true,
            excluded_apps: Vec::new(),
            included_apps: Vec::new(),
            app_routing_mode: "all".to_string(),
            app_routing_needs_review: false,
            app_routing_custom_apps: Vec::new(),
            app_routing_removed_presets: Vec::new(),
            force_proxy_sites: Vec::new(),
            force_direct_sites: Vec::new(),
            force_block_sites: Vec::new(),
            preferred_node_id: String::new(),
            preferred_node_subscription_id: String::new(),
            preferred_node_name: String::new(),
            preferred_node_names_by_subscription: String::new(),
            auto_update_subscription: true,
            subscription_update_interval_minutes: 360,
            selected_subscription_id: String::new(),
            test_latency_url: DEFAULT_TEST_URL.to_string(),
            delay_test_timeout: 5000,
            proxy_mode: "rule".to_string(),
            node_sort_mode: "default".to_string(),
            node_list_sort_mode: "delay".to_string(),
            node_sort_snapshot: String::new(),
            proxy_group_selections: String::new(),
            auto_reconnect_on_network_change: true,
            failover_enabled: true,
            failover_failure_threshold: 3,
            failover_cooldown_sec: 60,
            auto_select_mode: "manual".to_string(),
            health_check_enabled: true,
            health_repair_max_steps: 2,
            allow_insecure_subscription_http: false,
            rules_enabled: false,
            hyper_ad_rules_enabled: false,
            custom_rules: Vec::new(),
            custom_rule_sets: Vec::new(),
            yaml_override: String::new(),
            use_raw_provider_config: false,
            provider_off_v6: true,
            smart_policy_priority: String::new(),
            sniffing_enabled: true,
            core_log_level: "warning".to_string(),
            ipv6_enabled: false,
            dns_override_enabled: false,
            quota_notify_enabled: true,
            asset_source: "auto".to_string(),
            quota_alert_marks: String::new(),
        }
    }
}

/// Mirrors `SubDnsUpstream` in `entry/src/main/ets/commons/models/SubDnsUpstream.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SubDnsUpstreamDto {
    pub sub_id: String,
    pub servers: Vec<String>,
}

/// Mirrors `SubDnsUpstreamPolicy` in `entry/src/main/ets/commons/models/SubDnsUpstream.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SubDnsUpstreamPolicyDto {
    pub suffix: String,
    pub servers: Vec<String>,
}

/// Mirrors `ProxyDropStats` in `ClashConfigGenerator.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyDropStatsDto {
    pub total: usize,
    pub kept: usize,
    pub unsupported_protocol: usize,
    pub unsafe_text: usize,
    pub missing_fields: usize,
    pub invalid_port: usize,
    pub missing_credential: usize,
    pub samples: String,
    pub dropped: usize,
    pub has_drop: bool,
    pub reasons: String,
    pub summary: String,
}

impl ProxyDropStatsDto {
    pub fn dropped(&self) -> usize {
        self.unsupported_protocol + self.unsafe_text + self.missing_fields + self.invalid_port
    }

    pub fn has_drop(&self) -> bool {
        self.dropped() > 0
    }

    pub fn reasons(&self) -> String {
        let mut text = format!(
            "协议不支持 {}，文本不安全 {}，缺必需字段 {}",
            self.unsupported_protocol, self.unsafe_text, self.missing_fields
        );
        if self.missing_credential > 0 {
            text.push_str(&format!("（其中凭据缺失 {}）", self.missing_credential));
        }
        text.push_str(&format!("，端口非法 {}", self.invalid_port));
        if !self.samples.is_empty() {
            text.push_str(&format!("；示例：{}", self.samples));
        }
        text
    }

    pub fn summary(&self) -> String {
        format!(
            "列表 {} 个节点，可写入内核 {} 个，丢弃 {} 个（{}）",
            self.total,
            self.kept,
            self.dropped(),
            self.reasons()
        )
    }

    pub fn finalize(&mut self) {
        self.dropped = self.dropped();
        self.has_drop = self.dropped > 0;
        self.reasons = self.reasons();
        self.summary = self.summary();
    }
}

/// Mirrors `ProviderBlockEntry` in `ClashConfigGenerator.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProviderBlockEntryDto {
    pub name: String,
    pub key_line: String,
    pub field_lines: Vec<String>,
}

/// Mirrors `ProviderBlockParseResult` in `ClashConfigGenerator.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProviderBlockParseResultDto {
    pub blocks: Vec<ProviderBlockEntryDto>,
    pub orphan_lines: Vec<String>,
}

/// Mirrors `YamlTopLevelBlock` in `ClashConfigGenerator.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct YamlTopLevelBlockDto {
    pub key: String,
    pub lines: Vec<String>,
}

/// Mirrors `RawProviderEntry` in `RawSubscriptionStore.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct RawProviderEntryDto {
    pub subscription_id: String,
    pub provider_name: String,
    pub provider_path: String,
    pub file_path: String,
    pub bytes: usize,
    pub node_estimate: i32,
    /// Mirrors `RawSubscriptionStore.has(entry.subscriptionId)` (default `true`).
    pub file_exists: bool,
}

impl Default for RawProviderEntryDto {
    fn default() -> Self {
        Self {
            subscription_id: String::new(),
            provider_name: String::new(),
            provider_path: String::new(),
            file_path: String::new(),
            bytes: 0,
            node_estimate: 0,
            file_exists: true,
        }
    }
}

/// Mirrors `RawProviderStats` in `RawSubscriptionStore.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RawProviderStatsDto {
    pub enabled: bool,
    pub candidates: usize,
    pub emitted: usize,
    pub missing_files: usize,
    pub orphaned: usize,
    pub name_conflicts: usize,
    pub name_mismatch: usize,
    pub path_mode: String,
    pub provider_names: String,
}

impl RawProviderStatsDto {
    pub fn detail(&self) -> String {
        let base = format!(
            "双轨 provider {}：发出 {}/{}（缺失文件 {}，无对应节点 {}，重名回退 {}，名字不一致回退 {}，path={}）",
            if self.enabled { "开" } else { "关" },
            self.emitted,
            self.candidates,
            self.missing_files,
            self.orphaned,
            self.name_conflicts,
            self.name_mismatch,
            self.path_mode
        );
        if self.missing_files > 0 {
            format!(
                "{}；原文文件缺失（可能被系统清理缓存）：请重新拉取该订阅以恢复双轨 provider",
                base
            )
        } else {
            base
        }
    }
}

/// Mirrors `RawProviderPlan` in `RawSubscriptionStore.ets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RawProviderPlanDto {
    pub entries: Vec<RawProviderEntryDto>,
    pub stats: RawProviderStatsDto,
}

/// Exact arguments to `ClashConfigGenerator.generate(...)` plus pure-data inputs
/// replacing process-global caches (`RawBodyCache`, `RawSubscriptionStore`, `rawPassthroughEnabled`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct GenerateRequestDto {
    pub selected_node: ProxyNodeDto,
    pub all_nodes: Vec<ProxyNodeDto>,
    pub settings: AppSettingsDto,
    pub mixed_port: i32,
    pub api_port: i32,
    pub dns_port: i32,
    pub api_secret: String,
    pub use_geoip: bool,
    pub ipv6_enabled: bool,
    pub proxy_hosts: IndexMap<String, String>,
    pub tun_enabled: bool,
    pub proxy_groups: Vec<ProxyGroupDto>,
    pub rule_provider_ready: bool,
    pub subscription_rules: Vec<String>,
    pub subscription_rule_providers: String,
    pub subscription_dns_upstreams: Vec<SubDnsUpstreamDto>,
    pub subscription_dns_policies: Vec<Vec<String>>,
    pub use_default_routing: bool,
    /// Mirrors `ClashConfigGenerator.rawPassthroughEnabled` (default `true`).
    pub raw_passthrough_enabled: bool,
    /// Mirrors `RawBodyCache` (`subscriptionId` -> raw YAML subscription body).
    pub raw_bodies: IndexMap<String, String>,
    /// Mirrors `RawSubscriptionStore.active()` entries.
    pub active_raw_providers: Vec<RawProviderEntryDto>,
}

impl Default for GenerateRequestDto {
    fn default() -> Self {
        Self {
            selected_node: ProxyNodeDto::default(),
            all_nodes: Vec::new(),
            settings: AppSettingsDto::default(),
            mixed_port: 7890,
            api_port: 9090,
            dns_port: 1053,
            api_secret: String::new(),
            use_geoip: true,
            ipv6_enabled: false,
            proxy_hosts: IndexMap::new(),
            tun_enabled: true,
            proxy_groups: Vec::new(),
            rule_provider_ready: true,
            subscription_rules: Vec::new(),
            subscription_rule_providers: String::new(),
            subscription_dns_upstreams: Vec::new(),
            subscription_dns_policies: Vec::new(),
            use_default_routing: true,
            raw_passthrough_enabled: true,
            raw_bodies: IndexMap::new(),
            active_raw_providers: Vec::new(),
        }
    }
}

/// Output of `generate()`, capturing both generated YAML and all diagnostic ledgers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct GenerateResponseDto {
    pub ok: bool,
    pub error: String,
    pub yaml: String,
    pub drop_stats: ProxyDropStatsDto,
    pub effective_node_name: String,
    pub skipped_user_rules: usize,
    pub raw_passthrough_count: usize,
    pub provider_stats: RawProviderStatsDto,
    pub warnings: Vec<String>,
    pub dropped_notice: String,
}

// ── Compiled Regex Cache (panic-free) ────────────────────────────────────────

fn compile_re(pattern: &str) -> Option<Regex> {
    let ascii_ws = pattern
        .replace(r"\s", "[ \t\r\n]")
        .replace(r"\S", "[^ \t\r\n]");
    Regex::new(&ascii_ws).ok()
}

fn re_expected_status() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[0-9]{3}([ ]*,[ ]*[0-9]{3})*$"))
        .as_ref()
}

fn re_blocked_override() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^(proxies|external-controller|secret|tun)\s*:"))
        .as_ref()
}

fn re_override_group_item() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^-\s+name:\s*(.+)$"))
        .as_ref()
}

fn re_latency_url_valid() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^https?://\S+$")).as_ref()
}

fn re_ipv4_cidr() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$"))
        .as_ref()
}

fn re_ipv6_cidr() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[0-9A-Fa-f:]+/[0-9]{1,3}$"))
        .as_ref()
}

fn re_geoip_code() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[A-Za-z]{2,16}$")).as_ref()
}

fn re_geosite_tag() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[A-Za-z0-9_!@.-]{1,64}$")).as_ref()
}

fn re_reality_public_key() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[A-Za-z0-9_-]{43}$"))
        .as_ref()
}

fn re_reality_short_id() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[0-9a-fA-F]{2}([0-9a-fA-F]{2}){0,7}$"))
        .as_ref()
}

fn re_numeric_literal() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^-?[0-9]+(\.[0-9]+)?$"))
        .as_ref()
}

fn re_nameserver_ipv4() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]{1,5})?$"))
        .as_ref()
}

fn re_plain_ipv4() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$"))
        .as_ref()
}

fn re_domain_label() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[a-z0-9-]+$")).as_ref()
}

fn re_ipv6_chars() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[0-9a-fA-F:]+$")).as_ref()
}

fn re_hex_piece() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[0-9a-fA-F]+$")).as_ref()
}

fn re_raw_proxies_header() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^proxies\s*:")).as_ref()
}

fn re_raw_top_key() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[A-Za-z0-9_-]+\s*:")).as_ref()
}

fn re_raw_dash_item() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^(\s*)-\s")).as_ref()
}

fn re_raw_dash_any() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^(\s*)-")).as_ref()
}

fn re_raw_flow_name() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^\s*-\s*\{\s*name\s*:\s*([^,}]*)"))
        .as_ref()
}

fn re_raw_block_name() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"(?m)^\s*-?\s*name\s*:\s*(.*)$"))
        .as_ref()
}

fn re_raw_rename_flow() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^(\s*-\s*\{\s*)name\s*:\s*[^,}]*(.*)$"))
        .as_ref()
}

fn re_raw_rename_block() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^(\s*-?\s*)name\s*:\s*(.*)$"))
        .as_ref()
}

fn re_raw_safe_unquoted() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| compile_re(r"^[A-Za-z0-9_.\-]+$"))
        .as_ref()
}

#[inline]
fn matches_re(re: Option<&Regex>, s: &str) -> bool {
    re.is_some_and(|r| r.is_match(s))
}

#[inline]
fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}')
}

#[inline]
fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

// ── LatencyTestUrl Helpers ───────────────────────────────────────────────────

/// Mirrors `LatencyTestUrl.isValid(raw)`.
pub fn latency_test_url_is_valid(raw: &str) -> bool {
    !raw.is_empty()
        && utf16_len(raw) <= TEST_URL_MAX_LENGTH
        && matches_re(re_latency_url_valid(), raw)
}

/// Mirrors `LatencyTestUrl.effective(raw)`.
pub fn latency_test_url_effective(raw: &str) -> String {
    let v = js_trim(raw);
    if v.is_empty() {
        return DEFAULT_TEST_URL.to_string();
    }
    if v == LEGACY_GSTATIC_HTTP {
        return DEFAULT_TEST_URL.to_string();
    }
    if v == LEGACY_CLOUDFLARE_HTTP {
        return ALT_TEST_URL.to_string();
    }
    if !latency_test_url_is_valid(v) {
        return DEFAULT_TEST_URL.to_string();
    }
    v.to_string()
}

// ── RawProxyYaml Helpers ─────────────────────────────────────────────────────

fn raw_unquote(s: &str) -> String {
    let bytes = s.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn raw_quote(s: &str) -> String {
    if matches_re(re_raw_safe_unquoted(), s) {
        return s.to_string();
    }
    format!("\"{}\"", s.replace('"', "\\\""))
}

/// Mirrors `RawProxyYaml.readName(itemText)`.
pub fn raw_proxy_read_name(item_text: &str) -> String {
    let first = item_text.split('\n').next().unwrap_or("");
    if let Some(caps) = re_raw_flow_name().and_then(|r| r.captures(first)) {
        if let Some(m) = caps.get(1) {
            return raw_unquote(js_trim(m.as_str()));
        }
    }
    if let Some(caps) = re_raw_block_name().and_then(|r| r.captures(item_text)) {
        if let Some(m) = caps.get(1) {
            return raw_unquote(js_trim(m.as_str()));
        }
    }
    String::new()
}

/// Mirrors `RawProxyYaml.extractProxies(body)`. Returns `(name, raw_text)` pairs.
pub fn raw_proxy_extract_proxies(body: &str) -> Vec<(String, String)> {
    let mut items: Vec<(String, String)> = Vec::new();
    if body.is_empty() {
        return items;
    }
    let mut inside = false;
    let mut indent_of_dash: Option<usize> = None;
    let mut cur: Vec<String> = Vec::new();

    for raw in body.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if !inside {
            if matches_re(re_raw_proxies_header(), line) {
                if let Some(colon) = line.find(':') {
                    let rest = js_trim(&line[colon + 1..]);
                    if rest == "[]" || !rest.is_empty() {
                        return items;
                    }
                    inside = true;
                }
            }
            continue;
        }
        if matches_re(re_raw_top_key(), line) {
            break;
        }
        if let Some(caps) = re_raw_dash_item().and_then(|r| r.captures(line)) {
            let dash_indent = caps.get(1).map_or(0, |m| utf16_len(m.as_str()));
            let target_indent = match indent_of_dash {
                Some(existing) => existing,
                None => {
                    indent_of_dash = Some(dash_indent);
                    dash_indent
                }
            };
            if dash_indent == target_indent {
                if !cur.is_empty() {
                    let text = cur.join("\n");
                    let name = raw_proxy_read_name(&text);
                    if !name.is_empty() {
                        items.push((name, text));
                    }
                }
                cur = vec![line.to_string()];
                continue;
            }
        }
        if !cur.is_empty() {
            cur.push(line.to_string());
        }
    }
    if !cur.is_empty() {
        let text = cur.join("\n");
        let name = raw_proxy_read_name(&text);
        if !name.is_empty() {
            items.push((name, text));
        }
    }
    items
}

/// Mirrors `RawProxyYaml.renameItem(itemText, newName)`.
pub fn raw_proxy_rename_item(item_text: &str, new_name: &str) -> String {
    let mut lines: Vec<String> = item_text.split('\n').map(|s| s.to_string()).collect();
    for (i, line) in lines.iter_mut().enumerate() {
        if i == 0 {
            if let Some(caps) = re_raw_rename_flow().and_then(|r| r.captures(line)) {
                let prefix = caps.get(1).map_or("", |m| m.as_str());
                let suffix = caps.get(2).map_or("", |m| m.as_str());
                *line = format!("{}name: {}{}", prefix, raw_quote(new_name), suffix);
                break;
            }
        }
        if let Some(caps) = re_raw_rename_block().and_then(|r| r.captures(line)) {
            let prefix = caps.get(1).map_or("", |m| m.as_str());
            *line = format!("{}name: {}", prefix, raw_quote(new_name));
            break;
        }
    }
    lines.join("\n")
}

/// Mirrors `RawProxyYaml.reindent(itemText, target = 2)`.
pub fn raw_proxy_reindent(item_text: &str, target: usize) -> String {
    let lines: Vec<&str> = item_text.split('\n').collect();
    let mut cur: Option<usize> = None;
    for line in &lines {
        if let Some(caps) = re_raw_dash_any().and_then(|r| r.captures(line)) {
            cur = Some(caps.get(1).map_or(0, |m| utf16_len(m.as_str())));
            break;
        }
    }
    let Some(cur_indent) = cur else {
        return item_text.to_string();
    };
    if cur_indent == target {
        return item_text.to_string();
    }
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    if target > cur_indent {
        let pad = " ".repeat(target - cur_indent);
        for line in lines {
            if line.is_empty() {
                out.push(String::new());
            } else {
                out.push(format!("{}{}", pad, line));
            }
        }
    } else {
        let strip = cur_indent - target;
        for line in lines {
            if line.is_empty() {
                out.push(String::new());
                continue;
            }
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < strip && i < bytes.len() && bytes[i] == b' ' {
                i += 1;
            }
            out.push(line[i..].to_string());
        }
    }
    out.join("\n")
}

/// Mirrors `ClashConfigGenerator.rawNameIndex(index, node)`.
pub fn raw_name_index(index: &IndexMap<String, String>, node: &ProxyNodeDto) -> String {
    match node.name.rfind(" (") {
        Some(suffix) if suffix > 0 => {
            let base = &node.name[..suffix];
            if index.contains_key(base) {
                base.to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// Formats the dropped-node notice matching `ClashConfigGenerator.notifyDroppedNodes`.
pub fn notify_dropped_nodes_text(stats: &ProxyDropStatsDto, stage: &str) -> String {
    format!(
        "{}丢弃 {} / {} 个节点：{}",
        stage,
        stats.dropped(),
        stats.total,
        stats.reasons()
    )
}

// ── Main Config Generator ────────────────────────────────────────────────────

/// Mirrors `ClashConfigGenerator.generate(...)`.
pub fn generate(req: &GenerateRequestDto) -> GenerateResponseDto {
    let mut resp = GenerateResponseDto::default();
    let mut warnings: Vec<String> = Vec::new();
    let settings = &req.settings;
    let use_default_routing = req.use_default_routing;

    let mut lines: Vec<String> = Vec::new();

    lines.push(format!("mixed-port: {}", req.mixed_port));
    lines.push(format!("external-controller: 127.0.0.1:{}", req.api_port));
    lines.push(format!("secret: \"{}\"", req.api_secret));
    let mode = if settings.proxy_mode == "global" {
        "global"
    } else if settings.proxy_mode == "direct" {
        "direct"
    } else {
        "rule"
    };
    lines.push(format!("mode: {}", mode));

    let level = js_trim(&settings.core_log_level).to_lowercase();
    let effective_level = match level.as_str() {
        "debug" | "info" | "error" | "silent" => level.as_str(),
        _ => "warning",
    };
    lines.push(format!("log-level: {}", effective_level));
    lines.push(format!(
        "ipv6: {}",
        if req.ipv6_enabled { "true" } else { "false" }
    ));
    lines.push("unified-delay: true".to_string());
    lines.push("tcp-concurrent: true".to_string());
    lines.push("keep-alive-idle: 30".to_string());
    lines.push("keep-alive-interval: 15".to_string());
    lines.push("find-process-mode: \"off\"".to_string());
    lines.push(String::new());

    let block_sites = normalize_domains(&settings.force_block_sites);
    let sub_dns_upstream_policies =
        normalize_dns_upstreams_with_warnings(&req.subscription_dns_upstreams, &req.all_nodes, &mut warnings);

    let policy_pairs: Vec<[String; 2]> = req
        .subscription_dns_policies
        .iter()
        .filter_map(|p| {
            if p.len() >= 2 {
                Some([p[0].clone(), p[1].clone()])
            } else {
                None
            }
        })
        .collect();
    let sub_dns_policies = normalize_dns_policies(&policy_pairs, &req.all_nodes);

    push_dns_section(
        &mut lines,
        req.dns_port,
        req.use_geoip,
        req.ipv6_enabled,
        &block_sites,
        &sub_dns_upstream_policies,
        &sub_dns_policies,
    );

    if settings.sniffing_enabled {
        lines.push("sniffer:".to_string());
        lines.push("  enable: true".to_string());
        lines.push("  override-destination: true".to_string());
        lines.push("  parse-pure-ip: true".to_string());
        lines.push("  force-dns-mapping: true".to_string());
        lines.push("  sniff:".to_string());
        lines.push("    HTTP: {}".to_string());
        lines.push("    TLS: {}".to_string());
        lines.push("    QUIC: {}".to_string());
        lines.push(String::new());
    }

    lines.push("profile:".to_string());
    lines.push("  store-selected: true".to_string());
    lines.push(String::new());

    lines.push("tun:".to_string());
    lines.push(format!(
        "  enable: {}",
        if req.tun_enabled { "true" } else { "false" }
    ));
    lines.push("  stack: mips".to_string());
    lines.push("  dns-hijack:".to_string());
    lines.push("    - any:53".to_string());
    lines.push("  auto-route: false".to_string());
    lines.push("  auto-detect-interface: false".to_string());
    lines.push(format!("  mtu: {}", BASE_MTU));
    lines.push("  congestion-controller: bbr3".to_string());
    lines.push("  udp-timeout: 300".to_string());
    lines.push(String::new());

    // hosts: fixed DoH pre-resolution, suppressed when covered by subscription private DoH policies.
    let mut normalized_hosts: BTreeMap<String, String> = BTreeMap::new();
    for (raw_host, raw_addr) in &req.proxy_hosts {
        let host = normalize_domain(raw_host);
        let address = js_trim(raw_addr);
        if host.is_empty() || !is_valid_ip_address(address) {
            continue;
        }
        let host_slice = [host.clone()];
        let mut covered_by_policy = false;
        for pair in &sub_dns_policies {
            if policy_matches_any(&pair[0], &host_slice) {
                covered_by_policy = true;
                break;
            }
        }
        if !covered_by_policy {
            for up in &sub_dns_upstream_policies {
                if policy_matches_any(&up.suffix, &host_slice) {
                    covered_by_policy = true;
                    break;
                }
            }
        }
        if covered_by_policy {
            continue;
        }
        normalized_hosts.insert(host, address.to_lowercase());
    }
    if !normalized_hosts.is_empty() {
        lines.push("hosts:".to_string());
        for (h, addr) in &normalized_hosts {
            lines.push(format!(
                "  \"{}\": \"{}\"",
                escape_yaml(h),
                escape_yaml(addr)
            ));
        }
        lines.push(String::new());
    }

    // Single-pass drop reason computation for all_nodes.
    let drop_reasons: Vec<&'static str> = req.all_nodes.iter().map(drop_reason_for).collect();
    let drop_stats = count_dropped_nodes_with_reasons(&req.all_nodes, &drop_reasons);
    resp.drop_stats = drop_stats.clone();

    let mut valid_nodes: Vec<ProxyNodeDto> = Vec::new();
    for (node, reason) in req.all_nodes.iter().zip(drop_reasons.iter()) {
        if *reason == DROP_REASON_NONE {
            valid_nodes.push(node.clone());
        }
    }

    if drop_stats.has_drop() {
        let notice = notify_dropped_nodes_text(&drop_stats, "生成配置");
        warnings.push(notice.clone());
        resp.dropped_notice = notice;
    }

    if valid_nodes.is_empty() {
        let tail = if drop_stats.missing_credential > 0 {
            "其中多个节点缺少 password/uuid：本机加密存储未能回填凭据，请到主页「订阅」里刷新后重连。"
        } else {
            "请到主页「订阅」里刷新后重连。"
        };
        resp.ok = false;
        resp.error = format!("没有可用的节点配置：{}。{}", drop_stats.summary(), tail);
        resp.warnings = warnings;
        return resp;
    }

    // Identify selected node in `valid_nodes` BEFORE in-place unique name deduplication
    // (mirrors JS object reference identity across `validNodes` / `staticNodes` / `selectedNode`).
    let selected_valid_idx = valid_nodes
        .iter()
        .position(|n| n == &req.selected_node)
        .unwrap_or(0);

    // Dual-track raw provider plan.
    let provider_plan = plan_raw_providers_with_warnings(
        settings,
        &req.all_nodes,
        &req.active_raw_providers,
        &req.raw_bodies,
        &mut warnings,
    );
    resp.provider_stats = provider_plan.stats.clone();
    let mut raw_passthrough_count: usize = 0;

    let mut covered_sub_ids: HashSet<String> = HashSet::new();
    for entry in &provider_plan.entries {
        covered_sub_ids.insert(entry.subscription_id.clone());
    }

    let mut is_static: Vec<bool> = Vec::with_capacity(valid_nodes.len());
    let mut covered_names: HashSet<String> = HashSet::new();
    for n in &valid_nodes {
        let from_provider =
            !n.subscription_id.is_empty() && covered_sub_ids.contains(&n.subscription_id);
        is_static.push(!from_provider);
        if from_provider {
            covered_names.insert(n.name.clone());
        }
    }

    // Deduplicate only static-emitted proxy names in-place inside `valid_nodes` so both
    // `staticNodes` and `validNodes` observe the renamed `.name` (matching JS shared references).
    let renamed_count = ensure_unique_proxy_names_masked(&mut valid_nodes, &is_static);
    if renamed_count > 0 {
        warnings.push(format!(
            "renamed {} duplicate proxy name(s) to keep the config loadable (mihomo rejects duplicate proxy names)",
            renamed_count
        ));
    }

    let static_indices: Vec<usize> = is_static
        .iter()
        .enumerate()
        .filter_map(|(i, &st)| if st { Some(i) } else { None })
        .collect();

    if static_indices.is_empty() {
        lines.push("proxies: []".to_string());
    } else {
        lines.push("proxies:".to_string());
        let mut raw_by_sub: IndexMap<String, IndexMap<String, String>> = IndexMap::new();
        for &idx in &static_indices {
            let Some(n) = valid_nodes.get(idx) else {
                continue;
            };
            let sub_id = &n.subscription_id;
            if sub_id.is_empty() || raw_by_sub.contains_key(sub_id) {
                continue;
            }
            let body = if req.raw_passthrough_enabled {
                req.raw_bodies.get(sub_id).map(String::as_str).unwrap_or("")
            } else {
                ""
            };
            let mut index: IndexMap<String, String> = IndexMap::new();
            if !body.is_empty() {
                for (name, text) in raw_proxy_extract_proxies(body) {
                    index.insert(name, text);
                }
            }
            raw_by_sub.insert(sub_id.clone(), index);
        }
        for &idx in &static_indices {
            let Some(n) = valid_nodes.get(idx) else {
                continue;
            };
            let mut raw_text: Option<String> = raw_by_sub
                .get(&n.subscription_id)
                .and_then(|idx_map| idx_map.get(&n.name).cloned());
            if raw_text.is_none() {
                if let Some(idx_map) = raw_by_sub.get(&n.subscription_id) {
                    let renamed = raw_name_index(idx_map, n);
                    if !renamed.is_empty() {
                        if let Some(base_text) = idx_map.get(&renamed) {
                            raw_text = Some(raw_proxy_rename_item(base_text, &n.name));
                        }
                    }
                }
            }
            if let Some(rt) = raw_text {
                lines.push(raw_proxy_reindent(&rt, 2));
                raw_passthrough_count += 1;
            } else {
                lines.push(proxy_yaml_line(n));
            }
        }
    }

    if !provider_plan.entries.is_empty() {
        lines.push(String::new());
        lines.push("proxy-providers:".to_string());
        for entry in &provider_plan.entries {
            lines.push(format!("  \"{}\":", escape_yaml(&entry.provider_name)));
            lines.push("    type: file".to_string());
            lines.push(format!(
                "    path: \"{}\"",
                escape_yaml(&entry.provider_path)
            ));
            if RAW_PROVIDER_HEALTH_CHECK_ENABLED {
                lines.push("    health-check:".to_string());
                lines.push("      enable: true".to_string());
                lines.push(format!("      url: \"{}\"", RAW_PROVIDER_HEALTH_CHECK_URL));
                lines.push(format!(
                    "      interval: {}",
                    RAW_PROVIDER_HEALTH_CHECK_INTERVAL
                ));
            }
        }
    }

    resp.raw_passthrough_count = raw_passthrough_count;

    let (group_selected_name, group_selected_id) = valid_nodes
        .get(selected_valid_idx)
        .map(|n| (n.name.clone(), n.id.clone()))
        .unwrap_or_default();
    resp.effective_node_name = group_selected_name.clone();

    // Preserves ClashConfigGenerator.ets lines 558-572 execution order verbatim:
    // `overrideGroups` is empty here and populated during the override section extraction below.
    let override_groups_initial: Vec<ProxyGroupDto> = Vec::new();
    let mut override_group_names: HashSet<String> = HashSet::new();
    for og in &override_groups_initial {
        override_group_names.insert(og.name.clone());
    }
    let mut merged_groups: Vec<ProxyGroupDto> = Vec::new();
    for g in &req.proxy_groups {
        if !override_group_names.contains(&g.name) {
            merged_groups.push(g.clone());
        }
    }
    for og in override_groups_initial {
        merged_groups.push(og);
    }

    let emitted_groups = plan_proxy_groups(&merged_groups, &valid_nodes);
    let selections = parse_proxy_group_selections(&settings.proxy_group_selections);

    lines.push(String::new());
    lines.push("proxy-groups:".to_string());
    lines.push("  - name: \"PROXY\"".to_string());
    lines.push("    type: select".to_string());

    let mut proxy_members: Vec<String> = Vec::new();
    let selected_from_provider = !is_static.get(selected_valid_idx).copied().unwrap_or(false);

    let mut emitted_name_set: HashSet<String> = HashSet::new();
    for g in &emitted_groups {
        emitted_name_set.insert(g.name.clone());
    }
    let preferred_group_name = if !settings.preferred_node_name.is_empty()
        && emitted_name_set.contains(&settings.preferred_node_name)
    {
        settings.preferred_node_name.as_str()
    } else {
        ""
    };
    if !preferred_group_name.is_empty() {
        proxy_members.push(preferred_group_name.to_string());
    }
    if !selected_from_provider {
        proxy_members.push(group_selected_name);
    }
    for group in &emitted_groups {
        proxy_members.push(group.name.clone());
    }
    for &idx in &static_indices {
        if let Some(n) = valid_nodes.get(idx) {
            if n.id != group_selected_id {
                proxy_members.push(n.name.clone());
            }
        }
    }

    if proxy_members.is_empty() {
        lines.push("    proxies: []".to_string());
    } else {
        lines.push("    proxies:".to_string());
        for m in &proxy_members {
            lines.push(format!("      - \"{}\"", escape_yaml(m)));
        }
    }
    if !provider_plan.entries.is_empty() {
        lines.push("    use:".to_string());
        for entry in &provider_plan.entries {
            lines.push(format!("      - \"{}\"", escape_yaml(&entry.provider_name)));
        }
    }

    for group in &emitted_groups {
        let declared_len = group.members.len();
        let mut members: Vec<String> = Vec::with_capacity(declared_len);
        for m in &group.members {
            if !covered_names.contains(m) {
                members.push(m.clone());
            }
        }
        let dropped_by_provider = declared_len.saturating_sub(members.len());
        let gkey = proxy_group_key(group);
        if let Some(selected) = selections.get(&gkey) {
            if let Some(pos) = members.iter().position(|m| m == selected) {
                let item = members.remove(pos);
                members.insert(0, item);
            }
        }

        lines.push(format!("  - name: \"{}\"", escape_yaml(&group.name)));
        lines.push(format!("    type: {}", group.group_type));
        if group.group_type == "url-test"
            || group.group_type == "fallback"
            || group.group_type == "load-balance"
        {
            lines.push(format!("    url: \"{}\"", safe_group_url(&group.url)));
            lines.push(format!(
                "    interval: {}",
                clamp_group_interval(group.interval_sec)
            ));
            if (group.group_type == "url-test" || group.group_type == "load-balance")
                && group.tolerance_ms > 0
            {
                lines.push(format!("    tolerance: {}", group.tolerance_ms.min(60000)));
            }
            let expected_trimmed = js_trim(&group.expected_status);
            if !group.expected_status.is_empty()
                && matches_re(re_expected_status(), expected_trimmed)
            {
                lines.push(format!(
                    "    expected-status: \"{}\"",
                    escape_yaml(expected_trimmed)
                ));
            }
            if group.group_type == "load-balance" {
                lines.push("    strategy: consistent-hashing".to_string());
            }
        }

        let need_use = dropped_by_provider > 0 && !provider_plan.entries.is_empty();
        if members.is_empty() {
            lines.push("    proxies: []".to_string());
        } else {
            lines.push("    proxies:".to_string());
            for member in &members {
                lines.push(format!("      - \"{}\"", escape_yaml(member)));
            }
        }
        if need_use {
            lines.push("    use:".to_string());
            for entry in &provider_plan.entries {
                lines.push(format!("      - \"{}\"", escape_yaml(&entry.provider_name)));
            }
        }
    }

    if use_default_routing && settings.rules_enabled {
        let node_name_set: HashSet<String> =
            valid_nodes.iter().map(|n| n.name.clone()).collect();
        let mut custom_group_names: Vec<String> = Vec::new();
        for rule_set in &settings.custom_rule_sets {
            let target = normalize_rule_target(&rule_set.policy);
            if !target.is_empty()
                && !is_reserved_or_builtin_target(&target)
                && !emitted_name_set.contains(&target)
                && !node_name_set.contains(&target)
                && !custom_group_names.contains(&target)
            {
                custom_group_names.push(target);
            }
        }
        for custom_rule in normalize_custom_rules(&settings.custom_rules) {
            let target = extract_rule_target(&custom_rule);
            if !target.is_empty()
                && !is_reserved_or_builtin_target(&target)
                && !emitted_name_set.contains(&target)
                && !node_name_set.contains(&target)
                && !custom_group_names.contains(&target)
            {
                custom_group_names.push(target);
            }
        }
        for gname in custom_group_names {
            emitted_name_set.insert(gname.clone());
            lines.push(format!("  - name: \"{}\"", escape_yaml(&gname)));
            lines.push("    type: select".to_string());
            lines.push("    proxies:".to_string());
            lines.push("      - \"PROXY\"".to_string());
            for &idx in &static_indices {
                if let Some(n) = valid_nodes.get(idx) {
                    lines.push(format!("      - \"{}\"", escape_yaml(&n.name)));
                }
            }
            lines.push("      - \"DIRECT\"".to_string());
            if !provider_plan.entries.is_empty() {
                lines.push("    use:".to_string());
                for entry in &provider_plan.entries {
                    lines.push(format!("      - \"{}\"", escape_yaml(&entry.provider_name)));
                }
            }
        }
    }

    // YAML override extraction (rules / rule-providers / proxy-groups).
    let mut override_body = String::new();
    let mut override_rule_lines: Vec<String> = Vec::new();
    let mut override_provider_lines: Vec<String> = Vec::new();
    let mut override_groups: Vec<ProxyGroupDto> = Vec::new();

    let override_text = if use_default_routing {
        js_trim(&settings.yaml_override)
    } else {
        ""
    };
    if !override_text.is_empty()
        && validate_yaml_override_with_warnings(override_text, &mut warnings)
    {
        let orules_raw = crate::yaml_merger::extract_section(override_text, "rules");
        let orules = js_trim(&orules_raw);
        if !orules.is_empty() {
            for line in orules.split('\n') {
                let t = js_trim(line);
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some(rest) = t.strip_prefix("- ") {
                    override_rule_lines.push(js_trim(rest).to_string());
                }
            }
        }
        let oprovs_raw = crate::yaml_merger::extract_section(override_text, "rule-providers");
        let oprovs = js_trim(&oprovs_raw);
        if !oprovs.is_empty() {
            for line in oprovs.split('\n') {
                let t = js_trim(line);
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                override_provider_lines.push(line.to_string());
            }
        }
        let ogroups_raw = crate::yaml_merger::extract_section(override_text, "proxy-groups");
        let ogroups = js_trim(&ogroups_raw);
        if !ogroups.is_empty() {
            override_groups = parse_override_proxy_groups(ogroups);
        }
        override_body = if !override_rule_lines.is_empty()
            || !override_provider_lines.is_empty()
            || !override_groups.is_empty()
        {
            let s1 = crate::yaml_merger::remove_section(override_text, "rules");
            let s2 = crate::yaml_merger::remove_section(&s1, "rule-providers");
            let s3 = crate::yaml_merger::remove_section(&s2, "proxy-groups");
            js_trim(&s3).to_string()
        } else {
            override_text.to_string()
        };
    }

    // Unified rule-providers block (hyper-adrules -> customRuleSets -> subscription -> override).
    let mut provider_candidates: Vec<ProviderBlockEntryDto> = Vec::new();
    // 1) hyper-adrules (independent of settings.rules_enabled)
    if settings.hyper_ad_rules_enabled && req.rule_provider_ready {
        provider_candidates.push(ProviderBlockEntryDto {
            name: "hyper-adrules".to_string(),
            key_line: "  hyper-adrules:".to_string(),
            field_lines: vec![
                "    type: http".to_string(),
                "    behavior: domain".to_string(),
                "    format: mrs".to_string(),
                "    interval: 86400".to_string(),
                "    path: ./ruleset/hyper_adrules_ads.mrs".to_string(),
                "    url: \"https://github.com/Lynricsy/HyperADRules/releases/latest/download/hyper_adrules_ads.mrs\"".to_string(),
            ],
        });
    }
    // 2) customRuleSets
    if settings.rules_enabled && !settings.custom_rule_sets.is_empty() {
        for rule_set in &settings.custom_rule_sets {
            provider_candidates.push(ProviderBlockEntryDto {
                name: format!("rs-{}", rule_set.name),
                key_line: format!("  rs-{}:", rule_set.name),
                field_lines: vec![
                    "    type: http".to_string(),
                    format!("    behavior: {}", rule_set.behavior),
                    format!("    format: {}", rule_set.format),
                    format!("    interval: {}", rule_set.interval),
                    format!(
                        "    path: ./ruleset/custom_rs_{}",
                        sanitize_file_key(&rule_set.name)
                    ),
                    format!("    url: \"{}\"", escape_yaml(&rule_set.url)),
                ],
            });
        }
    }
    // 3) subscription rule-providers
    if settings.rules_enabled && !req.subscription_rule_providers.is_empty() {
        let sub_lines: Vec<String> = req
            .subscription_rule_providers
            .split('\n')
            .map(|s| s.to_string())
            .collect();
        let parsed = parse_provider_blocks(&sub_lines);
        if !parsed.orphan_lines.is_empty() {
            warnings.push(format!(
                "subscription rule-providers: {} orphan line(s) before any provider key (dropped)",
                parsed.orphan_lines.len()
            ));
        }
        provider_candidates.extend(parsed.blocks);
    }
    // 4) override rule-providers
    if !override_provider_lines.is_empty() {
        let parsed = parse_provider_blocks(&override_provider_lines);
        if !parsed.orphan_lines.is_empty() {
            warnings.push(format!(
                "override rule-providers: {} orphan line(s) before any provider key (dropped)",
                parsed.orphan_lines.len()
            ));
        }
        provider_candidates.extend(parsed.blocks);
    }

    let mut emitted_provider_keys: HashSet<String> = HashSet::new();
    let mut declared_provider_names: HashSet<String> = HashSet::new();
    let mut final_provider_lines: Vec<String> = Vec::new();
    for block in provider_candidates {
        if emitted_provider_keys.contains(&block.name) {
            warnings.push(format!(
                "duplicate rule-provider \"{}\" dropped (whole block)",
                block.name
            ));
            continue;
        }
        emitted_provider_keys.insert(block.name.clone());
        declared_provider_names.insert(block.name);
        final_provider_lines.push(block.key_line);
        final_provider_lines.extend(block.field_lines);
    }

    if !final_provider_lines.is_empty() {
        lines.push(String::new());
        lines.push("rule-providers:".to_string());
        lines.extend(final_provider_lines);
    }

    lines.push(String::new());
    lines.push("rules:".to_string());

    if settings.hyper_ad_rules_enabled && req.rule_provider_ready {
        lines.push("  - RULE-SET,hyper-adrules,REJECT".to_string());
    }

    if settings.rules_enabled {
        for rule_set in &settings.custom_rule_sets {
            let norm_policy = normalize_rule_target(&rule_set.policy);
            let policy = if !use_default_routing && norm_policy == "PROXY" {
                "MATCH"
            } else if norm_policy.is_empty() {
                "REJECT"
            } else {
                norm_policy.as_str()
            };
            lines.push(format!("  - RULE-SET,rs-{},{}", rule_set.name, policy));
        }
        for custom_rule in normalize_custom_rules(&settings.custom_rules) {
            let upper_rule = custom_rule.to_uppercase();
            if !req.use_geoip
                && (upper_rule.starts_with("GEOIP,") || upper_rule.starts_with("GEOSITE,"))
            {
                continue;
            }
            let emitted = if use_default_routing {
                custom_rule
            } else {
                profile_policy_rule(&custom_rule)
            };
            lines.push(format!("  - {}", emitted));
        }

        let mut group_targets: HashSet<String> = [
            "DIRECT",
            "PROXY",
            "REJECT",
            "REJECT-DROP",
            "PASS",
            "GLOBAL",
            "COMPATIBLE",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
        for g in &emitted_groups {
            group_targets.insert(g.name.clone());
        }
        for name in &emitted_name_set {
            group_targets.insert(name.clone());
        }

        let mut skipped_user_rules: usize = 0;
        for raw_rule in req
            .subscription_rules
            .iter()
            .chain(override_rule_lines.iter())
        {
            let rule_line = strip_rule_list_prefix(raw_rule);
            if rule_line.is_empty() {
                skipped_user_rules += 1;
                continue;
            }
            if !req.use_geoip && rule_line.to_uppercase().starts_with("GEOIP,") {
                skipped_user_rules += 1;
                continue;
            }
            if is_valid_user_rule_line(&rule_line, &declared_provider_names, &group_targets) {
                let normalized = normalize_rule_line(&rule_line);
                if normalized.is_empty() {
                    skipped_user_rules += 1;
                    continue;
                }
                lines.push(format!("  - {}", normalized));
            } else {
                skipped_user_rules += 1;
            }
        }
        resp.skipped_user_rules = skipped_user_rules;
        if skipped_user_rules > 0 {
            warnings.push(format!(
                "skipped {} user rule line(s) (policy target or rule provider not declared)",
                skipped_user_rules
            ));
        }
    }

    let direct_sites = normalize_domains(&settings.force_direct_sites);
    let proxy_sites = normalize_domains(&settings.force_proxy_sites);
    for site in &direct_sites {
        lines.push(format!("  - DOMAIN-SUFFIX,{},DIRECT", site));
    }
    for site in &proxy_sites {
        if !direct_sites.contains(site) {
            lines.push(format!(
                "  - DOMAIN-SUFFIX,{},{}",
                site,
                if use_default_routing {
                    "PROXY"
                } else {
                    "MATCH"
                }
            ));
        }
    }
    for site in &block_sites {
        if !direct_sites.contains(site) {
            lines.push(format!("  - DOMAIN-SUFFIX,{},REJECT", site));
        }
    }

    if use_default_routing && settings.bypass_domestic_apps && req.use_geoip {
        lines.push("  - GEOIP,CN,DIRECT".to_string());
    }
    if use_default_routing && settings.bypass_domestic_apps {
        lines.push("  - DOMAIN-SUFFIX,cn,DIRECT".to_string());
    }
    if use_default_routing {
        lines.push("  - MATCH,PROXY".to_string());
    }

    // YAML override merge (C17 + C18).
    if !override_body.is_empty() {
        let body_lines: Vec<String> = override_body.split('\n').map(|s| s.to_string()).collect();
        let override_blocks = split_top_level_blocks(&body_lines);
        let mut override_keys: Vec<String> = Vec::new();
        let mut override_key_set: HashSet<String> = HashSet::new();
        let mut merged_override_lines: Vec<String> = Vec::new();
        let mut dropped_override_dup: usize = 0;

        for block in override_blocks {
            if block.key.is_empty() {
                merged_override_lines.extend(block.lines);
                continue;
            }
            if override_key_set.contains(&block.key) {
                dropped_override_dup += 1;
                continue;
            }
            if !block_has_content(&block) {
                warnings.push(format!(
                    "yaml override: empty top-level key \"{}\" ignored",
                    block.key
                ));
                continue;
            }
            if !KNOWN_TOP_LEVEL_KEYS.contains(&block.key.as_str()) {
                warnings.push(format!(
                    "yaml override: unknown top-level key \"{}\" kept as-is",
                    block.key
                ));
            }
            override_key_set.insert(block.key.clone());
            override_keys.push(block.key);
            merged_override_lines.extend(block.lines);
        }
        if dropped_override_dup > 0 {
            warnings.push(format!(
                "yaml override: {} duplicate top-level key(s) dropped (first wins)",
                dropped_override_dup
            ));
        }
        lines = strip_top_level_blocks(&lines, &override_keys);
        let normalized_override = normalize_override_booleans(&merged_override_lines);
        lines.push(String::new());
        lines.push("# ---- user override (P2) ----".to_string());
        lines.extend(normalized_override);
    }

    let mut raw_yaml = lines.join("\n");
    raw_yaml.push('\n');
    resp.ok = true;
    resp.yaml = sanitize_control_chars(&raw_yaml);
    resp.warnings = warnings;
    resp
}

// ── DNS Section Builder ──────────────────────────────────────────────────────

fn push_dns_section(
    lines: &mut Vec<String>,
    dns_port: i32,
    use_geoip: bool,
    ipv6_enabled: bool,
    block_sites: &[String],
    sub_dns_upstreams: &[SubDnsUpstreamPolicyDto],
    sub_dns_policies: &[[String; 2]],
) {
    lines.push("dns:".to_string());
    lines.push("  enable: true".to_string());
    lines.push(format!("  listen: 127.0.0.1:{}", dns_port));
    lines.push(format!(
        "  ipv6: {}",
        if ipv6_enabled { "true" } else { "false" }
    ));
    lines.push("  enhanced-mode: fake-ip".to_string());
    lines.push("  cache-algorithm: arc".to_string());
    lines.push("  fake-ip-range: 198.18.0.1/16".to_string());
    if ipv6_enabled {
        lines.push("  fake-ip-range6: fdfe:dcba:9876::/64".to_string());
    }
    lines.push("  default-nameserver:".to_string());
    lines.push("    - 223.5.5.5".to_string());
    lines.push("    - 119.29.29.29".to_string());
    lines.push("  nameserver:".to_string());
    lines.push("    - tls://223.5.5.5:853".to_string());
    lines.push("    - tls://1.12.12.12:853".to_string());
    lines.push("  direct-nameserver:".to_string());
    lines.push("    - tls://223.5.5.5:853".to_string());
    lines.push("    - tls://1.12.12.12:853".to_string());
    lines.push("  direct-nameserver-follow-policy: false".to_string());
    if use_geoip {
        lines.push("  fallback:".to_string());
        lines.push("    - tls://1.1.1.1:853".to_string());
    }
    lines.push("  strategy: prefer_ipv4".to_string());
    lines.push("  disable-cache: false".to_string());
    lines.push("  proxy-server-nameserver:".to_string());
    lines.push("    - tls://223.5.5.5:853".to_string());
    lines.push("    - tls://1.12.12.12:853".to_string());
    lines.push("  nameserver-policy:".to_string());
    lines.push("    \"+.cn\":".to_string());
    lines.push("      - tls://223.5.5.5:853#DIRECT".to_string());
    lines.push("    \"+.com.cn\":".to_string());
    lines.push("      - tls://223.5.5.5:853#DIRECT".to_string());
    lines.push("    \"+.net.cn\":".to_string());
    lines.push("      - tls://223.5.5.5:853#DIRECT".to_string());
    lines.push("    \"+.org.cn\":".to_string());
    lines.push("      - tls://223.5.5.5:853#DIRECT".to_string());
    lines.push("    \"+.gov.cn\":".to_string());
    lines.push("      - tls://223.5.5.5:853#DIRECT".to_string());
    for site in block_sites {
        lines.push(format!("    \"+.{}\": rcode://refused", site));
    }

    let mut used_policy_suffixes: HashSet<String> = [
        "+.cn",
        "+.com.cn",
        "+.net.cn",
        "+.org.cn",
        "+.gov.cn",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    for site in block_sites {
        used_policy_suffixes.insert(format!("+.{}", site));
    }

    let mut policy_servers: IndexMap<String, Vec<String>> = IndexMap::new();
    for up in sub_dns_upstreams {
        if up.suffix.is_empty() || up.servers.is_empty() || used_policy_suffixes.contains(&up.suffix)
        {
            continue;
        }
        let list = policy_servers.entry(up.suffix.clone()).or_default();
        for server in &up.servers {
            if !list.contains(server) && list.len() < 4 {
                list.push(server.clone());
            }
        }
    }
    for pair in sub_dns_policies {
        let suffix = &pair[0];
        let server = &pair[1];
        if suffix.is_empty() || server.is_empty() || used_policy_suffixes.contains(suffix) {
            continue;
        }
        let list = policy_servers.entry(suffix.clone()).or_default();
        if !list.contains(server) {
            list.push(server.clone());
        }
    }

    for (suffix, list) in &policy_servers {
        if list.is_empty() {
            continue;
        }
        used_policy_suffixes.insert(suffix.clone());
        lines.push(format!("    \"{}\":", escape_yaml(suffix)));
        for server in list {
            lines.push(format!("      - \"{}\"", escape_yaml(server)));
        }
    }

    if !policy_servers.is_empty() {
        lines.push("  proxy-server-nameserver-policy:".to_string());
        for (suffix, list) in &policy_servers {
            if list.is_empty() {
                continue;
            }
            lines.push(format!("    \"{}\":", escape_yaml(suffix)));
            for server in list {
                lines.push(format!("      - \"{}\"", escape_yaml(server)));
            }
        }
    }

    lines.push("  fake-ip-filter:".to_string());
    for entry in FAKE_IP_FILTER {
        lines.push(format!("    - \"{}\"", entry));
    }
    lines.push(String::new());
}

// ── YAML Override Validation & Structural Merging ────────────────────────────

fn validate_yaml_override_with_warnings(text: &str, warnings: &mut Vec<String>) -> bool {
    if utf16_len(text) > 8 * 1024 {
        warnings.push(
            "yaml override rejected: exceeds 8KB limit (whole override ignored)".to_string(),
        );
        return false;
    }
    let mut rejected: Vec<String> = Vec::new();
    for line in text.split('\n') {
        if let Some(caps) = re_blocked_override().and_then(|r| r.captures(js_trim(line))) {
            if let Some(m) = caps.get(1) {
                rejected.push(m.as_str().to_string());
            }
        }
    }
    if !rejected.is_empty() {
        warnings.push(format!(
            "yaml override rejected: blocked top-level key(s) {} — the whole override is ignored",
            rejected.join(", ")
        ));
        return false;
    }
    true
}

/// Mirrors `ClashConfigGenerator.validateYamlOverride(text)`.
pub fn validate_yaml_override(text: &str) -> bool {
    let mut ignored = Vec::new();
    validate_yaml_override_with_warnings(text, &mut ignored)
}

fn strip_rule_list_prefix(raw: &str) -> String {
    let mut text = js_trim(raw);
    while text.starts_with("- ") || text == "-" {
        text = if let Some(rest) = text.strip_prefix("- ") {
            js_trim(rest)
        } else {
            ""
        };
    }
    text.to_string()
}

/// Mirrors `ClashConfigGenerator.normalizeRuleLine(rule)`.
pub fn normalize_rule_line(rule: &str) -> String {
    let text = js_trim(rule);
    if text.starts_with("- ") || text == "-" {
        return String::new();
    }
    text.split(',')
        .map(js_trim)
        .collect::<Vec<&str>>()
        .join(",")
}

fn is_valid_user_rule_line(
    rule: &str,
    provider_names: &HashSet<String>,
    group_targets: &HashSet<String>,
) -> bool {
    let text = js_trim(rule);
    if text.is_empty() || utf16_len(text) > 1024 || text.contains('\n') || text.contains('\r') {
        return false;
    }
    let parts: Vec<&str> = text
        .split(',')
        .map(js_trim)
        .filter(|t| !t.is_empty())
        .collect();
    if parts.len() < 2 {
        return false;
    }
    let mut policy = match parts.last() {
        Some(p) => *p,
        None => return false,
    };
    if policy.to_uppercase() == "NO-RESOLVE" && parts.len() >= 3 {
        if let Some(prev) = parts.get(parts.len() - 2) {
            policy = *prev;
        }
    }
    if !group_targets.contains(policy) {
        return false;
    }
    let rule_type = parts[0].to_uppercase();
    if rule_type == "RULE-SET" {
        return parts.len() >= 3 && provider_names.contains(parts[1]);
    }
    true
}

/// Mirrors `ClashConfigGenerator.parseProviderBlocks(lines)`.
pub fn parse_provider_blocks(lines: &[String]) -> ProviderBlockParseResultDto {
    let mut result = ProviderBlockParseResultDto::default();
    for raw in lines {
        let line = raw.replace('\r', "").replace('\t', "  ");
        let body = js_trim(&line);
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(&line);
        let is_key_line = if indent >= 4 {
            false
        } else if indent == 2 {
            true
        } else {
            is_empty_value_key_line(body)
        };
        if is_key_line {
            let name = provider_name_of(body);
            if !name.is_empty() {
                result.blocks.push(ProviderBlockEntryDto {
                    name,
                    key_line: format!("  {}", body),
                    field_lines: Vec::new(),
                });
                continue;
            }
        }
        if let Some(last) = result.blocks.last_mut() {
            last.field_lines.push(format!("    {}", body));
        } else {
            result.orphan_lines.push(format!("    {}", body));
        }
    }
    result
}

/// Mirrors `ClashConfigGenerator.providerBlockKeyNames(lines)`.
pub fn provider_block_key_names(lines: &[String]) -> Vec<String> {
    parse_provider_blocks(lines)
        .blocks
        .into_iter()
        .map(|b| b.name)
        .collect()
}

/// Mirrors `ClashConfigGenerator.normalizeProviderBlock(rawLines)`.
pub fn normalize_provider_block(raw_lines: &[String]) -> Vec<String> {
    let parsed = parse_provider_blocks(raw_lines);
    let mut out = Vec::new();
    for block in parsed.blocks {
        out.push(block.key_line);
        out.extend(block.field_lines);
    }
    out
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn split_key_value_pair(text: &str) -> (&str, &str) {
    let mut quote: Option<char> = None;
    for (i, ch) in text.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == ':' {
            return (&text[..i], &text[i + 1..]);
        }
    }
    ("", "")
}

/// Mirrors `ClashConfigGenerator.splitKeyValue(text)`.
pub fn split_key_value(text: &str) -> Vec<String> {
    let (k, v) = split_key_value_pair(text);
    vec![k.to_string(), v.to_string()]
}

fn unquote_key(text: &str) -> String {
    let mut value = js_trim(text);
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        value = js_trim(&value[1..value.len() - 1]);
    }
    value.to_string()
}

fn strip_yaml_comment(value: &str) -> String {
    let text = js_trim(value);
    if text.starts_with('#') {
        return String::new();
    }
    if let Some(idx) = text.find(" #") {
        return js_trim(&text[..idx]).to_string();
    }
    text.to_string()
}

fn is_empty_value_key_line(text: &str) -> bool {
    let (k, v) = split_key_value_pair(text);
    if js_trim(k).is_empty() {
        return false;
    }
    strip_yaml_comment(v).is_empty()
}

fn provider_name_of(text: &str) -> String {
    let (k, _) = split_key_value_pair(text);
    unquote_key(k)
}

/// Mirrors `ClashConfigGenerator.splitTopLevelBlocks(lines)`.
pub fn split_top_level_blocks(lines: &[String]) -> Vec<YamlTopLevelBlockDto> {
    let mut out: Vec<YamlTopLevelBlockDto> = Vec::new();
    let mut has_block = false;
    for raw in lines {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let indent = leading_spaces(line);
        let trimmed = js_trim(line);
        let mut key = String::new();
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("- ") {
            let (k, _) = split_key_value_pair(trimmed);
            if !js_trim(k).is_empty() {
                key = unquote_key(k);
            }
        }
        if !key.is_empty() {
            out.push(YamlTopLevelBlockDto {
                key,
                lines: vec![line.to_string()],
            });
            has_block = true;
            continue;
        }
        if !has_block {
            out.push(YamlTopLevelBlockDto {
                key: String::new(),
                lines: vec![line.to_string()],
            });
            continue;
        }
        if let Some(last) = out.last_mut() {
            last.lines.push(line.to_string());
        }
    }
    out
}

/// Mirrors `ClashConfigGenerator.stripTopLevelBlocks(lines, keys)`.
pub fn strip_top_level_blocks(lines: &[String], keys: &[String]) -> Vec<String> {
    if keys.is_empty() {
        return lines.to_vec();
    }
    let key_set: HashSet<&str> = keys.iter().map(String::as_str).collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut skipping = false;
    for raw in lines {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let indent = leading_spaces(line);
        let trimmed = js_trim(line);
        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("- ") {
            let (k, _) = split_key_value_pair(trimmed);
            if !js_trim(k).is_empty() {
                let unquoted = unquote_key(k);
                skipping = key_set.contains(unquoted.as_str());
            }
        }
        if !skipping {
            out.push(raw.clone());
        }
    }
    out
}

fn block_has_content(block: &YamlTopLevelBlockDto) -> bool {
    for (i, raw) in block.lines.iter().enumerate() {
        let text = js_trim(raw);
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        if i == 0 {
            let (k, v) = split_key_value_pair(text);
            if !js_trim(k).is_empty() && !strip_yaml_comment(v).is_empty() {
                return true;
            }
            continue;
        }
        return true;
    }
    false
}

/// Mirrors `ClashConfigGenerator.normalizeOverrideBooleans(lines)`.
pub fn normalize_override_booleans(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut stack_keys: Vec<String> = Vec::new();
    let mut stack_indents: Vec<usize> = Vec::new();

    for raw in lines {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = js_trim(line);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push(raw.clone());
            continue;
        }
        let indent = leading_spaces(line);
        while let Some(&top_indent) = stack_indents.last() {
            if top_indent >= indent {
                stack_indents.pop();
                stack_keys.pop();
            } else {
                break;
            }
        }
        if trimmed.starts_with("- ") || trimmed == "-" {
            out.push(raw.clone());
            continue;
        }
        let (raw_key, value_raw) = split_key_value_pair(trimmed);
        let key = unquote_key(raw_key);
        if key.is_empty() {
            out.push(raw.clone());
            continue;
        }
        let path = if stack_keys.is_empty() {
            key.clone()
        } else {
            format!("{}.{}", stack_keys.join("."), key)
        };
        let (value, comment) = split_value_and_comment(value_raw);
        let mut rewritten = raw.clone();
        if OVERRIDE_BOOL_PATHS.contains(&path.as_str()) {
            let bool_text = bool_literal_to_canonical(value);
            if !bool_text.is_empty() {
                let prefix = &line[..indent];
                rewritten = format!("{}{}: {}{}", prefix, js_trim(raw_key), bool_text, comment);
            }
        }
        out.push(rewritten);
        if value.is_empty() {
            stack_keys.push(key);
            stack_indents.push(indent);
        }
    }
    out
}

fn bool_literal_to_canonical(value: &str) -> &'static str {
    let text = js_trim(value);
    if text.is_empty() {
        return "";
    }
    let bytes = text.as_bytes();
    let quoted = bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''));
    if quoted {
        let inner = js_trim(&text[1..text.len() - 1]);
        let lower = inner.to_lowercase();
        if lower == "true" || inner == "1" {
            return "true";
        }
        if lower == "false" || inner == "0" {
            return "false";
        }
        return "";
    }
    let lower = text.to_lowercase();
    if lower == "yes" || lower == "on" || text == "1" {
        return "true";
    }
    if lower == "no" || lower == "off" || text == "0" {
        return "false";
    }
    ""
}

fn split_value_and_comment(value_raw: &str) -> (&str, &str) {
    let mut quote: Option<char> = None;
    let bytes = value_raw.as_bytes();
    for (i, ch) in value_raw.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == '#' && (i == 0 || bytes[i - 1] == b' ') {
            let comment = if i > 0 {
                &value_raw[i - 1..]
            } else {
                &value_raw[i..]
            };
            return (js_trim(&value_raw[..i]), comment);
        }
    }
    (js_trim(value_raw), "")
}

// ── Proxy Group Helpers ──────────────────────────────────────────────────────

/// Mirrors `ClashConfigGenerator.proxyGroupKey(group)`.
pub fn proxy_group_key(group: &ProxyGroupDto) -> String {
    format!("{}\u{0000}{}", group.subscription_id, group.name)
}

fn parse_override_proxy_groups(section: &str) -> Vec<ProxyGroupDto> {
    let mut out: Vec<ProxyGroupDto> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut current: Option<ProxyGroupDto> = None;
    let mut in_proxies = false;

    for raw_line in section.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let t = js_trim(line);
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(caps) = re_override_group_item().and_then(|r| r.captures(t)) {
            if let Some(prev) = current.take() {
                out.push(prev);
            }
            let raw_name = caps.get(1).map_or("", |m| m.as_str());
            let name = unquote_yaml_scalar(raw_name);
            if name.is_empty()
                || name == "PROXY"
                || seen_names.contains(&name)
                || !is_safe_text(&name)
            {
                continue;
            }
            let group = ProxyGroupDto {
                subscription_id: String::new(),
                name: name.clone(),
                ..ProxyGroupDto::default()
            };
            seen_names.insert(name);
            current = Some(group);
            in_proxies = false;
            continue;
        }
        let Some(cur) = current.as_mut() else {
            continue;
        };
        if t == "proxies:" || t.starts_with("proxies:") {
            in_proxies = true;
            continue;
        }
        if let Some(rest) = t.strip_prefix("- ") {
            if in_proxies {
                let member = unquote_yaml_scalar(rest);
                if !member.is_empty() && is_safe_text(&member) && !cur.members.contains(&member) {
                    cur.members.push(member);
                }
            }
            continue;
        }
        in_proxies = false;
        let Some(ci) = t.find(':') else {
            continue;
        };
        if ci == 0 {
            continue;
        }
        let key = js_trim(&t[..ci]).to_lowercase();
        let value = js_trim(&t[ci + 1..]);
        if key == "type" {
            cur.group_type = unquote_yaml_scalar(value).to_lowercase();
        } else if key == "url" {
            cur.url = unquote_yaml_scalar(value);
        } else if key == "interval" || key == "tolerance" {
            if let Ok(n) = value.parse::<f64>() {
                if n.is_finite() && n > 0.0 {
                    let floored = n.floor() as i32;
                    if key == "interval" {
                        cur.interval_sec = floored;
                    } else {
                        cur.tolerance_ms = floored;
                    }
                }
            }
        } else if key == "expected-status" {
            cur.expected_status = unquote_yaml_scalar(value);
        }
    }
    if let Some(last) = current {
        out.push(last);
    }
    out
}

fn unquote_yaml_scalar(value: &str) -> String {
    let mut v = js_trim(value);
    let bytes = v.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        v = js_trim(&v[1..v.len() - 1]);
    }
    v.to_string()
}

/// Mirrors `ClashConfigGenerator.safeGroupUrl(raw)`.
pub fn safe_group_url(raw: &str) -> String {
    let url = js_trim(raw);
    if url.is_empty() || utf16_len(url) > TEST_URL_MAX_LENGTH || !is_safe_text(url) {
        return DEFAULT_TEST_URL.to_string();
    }
    escape_yaml(&latency_test_url_effective(url))
}

/// Mirrors `ClashConfigGenerator.clampGroupInterval(intervalSec)`.
pub fn clamp_group_interval(interval_sec: i32) -> i32 {
    if interval_sec <= 0 {
        return 300;
    }
    interval_sec.clamp(30, 86400)
}

/// Mirrors `ClashConfigGenerator.parseProxyGroupSelections(raw)`.
pub fn parse_proxy_group_selections(raw: &str) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    if raw.is_empty() {
        return out;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return out;
    };
    for (key, value) in map {
        if let Some(s) = value.as_str() {
            if !key.is_empty() && utf16_len(&key) <= 64 * 1024 && is_safe_text(s) {
                out.insert(key, s.to_string());
            }
        }
    }
    out
}

/// Mirrors `ClashConfigGenerator.usesName(nodes, groups, name)`.
pub fn uses_name(nodes: &[ProxyNodeDto], groups: &[ProxyGroupDto], name: &str) -> bool {
    if nodes.iter().any(|n| n.name == name) {
        return true;
    }
    if groups.iter().any(|g| g.name == name) {
        return true;
    }
    name == "PROXY"
}

/// Mirrors `ClashConfigGenerator.planProxyGroups(groups, validNodes)`.
pub fn plan_proxy_groups(
    groups: &[ProxyGroupDto],
    valid_nodes: &[ProxyNodeDto],
) -> Vec<ProxyGroupDto> {
    let supported: HashSet<&str> = ["select", "url-test", "fallback", "load-balance", "relay"]
        .into_iter()
        .collect();
    let mut node_names: HashSet<String> = HashSet::new();
    let mut original_to_display: IndexMap<String, Vec<String>> = IndexMap::new();
    let mut reserved_names: HashSet<String> = HashSet::new();

    for node in valid_nodes {
        node_names.insert(node.name.clone());
        let original = if !node.original_name.is_empty() {
            &node.original_name
        } else {
            &node.name
        };
        let displays = original_to_display.entry(original.clone()).or_default();
        if !displays.contains(&node.name) {
            displays.push(node.name.clone());
        }
        reserved_names.insert(node.name.clone());
        reserved_names.insert(original.clone());
    }

    let mut candidates: Vec<ProxyGroupDto> = Vec::new();
    let mut accepted_names: HashSet<String> = HashSet::new();
    for source in groups {
        let gtype = js_trim(&source.group_type).to_lowercase();
        let name = js_trim(&source.name);
        if !supported.contains(gtype.as_str())
            || name.is_empty()
            || name == "PROXY"
            || !is_safe_text(name)
            || reserved_names.contains(name)
            || accepted_names.contains(name)
        {
            continue;
        }
        let item = ProxyGroupDto {
            subscription_id: source.subscription_id.clone(),
            name: name.to_string(),
            group_type: gtype,
            members: source.members.clone(),
            url: source.url.clone(),
            interval_sec: source.interval_sec,
            tolerance_ms: source.tolerance_ms,
            expected_status: source.expected_status.clone(),
            ..ProxyGroupDto::default()
        };
        accepted_names.insert(item.name.clone());
        candidates.push(item);
    }

    // Fixed-point grounding iteration: only groups that can transitively reach a real node survive.
    let mut grounded_names: HashSet<String> = HashSet::new();
    let mut grounded_order: HashMap<String, usize> = HashMap::new();
    let mut changed = true;
    while changed {
        changed = false;
        for group in &candidates {
            if grounded_names.contains(&group.name) {
                continue;
            }
            let is_relay = group.group_type == "relay";
            for raw_member in &group.members {
                let reaches_node = node_names.contains(raw_member)
                    || original_to_display
                        .get(raw_member)
                        .is_some_and(|d| !d.is_empty());
                let reaches_grounded_group =
                    !is_relay && grounded_names.contains(raw_member) && raw_member != &group.name;
                if reaches_node || reaches_grounded_group {
                    let order = grounded_order.len();
                    grounded_order.insert(group.name.clone(), order);
                    grounded_names.insert(group.name.clone());
                    changed = true;
                    break;
                }
            }
        }
    }

    let mut out: Vec<ProxyGroupDto> = Vec::new();
    for mut group in candidates {
        if !grounded_names.contains(&group.name) {
            continue;
        }
        let is_relay = group.group_type == "relay";
        let group_ord = grounded_order.get(&group.name).copied().unwrap_or(0);
        let mut members: Vec<String> = Vec::new();
        for raw_member in &group.members {
            if let Some(displays) = original_to_display.get(raw_member) {
                for display in displays {
                    if !members.contains(display) {
                        members.push(display.clone());
                    }
                }
            } else if (node_names.contains(raw_member)
                || (!is_relay
                    && grounded_names.contains(raw_member)
                    && raw_member != &group.name
                    && grounded_order.get(raw_member).copied().unwrap_or(0) < group_ord))
                && !members.contains(raw_member)
            {
                members.push(raw_member.clone());
            }
        }
        if members.is_empty() {
            continue;
        }
        group.members = members;
        out.push(group);
    }
    out
}

// ── Custom Rules & Domain Debugging ──────────────────────────────────────────

fn profile_policy_rule(rule: &str) -> String {
    let mut parts: Vec<String> = rule.split(',').map(|s| s.to_string()).collect();
    if parts.is_empty() {
        return String::new();
    }
    let mut index = parts.len() - 1;
    while index > 1 {
        let lower = js_trim(&parts[index]).to_lowercase();
        if lower == "no-resolve" || lower == "src" {
            index -= 1;
        } else {
            break;
        }
    }
    if index >= 1 && js_trim(&parts[index]) == "PROXY" {
        parts[index] = "MATCH".to_string();
    }
    parts.join(",")
}

fn is_builtin_rule_target(raw: &str) -> bool {
    matches!(
        js_trim(raw).to_uppercase().as_str(),
        "DIRECT" | "PROXY" | "REJECT" | "PASS" | "REJECT-DROP"
    )
}

fn is_reserved_or_builtin_target(raw: &str) -> bool {
    matches!(
        js_trim(raw).to_uppercase().as_str(),
        "DIRECT" | "PROXY" | "REJECT" | "PASS" | "PASS-RULE" | "REJECT-DROP" | "GLOBAL" | "COMPATIBLE" | "MATCH"
    )
}

fn is_valid_custom_rule_target(raw: &str) -> bool {
    let trimmed = js_trim(raw);
    let len = utf16_len(trimmed);
    if len == 0 || len > 64 {
        return false;
    }
    for ch in trimmed.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            return false;
        }
        if matches!(ch, '#' | ',' | '"' | '\'' | '\\' | '[' | ']' | '{' | '}' | ':') {
            return false;
        }
    }
    true
}

fn normalize_rule_target(raw: &str) -> String {
    let trimmed = js_trim(raw);
    if trimmed.is_empty() {
        return String::new();
    }
    if is_builtin_rule_target(trimmed) {
        return trimmed.to_uppercase();
    }
    if is_valid_custom_rule_target(trimmed) {
        return trimmed.to_string();
    }
    String::new()
}

fn extract_rule_target(rule: &str) -> String {
    let parts: Vec<&str> = rule.split(',').map(js_trim).collect();
    if parts.len() < 3 {
        return String::new();
    }
    let mut index = parts.len() - 1;
    while index > 1 {
        let lower = parts[index].to_lowercase();
        if lower == "no-resolve" || lower == "src" {
            index -= 1;
        } else {
            break;
        }
    }
    if index >= 2 && index < parts.len() {
        normalize_rule_target(parts[index])
    } else {
        String::new()
    }
}

/// Mirrors `ClashConfigGenerator.normalizeCustomRules(values)`.
pub fn normalize_custom_rules(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in values {
        let rule = js_trim(raw);
        if rule.is_empty() {
            continue;
        }
        if !validate_custom_rule_detailed(rule).is_empty() {
            continue;
        }
        let mut parts: Vec<String> = rule.split(',').map(|s| js_trim(s).to_string()).collect();
        if parts.len() >= 3 {
            parts[0] = parts[0].to_uppercase();
            parts[2] = normalize_rule_target(&parts[2]);
        }
        let normalized = parts.join(",");
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    if out.len() > 500 {
        out.truncate(500);
    }
    out
}

/// Mirrors `ClashConfigGenerator.validateCustomRuleDetailed(rule)`.
pub fn validate_custom_rule_detailed(rule: &str) -> String {
    let trimmed = js_trim(rule);
    if trimmed.is_empty() {
        return "规则为空".to_string();
    }
    if utf16_len(trimmed) > 512 {
        return "规则超过 512 字符".to_string();
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return "规则不能包含换行".to_string();
    }
    if trimmed.contains('#') {
        return "规则不能包含注释符 #".to_string();
    }
    let parts: Vec<&str> = trimmed.split(',').map(js_trim).collect();
    if parts.len() != 3 && parts.len() != 4 {
        return "格式应为 类型,值,策略[,no-resolve]".to_string();
    }
    let allowed_types = [
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "IP-CIDR",
        "IP-CIDR6",
        "GEOIP",
        "GEOSITE",
    ];
    let rule_type = parts[0].to_uppercase();
    if !allowed_types.contains(&rule_type.as_str()) {
        return format!(
            "不支持的规则类型 {}（支持：{}）",
            parts[0],
            allowed_types.join(" / ")
        );
    }
    let value = parts[1];
    if value.is_empty() {
        return "匹配值为空".to_string();
    }
    if rule_type == "DOMAIN" || rule_type == "DOMAIN-SUFFIX" || rule_type == "DOMAIN-KEYWORD" {
        if value.chars().any(char::is_whitespace) || value.contains('"') || value.contains('\'') {
            return "域名值不能包含空白或引号".to_string();
        }
        if rule_type != "DOMAIN-KEYWORD" && value.contains("..") {
            return "域名不能包含连续点号".to_string();
        }
    } else if rule_type == "IP-CIDR" {
        let Some(caps) = re_ipv4_cidr().and_then(|r| r.captures(value)) else {
            return "IPv4 CIDR 应为 a.b.c.d/掩码".to_string();
        };
        for i in 1..=4 {
            let octet = caps
                .get(i)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(256);
            if octet > 255 {
                return "IPv4 地址段超出 0-255".to_string();
            }
        }
        let mask = caps
            .get(5)
            .and_then(|m| m.as_str().parse::<u32>().ok())
            .unwrap_or(33);
        if mask > 32 {
            return "IPv4 掩码超出 0-32".to_string();
        }
    } else if rule_type == "IP-CIDR6" {
        if !matches_re(re_ipv6_cidr(), value) {
            return "IPv6 CIDR 应为 地址/前缀长度".to_string();
        }
        let prefix = value
            .rfind('/')
            .and_then(|pos| value[pos + 1..].parse::<u32>().ok())
            .unwrap_or(129);
        if prefix > 128 {
            return "IPv6 前缀长度超出 0-128".to_string();
        }
    } else if rule_type == "GEOIP" && !matches_re(re_geoip_code(), value) {
        return "GEOIP 值应为国家/地区代码或内置标签（如 CN、US、private）".to_string();
    } else if rule_type == "GEOSITE"
        && (!matches_re(re_geosite_tag(), value)
            || value.contains("..")
            || value.starts_with('@')
            || value.ends_with('@'))
    {
        return "GEOSITE 值应为有效的域名库分类（如 cn、openai、netflix、private）".to_string();
    }

    if !is_builtin_rule_target(parts[2]) && !is_valid_custom_rule_target(parts[2]) {
        return format!(
            "策略 {} 无效（支持 DIRECT / PROXY / REJECT / PASS / REJECT-DROP 或合法策略组名）",
            parts[2]
        );
    }
    if parts.len() == 4 {
        if parts[3] != "no-resolve" {
            return "第四段只支持 no-resolve".to_string();
        }
        if rule_type != "IP-CIDR" && rule_type != "IP-CIDR6" && rule_type != "GEOIP" {
            return "no-resolve 仅对 IP/GEOIP 规则有效".to_string();
        }
    }
    String::new()
}

/// Mirrors `ClashConfigGenerator.debugDomainMatch(domain, rules)`.
pub fn debug_domain_match(domain: &str, rules: &[String]) -> String {
    let host = js_trim(domain).to_lowercase();
    if host.is_empty() {
        return String::new();
    }
    for raw in rules {
        let parts: Vec<&str> = raw.split(',').map(js_trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let rule_type = parts[0].to_uppercase();
        let value = parts[1].to_lowercase();
        let target = normalize_rule_target(parts[2]);
        let target = if target.is_empty() {
            parts[2].to_string()
        } else {
            target
        };
        if rule_type == "DOMAIN" && host == value {
            return format!("DOMAIN,{} → {}", value, target);
        }
        if rule_type == "DOMAIN-SUFFIX"
            && (host == value || host.ends_with(&format!(".{}", value)))
        {
            return format!("DOMAIN-SUFFIX,{} → {}", value, target);
        }
        if rule_type == "DOMAIN-KEYWORD" && host.contains(&value) {
            return format!("DOMAIN-KEYWORD,{} → {}", value, target);
        }
    }
    String::new()
}

// ── Proxy Admission, Drop Ledger & YAML Emission ─────────────────────────────

/// Mirrors `ClashConfigGenerator.dropReasonFor(n)`.
pub fn drop_reason_for(n: &ProxyNodeDto) -> &'static str {
    let proxy_type = n.effective_type();
    if proxy_type == "direct" {
        return if n.name.is_empty() {
            DROP_REASON_MISSING_FIELD
        } else {
            DROP_REASON_NONE
        };
    }
    if proxy_type != "ss"
        && proxy_type != "ssr"
        && proxy_type != "vless"
        && proxy_type != "vmess"
        && proxy_type != "trojan"
        && proxy_type != "hysteria2"
        && !crate::yaml_merger::is_relay_type(&proxy_type)
    {
        return DROP_REASON_UNSUPPORTED_PROTOCOL;
    }

    let text_values: [&str; 22] = [
        &n.name,
        &n.server,
        &n.password,
        &n.method,
        &n.protocol,
        &n.protocol_param,
        &n.obfs,
        &n.obfs_param,
        &n.uuid,
        &n.network,
        &n.servername,
        &n.flow,
        &n.client_fingerprint,
        &n.cert_fingerprint,
        &n.reality_public_key,
        &n.reality_short_id,
        &n.ws_path,
        &n.ws_host,
        &n.grpc_service_name,
        &n.hy_up,
        &n.hy_down,
        &n.alpn_list,
    ];
    for value in text_values {
        if !is_safe_text(value) {
            return DROP_REASON_UNSAFE_TEXT;
        }
    }

    if n.name.is_empty() || n.server.is_empty() {
        return DROP_REASON_MISSING_FIELD;
    }
    if n.port <= 0 || n.port > 65535 {
        return DROP_REASON_INVALID_PORT;
    }
    if proxy_type == "ss" || proxy_type == "ssr" {
        if n.method.is_empty() {
            return DROP_REASON_MISSING_FIELD;
        }
        if n.password.is_empty() {
            return DROP_REASON_MISSING_CREDENTIAL;
        }
    }
    if proxy_type == "ssr" && (n.protocol.is_empty() || n.obfs.is_empty()) {
        return DROP_REASON_MISSING_FIELD;
    }
    if (proxy_type == "vless" || proxy_type == "vmess") && n.uuid.is_empty() {
        return DROP_REASON_MISSING_CREDENTIAL;
    }
    if !n.reality_public_key.is_empty() || !n.reality_short_id.is_empty() {
        if !n.reality_public_key.is_empty()
            && !matches_re(re_reality_public_key(), &n.reality_public_key)
        {
            return DROP_REASON_MISSING_FIELD;
        }
        if !n.reality_short_id.is_empty()
            && !matches_re(re_reality_short_id(), &n.reality_short_id)
        {
            return DROP_REASON_MISSING_FIELD;
        }
    }
    if proxy_type == "trojan" && n.password.is_empty() {
        return DROP_REASON_MISSING_CREDENTIAL;
    }
    if proxy_type == "hysteria2" && n.password.is_empty() {
        return DROP_REASON_MISSING_CREDENTIAL;
    }
    if proxy_type == "tuic" {
        let has_token = has_extra_key(&n.extra_opts, "token");
        let has_v4 = !n.password.is_empty() && !n.uuid.is_empty();
        if !has_token && !has_v4 {
            return DROP_REASON_MISSING_CREDENTIAL;
        }
    }
    if proxy_type == "hysteria" && n.password.is_empty() {
        return DROP_REASON_MISSING_CREDENTIAL;
    }
    if proxy_type == "anytls" && n.password.is_empty() {
        return DROP_REASON_MISSING_CREDENTIAL;
    }
    if n.alter_id < 0 {
        return DROP_REASON_MISSING_FIELD;
    }
    DROP_REASON_NONE
}

fn count_dropped_nodes_with_reasons(
    nodes: &[ProxyNodeDto],
    reasons: &[&'static str],
) -> ProxyDropStatsDto {
    let mut stats = ProxyDropStatsDto {
        total: nodes.len(),
        ..ProxyDropStatsDto::default()
    };
    let mut samples: Vec<String> = Vec::new();
    for (n, &reason) in nodes.iter().zip(reasons.iter()) {
        if reason == DROP_REASON_NONE {
            stats.kept += 1;
            continue;
        }
        if reason == DROP_REASON_UNSUPPORTED_PROTOCOL {
            stats.unsupported_protocol += 1;
        } else if reason == DROP_REASON_UNSAFE_TEXT {
            stats.unsafe_text += 1;
        } else if reason == DROP_REASON_INVALID_PORT {
            stats.invalid_port += 1;
        } else {
            stats.missing_fields += 1;
            if reason == DROP_REASON_MISSING_CREDENTIAL {
                stats.missing_credential += 1;
            }
        }
        if samples.len() < 3 {
            samples.push(if !n.name.is_empty() {
                n.name.clone()
            } else {
                "(未命名)".to_string()
            });
        }
    }
    stats.samples = samples.join("、");
    stats.finalize();
    stats
}

/// Mirrors `ClashConfigGenerator.countDroppedNodes(nodes)`.
pub fn count_dropped_nodes(nodes: &[ProxyNodeDto]) -> ProxyDropStatsDto {
    let reasons: Vec<&'static str> = nodes.iter().map(drop_reason_for).collect();
    count_dropped_nodes_with_reasons(nodes, &reasons)
}

fn plan_raw_providers_with_warnings(
    settings: &AppSettingsDto,
    all_nodes: &[ProxyNodeDto],
    active_providers: &[RawProviderEntryDto],
    raw_bodies: &IndexMap<String, String>,
    warnings: &mut Vec<String>,
) -> RawProviderPlanDto {
    let mut plan = RawProviderPlanDto::default();
    plan.stats.path_mode = RAW_PROVIDER_PATH_MODE.to_string();
    if !settings.use_raw_provider_config {
        plan.stats.enabled = false;
        return plan;
    }
    plan.stats.enabled = true;

    let mut live_subscriptions: HashSet<&str> = HashSet::new();
    let mut owners: HashMap<&str, HashSet<&str>> = HashMap::new();
    for n in all_nodes {
        if !n.subscription_id.is_empty() {
            live_subscriptions.insert(n.subscription_id.as_str());
        }
        if !n.name.is_empty() {
            owners
                .entry(n.name.as_str())
                .or_default()
                .insert(n.subscription_id.as_str());
        }
    }

    let mut conflicted_subs: HashSet<&str> = HashSet::new();
    for n in all_nodes {
        if n.name.is_empty() || n.subscription_id.is_empty() {
            continue;
        }
        if let Some(set) = owners.get(n.name.as_str()) {
            if set.len() > 1 {
                conflicted_subs.insert(n.subscription_id.as_str());
            }
        }
    }

    let mut names: Vec<String> = Vec::new();
    for entry in active_providers {
        plan.stats.candidates += 1;
        if !live_subscriptions.contains(entry.subscription_id.as_str()) {
            plan.stats.orphaned += 1;
            continue;
        }
        if !entry.file_exists {
            plan.stats.missing_files += 1;
            continue;
        }
        if conflicted_subs.contains(entry.subscription_id.as_str()) {
            plan.stats.name_conflicts += 1;
            continue;
        }
        let body = raw_bodies
            .get(&entry.subscription_id)
            .map(String::as_str)
            .unwrap_or("");
        let mut raw_names: HashSet<String> = HashSet::new();
        if !body.is_empty() {
            for (name, _) in raw_proxy_extract_proxies(body) {
                raw_names.insert(name);
            }
        }
        let mut name_mismatch = raw_names.is_empty();
        if !name_mismatch {
            for n in all_nodes {
                if n.subscription_id == entry.subscription_id && !raw_names.contains(&n.name) {
                    name_mismatch = true;
                    break;
                }
            }
        }
        if name_mismatch {
            plan.stats.name_mismatch += 1;
            continue;
        }
        names.push(entry.provider_name.clone());
        plan.entries.push(entry.clone());
    }

    plan.stats.emitted = plan.entries.len();
    plan.stats.provider_names = names.join(",");
    if plan.stats.candidates > plan.stats.emitted {
        warnings.push(format!("raw provider plan: {}", plan.stats.detail()));
    }
    plan
}

/// Mirrors `ClashConfigGenerator.planRawProviders(settings, allNodes)`.
pub fn plan_raw_providers(
    settings: &AppSettingsDto,
    all_nodes: &[ProxyNodeDto],
    active_providers: &[RawProviderEntryDto],
    raw_bodies: &IndexMap<String, String>,
) -> RawProviderPlanDto {
    let mut ignored = Vec::new();
    plan_raw_providers_with_warnings(settings, all_nodes, active_providers, raw_bodies, &mut ignored)
}

fn has_extra_key(extra_opts: &str, key: &str) -> bool {
    if extra_opts.is_empty() {
        return false;
    }
    crate::yaml_merger::parse_extra_opts(extra_opts)
        .iter()
        .any(|pair| pair[0] == key)
}

fn ws_extra_pairs(extra_opts: &str) -> Vec<[String; 2]> {
    let mut out = Vec::new();
    for pair in crate::yaml_merger::parse_extra_opts(extra_opts) {
        let Some(sub) = pair[0].strip_prefix("ws-opts.") else {
            continue;
        };
        if !crate::yaml_merger::is_safe_extra_key(sub) || !is_safe_text(&pair[1]) {
            continue;
        }
        let value = &pair[1];
        if value == "true"
            || value == "false"
            || matches_re(re_numeric_literal(), value)
            || value.starts_with('{')
            || value.starts_with('[')
        {
            out.push([sub.to_string(), sanitize_control_chars(value)]);
        } else {
            out.push([sub.to_string(), format!("\"{}\"", escape_yaml(value))]);
        }
    }
    out
}

fn ensure_unique_proxy_names_masked(nodes: &mut [ProxyNodeDto], mask: &[bool]) -> usize {
    let mut used: HashSet<String> = HashSet::new();
    let mut renamed: usize = 0;
    for (i, n) in nodes.iter_mut().enumerate() {
        if !mask.get(i).copied().unwrap_or(false) {
            continue;
        }
        let base = if !n.name.is_empty() {
            n.name.clone()
        } else {
            "node".to_string()
        };
        let mut candidate = base.clone();
        let mut idx: usize = 2;
        while used.contains(&candidate) {
            candidate = format!("{} {}", base, idx);
            idx += 1;
        }
        if candidate != n.name {
            n.name = candidate.clone();
            renamed += 1;
        }
        used.insert(candidate);
    }
    renamed
}

/// Mirrors `ClashConfigGenerator.ensureUniqueProxyNames(nodes)`.
pub fn ensure_unique_proxy_names(nodes: &mut [ProxyNodeDto]) -> usize {
    let mask = vec![true; nodes.len()];
    ensure_unique_proxy_names_masked(nodes, &mask)
}

/// Mirrors `ClashConfigGenerator.proxyYamlLine(n)`.
pub fn proxy_yaml_line(n: &ProxyNodeDto) -> String {
    if drop_reason_for(n) != DROP_REASON_NONE {
        return String::new();
    }
    let proxy_type = n.effective_type();
    let q = |value: &str| -> String { format!("\"{}\"", escape_yaml(value)) };

    // Verbatim flow-map template fast path.
    if !n.raw_template.is_empty() && is_safe_text(&n.raw_template) {
        let mut raw_parts: Vec<String> = vec![
            format!("name: {}", q(&n.name)),
            sanitize_control_chars(&n.raw_template),
        ];
        if !n.uuid.is_empty() {
            raw_parts.push(format!("uuid: {}", q(&n.uuid)));
        }
        if !n.password.is_empty() {
            raw_parts.push(format!("password: {}", q(&n.password)));
        }
        if !n.protocol_param.is_empty() {
            raw_parts.push(format!("protocol-param: {}", q(&n.protocol_param)));
        }
        if !n.obfs_param.is_empty() {
            let obfs_key = if proxy_type == "hysteria2" {
                "obfs-password"
            } else {
                "obfs-param"
            };
            raw_parts.push(format!("{}: {}", obfs_key, q(&n.obfs_param)));
        }
        if (proxy_type == "vless" || proxy_type == "vmess" || proxy_type == "trojan")
            && n.network == "ws"
            && !n.raw_template.contains("ws-opts")
        {
            let mut ws: Vec<String> = vec!["path: \"/\"".to_string()];
            if !n.servername.is_empty() {
                ws.push(format!("headers: {{Host: {}}}", q(&n.servername)));
            }
            raw_parts.push(format!("ws-opts: {{{}}}", ws.join(", ")));
        }
        return format!("  - {{{}}}", raw_parts.join(", "));
    }

    // Structured fallback path.
    let mut fields: Vec<String> = Vec::new();
    fields.push(format!("name: {}", q(&n.name)));
    fields.push(format!("type: {}", proxy_type));
    if proxy_type != "direct" {
        fields.push(format!("server: {}", q(&n.server)));
        fields.push(format!("port: {}", n.port));
    }
    if proxy_type == "ss" || proxy_type == "ssr" || proxy_type == "vmess" {
        let cipher = if !n.method.is_empty() {
            n.method.as_str()
        } else {
            "auto"
        };
        fields.push(format!("cipher: {}", q(cipher)));
    }
    if proxy_type == "ss"
        || proxy_type == "ssr"
        || proxy_type == "trojan"
        || proxy_type == "hysteria2"
        || (proxy_type != "vless" && proxy_type != "vmess" && !n.password.is_empty())
    {
        fields.push(format!("password: {}", q(&n.password)));
        if proxy_type == "hysteria" {
            fields.push(format!("auth-str: {}", q(&n.password)));
        }
    }
    if proxy_type == "ssr" {
        fields.push(format!("protocol: {}", q(&n.protocol)));
        fields.push(format!("protocol-param: {}", q(&n.protocol_param)));
        fields.push(format!("obfs: {}", q(&n.obfs)));
        fields.push(format!("obfs-param: {}", q(&n.obfs_param)));
    }
    if (proxy_type == "vless" || proxy_type == "vmess" || proxy_type == "tuic")
        && !n.uuid.is_empty()
    {
        fields.push(format!("uuid: {}", q(&n.uuid)));
    }
    if proxy_type == "vmess" {
        fields.push(format!("alterId: {}", n.alter_id));
    }
    if n.udp {
        fields.push("udp: true".to_string());
    }
    if !n.network.is_empty() {
        fields.push(format!("network: {}", q(&n.network)));
    }
    if n.tls {
        fields.push("tls: true".to_string());
    }
    if !n.servername.is_empty() {
        let sni_key = if crate::yaml_merger::uses_sni_key(&proxy_type) {
            "sni"
        } else {
            "servername"
        };
        fields.push(format!("{}: {}", sni_key, q(&n.servername)));
    }
    if n.skip_cert_verify {
        fields.push("skip-cert-verify: true".to_string());
    }
    if !n.flow.is_empty() {
        fields.push(format!("flow: {}", q(&n.flow)));
    }
    if !n.client_fingerprint.is_empty() {
        fields.push(format!(
            "client-fingerprint: {}",
            q(&n.client_fingerprint)
        ));
    }
    if !n.cert_fingerprint.is_empty() {
        fields.push(format!("fingerprint: {}", q(&n.cert_fingerprint)));
    }
    if proxy_type == "hysteria2" {
        if !n.obfs.is_empty() {
            fields.push(format!("obfs: {}", q(&n.obfs)));
        }
        if !n.obfs_param.is_empty() {
            fields.push(format!("obfs-password: {}", q(&n.obfs_param)));
        }
    }
    if proxy_type == "hysteria2" || proxy_type == "hysteria" {
        if !n.hy_up.is_empty() {
            fields.push(format!("up: {}", q(&n.hy_up)));
        }
        if !n.hy_down.is_empty() {
            fields.push(format!("down: {}", q(&n.hy_down)));
        }
        if proxy_type == "hysteria" && !n.obfs.is_empty() {
            fields.push(format!("obfs: {}", q(&n.obfs)));
        }
    }
    if !n.alpn_list.is_empty() && crate::yaml_merger::supports_alpn(&proxy_type) {
        let items: Vec<String> = n
            .alpn_list
            .split(',')
            .filter(|it| !it.is_empty())
            .map(&q)
            .collect();
        if !items.is_empty() {
            fields.push(format!("alpn: [{}]", items.join(", ")));
        }
    }
    if !n.reality_public_key.is_empty() || !n.reality_short_id.is_empty() {
        let mut reality: Vec<String> = Vec::new();
        if !n.reality_public_key.is_empty() {
            reality.push(format!("public-key: {}", q(&n.reality_public_key)));
        }
        if !n.reality_short_id.is_empty() {
            reality.push(format!("short-id: {}", q(&n.reality_short_id)));
        }
        fields.push(format!("reality-opts: {{{}}}", reality.join(", ")));
    }
    if !n.ws_path.is_empty() || !n.ws_host.is_empty() {
        let mut ws: Vec<String> = Vec::new();
        if !n.ws_path.is_empty() {
            ws.push(format!("path: {}", q(&n.ws_path)));
        }
        if !n.ws_host.is_empty() {
            ws.push(format!("headers: {{Host: {}}}", q(&n.ws_host)));
        }
        for pair in ws_extra_pairs(&n.extra_opts) {
            ws.push(format!("{}: {}", pair[0], pair[1]));
        }
        fields.push(format!("ws-opts: {{{}}}", ws.join(", ")));
    } else if n.network == "ws" {
        let mut ws: Vec<String> = vec![format!("path: {}", q("/"))];
        if !n.servername.is_empty() {
            ws.push(format!("headers: {{Host: {}}}", q(&n.servername)));
        }
        fields.push(format!("ws-opts: {{{}}}", ws.join(", ")));
    }
    if !n.grpc_service_name.is_empty() {
        fields.push(format!(
            "grpc-opts: {{grpc-service-name: {}}}",
            q(&n.grpc_service_name)
        ));
    }

    let mut emitted: HashSet<String> = HashSet::new();
    for f in &fields {
        if let Some(ci) = f.find(':') {
            if ci > 0 {
                emitted.insert(js_trim(&f[..ci]).to_string());
            }
        }
    }
    for pair in crate::yaml_merger::parse_extra_opts(&n.extra_opts) {
        let key = pair[0].clone();
        let value = pair[1].clone();
        if emitted.contains(&key)
            || key == "name"
            || key == "type"
            || key == "server"
            || key == "port"
            || !crate::yaml_merger::is_safe_extra_key(&key)
        {
            continue;
        }
        if !is_safe_text(&value) {
            continue;
        }
        if value.starts_with('{')
            || value.starts_with('[')
            || value == "true"
            || value == "false"
            || matches_re(re_numeric_literal(), &value)
        {
            fields.push(format!("{}: {}", key, value));
        } else {
            fields.push(format!("{}: {}", key, q(&value)));
        }
        emitted.insert(key);
    }

    format!("  - {{{}}}", fields.join(", "))
}

// ── DNS Normalization Helpers ────────────────────────────────────────────────

/// Mirrors `ClashConfigGenerator.normalizeNameservers(values)`.
pub fn normalize_nameservers(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in values {
        let value = normalize_nameserver(raw);
        if value.is_empty() || seen.contains(&value) {
            continue;
        }
        if out.len() >= 8 {
            break;
        }
        seen.insert(value.clone());
        out.push(value);
    }
    out
}

/// Mirrors `ClashConfigGenerator.normalizeNameserver(raw)`.
pub fn normalize_nameserver(raw: &str) -> String {
    let value = js_trim(raw);
    if value.is_empty() || utf16_len(value) > 512 {
        return String::new();
    }
    for ch in value.chars() {
        if matches!(
            ch,
            ' ' | '\t' | '\n' | '\r' | '"' | '\'' | '\\' | ',' | '[' | ']' | '{' | '}'
        ) {
            return String::new();
        }
    }
    let lower = value.to_lowercase();
    for scheme in ["https://", "tls://", "quic://", "h3://", "udp://", "tcp://"] {
        if lower.starts_with(scheme) {
            return value.to_string();
        }
    }
    if lower == "system" || lower.starts_with("dhcp://") {
        return value.to_string();
    }
    if matches_re(re_nameserver_ipv4(), value) {
        return value.to_string();
    }
    String::new()
}

fn normalize_dns_upstreams_with_warnings(
    upstreams: &[SubDnsUpstreamDto],
    nodes: &[ProxyNodeDto],
    warnings: &mut Vec<String>,
) -> Vec<SubDnsUpstreamPolicyDto> {
    let mut out: Vec<SubDnsUpstreamPolicyDto> = Vec::new();
    let mut seen_suffix: HashSet<String> = HashSet::new();

    for up in upstreams {
        if up.sub_id.is_empty() || up.servers.is_empty() {
            continue;
        }
        let mut servers: Vec<String> = Vec::new();
        for raw in &up.servers {
            let value = normalize_nameserver(raw);
            if value.is_empty() || servers.contains(&value) || servers.len() >= 4 {
                continue;
            }
            servers.push(value);
        }
        if servers.is_empty() {
            continue;
        }
        let mut suffixes: Vec<String> = Vec::new();
        for node in nodes {
            if node.subscription_id != up.sub_id {
                continue;
            }
            let suffix = entry_domain_suffix(&node.server);
            if suffix.is_empty() || suffixes.contains(&suffix) {
                continue;
            }
            suffixes.push(suffix);
            if suffixes.len() >= 16 {
                break;
            }
        }
        for suffix in suffixes {
            if seen_suffix.contains(&suffix) {
                warnings.push(format!(
                    "dns upstream: suffix {} already bound, drop duplicate",
                    suffix
                ));
                continue;
            }
            seen_suffix.insert(suffix.clone());
            out.push(SubDnsUpstreamPolicyDto {
                suffix,
                servers: servers.clone(),
            });
        }
    }
    out
}

/// Mirrors `ClashConfigGenerator.normalizeDnsUpstreams(upstreams, nodes)`.
pub fn normalize_dns_upstreams(
    upstreams: &[SubDnsUpstreamDto],
    nodes: &[ProxyNodeDto],
) -> Vec<SubDnsUpstreamPolicyDto> {
    let mut ignored = Vec::new();
    normalize_dns_upstreams_with_warnings(upstreams, nodes, &mut ignored)
}

fn entry_domain_suffix(server: &str) -> String {
    let host = normalize_domain(server);
    if host.is_empty() || host.contains(':') {
        return String::new();
    }
    if matches_re(re_plain_ipv4(), &host) {
        return String::new();
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() < 2 {
        return String::new();
    }
    if parts.len() == 2 {
        return host;
    }
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if TWO_LABEL_SUFFIXES.contains(&last2.as_str()) {
        return format!("+.{}", parts[parts.len() - 3..].join("."));
    }
    format!("+.{}", last2)
}

/// Mirrors `ClashConfigGenerator.normalizeDnsPolicies(pairs, nodes)`.
pub fn normalize_dns_policies(pairs: &[[String; 2]], nodes: &[ProxyNodeDto]) -> Vec<[String; 2]> {
    let mut domains: Vec<String> = Vec::new();
    let mut seen_domain: HashSet<String> = HashSet::new();
    for node in nodes {
        let server = js_trim(&node.server).to_lowercase();
        if server.is_empty() || seen_domain.contains(&server) {
            continue;
        }
        seen_domain.insert(server.clone());
        domains.push(server);
    }

    let mut out: Vec<[String; 2]> = Vec::new();
    let mut seen_pair: HashSet<String> = HashSet::new();
    let mut suffix_count: HashMap<String, usize> = HashMap::new();
    for pair in pairs {
        let suffix = normalize_policy_suffix(&pair[0]);
        let server = normalize_nameserver(&pair[1]);
        if suffix.is_empty() || server.is_empty() {
            continue;
        }
        if !policy_matches_any(&suffix, &domains) {
            continue;
        }
        let id = format!("{}\u{0000}{}", suffix, server);
        if seen_pair.contains(&id) {
            continue;
        }
        let count = suffix_count.get(&suffix).copied().unwrap_or(0);
        if count >= 4 {
            continue;
        }
        if out.len() >= 16 {
            break;
        }
        seen_pair.insert(id);
        suffix_count.insert(suffix.clone(), count + 1);
        out.push([suffix, server]);
    }
    out
}

fn normalize_policy_suffix(raw: &str) -> String {
    let lower = js_trim(raw).to_lowercase();
    let (wildcard, value) = if let Some(rest) = lower.strip_prefix("+.") {
        (true, rest)
    } else if let Some(rest) = lower.strip_prefix("*.") {
        (true, rest)
    } else if let Some(rest) = lower.strip_prefix('.') {
        (true, rest)
    } else {
        (false, lower.as_str())
    };
    if value.is_empty() || utf16_len(value) > 253 {
        return String::new();
    }
    for ch in value.chars() {
        if matches!(
            ch,
            ' ' | '\t'
                | '\n'
                | '\r'
                | '"'
                | '\''
                | '\\'
                | ','
                | ':'
                | '#'
                | '['
                | ']'
                | '{'
                | '}'
        ) {
            return String::new();
        }
    }
    if wildcard {
        format!("+.{}", value)
    } else {
        value.to_string()
    }
}

fn policy_matches_any(suffix: &str, domains: &[String]) -> bool {
    let (wildcard, base) = match suffix.strip_prefix("+.") {
        Some(rest) => (true, rest),
        None => (false, suffix),
    };
    let dot_base = if wildcard {
        format!(".{}", base)
    } else {
        String::new()
    };
    for domain in domains {
        if domain == base {
            return true;
        }
        if wildcard && domain.ends_with(&dot_base) {
            return true;
        }
    }
    false
}

fn normalize_domains(values: &[String]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for value in values {
        let domain = normalize_domain(value);
        if !domain.is_empty() && seen.insert(domain.clone()) {
            out.push(domain);
        }
    }
    out
}

fn normalize_domain(value: &str) -> String {
    let mut domain = js_trim(value).to_lowercase();
    while domain.ends_with('.') {
        domain.pop();
    }
    if domain.is_empty()
        || utf16_len(&domain) > 253
        || domain.contains('\n')
        || domain.contains('\r')
        || domain.contains(',')
        || domain.contains(':')
        || domain.contains('#')
        || domain.contains('[')
        || domain.contains(']')
        || domain.contains('{')
        || domain.contains('}')
        || domain.contains('*')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return String::new();
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !matches_re(re_domain_label(), label)
        {
            return String::new();
        }
    }
    domain
}

fn is_valid_ip_address(value: &str) -> bool {
    if value.is_empty()
        || value.contains('\n')
        || value.contains('\r')
        || value.contains('%')
        || value.contains('#')
        || value.contains(',')
        || value.contains(' ')
        || value.contains('\t')
    {
        return false;
    }
    if let Some(caps) = re_plain_ipv4().and_then(|r| r.captures(value)) {
        for i in 1..=4 {
            let part = caps
                .get(i)
                .and_then(|m| m.as_str().parse::<u32>().ok())
                .unwrap_or(256);
            if part > 255 {
                return false;
            }
        }
        return true;
    }
    if !matches_re(re_ipv6_chars(), value) || !value.contains(':') {
        return false;
    }
    let pieces: Vec<&str> = value.split(':').collect();
    if pieces.len() < 3 || pieces.len() > 8 {
        return false;
    }
    let mut empty_runs: usize = 0;
    for (i, &piece) in pieces.iter().enumerate() {
        if piece.is_empty() {
            if i > 0 && pieces[i - 1].is_empty() {
                empty_runs += 1;
            }
        } else if piece.len() > 4 || !matches_re(re_hex_piece(), piece) {
            return false;
        }
    }
    empty_runs <= 1
}

// ── Text Escaping & Sanitization ─────────────────────────────────────────────

fn is_safe_text(value: &str) -> bool {
    utf16_len(value) <= 64 * 1024
        && !value.contains('\n')
        && !value.contains('\r')
        && !value.contains('\u{0000}')
}

/// Mirrors `ClashConfigGenerator.escapeYaml(value)`.
pub fn escape_yaml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let code = ch as u32;
        if ch == '\\' {
            out.push_str("\\\\");
        } else if ch == '"' {
            out.push_str("\\\"");
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if code < 0x20 || code == 0x7f {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Mirrors `ClashConfigGenerator.sanitizeFileKey(name)`.
pub fn sanitize_file_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "unnamed".to_string()
    } else {
        out
    }
}

/// Mirrors `ClashConfigGenerator.sanitizeControlChars(value)`.
pub fn sanitize_control_chars(value: &str) -> String {
    let needs_rewrite = value.chars().any(|ch| {
        let probe = ch as u32;
        probe == 0x09
            || probe == 0x0d
            || (probe < 0x20 && probe != 0x0a)
            || (0x7f..=0x9f).contains(&probe)
    });
    if !needs_rewrite {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let code = ch as u32;
        if code == 0x09 || code == 0x0d {
            out.push(' ');
        } else if code == 0x0a || (0x20..=0x7e).contains(&code) || code >= 0xa0 {
            out.push(ch);
        } else {
            out.push('?');
        }
    }
    out
}

/// Mirrors `ClashConfigGenerator.requiredPorts()`.
pub fn required_ports() -> Vec<i32> {
    vec![1053, 7890]
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn ss_node(id: &str, name: &str, server: &str, port: i32) -> ProxyNodeDto {
        ProxyNodeDto {
            id: id.to_string(),
            name: name.to_string(),
            original_name: name.to_string(),
            server: server.to_string(),
            port,
            method: "aes-256-gcm".to_string(),
            password: "secret".to_string(),
            node_type: "ss".to_string(),
            proxy_type: "ss".to_string(),
            udp: true,
            ..ProxyNodeDto::default()
        }
    }

    fn vless_node(id: &str, name: &str) -> ProxyNodeDto {
        ProxyNodeDto {
            id: id.to_string(),
            name: name.to_string(),
            original_name: name.to_string(),
            server: "edge.example.com".to_string(),
            port: 443,
            node_type: "unknown".to_string(),
            proxy_type: "vless".to_string(),
            uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            udp: true,
            tls: true,
            servername: "sni.example.com".to_string(),
            flow: "xtls-rprx-vision".to_string(),
            client_fingerprint: "chrome".to_string(),
            reality_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            reality_short_id: "01ab23cd".to_string(),
            ..ProxyNodeDto::default()
        }
    }

    #[test]
    fn required_ports_matches() {
        assert_eq!(required_ports(), vec![1053, 7890]);
    }

    #[test]
    fn escape_and_sanitize_control_chars_work() {
        assert_eq!(escape_yaml("a\\b\"c\td\x01\x7f"), "a\\\\b\\\"c\\td??");
        assert_eq!(sanitize_file_key("ad_block-01!@#"), "ad_block-01");
        assert_eq!(sanitize_file_key("中文!!!"), "unnamed");

        let clean = "mixed-port: 7890\nname: 香港01\n";
        assert_eq!(sanitize_control_chars(clean), clean);
        assert_eq!(
            sanitize_control_chars("a\tb\rc\nd\x01e\x7ff\u{0085}g\u{009f}h\u{00a0}i"),
            "a b c\nd?e?f?g?h\u{00a0}i"
        );
    }

    #[test]
    fn drop_reason_for_covers_all_protocols_and_failure_modes() {
        let valid_ss = ss_node("1", "HK-1", "1.2.3.4", 8388);
        assert_eq!(drop_reason_for(&valid_ss), DROP_REASON_NONE);

        let mut direct = ProxyNodeDto {
            name: "直连".to_string(),
            proxy_type: "direct".to_string(),
            ..ProxyNodeDto::default()
        };
        assert_eq!(drop_reason_for(&direct), DROP_REASON_NONE);
        direct.name.clear();
        assert_eq!(drop_reason_for(&direct), DROP_REASON_MISSING_FIELD);

        let bad_proto = ProxyNodeDto {
            name: "x".to_string(),
            server: "1.2.3.4".to_string(),
            port: 443,
            proxy_type: "bad_proto!".to_string(),
            ..ProxyNodeDto::default()
        };
        assert_eq!(
            drop_reason_for(&bad_proto),
            DROP_REASON_UNSUPPORTED_PROTOCOL
        );

        let mut unsafe_node = valid_ss.clone();
        unsafe_node.name = "bad\nname".to_string();
        assert_eq!(drop_reason_for(&unsafe_node), DROP_REASON_UNSAFE_TEXT);

        let mut bad_port = valid_ss.clone();
        bad_port.port = 70000;
        assert_eq!(drop_reason_for(&bad_port), DROP_REASON_INVALID_PORT);

        let mut missing_cred = valid_ss.clone();
        missing_cred.password.clear();
        assert_eq!(drop_reason_for(&missing_cred), DROP_REASON_MISSING_CREDENTIAL);

        let mut bad_reality = vless_node("2", "V-1");
        assert_eq!(drop_reason_for(&bad_reality), DROP_REASON_NONE);
        bad_reality.reality_public_key = "too-short".to_string();
        assert_eq!(drop_reason_for(&bad_reality), DROP_REASON_MISSING_FIELD);

        bad_reality.reality_public_key =
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        bad_reality.reality_short_id = "abc".to_string(); // odd length hex
        assert_eq!(drop_reason_for(&bad_reality), DROP_REASON_MISSING_FIELD);

        let mut tuic_v5 = ProxyNodeDto {
            name: "TUIC5".to_string(),
            server: "t.example.com".to_string(),
            port: 443,
            proxy_type: "tuic".to_string(),
            extra_opts: r#"[["token","tok123"]]"#.to_string(),
            ..ProxyNodeDto::default()
        };
        assert_eq!(drop_reason_for(&tuic_v5), DROP_REASON_NONE);
        tuic_v5.extra_opts.clear();
        assert_eq!(drop_reason_for(&tuic_v5), DROP_REASON_MISSING_CREDENTIAL);

        let anytls = ProxyNodeDto {
            name: "AnyTLS".to_string(),
            server: "a.example.com".to_string(),
            port: 443,
            proxy_type: "anytls".to_string(),
            password: String::new(),
            ..ProxyNodeDto::default()
        };
        assert_eq!(drop_reason_for(&anytls), DROP_REASON_MISSING_CREDENTIAL);

        let stats = count_dropped_nodes(&[valid_ss, bad_proto, bad_port, missing_cred]);
        assert_eq!(stats.total, 4);
        assert_eq!(stats.kept, 1);
        assert_eq!(stats.dropped, 3);
        assert!(stats.has_drop);
        assert_eq!(stats.unsupported_protocol, 1);
        assert_eq!(stats.invalid_port, 1);
        assert_eq!(stats.missing_fields, 1);
        assert_eq!(stats.missing_credential, 1);
        assert!(stats.reasons.contains("其中凭据缺失 1"));
    }

    #[test]
    fn proxy_yaml_line_emits_structured_and_raw_template_and_ws_fallback() {
        let vl = vless_node("1", "VLESS-REALITY");
        let line = proxy_yaml_line(&vl);
        assert!(line.starts_with("  - {name: \"VLESS-REALITY\", type: vless"));
        assert!(line.contains("servername: \"sni.example.com\""));
        assert!(line.contains("client-fingerprint: \"chrome\""));
        assert!(line.contains("reality-opts: {public-key: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\", short-id: \"01ab23cd\"}"));

        // WS fallback when network == "ws" and ws_path/ws_host are empty
        let ws_node = ProxyNodeDto {
            name: "CF-WS".to_string(),
            server: "cf.example.com".to_string(),
            port: 443,
            proxy_type: "vless".to_string(),
            uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            network: "ws".to_string(),
            servername: "edge.trycloudflare.com".to_string(),
            ..ProxyNodeDto::default()
        };
        let ws_line = proxy_yaml_line(&ws_node);
        assert!(ws_line.contains("ws-opts: {path: \"/\", headers: {Host: \"edge.trycloudflare.com\"}}"));

        // Raw template fast path + WS fallback + hysteria2 obfs-password
        let hy2_tpl = ProxyNodeDto {
            name: "HY2".to_string(),
            server: "hy.example.com".to_string(),
            port: 443,
            proxy_type: "hysteria2".to_string(),
            password: "pw".to_string(),
            obfs_param: "obfs-pw".to_string(),
            raw_template: "type: hysteria2, server: hy.example.com, port: 443".to_string(),
            ..ProxyNodeDto::default()
        };
        let hy2_line = proxy_yaml_line(&hy2_tpl);
        assert_eq!(
            hy2_line,
            "  - {name: \"HY2\", type: hysteria2, server: hy.example.com, port: 443, password: \"pw\", obfs-password: \"obfs-pw\"}"
        );

        // Hysteria2 structured uses `sni:` and `alpn:` and `fingerprint:`
        let hy2_struct = ProxyNodeDto {
            name: "HY2S".to_string(),
            server: "hy.example.com".to_string(),
            port: 443,
            proxy_type: "hysteria2".to_string(),
            password: "pw".to_string(),
            servername: "sni.hy.example.com".to_string(),
            cert_fingerprint: "sha256pin".to_string(),
            hy_up: "50 Mbps".to_string(),
            hy_down: "200 Mbps".to_string(),
            alpn_list: "h3,h2".to_string(),
            ..ProxyNodeDto::default()
        };
        let hy2s_line = proxy_yaml_line(&hy2_struct);
        assert!(hy2s_line.contains("sni: \"sni.hy.example.com\""));
        assert!(hy2s_line.contains("fingerprint: \"sha256pin\""));
        assert!(hy2s_line.contains("up: \"50 Mbps\", down: \"200 Mbps\""));
        assert!(hy2s_line.contains("alpn: [\"h3\", \"h2\"]"));
    }

    #[test]
    fn ensure_unique_proxy_names_is_idempotent() {
        let mut nodes = vec![
            ss_node("1", "HK", "1.1.1.1", 443),
            ss_node("2", "HK", "1.1.1.2", 443),
            ss_node("3", "HK", "1.1.1.3", 443),
        ];
        assert_eq!(ensure_unique_proxy_names(&mut nodes), 2);
        assert_eq!(nodes[0].name, "HK");
        assert_eq!(nodes[1].name, "HK 2");
        assert_eq!(nodes[2].name, "HK 3");
        assert_eq!(ensure_unique_proxy_names(&mut nodes), 0);
    }

    #[test]
    fn provider_blocks_parsing_handles_dots_quotes_and_orphans() {
        let input: Vec<String> = vec![
            "    type: orphan".to_string(),
            "  my.provider:".to_string(),
            "    type: http".to_string(),
            "\t\tbehavior: domain".to_string(),
            "  \"quoted.name\":".to_string(),
            "    type: file".to_string(),
        ];
        let parsed = parse_provider_blocks(&input);
        assert_eq!(parsed.orphan_lines, vec!["    type: orphan"]);
        assert_eq!(parsed.blocks.len(), 2);
        assert_eq!(parsed.blocks[0].name, "my.provider");
        assert_eq!(
            parsed.blocks[0].field_lines,
            vec!["    type: http", "    behavior: domain"]
        );
        assert_eq!(parsed.blocks[1].name, "quoted.name");
        assert_eq!(
            provider_block_key_names(&input),
            vec!["my.provider", "quoted.name"]
        );
        assert_eq!(
            normalize_provider_block(&input),
            vec![
                "  my.provider:",
                "    type: http",
                "    behavior: domain",
                "  \"quoted.name\":",
                "    type: file",
            ]
        );
    }

    #[test]
    fn override_validation_block_stripping_and_boolean_normalization() {
        assert!(!validate_yaml_override("tun:\n  enable: false\n"));
        assert!(!validate_yaml_override("proxies:\n  - name: x\n"));
        assert!(validate_yaml_override("allow-lan: \"true\"\ndns:\n  ipv6: 1\n"));

        let lines: Vec<String> = vec![
            "# header".to_string(),
            "allow-lan: \"true\" # inline".to_string(),
            "dns:".to_string(),
            "  ipv6: 1".to_string(),
            "  enable: yes".to_string(),
            "  custom-flag: \"true\"".to_string(),
            "  disable-cache: \"yes\"".to_string(),
            "unknown-section:".to_string(),
            "  enable: \"true\"".to_string(),
        ];
        let norm = normalize_override_booleans(&lines);
        assert_eq!(norm[1], "allow-lan: true # inline");
        assert_eq!(norm[3], "  ipv6: true");
        assert_eq!(norm[4], "  enable: true");
        assert_eq!(norm[5], "  custom-flag: \"true\""); // unknown path untouched
        assert_eq!(norm[6], "  disable-cache: \"yes\""); // quoted yes untouched
        assert_eq!(norm[8], "  enable: \"true\""); // non-whitelisted path untouched

        let blocks = split_top_level_blocks(&lines);
        assert_eq!(blocks[0].key, "");
        assert_eq!(blocks[1].key, "allow-lan");
        assert_eq!(blocks[2].key, "dns");
        assert_eq!(blocks[3].key, "unknown-section");

        let stripped = strip_top_level_blocks(&lines, &["dns".to_string()]);
        assert!(!stripped.iter().any(|l| l.starts_with("dns:")));
        assert!(stripped.iter().any(|l| l.starts_with("unknown-section:")));
    }

    #[test]
    fn custom_rules_validation_normalization_and_debug_match() {
        assert_eq!(validate_custom_rule_detailed("DOMAIN-SUFFIX,google.com,PROXY"), "");
        assert_eq!(
            validate_custom_rule_detailed("IP-CIDR,192.168.1.0/24,DIRECT,no-resolve"),
            ""
        );
        assert!(!validate_custom_rule_detailed("DOMAIN,a.com,PROXY,no-resolve").is_empty());
        assert!(!validate_custom_rule_detailed("IP-CIDR,999.0.0.1/24,DIRECT").is_empty());
        assert_eq!(validate_custom_rule_detailed("GEOSITE,cn,DIRECT"), "");
        assert_eq!(validate_custom_rule_detailed("GEOSITE,anthropic,AI 服务"), "");
        assert_eq!(validate_custom_rule_detailed("GEOSITE,category-ai-!cn,AI 服务"), "");
        assert_eq!(validate_custom_rule_detailed("GEOIP,private,DIRECT,no-resolve"), "");
        assert!(!validate_custom_rule_detailed("GEOSITE,bad tag,DIRECT").is_empty());
        assert!(!validate_custom_rule_detailed("DOMAIN,a.com,Bad:Group").is_empty());

        let norm = normalize_custom_rules(&[
            "  DOMAIN-SUFFIX , google.com , PROXY ".to_string(),
            "DOMAIN-SUFFIX,google.com,PROXY".to_string(),
            "  geosite , anthropic , AI 服务 ".to_string(),
            "INVALID,x".to_string(),
        ]);
        assert_eq!(
            norm,
            vec!["DOMAIN-SUFFIX,google.com,PROXY", "GEOSITE,anthropic,AI 服务"]
        );

        assert_eq!(
            debug_domain_match("www.google.com", &norm),
            "DOMAIN-SUFFIX,google.com → PROXY"
        );
        assert_eq!(debug_domain_match("example.org", &norm), "");
    }

    #[test]
    fn plan_proxy_groups_breaks_cycles_and_filters_relay_groups() {
        let mut n1 = ss_node("1", "HK 2", "1.1.1.1", 443);
        n1.original_name = "HK".to_string();
        let groups = vec![
            ProxyGroupDto {
                name: "PureCycleA".to_string(),
                group_type: "select".to_string(),
                members: vec!["PureCycleB".to_string()],
                ..ProxyGroupDto::default()
            },
            ProxyGroupDto {
                name: "PureCycleB".to_string(),
                group_type: "select".to_string(),
                members: vec!["PureCycleA".to_string()],
                ..ProxyGroupDto::default()
            },
            ProxyGroupDto {
                name: "Auto".to_string(),
                group_type: "url-test".to_string(),
                members: vec!["HK".to_string()],
                url: LEGACY_GSTATIC_HTTP.to_string(),
                interval_sec: 10,
                tolerance_ms: 50,
                ..ProxyGroupDto::default()
            },
            ProxyGroupDto {
                name: "Main".to_string(),
                group_type: "select".to_string(),
                members: vec!["Auto".to_string(), "PureCycleA".to_string()],
                ..ProxyGroupDto::default()
            },
            ProxyGroupDto {
                name: "BadRelay".to_string(),
                group_type: "relay".to_string(),
                members: vec!["Auto".to_string()],
                ..ProxyGroupDto::default()
            },
        ];
        let planned = plan_proxy_groups(&groups, &[n1]);
        assert_eq!(planned.len(), 2);
        assert_eq!(planned[0].name, "Auto");
        assert_eq!(planned[0].members, vec!["HK 2"]);
        assert_eq!(planned[1].name, "Main");
        assert_eq!(planned[1].members, vec!["Auto"]);
        assert_eq!(safe_group_url(&planned[0].url), DEFAULT_TEST_URL);
        assert_eq!(clamp_group_interval(planned[0].interval_sec), 30);
    }

    #[test]
    fn dns_upstreams_and_policies_bind_per_subscription_and_suppress_hosts_pin() {
        let mut n1 = ss_node("1", "A1", "node1.airport.example.com", 443);
        n1.subscription_id = "sub-a".to_string();
        let mut n2 = ss_node("2", "B1", "x.sub.foo.com.cn", 443);
        n2.subscription_id = "sub-b".to_string();

        let ups = normalize_dns_upstreams(
            &[
                SubDnsUpstreamDto {
                    sub_id: "sub-a".to_string(),
                    servers: vec!["https://doh.private.test/dns-query".to_string()],
                },
                SubDnsUpstreamDto {
                    sub_id: "sub-b".to_string(),
                    servers: vec!["114.114.114.114".to_string()],
                },
            ],
            &[n1.clone(), n2.clone()],
        );
        assert_eq!(ups.len(), 2);
        assert_eq!(ups[0].suffix, "+.example.com");
        assert_eq!(ups[1].suffix, "+.foo.com.cn");

        let mut req = GenerateRequestDto {
            selected_node: n1.clone(),
            all_nodes: vec![n1.clone(), n2],
            ipv6_enabled: true,
            ..GenerateRequestDto::default()
        };
        req.proxy_hosts
            .insert("node1.airport.example.com".to_string(), "1.2.3.4".to_string());
        req.proxy_hosts
            .insert("other.host.net".to_string(), "5.6.7.8".to_string());
        req.subscription_dns_upstreams = vec![SubDnsUpstreamDto {
            sub_id: "sub-a".to_string(),
            servers: vec!["https://doh.private.test/dns-query".to_string()],
        }];
        req.settings.hyper_ad_rules_enabled = true;
        req.settings.rules_enabled = false;
        req.settings.force_block_sites = vec!["ads.example.org".to_string()];

        let resp = generate(&req);
        assert!(resp.ok);
        assert!(resp.yaml.contains("ipv6: true\n"));
        assert!(resp.yaml.contains("  ipv6: true\n"));
        assert!(resp.yaml.contains("  fake-ip-range6: fdfe:dcba:9876::/64\n"));
        assert!(resp.yaml.contains("  stack: mips\n"));
        assert!(resp.yaml.contains("  mtu: 1360\n"));
        assert!(resp.yaml.contains("  congestion-controller: bbr3\n"));
        assert!(resp.yaml.contains("  udp-timeout: 300\n"));
        assert!(resp.yaml.contains("  proxy-server-nameserver-policy:\n"));
        // node1.airport.example.com must NOT be pinned in hosts: because covered by private DoH policy
        assert!(!resp.yaml.contains("\"node1.airport.example.com\": \"1.2.3.4\""));
        assert!(resp.yaml.contains("  \"other.host.net\": \"5.6.7.8\"\n"));
        // HyperADRules active even when rulesEnabled == false
        assert!(resp.yaml.contains("  hyper-adrules:\n"));
        assert!(resp.yaml.contains("  - RULE-SET,hyper-adrules,REJECT\n"));
        // Force block site in both DNS nameserver-policy and routing rules
        assert!(resp.yaml.contains("    \"+.ads.example.org\": rcode://refused\n"));
        assert!(resp.yaml.contains("  - DOMAIN-SUFFIX,ads.example.org,REJECT\n"));
    }

    #[test]
    fn generate_rejects_zero_valid_nodes_without_panicking() {
        let mut bad = ss_node("1", "Broken", "1.2.3.4", 443);
        bad.password.clear();
        let req = GenerateRequestDto {
            selected_node: bad.clone(),
            all_nodes: vec![bad],
            ..GenerateRequestDto::default()
        };
        let resp = generate(&req);
        assert!(!resp.ok);
        assert!(resp.yaml.is_empty());
        assert!(resp.error.contains("没有可用的节点配置"));
        assert!(resp.error.contains("本机加密存储未能回填凭据"));
        assert_eq!(resp.drop_stats.missing_credential, 1);
    }

    #[test]
    fn generate_ipv6_off_omits_fake_ip_range6_and_use_default_routing_false_maps_match() {
        let n1 = ss_node("1", "N1", "1.2.3.4", 443);
        let mut req = GenerateRequestDto {
            selected_node: n1.clone(),
            all_nodes: vec![n1],
            ipv6_enabled: false,
            use_geoip: false,
            use_default_routing: false,
            ..GenerateRequestDto::default()
        };
        req.settings.rules_enabled = true;
        req.settings.custom_rules = vec![
            "DOMAIN-SUFFIX,openai.com,PROXY".to_string(),
            "GEOIP,CN,DIRECT".to_string(),
        ];
        req.settings.force_proxy_sites = vec!["claude.ai".to_string()];

        let resp = generate(&req);
        assert!(resp.ok);
        assert!(resp.yaml.contains("ipv6: false\n"));
        assert!(!resp.yaml.contains("fake-ip-range6:"));
        assert!(!resp.yaml.contains("  fallback:\n"));
        assert!(resp.yaml.contains("  - DOMAIN-SUFFIX,openai.com,MATCH\n"));
        assert!(resp.yaml.contains("  - DOMAIN-SUFFIX,claude.ai,MATCH\n"));
        assert!(!resp.yaml.contains("GEOIP,CN,DIRECT"));
        assert!(!resp.yaml.contains("MATCH,PROXY"));
    }
}
