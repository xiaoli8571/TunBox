use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{FindProcessMode, LogLevel, TunnelMode};

dto! {
    /// The order of a change among all changes of state a host keeps.
    pub struct ChangeSeq {
        pub seq: u64,
    }

    pub struct TunState {
        pub enable: bool,
        pub device: String,
        pub auto_route: bool,
        pub auto_detect_interface: bool,
        pub dns_hijack: Vec<String>,
        pub mtu: u32,
    }

    /// The general settings in force. `seq` is the last change reflected here and
    /// in `selections`, so `events.watch` with `state` continues after it.
    pub struct GeneralState {
        pub seq: u64,
        pub port: u16,
        pub socks_port: u16,
        pub redir_port: u16,
        pub tproxy_port: u16,
        pub mixed_port: u16,
        pub allow_lan: bool,
        pub bind_address: String,
        pub lan_allowed_ips: Vec<String>,
        pub lan_disallowed_ips: Vec<String>,
        /// User names only.
        pub authentication: Vec<String>,
        pub skip_auth_prefixes: Vec<String>,
        pub mode: TunnelMode,
        pub log_level: LogLevel,
        pub ipv6: bool,
        pub tcp_concurrent: bool,
        pub unified_delay: bool,
        pub find_process_mode: FindProcessMode,
        pub interface_name: String,
        pub routing_mark: u32,
        pub sniffing: bool,
        pub global_ua: String,
        pub keep_alive_idle: u32,
        pub keep_alive_interval: u32,
        pub disable_keep_alive: bool,
        pub geo_auto_update: bool,
        pub geo_update_interval: u32,
        /// Keyed `mmdb`, `asn` and `geosite`.
        pub geox_url: BTreeMap<String, String>,
        pub tun: TunState,
        /// The pick of each group that has one.
        pub selections: BTreeMap<String, String>,
        /// True while the built-in empty fallback is in force after a rejected apply.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub fell_back: bool,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ChangeOrigin {
    Host,
    Controller,
    /// A fallback group dropped a pick whose node died.
    Core,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum StateChangeKind {
    /// An empty `proxy` clears the pick.
    Selected { group: String, proxy: String },
    /// The settings in force once the change took effect, numbered as the change is.
    General(Box<GeneralState>),
    /// A config apply replaced the picks with the ones it was given.
    Applied,
}
