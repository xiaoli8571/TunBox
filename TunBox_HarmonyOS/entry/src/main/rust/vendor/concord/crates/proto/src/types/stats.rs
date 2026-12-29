#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum StatsView {
    Summary,
    Detail,
}

impl<'de> serde::Deserialize<'de> for StatsView {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "summary" => Ok(Self::Summary),
            "detail" => Ok(Self::Detail),
            name => Err(serde::de::Error::unknown_variant(
                name,
                &["summary", "detail"],
            )),
        }
    }
}

dto! {
    #[derive(Default)]
    pub struct CoreStatsParams {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub view: Option<StatsView>,
    }

    #[derive(Default)]
    pub struct CoreStats {
        pub rss: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub process: Option<ProcessStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub geo: Option<GeoStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mitm: Option<MitmStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scripts: Option<ScriptStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub connections: Option<ConnectionStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dns: Option<DnsStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<RuleStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shared_idle_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tailscale: Option<TailscaleStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tun: Option<TunStats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub runtime: Option<RuntimeStats>,
    }

    pub struct ProcessStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rss_anon_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rss_file_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rss_shmem_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub physical_footprint_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub private_commit_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub native_heap_in_use_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub native_heap_reserved_bytes: Option<u64>,
    }

    pub struct GeoStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ip_source_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asn_source_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub site_estimated_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub site_count: Option<u64>,
    }

    pub struct Budget {
        pub used: u64,
        pub limit: u64,
    }

    pub struct MitmStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub capture_bytes: Option<Budget>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub body_bytes: Option<Budget>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cached_leaf_count: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cached_leaf_der_bytes: Option<u64>,
    }

    pub struct ScriptStats {
        pub quick_js_slots: Budget,
        pub quick_js_bytes: Budget,
        pub jq_slots: Budget,
        pub jq_tree_bytes: Budget,
    }

    pub struct ConnectionStats {
        pub open: u64,
        pub udp_flows: u64,
        pub nat_slots: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub record_estimated_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub udp_state_estimated_bytes: Option<u64>,
    }

    pub struct DnsStats {
        pub main_cache: Budget,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cache_entries: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cache_storage_estimated_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fake_ip_v4: Option<Budget>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fake_ip_v6: Option<Budget>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fake_ip_storage_estimated_bytes: Option<u64>,
    }

    pub struct RuleStats {
        pub main_table_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub main_count: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub program_estimated_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider_estimated_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider_count: Option<u64>,
    }

    pub struct TailscaleStats {
        pub go_bytes: u64,
    }

    pub struct TunStats {
        pub rx_packets: u64,
        pub rx_dropped: u64,
        pub tx_errors: u64,
        pub tcp_accepted: u64,
        pub tcp_refused: u64,
        pub tcp_active: u64,
        pub udp_packets: u64,
        pub udp_replies: u64,
        pub udp_oversize: u64,
        pub udp_sessions: u64,
        pub dns_hijacked: u64,
        pub icmp_echo: u64,
    }

    pub struct RuntimeStats {
        pub workers: u64,
        pub alive_tasks: u64,
        pub global_queue_depth: u64,
    }
}
