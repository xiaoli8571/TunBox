use concord_engine::MemoryStats;
use concord_proto::types::*;

fn budget((used, limit): (u64, u64)) -> Budget {
    Budget { used, limit }
}

pub fn core_stats(stats: MemoryStats) -> CoreStats {
    let pools = stats.mitm.and_then(|m| m.budgets);
    let capture_bytes = stats.mitm.and_then(|m| m.capture_bytes).map(budget);
    let body_bytes = pools.map(|p| budget(p.body_bytes));
    let detail = stats.detail;
    let leaves = stats.mitm.and_then(|m| m.cached_leaves);
    let providers = detail.and_then(|d| d.providers);
    CoreStats {
        rss: stats.rss,
        process: detail.and_then(|d| d.process).map(|p| ProcessStats {
            rss_anon_bytes: p.rss_anon_bytes,
            rss_file_bytes: p.rss_file_bytes,
            rss_shmem_bytes: p.rss_shmem_bytes,
            physical_footprint_bytes: p.physical_footprint_bytes,
            private_commit_bytes: p.private_commit_bytes,
            native_heap_in_use_bytes: p.native_heap_in_use_bytes,
            native_heap_reserved_bytes: p.native_heap_reserved_bytes,
        }),
        geo: detail.and_then(|d| d.geo).map(|g| GeoStats {
            ip_source_bytes: g.ip_source_bytes.map(|n| n as u64),
            asn_source_bytes: g.asn_source_bytes.map(|n| n as u64),
            site_count: g.sites.map(|(n, _)| n as u64),
            site_estimated_bytes: g.sites.map(|(_, bytes)| bytes),
        }),
        shared_idle_bytes: stats.shared_idle_bytes,
        tailscale: stats
            .tailscale_bytes
            .map(|go_bytes| TailscaleStats { go_bytes }),
        rules: stats.main_table_bytes.map(|bytes| RuleStats {
            main_table_bytes: bytes as u64,
            program_estimated_bytes: stats.program_estimated_bytes.map(|n| n as u64),
            provider_count: providers.map(|(n, _)| n as u64),
            provider_estimated_bytes: providers.map(|(_, bytes)| bytes),
            main_count: detail.and_then(|d| d.main_rules).map(|n| n as u64),
        }),
        mitm: (capture_bytes.is_some() || body_bytes.is_some()).then_some(MitmStats {
            capture_bytes,
            body_bytes,
            cached_leaf_count: leaves.map(|(n, _)| n as u64),
            cached_leaf_der_bytes: leaves.map(|(_, bytes)| bytes as u64),
        }),
        scripts: pools.map(|p| ScriptStats {
            quick_js_slots: budget(p.quick_js_slots),
            quick_js_bytes: budget(p.quick_js_bytes),
            jq_slots: budget(p.jq_slots),
            jq_tree_bytes: budget(p.jq_tree_bytes),
        }),
        connections: detail.map(|d| ConnectionStats {
            open: d.connections.open as u64,
            udp_flows: d.connections.udp_flows as u64,
            nat_slots: d.connections.nat_slots as u64,
            record_estimated_bytes: d.connections.record_bytes,
            udp_state_estimated_bytes: d.connections.udp_state_bytes,
        }),
        dns: detail.and_then(|d| d.dns).map(|dns| DnsStats {
            main_cache: budget(dns.main_cache),
            cache_entries: dns.cache_entries,
            cache_storage_estimated_bytes: dns.cache_storage_bytes,
            fake_ip_v4: dns.fake_ip_v4.map(budget),
            fake_ip_v6: dns.fake_ip_v6.map(budget),
            fake_ip_storage_estimated_bytes: dns.fake_ip_storage_bytes,
        }),
        runtime: detail.map(|d| RuntimeStats {
            workers: d.workers as u64,
            alive_tasks: d.alive_tasks as u64,
            global_queue_depth: d.global_queue_depth as u64,
        }),
        tun: detail.and_then(|d| d.tun).map(|t| TunStats {
            rx_packets: t.rx_packets,
            rx_dropped: t.rx_dropped,
            tx_errors: t.tx_errors,
            tcp_accepted: t.tcp_accepted,
            tcp_refused: t.tcp_refused,
            tcp_active: t.tcp_active as u64,
            udp_packets: t.udp_packets,
            udp_replies: t.udp_replies,
            udp_oversize: t.udp_oversize,
            udp_sessions: t.udp_sessions as u64,
            dns_hijacked: t.dns_hijacked,
            icmp_echo: t.icmp_echo,
        }),
    }
}
