//! The tiers. Their lists and counts live here rather than in a document, so
//! two runs of the same tier measure the same thing.

use std::time::Duration;

use serde::Serialize;

use crate::cases::{self, Spec};
use crate::load::Workload;

/// Default wait for every bulk TCP flow's first payload byte before opening warmup: 30 s clears
/// the longest observed lossy H2 queue-drain stall (~12 s) with headroom.
pub const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// The representative cases: five protocols, the throughput and latency workloads.
    Quick,
    /// Every protocol and workload, run only when the user asks for it.
    Full,
}

#[derive(Clone, Debug, Serialize)]
pub struct Plan {
    pub tier: Tier,
    #[serde(serialize_with = "names")]
    pub cases: Vec<Spec>,
    pub workloads: Vec<Workload>,
    pub rounds: usize,
    pub warmup: Duration,
    /// Maximum wait for every flow's first payload byte before opening `warmup` (0 disables waiting).
    pub first_byte_timeout: Duration,
    pub duration: Duration,
    /// Pause after each trial, so one trial's TIME_WAIT and GC tail stay out of the next.
    pub gap: Duration,
    pub flows: usize,
    pub crr_conns: usize,
    /// tcp-rr also reports `slow_pct`, the share of transactions slower than this.
    pub rr_slow: Option<Duration>,
    pub crr_concurrency: usize,
    pub page_conns: usize,
    pub udp_size: usize,
    pub udp_window: usize,
    pub idle_conns: usize,
    pub large_proxies: usize,
    pub large_rules: usize,
    /// Non-matching rules in `mitm-route` and `mitm-rewrite`.
    pub mitm_rules: usize,
    /// The size of each remote file a `mitm-modules` module reads from the origin; 0 leaves
    /// them to fail.
    pub mitm_resource_bytes: usize,
    pub tun: bool,
    pub tun_stack: String,
    pub tun_mtu: u32,
    /// The Concord TUN's `congestion-controller`; empty leaves the core's default.
    pub tun_congestion: String,
    /// Start every core afresh for each round of the shared workloads, so the interval covers process starts.
    pub fresh_cores: bool,
    pub count_syscalls: bool,
    pub net_counters: bool,
    pub origin_rate: Option<f64>,
    pub client_rate: Option<f64>,
    /// A load that runs through the same core for the whole of every trial of the others.
    pub background: Option<Workload>,
}

fn names<S: serde::Serializer>(cases: &[Spec], s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(cases.iter().map(|c| c.name))
}

impl Plan {
    pub fn tier(tier: Tier) -> Plan {
        use Workload::*;
        match tier {
            Tier::Quick => Plan {
                tier,
                cases: cases::QUICK.iter().filter_map(|n| cases::find(n)).collect(),
                workloads: vec![TcpDown, TcpUp, TcpRr, TcpCrr, UdpStream, Startup],
                rounds: 5,
                warmup: Duration::from_millis(700),
                first_byte_timeout: DEFAULT_FIRST_BYTE_TIMEOUT,
                duration: Duration::from_secs(3),
                gap: Duration::from_millis(200),
                flows: 4,
                crr_conns: 1500,
                rr_slow: None,
                crr_concurrency: 16,
                page_conns: 16,
                udp_size: 1200,
                udp_window: 64,
                idle_conns: 500,
                large_proxies: 5_000,
                large_rules: 50_000,
                mitm_rules: 100,
                mitm_resource_bytes: 16 << 10,
                tun: false,
                tun_stack: "system".into(),
                tun_mtu: 1500,
                tun_congestion: String::new(),
                fresh_cores: false,
                count_syscalls: false,
                net_counters: false,
                origin_rate: None,
                client_rate: None,
                background: None,
            },
            Tier::Full => Plan {
                tier,
                cases: cases::ALL
                    .iter()
                    .filter(|case| {
                        !matches!(
                            case.name,
                            "ss-gost"
                                | "gost-relay"
                                | "openvpn"
                                | "openvpn-tcp"
                                | "tailscale"
                                | "easytier"
                        ) && !cases::is_mitm(**case)
                    })
                    .copied()
                    .collect(),
                workloads: Workload::ALL
                    .into_iter()
                    .filter(|w| !w.needs_mitm() && !w.on_request())
                    .collect(),
                rounds: 5,
                warmup: Duration::from_secs(1),
                first_byte_timeout: DEFAULT_FIRST_BYTE_TIMEOUT,
                duration: Duration::from_secs(5),
                gap: Duration::from_millis(300),
                flows: 8,
                crr_conns: 3000,
                rr_slow: None,
                crr_concurrency: 32,
                page_conns: 16,
                udp_size: 1200,
                udp_window: 64,
                idle_conns: 2000,
                large_proxies: 20_000,
                large_rules: 200_000,
                mitm_rules: 100,
                mitm_resource_bytes: 16 << 10,
                tun: false,
                tun_stack: "system".into(),
                tun_mtu: 1500,
                tun_congestion: String::new(),
                fresh_cores: false,
                count_syscalls: false,
                net_counters: false,
                origin_rate: None,
                client_rate: None,
                background: None,
            },
        }
    }

    pub fn estimate(&self, cores: usize) -> Duration {
        let stream = self.warmup + self.duration + self.gap + Duration::from_millis(300);
        let mut per_case = Duration::ZERO;
        let mut once = Duration::ZERO;
        for w in &self.workloads {
            let trial = match w {
                Workload::Startup => Duration::from_secs(3),
                Workload::Idle => Duration::from_secs(8),
                Workload::Quiet => self.duration + Duration::from_secs(2),
                Workload::Large => Duration::from_secs(15),
                Workload::TcpCrr | Workload::MitmCrr => Duration::from_secs(3),
                Workload::PageLoad => stream + Duration::from_secs(3),
                _ => stream,
            };
            let warmups = match (w.fresh_core(), self.fresh_cores) {
                (true, _) => 0,
                (false, false) => 1,
                (false, true) => self.rounds as u32,
            };
            let total = trial * (self.rounds as u32 + warmups) * cores as u32;
            if w.per_case() {
                per_case += total;
            } else {
                once += total;
            }
        }
        per_case * self.cases.len() as u32 + once
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tiers_keep_their_workloads() {
        let names = |tier| {
            Plan::tier(tier)
                .workloads
                .into_iter()
                .map(Workload::name)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(Tier::Quick),
            [
                "tcp-down",
                "tcp-up",
                "tcp-rr",
                "tcp-crr",
                "udp-stream",
                "startup"
            ]
        );
        assert_eq!(
            names(Tier::Full),
            [
                "tcp-down",
                "tcp-up",
                "tcp-multi",
                "tcp-rr",
                "tcp-crr",
                "udp-stream",
                "udp-multi",
                "udp-rr",
                "udp-crr",
                "idle",
                "quiet",
                "startup",
                "large"
            ]
        );
    }
}
