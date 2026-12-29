use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::cidr::IpCidrSet;
use concord_common::{
    BoxStream, FlowHandler, FlowMeta, IcmpAnswer, Origin, SockOpts, Tasks, UdpFlow, UdpPayload,
    UdpReply,
};
use concord_config::net::IpCidr;
use concord_config::tun::TunConfig;
use concord_net::Sockets;
use concord_platform::Platform;
#[cfg(unix)]
use concord_tun::StartError;
use concord_tun::{
    AddressSets, Congestion, DeviceSource, HandlerSink, IdRange, Prefix, SelfExclusion, Starting,
    TunDeps, TunOptions, TunRunner,
};
use concord_tunnel::Tunnel;

use crate::ResourceProfile;
use tokio::sync::watch;

pub(crate) mod redirect;

use crate::engine::{Engine, GeneralPatch, TunPatch};
use crate::error::Failure;

const DEFAULT_MTU: u32 = 9000;
const DEFAULT_INET4: &str = "198.18.0.1/30";
const DEFAULT_INET6: &str = "fdfe:dcba:9876::1/126";

/// mihomo's order: the core's dials bind past the device before its routes go in, and follow
/// the routing table again only once the routes are gone. Sessions and resolver connections
/// dialled before the device existed are unbound, so its routes would take them in; they are
/// dropped for bound ones.
pub(crate) struct KeepOffDevice {
    pub platform: Arc<dyn Platform>,
    pub sockets: Arc<Sockets>,
    pub tunnel: Tunnel,
    pub auto_detect: bool,
}

impl SelfExclusion for KeepOffDevice {
    fn exclude(&self, device: &str, output_mark: Option<u32>) {
        self.platform
            .set_excluded_interfaces(vec![device.to_string()]);
        self.sockets.set_auto_detect_interface(self.auto_detect);
        self.sockets.set_forced_mark(output_mark.unwrap_or(0));
        if (self.auto_detect || output_mark.is_some())
            && let Some(runtime) = self.tunnel.runtime()
        {
            runtime.outbounds.reset_sessions();
            runtime.outbounds.link_changed();
            runtime.dns.reset_connections();
        }
    }

    fn release(&self) {
        self.sockets.set_auto_detect_interface(false);
        self.sockets.set_forced_mark(0);
        self.platform.set_excluded_interfaces(Vec::new());
    }

    fn dns_published(&self, servers: &[IpAddr]) {
        self.platform.set_tun_dns_servers(servers.to_vec());
        if let Some(runtime) = self.tunnel.runtime() {
            runtime.dns.reset_connections();
        }
    }
}

const PING_WAIT: Duration = Duration::from_secs(10);

/// The tunnel's flows, and the echo requests it cannot see: a request goes to its
/// destination directly and is answered when the destination answers. One for a fake-ip
/// or an address of the device itself is answered by the stack, as mihomo does.
struct TunFlows {
    tunnel: Tunnel,
    tasks: Tasks,
    sockets: Arc<Sockets>,
    device: IpCidrSet,
}

fn device_set(prefixes: impl IntoIterator<Item = Prefix>) -> IpCidrSet {
    prefixes
        .into_iter()
        .map(|prefix| (prefix.addr(), prefix.len()))
        .collect()
}

impl FlowHandler for TunFlows {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        self.tunnel.handle_tcp(meta, stream);
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        self.tunnel.handle_udp(flow, payload, reply);
    }

    fn udp_round(&self, round: &mut dyn FnMut()) {
        self.tunnel.udp_round(round);
    }

    #[cfg(any(unix, windows))]
    fn handle_icmp(&self, dst: IpAddr, message: &[u8], answer: IcmpAnswer) -> bool {
        let fake = self
            .tunnel
            .runtime()
            .is_none_or(|runtime| runtime.dns.is_fake_ip(dst));
        if fake || self.device.contains(dst) {
            return false;
        }
        let sockets = Arc::clone(&self.sockets);
        let message = message.to_vec();
        self.tasks.spawn(async move {
            match sockets
                .ping(dst, &message, &SockOpts::default(), PING_WAIT)
                .await
            {
                Ok(()) => answer(),
                Err(err) => tracing::debug!("[ICMP] {dst} did not answer: {err}"),
            }
        });
        true
    }

    #[cfg(not(any(unix, windows)))]
    fn handle_icmp(&self, _dst: IpAddr, _message: &[u8], _answer: IcmpAnswer) -> bool {
        false
    }
}

fn prefixes(cidrs: &[IpCidr]) -> Vec<Prefix> {
    cidrs
        .iter()
        .filter_map(|cidr| Prefix::new(cidr.addr, cidr.prefix))
        .collect()
}

fn ids<T: Copy + Into<u32>>(ids: &[T]) -> Vec<IdRange> {
    ids.iter().map(|id| IdRange::single((*id).into())).collect()
}

/// `parseTun`: the device takes the first address of the fake-ip range.
pub(crate) fn inet4_of(fake_ip_range: Option<IpCidr>) -> Option<Prefix> {
    match fake_ip_range {
        Some(range) => Prefix::new(range.addr, 30),
        None => Prefix::parse(DEFAULT_INET4),
    }
}

/// A TUN address on a host without IPv6 fails the whole start. Windows keeps `::1` with IPv6
/// disabled, so loopback does not count there; elsewhere `::1` alone can be a host with no link
/// up, which gets IPv6 later. A link-local address counts for the same reason.
pub(crate) fn host_has_ipv6(addrs: &[IpAddr]) -> bool {
    addrs
        .iter()
        .any(|ip| ip.is_ipv6() && !(cfg!(windows) && ip.is_loopback()))
}

pub(crate) fn options_of(
    config: &TunConfig,
    inet4: Option<Prefix>,
    ipv6: bool,
    resources: &ResourceProfile,
) -> TunOptions {
    TunOptions {
        limits: resources.stack_limits(),
        device: Some(config.device.clone()).filter(|device| !device.is_empty()),
        mtu: if config.mtu == 0 {
            DEFAULT_MTU
        } else {
            config.mtu
        },
        inet4_address: inet4.into_iter().collect(),
        inet6_address: Prefix::parse(DEFAULT_INET6)
            .filter(|_| ipv6)
            .into_iter()
            .collect(),
        auto_route: config.auto_route,
        strict_route: config.strict_route,
        route_address: prefixes(&config.route_address),
        route_exclude_address: prefixes(&config.route_exclude_address),
        include_interface: config.include_interface.clone(),
        exclude_interface: config.exclude_interface.clone(),
        include_mac_address: config.include_mac_address.clone(),
        exclude_mac_address: config.exclude_mac_address.clone(),
        include_uid: ids(&config.include_uid),
        exclude_uid: ids(&config.exclude_uid),
        exclude_src_port: ids(&config.exclude_src_port),
        exclude_dst_port: ids(&config.exclude_dst_port),
        dns_hijack: config.dns_hijack.clone(),
        udp_timeout: u64::try_from(config.udp_timeout)
            .ok()
            .filter(|seconds| *seconds > 0)
            .map_or_else(|| TunOptions::default().udp_timeout, Duration::from_secs),
        disable_icmp_forwarding: config.disable_icmp_forwarding,
        ..TunOptions::default()
    }
}

/// `tun.Start`: how to run the descriptor the Android service hands over.
#[cfg(unix)]
pub(crate) fn vpn_options(
    tun: &InheritedTun,
    resources: &ResourceProfile,
) -> Result<(TunOptions, Congestion), InheritedTunError> {
    let mut options = TunOptions {
        limits: resources.stack_limits(),
        device: Some(concord_common::PRODUCT_NAME.to_owned()),
        mtu: tun.mtu.filter(|mtu| *mtu != 0).unwrap_or(DEFAULT_MTU),
        auto_route: false,
        ..TunOptions::default()
    };
    for address in tun.address.iter().map(|address| address.trim()) {
        if address.is_empty() {
            continue;
        }
        let prefix = Prefix::parse(address)
            .ok_or_else(|| InheritedTunError::Address(address.to_string()))?;
        if prefix.addr().is_ipv4() {
            options.inet4_address.push(prefix);
        } else {
            options.inet6_address.push(prefix);
        }
    }
    for server in tun.dns.iter().map(|server| server.trim()) {
        if server.is_empty() {
            continue;
        }
        let ip: std::net::IpAddr = server
            .parse()
            .map_err(|_| InheritedTunError::Dns(server.to_string()))?;
        options
            .dns_hijack
            .push(std::net::SocketAddr::new(ip, 53).to_string());
    }
    let congestion = congestion_of(tun.congestion_controller.as_deref().unwrap_or_default());
    Ok((options, congestion))
}

pub(crate) fn congestion_of(name: &str) -> Congestion {
    let (congestion, exact) = Congestion::parse(name);
    if !exact {
        tracing::warn!("[TUN] congestion controller {name} is not available, using CUBIC");
    }
    congestion
}

#[derive(Default)]
pub(crate) struct Hooks {
    pub exclusion: Option<Arc<dyn SelfExclusion>>,
    pub address_sets: Option<watch::Receiver<AddressSets>>,
}

/// `listener.ReCreateTun` and the Android start share everything but the descriptor.
pub(crate) fn start_runner(
    tunnel: &Tunnel,
    sockets: &Arc<Sockets>,
    options: &TunOptions,
    source: DeviceSource,
    congestion: Congestion,
    hooks: Hooks,
    tasks: Tasks,
) -> Starting {
    let handler: Arc<dyn FlowHandler> = Arc::new(TunFlows {
        tunnel: tunnel.clone(),
        tasks: tasks.clone(),
        sockets: Arc::clone(sockets),
        device: device_set(
            options
                .inet4_address
                .iter()
                .chain(&options.inet6_address)
                .copied(),
        ),
    });
    TunRunner::start(
        options,
        source,
        TunDeps {
            sink: Arc::new(HandlerSink::new(
                handler,
                &options.inbound_name,
                tasks.clone(),
            )),
            dns: Some(tunnel.live_dns()),
            congestion,
            exclusion: hooks.exclusion,
            address_sets: hooks.address_sets,
            tasks,
        },
    )
}

pub(crate) fn announce(runner: &TunRunner) {
    for note in runner.notes() {
        tracing::info!("[TUN] {note}");
    }
    tracing::info!("[TUN] Tun adapter listening at: {}", runner.device_name());
}

/// Why a TUN start a host asked for did not happen.
#[derive(Debug, thiserror::Error)]
pub enum TunStartError {
    #[error("TUN is unavailable: {0}")]
    Unavailable(String),
    #[cfg(unix)]
    #[error("the TUN device did not start: {0}")]
    Request(#[from] InheritedTunError),
    #[cfg(unix)]
    #[error("the TUN device did not start: {0}")]
    Start(#[from] StartError),
    #[error("applying the TUN change failed")]
    Failed(#[from] Failure),
}

/// What in an inherited device's settings cannot be used.
#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum InheritedTunError {
    #[error("invalid tun address {0}")]
    Address(String),
    #[error("invalid tun dns {0}")]
    Dns(String),
}

/// A device the host opened and hands over, with how to run it.
#[cfg(unix)]
pub struct InheritedTun {
    pub mtu: Option<u32>,
    pub address: Vec<String>,
    pub dns: Vec<String>,
    pub congestion_controller: Option<String>,
}

impl Engine {
    /// A host that owns the TUN hands the core a descriptor; otherwise the core opens a device
    /// by name.
    pub fn named_tun_supported(&self) -> bool {
        self.host().tun == crate::TunOwner::Core
    }

    /// Turns TUN on with this device. The commit turns it off again if the device did not come
    /// up, whether or not the caller still waits.
    pub async fn start_named_tun(
        self: &Arc<Self>,
        device: Option<String>,
    ) -> Result<(), TunStartError> {
        let ticket = self.life_ticket()?;
        let (fault_tx, fault_rx) = tokio::sync::oneshot::channel();
        let engine = self.clone();
        let on_committed: crate::OnCommitted = Box::new(move |_| {
            let _ = fault_tx.send(engine.tun_fault());
        });
        let request = GeneralPatch {
            tun: Some(TunPatch {
                enable: true,
                device,
                auto_route: None,
            }),
            ..GeneralPatch::default()
        };
        self.update_with(ticket, Origin::Host, request.into(), Some(on_committed))
            .await?;
        match fault_rx.await {
            Ok(Some(fault)) => Err(TunStartError::Unavailable(fault.message)),
            _ => Ok(()),
        }
    }

    /// Turns off the TUN device the core opened by name.
    pub async fn disable_tun(self: &Arc<Self>) -> Result<(), Failure> {
        self.update(
            GeneralPatch {
                tun: Some(TunPatch {
                    enable: false,
                    device: None,
                    auto_route: None,
                }),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> IpCidr {
        let (addr, prefix) = text.split_once('/').unwrap();
        IpCidr {
            addr: addr.parse().unwrap(),
            prefix: prefix.parse().unwrap(),
        }
    }

    #[test]
    fn the_device_address_comes_from_the_fake_ip_range() {
        assert_eq!(
            inet4_of(Some(cidr("198.18.0.1/16"))),
            Prefix::parse("198.18.0.1/30")
        );
        assert_eq!(
            inet4_of(Some(cidr("28.0.0.1/8"))),
            Prefix::parse("28.0.0.1/30")
        );
        assert_eq!(inet4_of(None), Prefix::parse("198.18.0.1/30"));
    }

    #[test]
    fn the_v6_address_follows_the_ipv6_switch() {
        let config = TunConfig::default();
        assert_eq!(
            options_of(&config, None, true, &ResourceProfile::default()).inet6_address,
            Prefix::parse(DEFAULT_INET6).into_iter().collect::<Vec<_>>()
        );
        assert!(
            options_of(&config, None, false, &ResourceProfile::default())
                .inet6_address
                .is_empty()
        );
    }

    #[test]
    fn the_v6_address_needs_ipv6_on_the_host() {
        let on = |list: &[&str]| {
            let addrs: Vec<IpAddr> = list.iter().map(|ip| ip.parse().unwrap()).collect();
            host_has_ipv6(&addrs)
        };
        assert!(!on(&["127.0.0.1", "192.168.1.2"]));
        assert_eq!(on(&["127.0.0.1", "::1"]), !cfg!(windows));
        assert!(on(&["::1", "fe80::1"]));
        assert!(on(&["::1", "2001:db8::2"]));
    }

    #[test]
    fn mac_filters_reach_the_redirect_options() {
        let config = TunConfig {
            include_mac_address: vec![[1; 6]],
            exclude_mac_address: vec![[2; 6]],
            ..TunConfig::default()
        };
        let options = options_of(&config, None, true, &ResourceProfile::default());
        assert_eq!(options.include_mac_address, config.include_mac_address);
        assert_eq!(options.exclude_mac_address, config.exclude_mac_address);
    }

    #[test]
    fn an_unset_mtu_and_timeout_keep_the_defaults() {
        let options = options_of(
            &TunConfig::default(),
            None,
            true,
            &ResourceProfile::default(),
        );
        assert_eq!(options.mtu, DEFAULT_MTU);
        assert_eq!(options.udp_timeout, TunOptions::default().udp_timeout);
        assert_eq!(options.device, None);
    }

    #[cfg(unix)]
    #[test]
    fn vpn_options_read_what_the_service_sends() {
        let tun = InheritedTun {
            mtu: Some(1480),
            address: vec!["172.19.0.1/30".into(), " fdfe:dcba:9876::1/126".into()],
            dns: vec!["172.19.0.2".into()],
            congestion_controller: Some("bbr".into()),
        };
        let (options, _) = vpn_options(&tun, &ResourceProfile::default()).unwrap();
        assert_eq!(options.mtu, 1480);
        assert_eq!(
            options.inet4_address,
            Prefix::parse("172.19.0.1/30")
                .into_iter()
                .collect::<Vec<_>>()
        );
        assert_eq!(options.inet6_address.len(), 1);
        assert_eq!(options.dns_hijack, vec!["172.19.0.2:53".to_string()]);
        assert!(!options.auto_route);
    }

    #[test]
    fn a_device_gets_the_hosts_stack_limits() {
        let tcp_buffers = Some(concord_tun::TcpBufferCeilings {
            receive: std::num::NonZeroU32::new(300_000).unwrap(),
            send: std::num::NonZeroU32::new(200_000).unwrap(),
        });
        let resources = ResourceProfile {
            tcp_flows: std::num::NonZeroUsize::new(7),
            udp_flows: std::num::NonZeroUsize::new(5),
            tcp_buffers,
            pool_chunks: Some(9),
            ..ResourceProfile::default()
        };
        let limits = concord_tun::StackLimits {
            tcp_flows: std::num::NonZeroUsize::new(7),
            udp_flows: std::num::NonZeroUsize::new(5),
            tcp_buffers,
            pool_chunks: Some(9),
        };
        let opened = options_of(&TunConfig::default(), None, true, &resources);
        assert_eq!(opened.limits, limits);
        #[cfg(unix)]
        {
            let tun = InheritedTun {
                mtu: None,
                address: Vec::new(),
                dns: Vec::new(),
                congestion_controller: None,
            };
            let (handed, _) = vpn_options(&tun, &resources).unwrap();
            assert_eq!(handed.limits, limits);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_bad_vpn_request_is_refused() {
        let bad = |address: &str, dns: &str| {
            let tun = InheritedTun {
                mtu: None,
                address: vec![address.into()],
                dns: vec![dns.into()],
                congestion_controller: None,
            };
            vpn_options(&tun, &ResourceProfile::default()).is_err()
        };
        assert!(bad("nonsense", ""));
        assert!(bad("172.19.0.1/30", "nonsense"));
        assert!(!bad("172.19.0.1/30", "172.19.0.2"));
    }

    #[cfg(unix)]
    #[test]
    fn an_unset_or_zero_vpn_mtu_keeps_the_default() {
        for mtu in [None, Some(0)] {
            let tun = InheritedTun {
                mtu,
                address: Vec::new(),
                dns: Vec::new(),
                congestion_controller: None,
            };
            assert_eq!(
                vpn_options(&tun, &ResourceProfile::default())
                    .unwrap()
                    .0
                    .mtu,
                DEFAULT_MTU
            );
        }
    }

    #[test]
    fn device_set_agrees_with_linear_prefix_scan() {
        let probes: Vec<IpAddr> = [
            "0.0.0.0",
            "198.18.0.0",
            "198.18.0.1",
            "198.18.0.3",
            "198.18.0.4",
            "10.0.0.1",
            "::",
            "::1",
            "::ffff:198.18.0.1",
            "fdfe:dcba:9876::1",
            "fdfe:dcba:9876::3",
            "fdfe:dcba:9876::4",
        ]
        .into_iter()
        .map(|text| text.parse().unwrap())
        .collect();

        let cases: &[&[&str]] = &[
            &[],
            &["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
            &["0.0.0.0/0", "::/0"],
            &["10.0.0.1/32", "fdfe:dcba:9876::1/128"],
            &["198.18.0.1/30", "198.18.0.1/32", "198.18.0.0/24"],
        ];

        for entries in cases {
            let list: Vec<Prefix> = entries
                .iter()
                .map(|text| Prefix::parse(text).unwrap())
                .collect();
            let set = device_set(list.iter().copied());
            for &ip in &probes {
                let linear = list.iter().any(|prefix| prefix.contains(ip));
                assert_eq!(set.contains(ip), linear, "case={entries:?} ip={ip}");
            }
        }
    }
}
