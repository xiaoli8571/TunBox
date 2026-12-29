use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

pub use concord_common::{H2WindowLimit, QuicWindowLimit};
pub use concord_config::Platform;
pub use concord_tun::TcpBufferCeilings;

/// What the embedding host's platform lets the core do, and what it does for the core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostProfile {
    /// Which platform's rules a profile is read and reported by, and what `core.hello` names.
    pub platform: Platform,
    pub tun: TunOwner,
    pub loopback_guard: bool,
    pub can_set_clock: bool,
    /// Whether a profile's `mitm` section may run. Where it may not, the section is read and
    /// validated as always and then applied as off.
    pub mitm: bool,
    pub resources: ResourceProfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunOwner {
    /// The core opens the device and a config reload reconciles it.
    Core,
    /// The host's VPN service hands the core a descriptor, and a config reload leaves it alone.
    Host,
}

/// What the core's tables and buffers may grow to. The default is what a process with no
/// memory limit of its own runs with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceProfile {
    /// TCP connections the TUN stack holds at once.
    pub tcp_flows: Option<NonZeroUsize>,
    /// UDP flows the tunnel's NAT holds, and sources the TUN's reply table remembers.
    pub udp_flows: Option<NonZeroUsize>,
    /// Per connection of a userspace TCP stack: the TUN's, and each outbound's that runs one.
    pub tcp_buffers: Option<TcpBufferCeilings>,
    /// Free packet chunks the TUN stack keeps for reuse.
    pub pool_chunks: Option<usize>,
    /// Answers each resolver caches when the profile sets no `cache-max-size`.
    pub dns_cache_entries: Option<NonZeroUsize>,
    /// Send and receive buffer asked for on a UDP socket that carries a tunnel.
    pub udp_socket_buffer: Option<NonZeroUsize>,
    pub events: Option<EventCapacities>,
    /// On the QUIC connections an outbound dials.
    pub quic_windows: Option<QuicWindowLimit>,
    /// On the HTTP/2 sessions a naive outbound dials.
    pub naive_h2_windows: Option<H2WindowLimit>,
    /// On the HTTP/2 connections of an outbound's transport or multiplexer.
    pub h2_windows: Option<H2WindowLimit>,
    /// Set where the system kills the process at a memory limit.
    pub memory: Option<MemoryBudget>,
}

/// What the memory watchdog runs under from the start. The host's `core.options` take precedence
/// over it, and it over the profile's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryBudget {
    pub limit: NonZeroU64,
    /// The watchdog triggers this far below `limit`.
    pub safety_margin: NonZeroU64,
}

const IOS_MEMORY_LIMIT: NonZeroU64 = NonZeroU64::new(44 * 1024 * 1024).unwrap();
const IOS_SAFETY_MARGIN: NonZeroU64 = NonZeroU64::new(6 * 1024 * 1024).unwrap();
const IOS_TCP_FLOWS: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const IOS_UDP_FLOWS: NonZeroUsize = NonZeroUsize::new(4096).unwrap();
const IOS_TCP_RECEIVE_BUFFER: NonZeroU32 = NonZeroU32::new(256 << 10).unwrap();
const IOS_TCP_SEND_BUFFER: NonZeroU32 = NonZeroU32::new(512 << 10).unwrap();
const IOS_POOL_CHUNKS: usize = 8;
const IOS_DNS_CACHE_ENTRIES: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const IOS_STREAM_WINDOW: NonZeroU32 = NonZeroU32::new(1 << 20).unwrap();
const IOS_CONNECTION_WINDOW: NonZeroU32 = NonZeroU32::new(4 << 20).unwrap();

const LOG_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const DNS_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const EVENT_CAPACITY: NonZeroUsize = NonZeroUsize::new(1024).unwrap();
const CONN_CAPACITY: NonZeroUsize = NonZeroUsize::new(8192).unwrap();

/// How many undelivered items one subscription holds before its stream's policy applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventCapacities {
    pub log: NonZeroUsize,
    pub dns: NonZeroUsize,
    pub events: NonZeroUsize,
    /// Opens, closes and counter changes of `connection.watch`, together.
    pub connections: NonZeroUsize,
}

impl Default for EventCapacities {
    fn default() -> Self {
        EventCapacities {
            log: LOG_CAPACITY,
            dns: DNS_CAPACITY,
            events: EVENT_CAPACITY,
            connections: CONN_CAPACITY,
        }
    }
}

impl ResourceProfile {
    pub(crate) fn startup_options(&self) -> concord_common::CoreOptions {
        concord_common::CoreOptions {
            memory_limit: self.memory.map(|memory| memory.limit.get()),
            memory_safety_margin: self.memory.map(|memory| memory.safety_margin.get()),
            ..Default::default()
        }
    }

    pub(crate) fn stack_limits(&self) -> concord_tun::StackLimits {
        concord_tun::StackLimits {
            tcp_flows: self.tcp_flows,
            udp_flows: self.udp_flows,
            tcp_buffers: self.tcp_buffers,
            pool_chunks: self.pool_chunks,
        }
    }
}

impl HostProfile {
    /// A process of the system it was built for, with nothing between it and that system.
    pub fn native() -> Self {
        HostProfile {
            platform: Platform::TARGET,
            tun: TunOwner::Core,
            loopback_guard: true,
            can_set_clock: true,
            mitm: true,
            resources: ResourceProfile::default(),
        }
    }

    /// The core inside an Android app's `VpnService` process.
    pub fn android() -> Self {
        HostProfile {
            platform: Platform::Android,
            tun: TunOwner::Host,
            loopback_guard: false,
            can_set_clock: false,
            mitm: true,
            resources: ResourceProfile::default(),
        }
    }

    /// The core inside a HarmonyOS app's VPN extension process.
    pub fn ohos() -> Self {
        HostProfile {
            platform: Platform::Ohos,
            ..Self::android()
        }
    }

    /// The core inside an iOS Packet Tunnel extension, which the system kills at 50 MiB: what
    /// sing-tun's iOS build limits is limited the same here, and what has no reference there is
    /// held to the share of the memory budget its row in the tunables explains.
    pub fn ios() -> Self {
        let (stream, connection) = (IOS_STREAM_WINDOW, IOS_CONNECTION_WINDOW);
        HostProfile {
            platform: Platform::Ios,
            tun: TunOwner::Host,
            loopback_guard: false,
            can_set_clock: false,
            mitm: false,
            resources: ResourceProfile {
                tcp_flows: Some(IOS_TCP_FLOWS),
                udp_flows: Some(IOS_UDP_FLOWS),
                tcp_buffers: Some(TcpBufferCeilings {
                    receive: IOS_TCP_RECEIVE_BUFFER,
                    send: IOS_TCP_SEND_BUFFER,
                }),
                pool_chunks: Some(IOS_POOL_CHUNKS),
                dns_cache_entries: Some(IOS_DNS_CACHE_ENTRIES),
                quic_windows: Some(QuicWindowLimit { stream, connection }),
                naive_h2_windows: H2WindowLimit::new(stream.get(), connection.get()),
                h2_windows: H2WindowLimit::new(stream.get(), connection.get()),
                memory: Some(MemoryBudget {
                    limit: IOS_MEMORY_LIMIT,
                    safety_margin: IOS_SAFETY_MARGIN,
                }),
                ..ResourceProfile::default()
            },
        }
    }

    pub(crate) fn mitm_section(
        &self,
        mut section: concord_config::MitmDef,
    ) -> concord_config::MitmDef {
        if section.enable && !self.mitm {
            tracing::warn!(
                "this host does not run MITM; the profile's mitm section is applied as off"
            );
            section.enable = false;
        }
        section
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_owns_the_tun_exactly_where_its_platform_says_so() {
        for host in [
            HostProfile::android(),
            HostProfile::ohos(),
            HostProfile::ios(),
        ] {
            assert_eq!(
                host.platform.host_owns_tun(),
                host.tun == TunOwner::Host,
                "{:?}",
                host.platform
            );
        }
    }

    fn ios_h2_windows() -> Option<H2WindowLimit> {
        H2WindowLimit::new(IOS_STREAM_WINDOW.get(), IOS_CONNECTION_WINDOW.get())
    }

    #[test]
    fn the_ios_profile_limits_the_quic_windows() {
        assert_eq!(
            HostProfile::ios().resources.quic_windows,
            Some(QuicWindowLimit {
                stream: IOS_STREAM_WINDOW,
                connection: IOS_CONNECTION_WINDOW,
            })
        );
    }

    #[test]
    fn the_ios_profile_limits_the_naive_h2_windows() {
        let limit = ios_h2_windows();
        assert!(limit.is_some());
        assert_eq!(HostProfile::ios().resources.naive_h2_windows, limit);
    }

    #[test]
    fn the_ios_profile_limits_the_h2_transport_windows() {
        let limit = ios_h2_windows();
        assert!(limit.is_some());
        assert_eq!(HostProfile::ios().resources.h2_windows, limit);
    }

    #[test]
    fn the_ios_profile_limits_what_a_reference_limits_and_leaves_the_rest_alone() {
        let ios = HostProfile::ios();
        assert!(!ios.mitm);
        let resources = &ios.resources;
        assert_eq!(resources.tcp_flows, Some(IOS_TCP_FLOWS));
        assert_eq!(resources.udp_flows, Some(IOS_UDP_FLOWS));
        assert_eq!(resources.pool_chunks, Some(IOS_POOL_CHUNKS));
        assert_eq!(resources.dns_cache_entries, Some(IOS_DNS_CACHE_ENTRIES));
        assert_eq!(
            resources.tcp_buffers,
            Some(TcpBufferCeilings {
                receive: IOS_TCP_RECEIVE_BUFFER,
                send: IOS_TCP_SEND_BUFFER,
            })
        );
        assert!(resources.memory.is_some());
        let leaves = ResourceProfile {
            tcp_flows: None,
            udp_flows: None,
            tcp_buffers: None,
            pool_chunks: None,
            dns_cache_entries: None,
            quic_windows: None,
            naive_h2_windows: None,
            h2_windows: None,
            memory: None,
            ..resources.clone()
        };
        assert_eq!(leaves, ResourceProfile::default());
        for host in [
            HostProfile::native(),
            HostProfile::android(),
            HostProfile::ohos(),
        ] {
            assert!(host.mitm);
        }
    }

    #[test]
    fn a_host_that_runs_no_mitm_applies_an_enabled_section_as_off() {
        let section = concord_config::MitmDef {
            enable: true,
            ..Default::default()
        };
        assert!(HostProfile::native().mitm_section(section.clone()).enable);
        let off = HostProfile::ios().mitm_section(section);
        assert!(!off.enable);
    }
}
