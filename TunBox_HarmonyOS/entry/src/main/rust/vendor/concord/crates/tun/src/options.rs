use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use crate::route::RuleRange;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

impl Prefix {
    pub(crate) const DEFAULT_V6: Self = Prefix {
        addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        len: 0,
    };

    pub fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (len <= max).then_some(Prefix { addr, len })
    }

    pub fn host(addr: IpAddr) -> Self {
        Prefix {
            addr,
            len: if addr.is_ipv4() { 32 } else { 128 },
        }
    }

    /// Reads `a.b.c.d/len`, `v6/len`, and a bare address as a host prefix.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        match text.split_once('/') {
            Some((addr, len)) => Prefix::new(addr.parse().ok()?, len.parse().ok()?),
            None => Some(Prefix::host(text.parse().ok()?)),
        }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    #[allow(
        clippy::len_without_is_empty,
        reason = "a prefix length is not a collection size"
    )]
    pub fn len(&self) -> u8 {
        self.len
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn max_len(&self) -> u8 {
        if self.addr.is_ipv4() { 32 } else { 128 }
    }

    pub fn masked(&self) -> Prefix {
        let (start, _) = self.range();
        Prefix {
            addr: from_bits(self.addr.is_ipv4(), start),
            len: self.len,
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if ip.is_ipv4() != self.addr.is_ipv4() {
            return false;
        }
        let (start, end) = self.range();
        let bits = to_bits(ip);
        bits >= start && bits <= end
    }

    pub(crate) fn range(&self) -> (u128, u128) {
        let width = u32::from(self.max_len());
        let host_bits = width - u32::from(self.len);
        let mask = if host_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        let start = to_bits(self.addr) & !mask;
        (start, start | mask)
    }

    /// The address after the interface address, where the DNS hijack listens
    /// and the gateway of the route table points.
    pub fn next_host(&self) -> Option<IpAddr> {
        let bits = to_bits(self.addr).checked_add(1)?;
        let (_, end) = self.range();
        (bits <= end).then(|| from_bits(self.addr.is_ipv4(), bits))
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

pub(crate) fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

pub(crate) fn from_bits(v4: bool, bits: u128) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(bits as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(bits))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRange {
    pub start: u32,
    pub end: u32,
}

impl IdRange {
    pub fn single(id: u32) -> Self {
        IdRange { start: id, end: id }
    }

    /// Reads the `start:end` spelling of `*-uid-range` and `*-port-range`.
    pub fn parse(text: &str) -> Option<Self> {
        let (start, end) = text.split_once(':')?;
        let range = IdRange {
            start: start.trim().parse().ok()?,
            end: end.trim().parse().ok()?,
        };
        (range.start <= range.end).then_some(range)
    }
}

#[derive(Clone, Debug)]
pub struct TunOptions {
    pub device: Option<String>,
    pub mtu: u32,
    pub inet4_address: Vec<Prefix>,
    pub inet6_address: Vec<Prefix>,
    pub auto_route: bool,
    pub strict_route: bool,
    pub route_address: Vec<Prefix>,
    pub route_exclude_address: Vec<Prefix>,
    pub include_interface: Vec<String>,
    pub exclude_interface: Vec<String>,
    pub include_mac_address: Vec<[u8; 6]>,
    pub exclude_mac_address: Vec<[u8; 6]>,
    pub include_uid: Vec<IdRange>,
    pub exclude_uid: Vec<IdRange>,
    pub exclude_src_port: Vec<IdRange>,
    pub exclude_dst_port: Vec<IdRange>,
    pub dns_hijack: Vec<String>,
    pub udp_timeout: Duration,
    pub disable_icmp_forwarding: bool,
    pub inbound_name: String,
    /// Only the routes a generation added are removed from this table. With `auto_route` the
    /// rule priorities from `iproute2_rule_index` to 10 above it belong to one running Concord TUN
    /// host per network namespace: every rule there is removed.
    pub iproute2_table_index: u32,
    pub iproute2_rule_index: u32,
    /// Desktop Linux, on a device this crate creates.
    pub auto_redirect: Option<crate::Redirect>,
    pub limits: StackLimits,
    /// Absolute path of `wintun.dll`; the default is the copy compiled into the core.
    pub wintun_path: Option<PathBuf>,
}

pub(crate) const UDP_TIMEOUT: Duration = Duration::from_secs(300);

pub(crate) const UDP_FLOWS: usize = 16_384;

pub use concord_netstack::TcpBufferCeilings;

/// What a host holds the userspace stack to. A field it leaves unset keeps the stack's own value.
/// Flows and chunks are totals over the device's queues.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StackLimits {
    pub tcp_flows: Option<NonZeroUsize>,
    /// Sources the reply table remembers.
    pub udp_flows: Option<NonZeroUsize>,
    /// Per connection.
    pub tcp_buffers: Option<TcpBufferCeilings>,
    /// Free packet chunks kept for reuse.
    pub pool_chunks: Option<usize>,
}

impl Default for TunOptions {
    fn default() -> Self {
        TunOptions {
            device: None,
            mtu: 9000,
            inet4_address: Vec::new(),
            inet6_address: Vec::new(),
            auto_route: false,
            strict_route: false,
            route_address: Vec::new(),
            route_exclude_address: Vec::new(),
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            include_mac_address: Vec::new(),
            exclude_mac_address: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            exclude_src_port: Vec::new(),
            exclude_dst_port: Vec::new(),
            dns_hijack: Vec::new(),
            udp_timeout: UDP_TIMEOUT,
            disable_icmp_forwarding: false,
            inbound_name: "DEFAULT-TUN".to_owned(),
            iproute2_table_index: 2022,
            iproute2_rule_index: 9000,
            auto_redirect: None,
            limits: StackLimits::default(),
            wintun_path: None,
        }
    }
}

impl TunOptions {
    pub fn mac_filter_warning(&self) -> Option<&'static str> {
        if !self.include_mac_address.is_empty() {
            Some(
                "[TUN] include-mac-address is inactive without auto-redirect, so capture is wider than configured",
            )
        } else if !self.exclude_mac_address.is_empty() {
            Some("[TUN] exclude-mac-address is inactive without auto-redirect")
        } else {
            None
        }
    }

    pub(crate) fn effective_mtu(&self) -> usize {
        (self.mtu as usize).clamp(576, 65_535)
    }

    pub(crate) fn inet4_broadcast(&self) -> Option<IpAddr> {
        let prefix = self.inet4_address.first()?;
        Some(from_bits(true, prefix.range().1))
    }

    pub(crate) fn linux_routing(&self) -> io::Result<(u32, Option<RuleRange>)> {
        if self.iproute2_table_index == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "iproute2-table-index must be non-zero",
            ));
        }
        let range = self
            .auto_route
            .then(|| RuleRange::new(self.iproute2_rule_index))
            .transpose()?;
        Ok((self.iproute2_table_index, range))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_warning_on_redirect_failure_names_wider_capture_for_include() {
        let mut options = TunOptions::default();
        assert_eq!(options.mac_filter_warning(), None);
        options.exclude_mac_address.push([1; 6]);
        assert!(options.mac_filter_warning().unwrap().contains("exclude"));
        options.include_mac_address.push([2; 6]);
        assert!(options.mac_filter_warning().unwrap().contains("wider"));
    }

    #[test]
    fn parse_and_mask() {
        let p = Prefix::parse("198.18.0.1/30").unwrap();
        assert_eq!(p.masked().to_string(), "198.18.0.0/30");
        assert_eq!(p.next_host(), Some("198.18.0.2".parse().unwrap()));
        assert!(p.contains("198.18.0.3".parse().unwrap()));
        assert!(!p.contains("198.18.0.4".parse().unwrap()));
        assert!(!p.contains("::1".parse().unwrap()));
        assert_eq!(Prefix::parse("10.0.0.1").unwrap().len(), 32);
        assert!(Prefix::parse("10.0.0.1/33").is_none());
        assert!(Prefix::parse("nope").is_none());
    }

    #[test]
    fn host_prefix_has_no_next_host_past_the_end() {
        let p = Prefix::parse("fdfe:dcba:9876::1/126").unwrap();
        assert_eq!(p.next_host(), Some("fdfe:dcba:9876::2".parse().unwrap()));
        let last = Prefix::parse("255.255.255.255/32").unwrap();
        assert_eq!(last.next_host(), None);
    }

    #[test]
    fn broadcast_is_the_last_address_of_the_first_ipv4_prefix() {
        let with = |text: &str| TunOptions {
            inet4_address: Prefix::parse(text).into_iter().collect(),
            ..TunOptions::default()
        };
        assert_eq!(
            with("198.18.0.1/30").inet4_broadcast(),
            Some("198.18.0.3".parse().unwrap())
        );
        for prefix in ["198.18.0.0/31", "198.18.0.1/32"] {
            assert_eq!(
                with(prefix).inet4_broadcast(),
                Some("198.18.0.1".parse().unwrap())
            );
        }
        assert_eq!(TunOptions::default().inet4_broadcast(), None);
    }

    #[test]
    fn id_range_parses_colon_spelling() {
        assert_eq!(
            IdRange::parse("1000:2000"),
            Some(IdRange {
                start: 1000,
                end: 2000
            })
        );
        assert_eq!(IdRange::parse("2000:1000"), None);
        assert_eq!(IdRange::parse("1000"), None);
    }

    #[test]
    fn linux_routing_rejects_zero_table_and_zero_rule_index() {
        let mut o = TunOptions {
            auto_route: true,
            ..TunOptions::default()
        };
        assert_eq!(
            o.linux_routing().unwrap(),
            (2022, Some(RuleRange::new(9000).unwrap()))
        );
        o.iproute2_table_index = 0;
        assert_eq!(
            o.linux_routing().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        o.iproute2_table_index = 2022;
        o.iproute2_rule_index = 0;
        assert_eq!(
            o.linux_routing().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
