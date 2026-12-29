//! The nftables ruleset of `auto-redirect`, after sing-tun `611d83b7` `redirect_nftables.go` and
//! `redirect_nftables_rules.go`.

pub(crate) mod iptables;

use std::net::{IpAddr, SocketAddr};

use concord_common::cidr::IpCidrSet;

use super::{AddressSets, Marks};
use crate::options::{IdRange, TunOptions};
use crate::route::{Family, Os, auto_route_ranges, excluded_uids};

pub(crate) const TABLE: &str = "concord";

pub(crate) const UDP_ICMP: &str = "udp_icmp";
pub(crate) const DNS_PROTOCOLS: &str = "dns_protocols";

const INCLUDE_MAC: &str = "include_mac";
const EXCLUDE_MAC: &str = "exclude_mac";

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const DNS_PORT: u16 = 53;

const MANGLE: i32 = -150;
const OUTPUT_NAT: i32 = MANGLE + 2;
const FILTER: i32 = 0;
const DSTNAT: i32 = -100;
const PREROUTING_NAT: i32 = DSTNAT + 2;
const PREROUTING_MARK: i32 = DSTNAT + 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hook {
    Prerouting,
    Input,
    Output,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainType {
    Nat,
    Route,
    Filter,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Chain {
    pub name: &'static str,
    pub kind: ChainType,
    pub hook: Hook,
    pub priority: i32,
    pub rules: Vec<Vec<Term>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetKind {
    Mac(Vec<[u8; 6]>),
    Protocols(&'static [u8]),
    Addresses(Family, Vec<(u128, u128)>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Set {
    pub name: &'static str,
    pub kind: SetKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ruleset {
    pub sets: Vec<Set>,
    pub chains: Vec<Chain>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Term {
    Nfproto(Family),
    L4(u8),
    L4In(&'static str),
    L4NotIn(&'static str),
    Daddr {
        family: Family,
        set: &'static str,
        inside: bool,
    },
    DaddrIs(IpAddr),
    SaddrIn {
        family: Family,
        set: &'static str,
    },
    NonEthernet,
    SourceMac {
        set: &'static str,
        inside: bool,
    },
    Iif(String),
    IifNot(String),
    Oif(String),
    OifNot(String),
    Mark(u32),
    CtMark(u32),
    CtMarkNot(u32),
    Uid(IdRange),
    Sport(IdRange),
    Dport(IdRange),
    NotDestinationNatted,
    Mptcp,
    SetMark(u32),
    MarkFromCt,
    SaveMark,
    Return,
    Drop,
    Redirect(u16),
    Dnat(IpAddr),
    Reset,
}

pub(crate) fn local_set(family: Family) -> &'static str {
    match family {
        Family::V4 => "inet4_local_address",
        Family::V6 => "inet6_local_address",
    }
}

fn routed_set(family: Family) -> &'static str {
    match family {
        Family::V4 => "inet4_routed_address",
        Family::V6 => "inet6_routed_address",
    }
}

pub(crate) fn include_set(family: Family) -> &'static str {
    match family {
        Family::V4 => "inet4_route_address_set",
        Family::V6 => "inet6_route_address_set",
    }
}

pub(crate) fn exclude_set(family: Family) -> &'static str {
    match family {
        Family::V4 => "inet4_route_exclude_address_set",
        Family::V6 => "inet6_route_exclude_address_set",
    }
}

pub(crate) fn ranges_of(set: &IpCidrSet, family: Family) -> Vec<(u128, u128)> {
    match family {
        Family::V4 => set
            .v4_ranges()
            .iter()
            .map(|&(start, end)| (u128::from(start), u128::from(end)))
            .collect(),
        Family::V6 => set.v6_ranges().to_vec(),
    }
}

const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

fn is_global_unicast(address: IpAddr) -> bool {
    let link_local = match address {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    !(address.is_unspecified() || address.is_loopback() || address.is_multicast() || link_local)
}

/// The destinations that stay with the kernel's own routes: the networks of the host's
/// interfaces, and what never leaves a link. The TUN's own networks are the TUN's traffic.
pub(crate) fn local_addresses(
    addresses: impl IntoIterator<Item = (u32, IpAddr, u8)>,
    device_index: u32,
) -> IpCidrSet {
    let mut set = IpCidrSet::default();
    for text in [
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "255.255.255.255/32",
        "::1/128",
        "fe80::/10",
        "ff00::/8",
    ] {
        if let Some((address, bits)) = concord_common::cidr::parse_prefix(text) {
            set.add_prefix(address, bits);
        }
    }
    for (index, address, bits) in addresses {
        if index == device_index {
            set.add_prefix(address, if address.is_ipv4() { 32 } else { 128 });
        } else if address.is_loopback() || is_global_unicast(address) {
            set.add_prefix(address, bits);
        }
    }
    IpCidrSet::from_ranges(set.v4_ranges().to_vec(), set.v6_ranges().to_vec())
}

pub(crate) struct Inputs<'a> {
    pub options: &'a TunOptions,
    /// Set where connections are told apart by firewall mark, and not by their route.
    pub marks: Option<&'a Marks>,
    pub device: &'a str,
    pub port: u16,
    pub local: &'a IpCidrSet,
    pub sets: &'a AddressSets,
    /// The destinations `dns-hijack` names, and none where nothing answers DNS.
    pub hijack: &'a [SocketAddr],
}

impl Inputs<'_> {
    fn addresses(&self, family: Family) -> &[crate::Prefix] {
        match family {
            Family::V4 => &self.options.inet4_address,
            Family::V6 => &self.options.inet6_address,
        }
    }

    fn carries(&self, family: Family) -> bool {
        !self.addresses(family).is_empty()
    }

    pub(crate) fn carried(&self) -> Vec<Family> {
        FAMILIES
            .into_iter()
            .filter(|&family| self.carries(family))
            .collect()
    }

    fn resolver(&self, family: Family) -> Option<IpAddr> {
        self.addresses(family).first()?.next_host()
    }

    /// The port 53 destinations `dns-hijack` names; `None` stands for every address. An entry on
    /// another port needs no rule: the TUN and the listener match it by its own destination.
    fn hijacked(&self) -> Vec<Option<IpAddr>> {
        if self.hijack.iter().any(|to| to.ip().is_unspecified()) {
            return vec![None];
        }
        let named = self.hijack.iter().filter(|to| to.port() == DNS_PORT);
        named.map(|to| Some(to.ip())).collect()
    }

    fn narrowed(&self) -> bool {
        !self.options.route_address.is_empty() || !self.options.route_exclude_address.is_empty()
    }

    fn sets(&self) -> Vec<Set> {
        let mut sets = vec![
            Set {
                name: UDP_ICMP,
                kind: SetKind::Protocols(&[UDP, ICMP, ICMPV6]),
            },
            Set {
                name: DNS_PROTOCOLS,
                kind: SetKind::Protocols(&[TCP, UDP]),
            },
        ];
        for (name, addresses) in [
            (INCLUDE_MAC, &self.options.include_mac_address),
            (EXCLUDE_MAC, &self.options.exclude_mac_address),
        ] {
            if !addresses.is_empty() {
                sets.push(Set {
                    name,
                    kind: SetKind::Mac(addresses.clone()),
                });
            }
        }
        let mut addresses = |name, family, ranges| {
            sets.push(Set {
                name,
                kind: SetKind::Addresses(family, ranges),
            });
        };
        let mut routed = IpCidrSet::default();
        if self.narrowed() {
            for prefix in auto_route_ranges(self.options, Os::Linux) {
                routed.add_prefix(prefix.addr(), prefix.len());
            }
            routed =
                IpCidrSet::from_ranges(routed.v4_ranges().to_vec(), routed.v6_ranges().to_vec());
        }
        for family in FAMILIES {
            addresses(local_set(family), family, ranges_of(self.local, family));
            if self.narrowed() {
                addresses(routed_set(family), family, ranges_of(&routed, family));
            }
            if let Some(include) = &self.sets.include {
                addresses(include_set(family), family, ranges_of(include, family));
            }
            if let Some(exclude) = &self.sets.exclude {
                addresses(exclude_set(family), family, ranges_of(exclude, family));
            }
        }
        sets
    }

    fn destination_excludes(&self, rules: &mut Vec<Vec<Term>>) {
        for family in FAMILIES {
            let mut skip = |set, inside| {
                rules.push(vec![
                    Term::Nfproto(family),
                    Term::Daddr {
                        family,
                        set,
                        inside,
                    },
                    Term::Return,
                ]);
            };
            if self.narrowed() {
                skip(routed_set(family), false);
            }
            if self.sets.include.is_some() {
                skip(include_set(family), false);
            }
            if self.sets.exclude.is_some() {
                skip(exclude_set(family), true);
            }
        }
    }

    fn local_returns(&self, rules: &mut Vec<Vec<Term>>) {
        for family in FAMILIES {
            rules.push(vec![
                Term::Nfproto(family),
                Term::Daddr {
                    family,
                    set: local_set(family),
                    inside: true,
                },
                Term::Return,
            ]);
        }
        // A family without a TUN address has no listener traffic to take; under `strict-route`
        // the policy rules refuse it.
        for family in FAMILIES {
            if !self.carries(family) {
                rules.push(vec![Term::Nfproto(family), Term::Return]);
            }
        }
    }

    fn port_excludes(&self, rules: &mut Vec<Vec<Term>>, protocols: &[u8]) {
        for &protocol in protocols {
            for range in &self.options.exclude_src_port {
                rules.push(vec![Term::L4(protocol), Term::Sport(*range), Term::Return]);
            }
            for range in &self.options.exclude_dst_port {
                rules.push(vec![Term::L4(protocol), Term::Dport(*range), Term::Return]);
            }
        }
    }

    fn uid_excludes(&self, rules: &mut Vec<Vec<Term>>) {
        for range in excluded_uids(&self.options.include_uid, &self.options.exclude_uid) {
            rules.push(vec![Term::Uid(range), Term::Return]);
        }
    }

    fn interface_excludes(&self, rules: &mut Vec<Vec<Term>>) {
        rules.push(vec![Term::Iif(self.device.to_owned()), Term::Return]);
        let included = &self.options.include_interface;
        if !included.is_empty() {
            let mut rule: Vec<Term> = included.iter().cloned().map(Term::IifNot).collect();
            rule.push(Term::Return);
            rules.push(rule);
        }
        for name in &self.options.exclude_interface {
            rules.push(vec![Term::Iif(name.clone()), Term::Return]);
        }
    }

    fn dns(&self, rules: &mut Vec<Vec<Term>>, from: Hook, action: impl Fn(IpAddr) -> Term) {
        let hijacked = self.hijacked();
        for family in FAMILIES {
            let Some(resolver) = self.resolver(family) else {
                continue;
            };
            let origin = if from == Hook::Output {
                Term::OifNot("lo".to_owned())
            } else {
                Term::SaddrIn {
                    family,
                    set: local_set(family),
                }
            };
            let of_family =
                |to: &&Option<IpAddr>| to.is_none_or(|ip| ip.is_ipv4() == (family == Family::V4));
            for to in hijacked.iter().filter(of_family) {
                let mut rule = vec![Term::Nfproto(family), origin.clone()];
                rule.extend(to.map(Term::DaddrIs));
                rule.extend([
                    Term::L4In(DNS_PROTOCOLS),
                    Term::Dport(IdRange::single(DNS_PORT.into())),
                    action(resolver),
                ]);
                rules.push(rule);
            }
        }
    }

    fn redirect_tcp(&self, rules: &mut Vec<Vec<Term>>) {
        rules.push(vec![Term::L4(TCP), Term::Mptcp, Term::Drop]);
        rules.push(vec![Term::L4(TCP), Term::Redirect(self.port)]);
    }

    /// As sing-tun's `shouldSkipOutputChain`: the host's own traffic is that of `lo`.
    fn captures_output(&self) -> bool {
        let lo = |names: &[String]| names.iter().any(|name| name == "lo");
        let included = &self.options.include_interface;
        (included.is_empty() || lo(included)) && !lo(&self.options.exclude_interface)
    }

    fn input(&self) -> Chain {
        Chain {
            name: "input",
            kind: ChainType::Filter,
            hook: Hook::Input,
            priority: FILTER,
            rules: vec![vec![
                Term::L4(TCP),
                Term::Dport(IdRange::single(self.port.into())),
                Term::NotDestinationNatted,
                Term::Reset,
            ]],
        }
    }

    fn output_to_device(&self) -> Chain {
        let oif = || Term::Oif(self.device.to_owned());
        Chain {
            name: "output",
            kind: ChainType::Nat,
            hook: Hook::Output,
            priority: OUTPUT_NAT,
            rules: vec![
                vec![oif(), Term::L4(TCP), Term::Mptcp, Term::Drop],
                vec![oif(), Term::L4(TCP), Term::Redirect(self.port)],
            ],
        }
    }

    fn output_marked(&self, marks: &Marks) -> [Chain; 2] {
        let mut nat = vec![
            vec![Term::Mark(marks.output()), Term::Return],
            vec![Term::CtMark(marks.output()), Term::Return],
            vec![Term::CtMark(marks.input()), Term::Return],
        ];
        self.uid_excludes(&mut nat);
        self.port_excludes(&mut nat, &[TCP, UDP]);
        self.destination_excludes(&mut nat);
        self.dns(&mut nat, Hook::Output, Term::Dnat);
        self.local_returns(&mut nat);
        self.redirect_tcp(&mut nat);

        let mut route = vec![
            vec![Term::L4NotIn(UDP_ICMP), Term::Return],
            vec![Term::Mark(marks.output()), Term::Return],
            vec![Term::CtMark(marks.output()), Term::Return],
        ];
        self.uid_excludes(&mut route);
        self.port_excludes(&mut route, &[UDP]);
        self.destination_excludes(&mut route);
        self.dns(&mut route, Hook::Output, |_| Term::Return);
        self.local_returns(&mut route);
        route.push(vec![Term::SetMark(marks.input()), Term::SaveMark]);

        [
            Chain {
                name: "output",
                kind: ChainType::Nat,
                hook: Hook::Output,
                priority: OUTPUT_NAT,
                rules: nat,
            },
            Chain {
                name: "output_udp_icmp",
                kind: ChainType::Route,
                hook: Hook::Output,
                priority: MANGLE,
                rules: route,
            },
        ]
    }

    fn prerouting(&self) -> Chain {
        let mut rules = Vec::new();
        if let Some(marks) = self.marks {
            rules.push(vec![Term::CtMark(marks.output()), Term::Return]);
            rules.push(vec![Term::CtMark(marks.input()), Term::Return]);
        }
        self.interface_excludes(&mut rules);
        if !self.options.include_mac_address.is_empty() {
            rules.push(vec![Term::NonEthernet, Term::Return]);
            rules.push(vec![
                Term::SourceMac {
                    set: INCLUDE_MAC,
                    inside: false,
                },
                Term::Return,
            ]);
        }
        if !self.options.exclude_mac_address.is_empty() {
            rules.push(vec![
                Term::SourceMac {
                    set: EXCLUDE_MAC,
                    inside: true,
                },
                Term::Return,
            ]);
        }
        self.port_excludes(&mut rules, &[TCP, UDP]);
        self.destination_excludes(&mut rules);
        self.dns(&mut rules, Hook::Prerouting, Term::Dnat);
        self.local_returns(&mut rules);
        self.redirect_tcp(&mut rules);
        if let Some(marks) = self.marks {
            rules.push(vec![Term::SetMark(marks.input()), Term::SaveMark]);
        }
        Chain {
            name: "prerouting",
            kind: ChainType::Nat,
            hook: Hook::Prerouting,
            priority: PREROUTING_NAT,
            rules,
        }
    }

    fn prerouting_marks(&self, marks: &Marks) -> Chain {
        Chain {
            name: "prerouting_udp_icmp",
            kind: ChainType::Filter,
            hook: Hook::Prerouting,
            priority: PREROUTING_MARK,
            rules: vec![
                vec![Term::L4NotIn(UDP_ICMP), Term::Return],
                vec![Term::Iif(self.device.to_owned()), Term::Return],
                vec![Term::CtMark(marks.input()), Term::MarkFromCt, Term::Return],
                vec![
                    Term::CtMarkNot(marks.input()),
                    Term::SetMark(marks.output()),
                    Term::SaveMark,
                ],
            ],
        }
    }
}

pub(crate) fn ruleset(inputs: &Inputs<'_>) -> Ruleset {
    let mut chains = match (inputs.captures_output(), inputs.marks) {
        (false, _) => Vec::new(),
        (true, Some(marks)) => inputs.output_marked(marks).into(),
        (true, None) => vec![inputs.output_to_device()],
    };
    chains.push(inputs.input());
    chains.push(inputs.prerouting());
    if let Some(marks) = inputs.marks {
        chains.push(inputs.prerouting_marks(marks));
    }
    Ruleset {
        sets: inputs.sets(),
        chains,
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test setup and assertions"
)]
mod tests {
    use std::fmt;

    use super::*;
    use crate::Prefix;
    use crate::dns::DnsMatcher;

    fn family_name(family: Family) -> &'static str {
        match family {
            Family::V4 => "ip",
            Family::V6 => "ip6",
        }
    }

    fn protocol_name(protocol: u8) -> &'static str {
        match protocol {
            TCP => "tcp",
            UDP => "udp",
            _ => "other",
        }
    }

    fn span(range: &IdRange) -> String {
        if range.start == range.end {
            range.start.to_string()
        } else {
            format!("{}-{}", range.start, range.end)
        }
    }

    impl fmt::Display for Term {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Term::Nfproto(family) => write!(f, "nfproto {}", family_name(*family)),
                Term::L4(protocol) => write!(f, "l4proto {}", protocol_name(*protocol)),
                Term::L4In(set) => write!(f, "l4proto @{set}"),
                Term::L4NotIn(set) => write!(f, "l4proto != @{set}"),
                Term::Daddr {
                    family,
                    set,
                    inside: true,
                } => write!(f, "{} daddr @{set}", family_name(*family)),
                Term::Daddr { family, set, .. } => {
                    write!(f, "{} daddr != @{set}", family_name(*family))
                }
                Term::DaddrIs(address) => {
                    let family = if address.is_ipv4() {
                        Family::V4
                    } else {
                        Family::V6
                    };
                    write!(f, "{} daddr {address}", family_name(family))
                }
                Term::SaddrIn { family, set } => write!(f, "{} saddr @{set}", family_name(*family)),
                Term::NonEthernet => write!(f, "iiftype != ether"),
                Term::SourceMac { set, inside: true } => write!(f, "ether saddr @{set}"),
                Term::SourceMac { set, .. } => write!(f, "ether saddr != @{set}"),
                Term::Iif(name) => write!(f, "iifname {name}"),
                Term::IifNot(name) => write!(f, "iifname != {name}"),
                Term::Oif(name) => write!(f, "oifname {name}"),
                Term::OifNot(name) => write!(f, "oifname != {name}"),
                Term::Mark(mark) => write!(f, "mark {mark:#x}"),
                Term::CtMark(mark) => write!(f, "ct mark {mark:#x}"),
                Term::CtMarkNot(mark) => write!(f, "ct mark != {mark:#x}"),
                Term::Uid(range) => write!(f, "skuid {}", span(range)),
                Term::Sport(range) => write!(f, "sport {}", span(range)),
                Term::Dport(range) => write!(f, "dport {}", span(range)),
                Term::NotDestinationNatted => f.write_str("ct status != dnat"),
                Term::Mptcp => f.write_str("tcp option mptcp exists"),
                Term::SetMark(mark) => write!(f, "mark set {mark:#x}"),
                Term::MarkFromCt => f.write_str("mark set ct mark"),
                Term::SaveMark => f.write_str("ct mark set mark"),
                Term::Return => f.write_str("return"),
                Term::Drop => f.write_str("drop"),
                Term::Redirect(port) => write!(f, "redirect to :{port}"),
                Term::Dnat(address) => write!(f, "dnat to {address}"),
                Term::Reset => f.write_str("reject with tcp reset"),
            }
        }
    }

    fn options() -> TunOptions {
        TunOptions {
            auto_route: true,
            inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
            inet6_address: vec![Prefix::parse("fdfe:dcba:9876::1/126").unwrap()],
            dns_hijack: vec!["any:53".into()],
            ..TunOptions::default()
        }
    }

    fn build(options: &TunOptions, sets: &AddressSets) -> Ruleset {
        let entries = options.dns_hijack.iter().map(String::as_str);
        build_hijacking(options, sets, DnsMatcher::parse(entries).unwrap().listed())
    }

    fn build_hijacking(options: &TunOptions, sets: &AddressSets, hijack: &[SocketAddr]) -> Ruleset {
        let marks = (sets.include.is_some() || sets.exclude.is_some()).then(Marks::default);
        ruleset(&Inputs {
            options,
            marks: marks.as_ref(),
            device: "tun9",
            port: 4321,
            local: &IpCidrSet::default(),
            sets,
            hijack,
        })
    }

    fn rules(set: &Ruleset, chain: &str) -> Vec<String> {
        let chain = set.chains.iter().find(|c| c.name == chain).unwrap();
        chain
            .rules
            .iter()
            .map(|rule| {
                let terms: Vec<_> = rule.iter().map(Term::to_string).collect();
                terms.join(" ")
            })
            .collect()
    }

    fn excluding() -> AddressSets {
        AddressSets {
            include: None,
            exclude: Some(IpCidrSet::from_ranges(vec![(10, 20)], vec![])),
        }
    }

    fn including() -> AddressSets {
        AddressSets {
            include: Some(IpCidrSet::default()),
            exclude: None,
        }
    }

    #[test]
    fn without_route_sets_only_tcp_routed_to_the_device_is_redirected_on_output() {
        let set = build(&options(), &AddressSets::default());
        assert_eq!(
            rules(&set, "output"),
            [
                "oifname tun9 l4proto tcp tcp option mptcp exists drop",
                "oifname tun9 l4proto tcp redirect to :4321",
            ]
        );
        let names: Vec<_> = set.chains.iter().map(|c| c.name).collect();
        assert_eq!(names, ["output", "input", "prerouting"]);
    }

    #[test]
    fn without_route_sets_forwarded_tcp_is_redirected_past_the_local_addresses() {
        let set = build(&options(), &AddressSets::default());
        assert_eq!(
            rules(&set, "prerouting"),
            [
                "iifname tun9 return",
                "nfproto ip ip saddr @inet4_local_address l4proto @dns_protocols dport 53 \
                 dnat to 198.18.0.2",
                "nfproto ip6 ip6 saddr @inet6_local_address l4proto @dns_protocols dport 53 \
                 dnat to fdfe:dcba:9876::2",
                "nfproto ip ip daddr @inet4_local_address return",
                "nfproto ip6 ip6 daddr @inet6_local_address return",
                "l4proto tcp tcp option mptcp exists drop",
                "l4proto tcp redirect to :4321",
            ]
        );
    }

    #[test]
    fn the_listener_port_refuses_what_was_not_redirected_to_it() {
        for sets in [AddressSets::default(), excluding()] {
            assert_eq!(
                rules(&build(&options(), &sets), "input"),
                ["l4proto tcp dport 4321 ct status != dnat reject with tcp reset"]
            );
        }
    }

    #[test]
    fn with_a_route_set_the_core_marked_traffic_leaves_before_anything_else() {
        let set = build(&options(), &excluding());
        assert_eq!(
            rules(&set, "output")[..3],
            [
                "mark 0x2024 return",
                "ct mark 0x2024 return",
                "ct mark 0x2023 return",
            ]
        );
        assert_eq!(
            rules(&set, "output_udp_icmp")[..3],
            [
                "l4proto != @udp_icmp return",
                "mark 0x2024 return",
                "ct mark 0x2024 return",
            ]
        );
    }

    #[test]
    fn an_excluded_set_is_left_alone_by_both_output_chains_and_prerouting() {
        let set = build(&options(), &excluding());
        for chain in ["output", "output_udp_icmp", "prerouting"] {
            let rules = rules(&set, chain);
            for wanted in [
                "nfproto ip ip daddr @inet4_route_exclude_address_set return",
                "nfproto ip6 ip6 daddr @inet6_route_exclude_address_set return",
            ] {
                assert!(rules.iter().any(|r| r == wanted), "{chain}: {rules:#?}");
            }
        }
        assert!(set.sets.contains(&Set {
            name: "inet4_route_exclude_address_set",
            kind: SetKind::Addresses(Family::V4, vec![(10, 20)]),
        }));
    }

    #[test]
    fn an_included_set_leaves_alone_what_is_not_in_it_even_while_empty() {
        let set = build(&options(), &including());
        for chain in ["output", "output_udp_icmp", "prerouting"] {
            let rules = rules(&set, chain);
            for wanted in [
                "nfproto ip ip daddr != @inet4_route_address_set return",
                "nfproto ip6 ip6 daddr != @inet6_route_address_set return",
            ] {
                assert!(rules.iter().any(|r| r == wanted), "{chain}: {rules:#?}");
            }
        }
        assert!(set.sets.contains(&Set {
            name: "inet4_route_address_set",
            kind: SetKind::Addresses(Family::V4, vec![]),
        }));
    }

    #[test]
    fn with_a_route_set_udp_is_marked_for_the_device_and_tcp_redirected() {
        let set = build(&options(), &excluding());
        let route = rules(&set, "output_udp_icmp");
        assert_eq!(route.last().unwrap(), "mark set 0x2023 ct mark set mark");
        assert!(!route.iter().any(|r| r.contains("redirect")));
        let nat = rules(&set, "output");
        assert_eq!(nat.last().unwrap(), "l4proto tcp redirect to :4321");
        assert!(!nat.iter().any(|r| r.contains("oifname tun9")));
    }

    #[test]
    fn local_destinations_return_before_the_redirect_and_the_mark() {
        let set = build(&options(), &excluding());
        for (chain, last) in [
            ("output", "l4proto tcp redirect to :4321"),
            ("output_udp_icmp", "mark set 0x2023 ct mark set mark"),
            ("prerouting", "l4proto tcp redirect to :4321"),
        ] {
            let rules = rules(&set, chain);
            let at = |wanted: &str| rules.iter().position(|r| r == wanted).unwrap();
            assert!(at("nfproto ip ip daddr @inet4_local_address return") < at(last));
            assert!(at("nfproto ip6 ip6 daddr @inet6_local_address return") < at(last));
        }
    }

    #[test]
    fn dns_is_redirected_to_the_device_and_not_marked() {
        let set = build(&options(), &excluding());
        assert!(rules(&set, "output").contains(
            &"nfproto ip oifname != lo l4proto @dns_protocols dport 53 dnat to 198.18.0.2".into()
        ));
        assert!(
            rules(&set, "output_udp_icmp").contains(
                &"nfproto ip oifname != lo l4proto @dns_protocols dport 53 return".into()
            )
        );
        let mut silent = options();
        silent.dns_hijack.clear();
        let set = build(&silent, &excluding());
        for chain in &set.chains {
            assert!(
                !rules(&set, chain.name)
                    .iter()
                    .any(|r| r.contains("dport 53"))
            );
        }
    }

    #[test]
    fn a_dns_hijack_entry_for_one_address_takes_port_53_of_that_address_only() {
        let mut o = options();
        o.dns_hijack = vec![
            "1.1.1.1:53".into(),
            "udp://[2001:db8::53]:53".into(),
            "9.9.9.9:5353".into(),
        ];
        let set = build(&o, &excluding());
        for (chain, origin, v4, v6) in [
            (
                "output",
                "oifname != lo",
                "dnat to 198.18.0.2",
                "dnat to fdfe:dcba:9876::2",
            ),
            ("output_udp_icmp", "oifname != lo", "return", "return"),
            (
                "prerouting",
                "saddr",
                "dnat to 198.18.0.2",
                "dnat to fdfe:dcba:9876::2",
            ),
        ] {
            let dns: Vec<_> = rules(&set, chain)
                .into_iter()
                .filter(|rule| rule.contains("@dns_protocols"))
                .collect();
            let from = |family: &str, set: &str| {
                if origin == "saddr" {
                    format!("{family} saddr @{set}")
                } else {
                    origin.to_owned()
                }
            };
            assert_eq!(
                dns,
                [
                    format!(
                        "nfproto ip {} ip daddr 1.1.1.1 l4proto @dns_protocols dport 53 {v4}",
                        from("ip", "inet4_local_address")
                    ),
                    format!(
                        "nfproto ip6 {} ip6 daddr 2001:db8::53 l4proto @dns_protocols dport 53 {v6}",
                        from("ip6", "inet6_local_address")
                    ),
                ],
                "{chain}"
            );
        }
    }

    #[test]
    fn without_a_dns_handler_no_chain_touches_port_53() {
        let set = build_hijacking(&options(), &excluding(), &[]);
        for chain in ["output", "output_udp_icmp", "prerouting"] {
            let rules = rules(&set, chain);
            assert!(!rules.iter().any(|r| r.contains("dport 53")), "{rules:#?}");
        }
    }

    #[test]
    fn an_entry_on_another_port_adds_no_port_53_rule() {
        let mut o = options();
        o.dns_hijack = vec!["9.9.9.9:5353".into()];
        let set = build(&o, &excluding());
        for chain in &set.chains {
            let rules = rules(&set, chain.name);
            assert!(!rules.iter().any(|r| r.contains("dport 53")), "{rules:#?}");
        }
    }

    #[test]
    fn the_hosts_own_traffic_is_left_alone_when_lo_is_not_among_the_interfaces() {
        let names = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        for (include, exclude, captured) in [
            (names(&[]), names(&[]), true),
            (names(&[]), names(&["lo"]), false),
            (names(&[]), names(&["eth1"]), true),
            (names(&["eth0"]), names(&[]), false),
            (names(&["eth0", "lo"]), names(&[]), true),
        ] {
            let o = TunOptions {
                include_interface: include,
                exclude_interface: exclude,
                ..options()
            };
            for sets in [AddressSets::default(), excluding()] {
                let built = build(&o, &sets);
                let output = built.chains.iter().filter(|c| c.hook == Hook::Output);
                let expected = match (captured, sets.exclude.is_some()) {
                    (false, _) => 0,
                    (true, false) => 1,
                    (true, true) => 2,
                };
                assert_eq!(
                    output.count(),
                    expected,
                    "{:?} {:?}",
                    o.include_interface,
                    o.exclude_interface
                );
                assert!(built.chains.iter().any(|c| c.name == "prerouting"));
            }
        }
    }

    #[test]
    fn forwarded_udp_keeps_the_input_mark_and_other_flows_get_the_output_mark() {
        let set = build(&options(), &excluding());
        assert_eq!(
            rules(&set, "prerouting_udp_icmp"),
            [
                "l4proto != @udp_icmp return",
                "iifname tun9 return",
                "ct mark 0x2023 mark set ct mark return",
                "ct mark != 0x2023 mark set 0x2024 ct mark set mark",
            ]
        );
        assert_eq!(
            rules(&set, "prerouting").last().unwrap(),
            "mark set 0x2023 ct mark set mark"
        );
    }

    #[test]
    fn uid_filters_return_on_output() {
        let mut o = options();
        o.include_uid = vec![IdRange {
            start: 1000,
            end: 1999,
        }];
        o.exclude_uid = vec![IdRange::single(1500)];
        let set = build(&o, &excluding());
        for chain in ["output", "output_udp_icmp"] {
            let rules = rules(&set, chain);
            for wanted in ["skuid 0-999 return", "skuid 1500 return"] {
                assert!(rules.iter().any(|r| r == wanted), "{chain}: {rules:#?}");
            }
        }
        assert!(
            !rules(&set, "prerouting")
                .iter()
                .any(|r| r.contains("skuid"))
        );
    }

    #[test]
    fn port_filters_return() {
        let mut o = options();
        o.exclude_src_port = vec![IdRange::single(22)];
        o.exclude_dst_port = vec![IdRange {
            start: 6000,
            end: 6010,
        }];
        let set = build(&o, &excluding());
        let nat = rules(&set, "output");
        for wanted in [
            "l4proto tcp sport 22 return",
            "l4proto udp sport 22 return",
            "l4proto tcp dport 6000-6010 return",
            "l4proto udp dport 6000-6010 return",
        ] {
            assert!(nat.iter().any(|r| r == wanted), "{nat:#?}");
        }
        let route = rules(&set, "output_udp_icmp");
        assert!(route.contains(&"l4proto udp sport 22 return".to_owned()));
        assert!(!route.contains(&"l4proto tcp sport 22 return".to_owned()));
    }

    #[test]
    fn mac_filters_only_narrow_prerouting_before_dns_and_redirect() {
        let mut o = options();
        let base = build(&o, &excluding());
        o.include_mac_address = vec![[1; 6], [2; 6]];
        o.exclude_mac_address = vec![[2; 6]];
        let filtered = build(&o, &excluding());
        assert!(filtered.sets.contains(&Set {
            name: INCLUDE_MAC,
            kind: SetKind::Mac(o.include_mac_address.clone())
        }));
        assert!(filtered.sets.contains(&Set {
            name: EXCLUDE_MAC,
            kind: SetKind::Mac(o.exclude_mac_address.clone())
        }));
        let mut pre = rules(&filtered, "prerouting");
        assert_eq!(
            pre.drain(3..6).collect::<Vec<_>>(),
            [
                "iiftype != ether return",
                "ether saddr != @include_mac return",
                "ether saddr @exclude_mac return"
            ]
        );
        assert_eq!(pre, rules(&base, "prerouting"));
        for chain in base.chains.iter().filter(|c| c.name != "prerouting") {
            assert!(filtered.chains.contains(chain));
        }
        o.include_mac_address.clear();
        let pre = rules(&build(&o, &AddressSets::default()), "prerouting");
        assert_eq!(pre[1], "ether saddr @exclude_mac return");
    }

    #[test]
    fn interface_filters_apply_to_forwarded_traffic() {
        let mut o = options();
        o.include_interface = vec!["lan0".into(), "lan1".into()];
        o.exclude_interface = vec!["wg0".into()];
        let rules = rules(&build(&o, &AddressSets::default()), "prerouting");
        assert_eq!(
            rules[..3],
            [
                "iifname tun9 return",
                "iifname != lan0 iifname != lan1 return",
                "iifname wg0 return",
            ]
        );
    }

    #[test]
    fn static_route_addresses_become_a_routed_set() {
        let mut o = options();
        o.route_address = vec![Prefix::parse("10.0.0.0/8").unwrap()];
        let set = build(&o, &AddressSets::default());
        assert!(set.sets.contains(&Set {
            name: "inet4_routed_address",
            kind: SetKind::Addresses(Family::V4, vec![(0x0a00_0000, 0x0aff_ffff)]),
        }));
        assert!(
            rules(&set, "prerouting")
                .contains(&"nfproto ip ip daddr != @inet4_routed_address return".into())
        );
        let plain = build(&options(), &AddressSets::default());
        assert!(!plain.sets.iter().any(|s| s.name.contains("routed")));
    }

    #[test]
    fn the_local_set_holds_interface_networks_and_of_the_device_only_its_address() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let set = local_addresses(
            [
                (2, ip("192.168.7.9"), 24),
                (3, ip("172.17.0.1"), 16),
                (9, ip("198.18.0.1"), 16),
                (2, ip("2001:db8:5::9"), 64),
            ],
            9,
        );
        let holds = |text: &str| {
            let address = ip(text);
            let value = crate::options::to_bits(address);
            let family = if address.is_ipv4() {
                Family::V4
            } else {
                Family::V6
            };
            ranges_of(&set, family)
                .iter()
                .any(|&(start, end)| (start..=end).contains(&value))
        };
        for inside in [
            "192.168.7.200",
            "172.17.3.4",
            "198.18.0.1",
            "2001:db8:5::1",
            "127.0.0.53",
            "169.254.1.1",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "ff02::fb",
        ] {
            assert!(holds(inside), "{inside}");
        }
        for outside in ["198.18.0.7", "192.168.8.1", "8.8.8.8", "2001:db8:6::1"] {
            assert!(!holds(outside), "{outside}");
        }
    }

    #[test]
    fn a_family_without_a_tun_address_is_not_redirected() {
        let mut o = options();
        o.inet6_address.clear();
        let set = build(&o, &excluding());
        for chain in ["output", "output_udp_icmp", "prerouting"] {
            let rules = rules(&set, chain);
            assert!(rules.contains(&"nfproto ip6 return".to_owned()), "{chain}");
            assert!(!rules.contains(&"nfproto ip return".to_owned()), "{chain}");
        }
    }
}
