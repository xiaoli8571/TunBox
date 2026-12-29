//! The `iptables-restore` input of `auto-redirect` on a host without nftables: the chains of
//! metacubex/sing-tun `v0.4.29` `redirect_iptables.go`, matching what the nftables ruleset
//! matches.

use std::fmt::Write as _;
use std::net::IpAddr;

use concord_common::cidr::IpCidrSet;

use super::{DNS_PORT, Inputs};
use crate::options::IdRange;
use crate::route::{Family, Os, auto_route_ranges};

const PREROUTING: &str = "concord-prerouting";
const MAC: &str = "concord-mac";
const ROUTED: &str = "concord-routed";
const TAKE: &str = "concord-take";
const DNS: &str = "concord-dns";
const LOCAL: &str = "concord-local";
const OUTPUT: &str = "concord-output";
const INPUT: &str = "concord-input";
const FORWARD: &str = "concord-forward";

/// The chains an installation creates in one table, and the hooks it jumps to them from. Removal
/// deletes these and nothing else, whatever else on the host is named alike.
pub(crate) struct Owned {
    pub table: &'static str,
    chains: &'static [&'static str],
    jumps: &'static [(&'static str, &'static str)],
}

pub(crate) const OWNED: [Owned; 2] = [
    Owned {
        table: "nat",
        chains: &[PREROUTING, MAC, ROUTED, TAKE, DNS, LOCAL, OUTPUT],
        jumps: &[("PREROUTING", PREROUTING), ("OUTPUT", OUTPUT)],
    },
    Owned {
        table: "filter",
        chains: &[INPUT, FORWARD],
        jumps: &[("INPUT", INPUT), ("FORWARD", FORWARD)],
    },
];

/// Whether `name` means one interface when it stands in an `iptables-restore` line: a trailing
/// `+` is a wildcard there, and quotes and backslashes are read by its tokenizer.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with('+')
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '/'))
}

#[derive(Debug, thiserror::Error)]
#[error("interface name {0:?} cannot stand in an iptables rule")]
pub(crate) struct Unwritable(String);

struct Table {
    text: String,
    rules: String,
}

impl Table {
    fn new(name: &str) -> Self {
        Table {
            text: format!("*{name}\n"),
            rules: String::new(),
        }
    }

    /// Declaring a chain that exists flushes it, under `--noflush` as well.
    fn chain(&mut self, name: &str) {
        let _ = writeln!(self.text, ":{name} - [0:0]");
    }

    fn rule(&mut self, chain: &str, rest: String) {
        let _ = writeln!(self.rules, "-A {chain} {rest}");
    }

    fn jump_from(&mut self, hook: &str, chain: &str) {
        let _ = writeln!(self.rules, "-I {hook} -j {chain}");
    }

    fn commit(mut self) -> String {
        self.text.push_str(&self.rules);
        self.text.push_str("COMMIT\n");
        self.text
    }
}

fn prefixes(set: &IpCidrSet, family: Family) -> Vec<(IpAddr, u8)> {
    let mut out = Vec::new();
    let _ = set.try_prefixes(|prefix| {
        if prefix.0.is_ipv4() == (family == Family::V4) {
            out.push(prefix);
        }
        Ok::<_, std::convert::Infallible>(())
    });
    out
}

fn source_mac([a, b, c, d, e, f]: [u8; 6]) -> String {
    format!("-m mac --mac-source {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

fn ports(range: &IdRange) -> String {
    if range.start == range.end {
        range.start.to_string()
    } else {
        format!("{}:{}", range.start, range.end)
    }
}

impl Inputs<'_> {
    fn unwritable(&self) -> Option<&str> {
        std::iter::once(self.device)
            .chain(self.options.include_interface.iter().map(String::as_str))
            .chain(self.options.exclude_interface.iter().map(String::as_str))
            .find(|name| !plain(name))
    }

    /// What installs `family`'s chains and their jumps. Each table commits atomically; `nat`, the
    /// one that takes traffic, comes last.
    pub(crate) fn iptables_install(&self, family: Family) -> Result<String, Unwritable> {
        if let Some(name) = self.unwritable() {
            return Err(Unwritable(name.to_owned()));
        }
        let device = self.device;
        let port = self.port;

        let mut filter = Table::new("filter");
        filter.chain(INPUT);
        filter.chain(FORWARD);
        filter.rule(
            INPUT,
            format!(
                "-p tcp -m tcp --dport {port} -m conntrack ! --ctstate DNAT \
                 -j REJECT --reject-with tcp-reset"
            ),
        );
        filter.rule(INPUT, format!("-i {device} -j ACCEPT"));
        filter.rule(FORWARD, format!("-i {device} -j ACCEPT"));
        filter.rule(FORWARD, format!("-o {device} -j ACCEPT"));
        filter.jump_from("INPUT", INPUT);
        filter.jump_from("FORWARD", FORWARD);

        let mut nat = Table::new("nat");
        for chain in [PREROUTING, ROUTED, TAKE] {
            nat.chain(chain);
        }
        self.address_chains(&mut nat, family);
        nat.rule(PREROUTING, format!("-i {device} -j RETURN"));
        for name in &self.options.exclude_interface {
            nat.rule(PREROUTING, format!("-i {name} -j RETURN"));
        }
        for protocol in ["tcp", "udp"] {
            for (flag, ranges) in [
                ("--sport", &self.options.exclude_src_port),
                ("--dport", &self.options.exclude_dst_port),
            ] {
                for range in ranges {
                    let range = ports(range);
                    nat.rule(
                        PREROUTING,
                        format!("-p {protocol} -m {protocol} {flag} {range} -j RETURN"),
                    );
                }
            }
        }
        for &mac in &self.options.exclude_mac_address {
            nat.rule(PREROUTING, format!("{} -j RETURN", source_mac(mac)));
        }
        let next = if self.options.include_mac_address.is_empty() {
            ROUTED
        } else {
            nat.chain(MAC);
            for &mac in &self.options.include_mac_address {
                nat.rule(MAC, format!("{} -g {ROUTED}", source_mac(mac)));
            }
            MAC
        };
        // Gone to, not jumped to: a `RETURN` further down then ends the whole of Concord's part.
        if self.options.include_interface.is_empty() {
            nat.rule(PREROUTING, format!("-g {next}"));
        }
        for name in &self.options.include_interface {
            nat.rule(PREROUTING, format!("-i {name} -g {next}"));
        }
        if self.narrowed() {
            let mut routed = IpCidrSet::default();
            for prefix in auto_route_ranges(self.options, Os::Linux) {
                routed.add_prefix(prefix.addr(), prefix.len());
            }
            routed.merge();
            for (address, bits) in prefixes(&routed, family) {
                nat.rule(ROUTED, format!("-d {address}/{bits} -g {TAKE}"));
            }
        } else {
            nat.rule(ROUTED, format!("-g {TAKE}"));
        }
        if self.resolver(family).is_some() {
            let of_family =
                |to: &Option<IpAddr>| to.is_none_or(|ip| ip.is_ipv4() == (family == Family::V4));
            for to in self.hijacked().into_iter().filter(of_family) {
                let to = to.map(|ip| format!("-d {ip} ")).unwrap_or_default();
                for protocol in ["udp", "tcp"] {
                    nat.rule(
                        TAKE,
                        format!("{to}-p {protocol} -m {protocol} --dport {DNS_PORT} -j {DNS}"),
                    );
                }
            }
        }
        nat.rule(TAKE, format!("-g {LOCAL}"));
        if self.captures_output() {
            nat.chain(OUTPUT);
            nat.rule(
                OUTPUT,
                format!("-o {device} -p tcp -j REDIRECT --to-ports {port}"),
            );
            nat.jump_from("OUTPUT", OUTPUT);
        }
        nat.jump_from("PREROUTING", PREROUTING);
        Ok(filter.commit() + &nat.commit())
    }

    /// The two chains that name the host's networks: hijacked DNS is taken only from them, and
    /// TCP to them is left to the kernel.
    fn address_chains(&self, nat: &mut Table, family: Family) {
        nat.chain(DNS);
        nat.chain(LOCAL);
        let local = prefixes(self.local, family);
        if let Some(resolver) = self.resolver(family) {
            for (address, bits) in &local {
                nat.rule(
                    DNS,
                    format!("-s {address}/{bits} -j DNAT --to-destination {resolver}"),
                );
            }
        }
        for (address, bits) in &local {
            nat.rule(LOCAL, format!("-d {address}/{bits} -j RETURN"));
        }
        let port = self.port;
        nat.rule(LOCAL, format!("-p tcp -j REDIRECT --to-ports {port}"));
    }

    /// What replaces the chains that name the host's networks, after those changed.
    pub(crate) fn iptables_refresh(&self, family: Family) -> String {
        let mut nat = Table::new("nat");
        self.address_chains(&mut nat, family);
        nat.commit()
    }
}

impl Owned {
    /// The `iptables-restore` input that removes what is here, given what `iptables -S` printed
    /// for the table; `None` when none of it is. The chains are deleted in a commit of their own:
    /// one that a rule of someone else's still names cannot be, and that must not keep the jumps
    /// and the rules that take traffic in place.
    pub(crate) fn removal(&self, listing: &str) -> Option<String> {
        let chains: Vec<&str> = listing
            .lines()
            .filter_map(|line| line.strip_prefix("-N "))
            .filter(|name| self.chains.contains(name))
            .collect();
        let jumps: Vec<&str> = listing
            .lines()
            .filter_map(|line| line.strip_prefix("-A "))
            .filter(|rule| {
                self.jumps
                    .iter()
                    .any(|(hook, chain)| *rule == format!("{hook} -j {chain}"))
            })
            .collect();
        if chains.is_empty() && jumps.is_empty() {
            return None;
        }
        let table = self.table;
        let mut text = format!("*{table}\n");
        for jump in jumps {
            let _ = writeln!(text, "-D {jump}");
        }
        for name in &chains {
            let _ = writeln!(text, "-F {name}");
        }
        text.push_str("COMMIT\n");
        if !chains.is_empty() {
            let _ = writeln!(text, "*{table}");
            for name in &chains {
                let _ = writeln!(text, "-X {name}");
            }
            text.push_str("COMMIT\n");
        }
        Some(text)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod tests {
    use super::super::local_addresses;
    use super::*;
    use crate::Prefix;
    use crate::options::TunOptions;
    use crate::redirect::AddressSets;

    fn options() -> TunOptions {
        TunOptions {
            inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
            ..TunOptions::default()
        }
    }

    fn with<T>(options: &TunOptions, hijack: &[&str], run: impl FnOnce(&Inputs<'_>) -> T) -> T {
        let hijack: Vec<_> = hijack.iter().map(|to| to.parse().unwrap()).collect();
        let local = local_addresses(
            [
                (2, "192.168.7.1".parse().unwrap(), 24),
                (2, "fd07::1".parse().unwrap(), 64),
                (9, "198.18.0.1".parse().unwrap(), 30),
            ],
            9,
        );
        run(&Inputs {
            options,
            marks: None,
            device: "tun7",
            port: 4321,
            local: &local,
            sets: &AddressSets::default(),
            hijack: &hijack,
        })
    }

    fn install(options: &TunOptions, hijack: &[&str], family: Family) -> String {
        with(options, hijack, |inputs| {
            inputs.iptables_install(family).unwrap()
        })
    }

    fn rules_of<'a>(text: &'a str, chain: &str) -> Vec<&'a str> {
        let prefix = format!("-A {chain} ");
        text.lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .collect()
    }

    #[test]
    fn each_hook_jumps_to_its_chain_and_nat_commits_last() {
        let text = install(&options(), &[], Family::V4);
        let jumps: Vec<_> = text
            .lines()
            .filter(|line| line.starts_with("-I "))
            .collect();
        assert_eq!(
            jumps,
            [
                "-I INPUT -j concord-input",
                "-I FORWARD -j concord-forward",
                "-I OUTPUT -j concord-output",
                "-I PREROUTING -j concord-prerouting",
            ]
        );
        assert!(text.find("*filter").unwrap() < text.find("*nat").unwrap());
        assert_eq!(text.matches("COMMIT").count(), 2);
    }

    #[test]
    fn tcp_is_redirected_except_to_the_hosts_networks() {
        let text = install(&options(), &[], Family::V4);
        let local = rules_of(&text, LOCAL);
        assert!(local.contains(&"-d 192.168.7.0/24 -j RETURN"));
        assert!(local.contains(&"-d 198.18.0.1/32 -j RETURN"));
        assert!(!local.iter().any(|rule| rule.contains("fd07")));
        assert_eq!(local.last(), Some(&"-p tcp -j REDIRECT --to-ports 4321"));
        assert_eq!(
            rules_of(&text, OUTPUT),
            ["-o tun7 -p tcp -j REDIRECT --to-ports 4321"]
        );
    }

    #[test]
    fn a_connection_straight_to_the_listener_is_reset() {
        let text = install(&options(), &[], Family::V4);
        assert_eq!(
            rules_of(&text, INPUT).first(),
            Some(
                &"-p tcp -m tcp --dport 4321 -m conntrack ! --ctstate DNAT \
                  -j REJECT --reject-with tcp-reset"
            )
        );
    }

    #[test]
    fn what_comes_from_the_device_and_from_excluded_interfaces_is_left_alone() {
        let mut o = options();
        o.exclude_interface = vec!["wg0".to_owned()];
        let text = install(&o, &[], Family::V4);
        assert_eq!(
            rules_of(&text, PREROUTING),
            ["-i tun7 -j RETURN", "-i wg0 -j RETURN", "-g concord-routed"]
        );
    }

    #[test]
    fn mac_exclusions_win_before_interface_and_source_allow_lists() {
        for family in [Family::V4, Family::V6] {
            let mut o = options();
            let base = install(
                &TunOptions {
                    include_interface: vec!["eth0".into()],
                    ..options()
                },
                &[],
                family,
            );
            o.exclude_mac_address.push([1; 6]);
            let excluded = install(&o, &[], family);
            assert_eq!(
                rules_of(&excluded, PREROUTING),
                [
                    "-i tun7 -j RETURN",
                    "-m mac --mac-source 01:01:01:01:01:01 -j RETURN",
                    "-g concord-routed"
                ]
            );
            o.include_mac_address = vec![[1; 6], [2, 0xab, 0, 0, 0, 3]];
            o.include_interface.push("eth0".into());
            let filtered = install(&o, &[], family);
            assert_eq!(
                rules_of(&filtered, PREROUTING),
                [
                    "-i tun7 -j RETURN",
                    "-m mac --mac-source 01:01:01:01:01:01 -j RETURN",
                    "-i eth0 -g concord-mac"
                ]
            );
            assert_eq!(
                rules_of(&filtered, MAC),
                [
                    "-m mac --mac-source 01:01:01:01:01:01 -g concord-routed",
                    "-m mac --mac-source 02:ab:00:00:00:03 -g concord-routed"
                ]
            );
            assert_eq!(rules_of(&filtered, OUTPUT), rules_of(&base, OUTPUT));
        }
    }

    #[test]
    fn empty_mac_lists_leave_both_backends_byte_identical() {
        // Generated by ruleset and iptables_install at 5a5afacf2 with the same inputs.
        let explicit = TunOptions {
            include_mac_address: vec![],
            exclude_mac_address: vec![],
            ..options()
        };
        for o in [options(), explicit] {
            with(&o, &["0.0.0.0:53"], |inputs| {
                // Netlink headers use native byte order.
                #[cfg(target_endian = "little")]
                {
                    let mut batch = crate::redirect::wire::Batch::new();
                    batch.add_ruleset(&super::super::ruleset(inputs));
                    assert_eq!(
                        batch.finish().0.as_slice(),
                        include_bytes!("../../../tests/data/empty-mac/nftables.bin")
                    );
                }
                assert_eq!(
                    inputs.iptables_install(Family::V4).unwrap().as_bytes(),
                    include_bytes!("../../../tests/data/empty-mac/iptables.rules")
                );
                assert_eq!(
                    inputs.iptables_install(Family::V6).unwrap().as_bytes(),
                    include_bytes!("../../../tests/data/empty-mac/ip6tables.rules")
                );
            });
        }
    }

    #[test]
    fn included_interfaces_are_the_only_way_in() {
        let mut o = options();
        o.include_interface = vec!["br-lan".to_owned(), "br-guest".to_owned()];
        let text = install(&o, &[], Family::V4);
        assert_eq!(
            rules_of(&text, PREROUTING),
            [
                "-i tun7 -j RETURN",
                "-i br-lan -g concord-routed",
                "-i br-guest -g concord-routed",
            ]
        );
    }

    #[test]
    fn the_hosts_own_traffic_is_not_taken_when_lo_is_left_out() {
        let mut o = options();
        o.exclude_interface = vec!["lo".to_owned()];
        let text = install(&o, &[], Family::V4);
        assert!(!text.contains(OUTPUT));
    }

    #[test]
    fn excluded_ports_return_for_both_protocols() {
        let mut o = options();
        o.exclude_src_port = vec![IdRange::single(123)];
        o.exclude_dst_port = vec![IdRange {
            start: 8000,
            end: 8010,
        }];
        let text = install(&o, &[], Family::V4);
        let rules = rules_of(&text, PREROUTING);
        for expected in [
            "-p tcp -m tcp --sport 123 -j RETURN",
            "-p tcp -m tcp --dport 8000:8010 -j RETURN",
            "-p udp -m udp --sport 123 -j RETURN",
            "-p udp -m udp --dport 8000:8010 -j RETURN",
        ] {
            assert!(rules.contains(&expected), "{expected}");
        }
    }

    #[test]
    fn a_narrowed_route_takes_only_what_is_routed() {
        let mut o = options();
        o.route_address = vec![Prefix::parse("203.0.113.0/24").unwrap()];
        let text = install(&o, &[], Family::V4);
        assert_eq!(
            rules_of(&text, ROUTED),
            ["-d 203.0.113.0/24 -g concord-take"]
        );
        let all = install(&options(), &[], Family::V4);
        assert_eq!(rules_of(&all, ROUTED), ["-g concord-take"]);
    }

    #[test]
    fn hijacked_dns_goes_to_the_resolver_from_the_hosts_networks_only() {
        let text = install(&options(), &["0.0.0.0:53"], Family::V4);
        assert_eq!(
            rules_of(&text, TAKE),
            [
                "-p udp -m udp --dport 53 -j concord-dns",
                "-p tcp -m tcp --dport 53 -j concord-dns",
                "-g concord-local",
            ]
        );
        let dns = rules_of(&text, DNS);
        assert!(dns.contains(&"-s 192.168.7.0/24 -j DNAT --to-destination 198.18.0.2"));
        assert!(dns.iter().all(|rule| rule.starts_with("-s ")));
    }

    #[test]
    fn a_dns_hijack_entry_for_one_address_takes_that_address_only() {
        let text = install(
            &options(),
            &["203.0.113.10:53", "[2001:db8::1]:53"],
            Family::V4,
        );
        assert_eq!(
            rules_of(&text, TAKE),
            [
                "-d 203.0.113.10 -p udp -m udp --dport 53 -j concord-dns",
                "-d 203.0.113.10 -p tcp -m tcp --dport 53 -j concord-dns",
                "-g concord-local",
            ]
        );
        let none = install(&options(), &[], Family::V4);
        assert_eq!(rules_of(&none, TAKE), ["-g concord-local"]);
    }

    #[test]
    fn each_family_is_written_with_its_own_addresses() {
        let mut o = options();
        o.inet6_address = vec![Prefix::parse("fdfe:dcba:9876::1/126").unwrap()];
        let text = install(&o, &["0.0.0.0:53"], Family::V6);
        assert!(text.contains("-A concord-local -d fd07::/64 -j RETURN"));
        assert!(text.contains("-s fd07::/64 -j DNAT --to-destination fdfe:dcba:9876::2"));
        assert!(!text.contains("192.168.7.0"));
        with(&o, &[], |inputs| {
            assert_eq!(inputs.carried(), [Family::V4, Family::V6]);
        });
        with(&options(), &[], |inputs| {
            assert_eq!(inputs.carried(), [Family::V4]);
        });
    }

    #[test]
    fn a_refresh_rewrites_only_the_chains_that_name_the_hosts_networks() {
        let text = with(&options(), &[], |inputs| {
            inputs.iptables_refresh(Family::V4)
        });
        let chains: Vec<_> = text.lines().filter(|line| line.starts_with(':')).collect();
        assert_eq!(chains, [":concord-dns - [0:0]", ":concord-local - [0:0]"]);
        assert!(!text.contains("-I "));
    }

    #[test]
    fn a_name_that_means_more_than_one_interface_is_refused() {
        for name in ["eth+", "a b", "a\"b", "a\nCOMMIT", "", "a\\b"] {
            let mut o = options();
            o.include_interface = vec![name.to_owned()];
            let refused = with(&o, &[], |inputs| inputs.iptables_install(Family::V4));
            assert!(refused.is_err(), "{name:?}");
        }
    }

    fn nat() -> &'static Owned {
        OWNED.iter().find(|owned| owned.table == "nat").unwrap()
    }

    #[test]
    fn removal_frees_the_traffic_before_it_deletes_the_chains() {
        let listing = "-P PREROUTING ACCEPT\n\
            -N DOCKER\n\
            -N concord-local\n\
            -N concord-prerouting\n\
            -A PREROUTING -j concord-prerouting\n\
            -A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n\
            -A PREROUTING -j concord-prerouting\n\
            -A concord-prerouting -g concord-local\n";
        assert_eq!(
            nat().removal(listing).unwrap(),
            "*nat\n\
             -D PREROUTING -j concord-prerouting\n\
             -D PREROUTING -j concord-prerouting\n\
             -F concord-local\n\
             -F concord-prerouting\n\
             COMMIT\n\
             *nat\n\
             -X concord-local\n\
             -X concord-prerouting\n\
             COMMIT\n"
        );
    }

    #[test]
    fn chains_and_jumps_that_only_share_the_prefix_are_kept() {
        let admin = "-P PREROUTING ACCEPT\n\
            -N concord-admin\n\
            -N concord-local-backup\n\
            -A PREROUTING -j concord-admin\n\
            -A PREROUTING -s 10.0.0.0/8 -j concord-local-backup\n\
            -A OUTPUT -g concord-admin\n\
            -A concord-admin -j RETURN\n";
        assert_eq!(nat().removal(admin), None);
        let both = format!("{admin}-N concord-prerouting\n-A PREROUTING -j concord-prerouting\n");
        assert_eq!(
            nat().removal(&both).unwrap(),
            "*nat\n\
             -D PREROUTING -j concord-prerouting\n\
             -F concord-prerouting\n\
             COMMIT\n\
             *nat\n\
             -X concord-prerouting\n\
             COMMIT\n"
        );
    }

    #[test]
    fn everything_an_installation_creates_is_owned_by_it() {
        let mut o = options();
        o.include_mac_address.push([1; 6]);
        let text = install(&o, &["0.0.0.0:53"], Family::V4);
        for block in text.split("COMMIT\n").filter(|block| !block.is_empty()) {
            let table = block.lines().next().unwrap().strip_prefix('*').unwrap();
            let owned = OWNED.iter().find(|owned| owned.table == table).unwrap();
            let chains: Vec<_> = block
                .lines()
                .filter_map(|line| line.strip_prefix(':')?.split(' ').next())
                .collect();
            let jumps: Vec<_> = block
                .lines()
                .filter_map(|line| line.strip_prefix("-I "))
                .collect();
            let mut created = chains.clone();
            let mut listed = owned.chains.to_vec();
            created.sort_unstable();
            listed.sort_unstable();
            assert_eq!(created, listed, "{table}");
            let listed: Vec<_> = owned
                .jumps
                .iter()
                .map(|(hook, chain)| format!("{hook} -j {chain}"))
                .collect();
            let mut jumps: Vec<_> = jumps.into_iter().map(str::to_owned).collect();
            let mut listed = listed;
            jumps.sort_unstable();
            listed.sort_unstable();
            assert_eq!(jumps, listed, "{table}");
        }
    }

    #[test]
    fn a_table_without_concord_chains_needs_no_removal() {
        let listing = "-P INPUT ACCEPT\n-N DOCKER-USER\n-A FORWARD -j DOCKER-USER\n";
        assert_eq!(nat().removal(listing), None);
    }
}
