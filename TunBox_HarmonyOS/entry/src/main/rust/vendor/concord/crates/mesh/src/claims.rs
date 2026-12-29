//! Which names and addresses a tailnet holds, worked out once per digest and asked once per
//! connection or query. The conditions are sing-box's for its `preferred_by` rule item:
//! a name under a DNS route, a host record, or a single label that a search domain completes;
//! an address of another peer, or one inside a subnet route the node accepted.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use concord_common::addr::unmap;
use concord_common::cidr::parse_prefix;
use concord_common::mesh::name_key;

use crate::digest::{Digest, Peer};

#[derive(Debug, Default)]
pub struct Claims {
    /// Suffixes the tailnet answers from its own records alone. They come first: a name under
    /// one is not forwarded even when a forwarded suffix holds it too.
    local: Vec<String>,
    forwarded: Vec<String>,
    suffixes: Vec<String>,
    hosts: HashSet<String>,
    search: Vec<String>,
    peers: HashMap<IpAddr, Arc<str>>,
    own: Vec<IpAddr>,
    routes: Vec<Route>,
    left_out: Vec<LeftOut>,
}

/// A route that was offered and not taken, and the network of the device it overlaps. The
/// route is what it is known by: the address the device has on that network may change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub route: String,
    pub link: String,
}

#[derive(Debug)]
struct Route {
    net: IpAddr,
    bits: u8,
    label: Arc<str>,
}

fn same_net(a: IpAddr, b: IpAddr, bits: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            (u32::from(a) ^ u32::from(b)) & mask == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            (u128::from(a) ^ u128::from(b)) & mask == 0
        }
        _ => false,
    }
}

/// A prefix with an IPv4-mapped address written as the IPv4 prefix it is, so that its length
/// counts bits of the family its address is compared in. One that reaches outside the mapped
/// range is no network of either family.
fn normal(net: IpAddr, bits: u8) -> Option<(IpAddr, u8)> {
    let plain = unmap(net);
    match plain.is_ipv4() == net.is_ipv4() {
        true => Some((net, bits)),
        false => bits.checked_sub(96).map(|bits| (plain, bits)),
    }
}

impl Route {
    fn holds(&self, ip: IpAddr) -> bool {
        same_net(self.net, ip, self.bits)
    }

    fn overlaps(&self, net: IpAddr, bits: u8) -> bool {
        same_net(self.net, net, self.bits.min(bits))
    }
}

fn canonical(name: &str) -> String {
    name_key(name).into_owned()
}

fn under(host: &str, suffix: &str) -> bool {
    host.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

fn display_name(peer: &Peer) -> Arc<str> {
    let name = if peer.name.is_empty() {
        peer.dns_name.as_str()
    } else {
        peer.name.as_str()
    };
    Arc::from(name)
}

impl Claims {
    /// `links` are the networks the device's own interfaces sit on, each as an address and its
    /// prefix length: a subnet route that shares addresses with one would take what the device
    /// reaches without the tailnet, so it is left out.
    pub fn new(digest: &Digest, links: &[(IpAddr, u8)]) -> Claims {
        if !digest.running() {
            return Claims::default();
        }
        let dns = &digest.dns;
        let names = |list: &[String]| -> Vec<String> {
            let mut names: Vec<String> = list.iter().map(|name| canonical(name)).collect();
            names.retain(|name| !name.is_empty());
            names.sort();
            names.dedup();
            names
        };
        let local = names(&dns.local);
        let mut forwarded = names(&dns.forward);
        forwarded.sort_by_key(|suffix| std::cmp::Reverse(suffix.split('.').count()));
        let suffixes = names(&[local.as_slice(), forwarded.as_slice()].concat());

        let own = digest.own.iter();
        let mut hosts: HashSet<String> = own
            .chain(&digest.peers)
            .map(|peer| canonical(&peer.dns_name))
            .chain(dns.extra.iter().map(|record| canonical(&record.name)))
            .filter(|name| !name.is_empty())
            .collect();
        hosts.shrink_to_fit();
        let search: Vec<String> = dns.search.iter().map(|name| canonical(name)).collect();

        let own_addrs: Vec<IpAddr> = digest
            .own
            .iter()
            .flat_map(|own| own.addrs.iter().map(|addr| unmap(*addr)))
            .collect();
        let links = links
            .iter()
            .filter_map(|(addr, bits)| normal(*addr, *bits))
            .filter(|(addr, bits)| *bits > 0 && !own_addrs.contains(addr));
        let links: Vec<(IpAddr, u8)> = links.collect();
        let mut left_out = Vec::new();
        let mut peers = HashMap::new();
        let mut routes = Vec::new();
        for peer in &digest.peers {
            let name = display_name(peer);
            for addr in &peer.addrs {
                peers.insert(unmap(*addr), name.clone());
            }
            for text in &peer.routes {
                let prefix = parse_prefix(text).and_then(|(net, bits)| normal(net, bits));
                let Some((net, bits)) = prefix.filter(|(_, bits)| *bits > 0) else {
                    continue;
                };
                let route = Route {
                    net,
                    bits,
                    label: Arc::from(text.as_str()),
                };
                let link = links
                    .iter()
                    .find(|(addr, bits)| route.overlaps(*addr, *bits));
                match link {
                    Some((addr, bits)) => left_out.push(LeftOut {
                        route: format!("{text} of {name}"),
                        link: format!("{addr}/{bits}"),
                    }),
                    None => routes.push(route),
                }
            }
        }
        routes.sort_by_key(|route| std::cmp::Reverse(route.bits));
        Claims {
            local,
            forwarded,
            suffixes,
            hosts,
            search,
            peers,
            own: own_addrs,
            routes,
            left_out,
        }
    }

    /// `Some(true)` when a suffix the tailnet forwards holds `host`, `Some(false)` when one it
    /// answers alone does, which is asked first as tailscale's resolver asks it.
    fn route(&self, host: &str) -> Option<bool> {
        let held = |suffixes: &[String]| suffixes.iter().any(|suffix| under(host, suffix));
        if held(&self.local) {
            Some(false)
        } else {
            held(&self.forwarded).then_some(true)
        }
    }

    /// The names a single label stands for that the tailnet has a record for, or that fall
    /// under a suffix it answers or forwards, in the order of its search domains. Any other is left out: asked of the tailnet's resolver
    /// it would go to whatever resolver the tailnet uses for every other name.
    pub fn completions(&self, host: &str) -> Vec<String> {
        let host = name_key(host);
        if host.is_empty() || host.contains('.') {
            return Vec::new();
        }
        let complete = |domain: &String| format!("{host}.{domain}");
        let held = |name: &String| self.route(name).is_some() || self.hosts.contains(name);
        self.search.iter().map(complete).filter(held).collect()
    }

    pub fn name(&self, host: &str) -> bool {
        let host = name_key(host);
        let host = host.as_ref();
        if host.is_empty() {
            return false;
        }
        if self.route(host).is_some() || self.hosts.contains(host) {
            return true;
        }
        let known = |name: &String| self.hosts.contains(name) || self.route(name) == Some(true);
        self.completions(host).iter().any(known)
    }

    pub fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        let ip = self.foreign(ip)?;
        self.peers.get(&ip).cloned().or_else(|| self.route_of(ip))
    }

    /// The accepted subnet route that holds `ip`.
    pub fn subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.route_of(self.foreign(ip)?)
    }

    fn foreign(&self, ip: IpAddr) -> Option<IpAddr> {
        let ip = unmap(ip);
        (!self.own.contains(&ip)).then_some(ip)
    }

    fn route_of(&self, ip: IpAddr) -> Option<Arc<str>> {
        let route = self.routes.iter().find(|route| route.holds(ip))?;
        Some(route.label.clone())
    }

    pub fn has_subnets(&self) -> bool {
        !self.routes.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.local.is_empty()
            && self.forwarded.is_empty()
            && self.hosts.is_empty()
            && self.search.is_empty()
            && self.peers.is_empty()
            && self.routes.is_empty()
    }

    pub fn suffixes(&self) -> &[String] {
        &self.suffixes
    }

    pub fn left_out(&self) -> &[LeftOut] {
        &self.left_out
    }
}

pub fn under_any(host: &str, suffixes: &[String]) -> bool {
    let host = name_key(host);
    suffixes.iter().any(|suffix| under(&host, suffix))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn digest() -> Digest {
        serde_json::from_value(json!({
            "state": "Running",
            "magic_dns_suffix": "tail.example",
            "self": {"id": "s", "name": "laptop", "dns_name": "laptop.tail.example",
                     "addrs": ["100.64.0.1", "fd7a::1"]},
            "peers": [
                {"id": "a", "name": "phone", "dns_name": "phone.tail.example",
                 "addrs": ["100.64.0.2", "fd7a::2"]},
                {"id": "b", "name": "router", "dns_name": "router.tail.example",
                 "addrs": ["100.64.0.3"],
                 "routes": ["10.1.0.0/16", "10.1.2.0/24", "192.168.1.0/24", "fd00:1::/64", "0.0.0.0/0", "bogus"]},
            ],
            "dns": {
                "search": ["tail.example"],
                "local": ["tail.example", "64.100.in-addr.arpa"],
                "forward": ["corp.example"],
                "extra": [{"name": "db.other.example.", "value": "10.1.0.9"}],
            },
        }))
        .unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn names_under_a_route_host_records_and_completed_labels_are_the_tailnets() {
        let claims = Claims::new(&digest(), &[]);
        for name in [
            "phone.tail.example",
            "Phone.Tail.Example.",
            "nobody.tail.example",
            "tail.example",
            "git.corp.example",
            "a.b.corp.example",
            "db.other.example",
            "3.0.64.100.in-addr.arpa",
            "phone",
            "ROUTER",
            "laptop",
        ] {
            assert!(claims.name(name), "{name}");
        }
        for name in [
            "example",
            "other.example",
            "xtail.example",
            "corp.example.com",
            "printer",
            "",
            ".",
        ] {
            assert!(!claims.name(name), "{name}");
        }
    }

    #[test]
    fn the_magicdns_suffix_is_the_tailnets_only_while_its_resolver_answers_for_it() {
        let mut digest = digest();
        digest.dns.local.clear();
        let claims = Claims::new(&digest, &[]);
        for name in ["phone.tail.example", "phone", "git.corp.example"] {
            assert!(claims.name(name), "{name}");
        }
        for name in ["nobody.tail.example", "tail.example", "nobody"] {
            assert!(!claims.name(name), "{name}");
        }
        assert!(claims.completions("nobody").is_empty());
    }

    #[test]
    fn a_search_domain_that_is_forwarded_takes_every_single_label() {
        let mut digest = digest();
        digest.dns.search.push("corp.example".into());
        let claims = Claims::new(&digest, &[]);
        assert!(claims.name("printer"));
        assert!(!claims.name("printer.lan"));
    }

    #[test]
    fn a_single_label_stands_only_for_the_names_the_tailnet_holds() {
        let mut digest = digest();
        digest.dns.search = vec![
            "lan.example".into(),
            "tail.example".into(),
            "corp.example".into(),
        ];
        let claims = Claims::new(&digest, &[]);
        assert_eq!(
            claims.completions("phone"),
            ["phone.tail.example", "phone.corp.example"]
        );
        assert_eq!(
            claims.completions("printer"),
            ["printer.tail.example", "printer.corp.example"]
        );
        digest.dns.search = vec!["lan.example".into(), "tail.example".into()];
        let claims = Claims::new(&digest, &[]);
        assert_eq!(claims.completions("printer"), ["printer.tail.example"]);
        assert!(!claims.name("printer"));
        digest.dns.search = vec!["lan.example".into()];
        assert!(Claims::new(&digest, &[]).completions("phone").is_empty());
    }

    #[test]
    fn peers_and_accepted_routes_are_the_tailnets_but_not_this_device() {
        let claims = Claims::new(&digest(), &[]);
        assert_eq!(claims.addr(ip("100.64.0.2")).as_deref(), Some("phone"));
        assert_eq!(claims.addr(ip("fd7a::2")).as_deref(), Some("phone"));
        assert_eq!(
            claims.addr(ip("::ffff:100.64.0.3")).as_deref(),
            Some("router")
        );
        assert_eq!(claims.addr(ip("10.1.9.9")).as_deref(), Some("10.1.0.0/16"));
        assert_eq!(claims.addr(ip("10.1.2.9")).as_deref(), Some("10.1.2.0/24"));
        assert_eq!(claims.addr(ip("fd00:1::9")).as_deref(), Some("fd00:1::/64"));
        for outside in [
            "100.64.0.1",
            "fd7a::1",
            "100.64.0.9",
            "10.2.0.1",
            "8.8.8.8",
            "fd00:2::1",
        ] {
            assert_eq!(claims.addr(ip(outside)), None, "{outside}");
        }
        assert!(claims.has_subnets());
    }

    #[test]
    fn a_route_that_shares_addresses_with_the_devices_own_network_is_left_out() {
        let links = [
            (ip("192.168.1.20"), 24),
            (ip("100.64.0.1"), 32),
            (ip("127.0.0.1"), 8),
        ];
        let claims = Claims::new(&digest(), &links);
        assert_eq!(claims.addr(ip("192.168.1.7")), None);
        assert_eq!(claims.addr(ip("10.1.9.9")).as_deref(), Some("10.1.0.0/16"));
        assert_eq!(claims.left_out().len(), 1, "{:?}", claims.left_out());
        assert_eq!(claims.left_out()[0].route, "192.168.1.0/24 of router");

        let mut narrower = digest();
        narrower.peers[1].routes = vec!["192.168.1.128/25".into(), "fd00:1:0:0:8000::/65".into()];
        let links = [(ip("192.168.1.20"), 24), (ip("fd00:1::20"), 64)];
        let claims = Claims::new(&narrower, &links);
        assert_eq!(claims.addr(ip("192.168.1.200")), None);
        assert_eq!(claims.addr(ip("fd00:1:0:0:8000::1")), None);
        assert!(!claims.has_subnets());

        let apart = Claims::new(&narrower, &[(ip("192.168.2.20"), 24)]);
        assert_eq!(
            apart.addr(ip("192.168.1.200")).as_deref(),
            Some("192.168.1.128/25")
        );
    }

    #[test]
    fn an_ipv4_mapped_prefix_is_the_ipv4_network_it_names() {
        let mut digest = digest();
        digest.peers[1].routes = vec!["::ffff:10.1.0.0/112".into(), "::ffff:0.0.0.0/64".into()];
        let claims = Claims::new(&digest, &[]);
        assert_eq!(
            claims.addr(ip("10.1.9.9")).as_deref(),
            Some("::ffff:10.1.0.0/112")
        );
        for outside in ["10.2.0.1", "8.8.8.8", "fd00::1"] {
            assert_eq!(claims.addr(ip(outside)), None, "{outside}");
        }
        let mapped_link = [(ip("::ffff:10.1.3.4"), 120)];
        assert!(!Claims::new(&digest, &mapped_link).has_subnets());
        let short_link = [(ip("::ffff:10.9.3.4"), 64)];
        assert!(Claims::new(&digest, &short_link).has_subnets());
    }

    #[test]
    fn this_devices_own_tailnet_address_is_never_a_peer_or_inside_a_route() {
        let mut digest = digest();
        digest.peers[1].routes = vec!["100.64.0.0/24".into()];
        digest.peers[0].addrs.push(ip("100.64.0.1"));
        let claims = Claims::new(&digest, &[(ip("100.64.0.1"), 32)]);
        assert_eq!(claims.addr(ip("100.64.0.1")), None);
        assert_eq!(claims.addr(ip("::ffff:100.64.0.1")), None);
        assert_eq!(
            claims.addr(ip("100.64.0.9")).as_deref(),
            Some("100.64.0.0/24")
        );
    }

    #[test]
    fn a_single_label_is_completed_the_way_the_tailnets_resolver_would_answer_it() {
        let mut digest = digest();
        digest.dns.search = vec!["tail.example".into(), "corp.example".into()];
        let claims = Claims::new(&digest, &[]);
        assert_eq!(
            claims.completions("Printer"),
            ["printer.tail.example", "printer.corp.example"]
        );
        assert!(claims.completions("a.b").is_empty());

        digest.dns.search = vec!["dev.corp.example".into()];
        digest.dns.local.push("dev.corp.example".into());
        let shadowed = Claims::new(&digest, &[]);
        assert!(!shadowed.name("printer"));
        digest.dns.extra.push(crate::digest::Record {
            name: "printer.dev.corp.example".into(),
            ..Default::default()
        });
        assert!(Claims::new(&digest, &[]).name("printer"));
    }

    #[test]
    fn a_node_that_is_not_running_holds_nothing() {
        for state in ["NeedsLogin", "Starting", "Stopped", ""] {
            let mut digest = digest();
            digest.state = state.into();
            let claims = Claims::new(&digest, &[]);
            assert!(!claims.name("phone.tail.example") && claims.addr(ip("100.64.0.2")).is_none());
            assert!(!claims.has_subnets());
        }
    }
}
