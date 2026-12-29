use std::net::Ipv4Addr;
use std::sync::Arc;

/// EasyTier's magic DNS zone when `tld-dns-zone` is unset.
const DEFAULT_ZONE: &str = "et.net";

/// One overlay node's name and address, from the instance's own snapshot or its route table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OverlayNode {
    pub(super) hostname: String,
    pub(super) ipv4: Option<Ipv4Addr>,
}

impl OverlayNode {
    /// The nodes of a peers report: one `address hostname` line each.
    pub(super) fn parse_all(report: &str) -> Arc<[OverlayNode]> {
        report
            .lines()
            .filter_map(|line| {
                let (address, hostname) = line.split_once(' ')?;
                Some(OverlayNode {
                    hostname: hostname.to_string(),
                    ipv4: Some(address.parse().ok()?),
                })
            })
            .collect()
    }
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// The zone without its trailing dot, as mihomo's `NormalizeZone`.
pub(super) fn zone(configured: &str) -> String {
    let zone = normalize(configured);
    if zone.is_empty() {
        DEFAULT_ZONE.to_string()
    } else {
        zone
    }
}

fn names(hostname: &str, zone: &str) -> Vec<String> {
    let hostname = normalize(hostname);
    if hostname.is_empty() {
        return Vec::new();
    }
    let mut out = vec![hostname.clone()];
    if hostname != zone && !hostname.ends_with(&format!(".{zone}")) {
        out.push(format!("{hostname}.{zone}"));
    }
    out
}

/// Whether `host` belongs to the overlay zone, so a miss must not fall through to public DNS.
pub(super) fn in_zone(host: &str, zone: &str) -> bool {
    let host = normalize(host);
    !host.is_empty() && (host == zone || host.ends_with(&format!(".{zone}")))
}

pub(super) fn lookup(host: &str, zone: &str, nodes: &[OverlayNode]) -> Option<Ipv4Addr> {
    let host = normalize(host);
    if host.is_empty() {
        return None;
    }
    nodes.iter().find_map(|node| {
        let ip = node.ipv4?;
        names(&node.hostname, zone).contains(&host).then_some(ip)
    })
}

/// The fully qualified name a PTR query for `ip` answers with.
pub(super) fn reverse(ip: Ipv4Addr, zone: &str, nodes: &[OverlayNode]) -> Option<String> {
    nodes
        .iter()
        .filter(|node| node.ipv4 == Some(ip))
        .find_map(|node| names(&node.hostname, zone).pop())
        .map(|name| format!("{name}."))
}

/// The address an `in-addr.arpa` name stands for.
pub(super) fn ptr_ipv4(name: &str) -> Option<Ipv4Addr> {
    let name = normalize(name);
    let labels: Vec<&str> = name.strip_suffix(".in-addr.arpa")?.split('.').collect();
    let [d, c, b, a] = labels.as_slice() else {
        return None;
    };
    Some(Ipv4Addr::new(
        a.parse().ok()?,
        b.parse().ok()?,
        c.parse().ok()?,
        d.parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(hostname: &str, ip: [u8; 4]) -> OverlayNode {
        OverlayNode {
            hostname: hostname.into(),
            ipv4: Some(Ipv4Addr::from(ip)),
        }
    }

    #[test]
    fn names_resolve_bare_and_in_the_zone() {
        let zone = zone("");
        let nodes = [
            node("Alpha", [10, 144, 0, 1]),
            node("b.et.net", [10, 144, 0, 2]),
        ];
        assert_eq!(
            lookup("alpha.", &zone, &nodes),
            Some(Ipv4Addr::new(10, 144, 0, 1))
        );
        assert_eq!(
            lookup("ALPHA.et.net", &zone, &nodes),
            Some(Ipv4Addr::new(10, 144, 0, 1))
        );
        assert_eq!(
            lookup("b.et.net", &zone, &nodes),
            Some(Ipv4Addr::new(10, 144, 0, 2))
        );
        assert_eq!(lookup("b.et.net.et.net", &zone, &nodes), None);
        assert!(in_zone("x.et.net.", &zone));
        assert!(!in_zone("example.com", &zone));
    }

    #[test]
    fn reverse_lookups_answer_the_zone_name() {
        let zone = zone("lan.");
        let nodes = [node("alpha", [10, 144, 0, 1])];
        let ip = ptr_ipv4("1.0.144.10.in-addr.arpa.").unwrap();
        assert_eq!(reverse(ip, &zone, &nodes).as_deref(), Some("alpha.lan."));
        assert_eq!(ptr_ipv4("1.0.144.in-addr.arpa"), None);
        assert_eq!(ptr_ipv4("1.0.144.256.in-addr.arpa"), None);
    }
}
