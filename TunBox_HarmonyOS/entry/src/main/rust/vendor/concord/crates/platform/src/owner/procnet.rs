use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use concord_common::Network;

use super::{Bound, closest_bind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcNetEntry {
    pub local: SocketAddr,
    pub uid: u32,
    pub inode: u64,
}

fn parse_v4(hex: &str) -> Option<IpAddr> {
    if hex.len() != 8 {
        return None;
    }
    let word = u32::from_str_radix(hex, 16).ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())))
}

fn parse_v6(hex: &str) -> Option<IpAddr> {
    if hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for (chunk, word_hex) in octets.chunks_mut(4).zip(hex.as_bytes().chunks(8)) {
        let word = u32::from_str_radix(std::str::from_utf8(word_hex).ok()?, 16).ok()?;
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    Some(IpAddr::V6(Ipv6Addr::from(octets)))
}

/// The kernel prints addresses as native-endian words, so the column positions
/// of `local_address`, `uid` and `inode` are fixed for the tcp and udp tables.
pub fn parse_table(text: &str, ipv6: bool) -> Vec<ProcNetEntry> {
    rows(text, ipv6, None).collect()
}

fn rows(text: &str, ipv6: bool, wanted: Option<u16>) -> impl Iterator<Item = ProcNetEntry> {
    text.lines().skip(1).filter_map(move |line| {
        let mut fields = line.split_whitespace();
        let (addr, port) = fields.nth(1)?.split_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        if wanted.is_some_and(|wanted| port != wanted) {
            return None;
        }
        let ip = if ipv6 {
            parse_v6(addr)?
        } else {
            parse_v4(addr)?
        };
        Some(ProcNetEntry {
            local: SocketAddr::new(ip, port),
            uid: fields.nth(5)?.parse().ok()?,
            inode: fields.nth(1)?.parse().ok()?,
        })
    })
}

fn mapped_or_equal(found: IpAddr, wanted: IpAddr) -> bool {
    match (found, wanted) {
        (IpAddr::V6(v6), IpAddr::V4(v4)) => v6.to_ipv4_mapped() == Some(v4),
        _ => found == wanted,
    }
}

pub fn select(
    entries: impl IntoIterator<Item = ProcNetEntry>,
    src: SocketAddr,
) -> Option<ProcNetEntry> {
    closest_bind(entries.into_iter().filter_map(|entry| {
        // A TIME_WAIT row carries neither an inode nor a uid and may share its port with a live
        // connection.
        if entry.local.port() != src.port() || (entry.inode == 0 && entry.uid == 0) {
            return None;
        }
        let ip = entry.local.ip();
        let bound = if mapped_or_equal(ip, src.ip()) {
            Bound::Exactly
        } else if ip.is_unspecified() {
            Bound::Wildcard
        } else {
            return None;
        };
        Some((bound, entry))
    }))
}

/// A socket closed and still finishing its handshake keeps its uid but reports inode 0, which
/// leads to no process.
pub fn held(entry: &ProcNetEntry) -> bool {
    entry.inode != 0
}

/// Takes a socket that is not `held` too: Android only asks for the uid.
pub fn lookup(network: Network, src: SocketAddr) -> Option<ProcNetEntry> {
    lookup_in(network, src, |_| true, read_table)
}

pub fn lookup_held(network: Network, src: SocketAddr) -> Option<ProcNetEntry> {
    lookup_in(network, src, held, read_table)
}

fn read_table(name: &str) -> Option<String> {
    std::fs::read_to_string(format!("/proc/net/{name}")).ok()
}

fn lookup_in(
    network: Network,
    src: SocketAddr,
    keep: fn(&ProcNetEntry) -> bool,
    read: impl Fn(&str) -> Option<String>,
) -> Option<ProcNetEntry> {
    let proto = network.as_str();
    let tables: &[(&str, bool)] = if src.is_ipv4() {
        &[("", false), ("6", true)]
    } else {
        &[("6", true)]
    };
    let mut wildcard = None;
    for &(suffix, ipv6) in tables {
        let Some(text) = read(&format!("{proto}{suffix}")) else {
            continue;
        };
        let entries = rows(&text, ipv6, Some(src.port())).filter(keep);
        if let Some(entry) = select(entries, src) {
            if mapped_or_equal(entry.local.ip(), src.ip()) {
                return Some(entry);
            }
            wildcard.get_or_insert(entry);
        }
    }
    wildcard
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
        0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0 100 0\n\
        1: 0201A8C0:C350 0101A8C0:01BB 01 00000000:00000000 02:000A7F10 00000000     0        0 22222 2 0 20 4\n\
        2: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000   123        0 33333 1 0 100 0\n\
        bad line\n";

    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
        0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 44444 1 0 100 0\n\
        1: 0000000000000000FFFF00000100007F:2710 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 55555 1 0 100 0\n";

    #[test]
    fn ipv4_rows_decode_in_native_order() {
        let entries = parse_table(TCP, false);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].local, "127.0.0.1:8080".parse().unwrap());
        assert_eq!((entries[0].uid, entries[0].inode), (1000, 11111));
        assert_eq!(entries[1].local, "192.168.1.2:50000".parse().unwrap());
    }

    #[test]
    fn ipv6_rows_decode_and_mapped_addresses_match_ipv4() {
        let entries = parse_table(TCP6, true);
        assert_eq!(entries[0].local, "[::1]:8080".parse().unwrap());
        let v4: SocketAddr = "127.0.0.1:10000".parse().unwrap();
        assert_eq!(select(entries, v4).map(|e| e.uid), Some(1002));
    }

    #[test]
    fn exact_beats_wildcard_and_a_port_alone_matches_nothing() {
        let entries = parse_table(TCP, false);
        let exact: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(select(entries.clone(), exact).map(|e| e.uid), Some(1000));

        let wildcard: SocketAddr = "10.9.9.9:80".parse().unwrap();
        assert_eq!(select(entries.clone(), wildcard).map(|e| e.uid), Some(123));

        let other_ip: SocketAddr = "10.9.9.9:8080".parse().unwrap();
        assert_eq!(select(entries, other_ip), None);
    }

    #[test]
    fn an_exact_bind_in_udp6_beats_a_wildcard_in_udp() {
        let udp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 11111 2 0\n";
        let udp6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0000000000000000FFFF00000501A8C0:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000  1001        0 22222 2 0\n";
        let src: SocketAddr = "192.168.1.5:5353".parse().unwrap();
        let found = lookup_in(Network::Udp, src, held, |name| match name {
            "udp" => Some(udp.to_string()),
            "udp6" => Some(udp6.to_string()),
            _ => None,
        });
        assert_eq!(found.map(|e| e.uid), Some(1001));
    }

    #[test]
    fn only_a_uid_lookup_takes_a_row_no_process_holds() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0100007F:C350 0200007F:1F90 04 00000000:00000000 00:00000000 00000000  1000        0 0 3 0\n\
            1: 0100007F:C350 0300007F:1F91 01 00000000:00000000 00:00000000 00000000  1001        0 77777 1 0 20 4\n";
        let src: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let uid_by = |keep: fn(&ProcNetEntry) -> bool| {
            lookup_in(Network::Tcp, src, keep, |name| {
                (name == "tcp").then(|| table.to_string())
            })
            .map(|e| e.uid)
        };
        assert_eq!(uid_by(held), Some(1001));
        assert_eq!(uid_by(|_| true), Some(1000));
    }

    #[test]
    fn filtered_lookup_matches_selection_from_complete_tables() {
        let v4 =
            format!("{TCP}2: 00000000:2710 - - - - - 7 0 17\n3: 0100007F:2710 - - - - - 9 0 0\n");
        for addr in [
            "127.0.0.1:10000",
            "127.0.0.1:8080",
            "10.0.0.1:10000",
            "10.0.0.1:1",
            "[::1]:8080",
        ] {
            let src: SocketAddr = addr.parse().unwrap();
            for keep in [held as fn(&ProcNetEntry) -> bool, |_| true] {
                let first = if src.is_ipv4() {
                    parse_table(&v4, false)
                } else {
                    Vec::new()
                };
                let all = first.into_iter().chain(parse_table(TCP6, true));
                let expected = select(all.filter(keep), src);
                let got = lookup_in(Network::Tcp, src, keep, |name| match name {
                    "tcp" => Some(v4.clone()),
                    "tcp6" => Some(TCP6.to_owned()),
                    _ => None,
                });
                assert_eq!(got, expected);
            }
        }
    }

    #[test]
    fn a_time_wait_row_on_the_same_address_is_skipped() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
            0: 0100007F:C350 0200007F:1F90 06 00000000:00000000 03:00001770 00000000     0        0 0 3 0\n\
            1: 0100007F:C350 0300007F:1F91 01 00000000:00000000 00:00000000 00000000  1000        0 77777 1 0 20 4\n";
        let entries = parse_table(table, false);
        let src: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        assert_eq!(
            select(entries, src).map(|e| (e.uid, e.inode)),
            Some((1000, 77777))
        );
    }
}
