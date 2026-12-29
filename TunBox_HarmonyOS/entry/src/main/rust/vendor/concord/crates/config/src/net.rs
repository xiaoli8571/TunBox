use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::error::{ConfigError, Result};

pub use concord_common::cidr::IpCidr;

pub fn parse_cidr(text: &str) -> Result<IpCidr> {
    IpCidr::parse(text.trim())
        .ok_or_else(|| ConfigError::new(format!("netip.ParsePrefix(\"{text}\"): invalid prefix")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

/// Each bound must fit `T`, as mihomo's `utils.NewUnsignedRanges[T]` requires.
pub fn parse_unsigned_ranges<T: TryFrom<u64> + Ord + Copy>(text: &str) -> Result<Vec<(T, T)>> {
    let text = text.trim();
    if text.is_empty() || text == "*" {
        return Ok(Vec::new());
    }
    let normalized = text.replace(',', "/");
    let parts: Vec<&str> = normalized.split('/').collect();
    if parts.len() > 28 {
        return Err(ConfigError::new(
            "intRanges error, too many ranges to use, maximum support 28 ranges",
        ));
    }
    let mut ranges = Vec::new();
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (start, end) = match part.split_once('-') {
            Some((a, b)) => (parse_bounded::<T>(a)?, parse_bounded(b)?),
            None => {
                let n: T = parse_bounded(part)?;
                (n, n)
            }
        };
        ranges.push((start.min(end), start.max(end)));
    }
    Ok(ranges)
}

fn parse_bounded<T: TryFrom<u64>>(text: &str) -> Result<T> {
    let text = text.trim_matches(['[', ']', ' ']);
    let value: u64 = (!text.starts_with('+'))
        .then(|| text.parse().ok())
        .flatten()
        .ok_or_else(|| ConfigError::new(format!("intRanges error, can't parse {text:?}")))?;
    T::try_from(value)
        .map_err(|_| ConfigError::new(format!("intRanges error, {value} is out of range")))
}

pub fn parse_port_ranges(text: &str) -> Result<Vec<PortRange>> {
    Ok(parse_unsigned_ranges(text)?
        .into_iter()
        .map(|(start, end)| PortRange { start, end })
        .collect())
}

pub fn listen_address(address: &str) -> Option<SocketAddr> {
    let full = match address.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => address.to_string(),
    };
    if let Ok(addr) = full.parse() {
        return Some(addr);
    }
    // A lookup here would go through getaddrinfo, ahead of the resolver being served.
    match full.rsplit_once(':') {
        Some(("localhost", port)) => port
            .parse()
            .ok()
            .map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_follow_go_int_ranges() {
        assert_eq!(parse_unsigned_ranges::<u16>("443-80").unwrap(), [(80, 443)]);
        assert_eq!(parse_unsigned_ranges::<u16>("[80]").unwrap(), [(80, 80)]);
        assert_eq!(
            parse_unsigned_ranges::<u16>("[ 80 ]-[443]").unwrap(),
            [(80, 443)]
        );
        assert!(parse_unsigned_ranges::<u16>("+5").is_err());
        assert!(parse_unsigned_ranges::<u16>("1-+5").is_err());
        assert!(parse_unsigned_ranges::<u16>("1-2-3").is_err());
        assert!(parse_unsigned_ranges::<u16>("70000").is_err());
    }

    #[test]
    fn a_bare_port_listens_on_every_address() {
        let parsed = |text| listen_address(text).map(|addr| addr.to_string());
        assert_eq!(parsed(":1053").as_deref(), Some("[::]:1053"));
        assert_eq!(parsed("127.0.0.1:53").as_deref(), Some("127.0.0.1:53"));
        assert_eq!(parsed("localhost:53").as_deref(), Some("127.0.0.1:53"));
        assert_eq!(parsed("nonsense"), None);
    }

    #[test]
    fn cidr_is_as_strict_as_go_parse_prefix() {
        assert!(IpCidr::parse("10.0.0.0/8").is_some());
        assert!(IpCidr::parse("10.0.0.0/0").is_some());
        assert!(IpCidr::parse("10.0.0.0/08").is_none());
        assert!(IpCidr::parse("10.0.0.0/+8").is_none());
        assert!(IpCidr::parse("10.0.0.0/").is_none());
        assert!(IpCidr::parse("10.0.0.0/33").is_none());
    }
}
