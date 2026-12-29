use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::cidr::{IpCidr, IpCidrSet};
use concord_platform::{KEEP_ALIVE_IDLE, KEEP_ALIVE_INTERVAL};

#[derive(Clone, Debug)]
pub struct ListenSpec {
    /// `None` leaves the listener off; `Some(0)` binds an ephemeral port.
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub redir_port: Option<u16>,
    pub tproxy_port: Option<u16>,
    /// `*` is the wildcard. Only consulted while `allow_lan` is set.
    pub bind_address: String,
    pub allow_lan: bool,
    pub authentication: Vec<(String, String)>,
    /// Sources that connect without credentials, as mihomo's `skip-auth-prefixes`.
    pub skip_auth: Vec<IpCidr>,
    /// The `user:pass` the host's own requests carry, accepted from loopback clients only.
    pub host_credential: Option<(String, String)>,
    pub lan_allowed_ips: Vec<IpCidr>,
    pub lan_disallowed_ips: Vec<IpCidr>,
    pub tcp_keepalive: bool,
    pub keepalive_idle_secs: u32,
    pub keepalive_interval_secs: u32,
    pub mptcp: bool,
}

impl Default for ListenSpec {
    fn default() -> Self {
        ListenSpec {
            mixed_port: None,
            http_port: None,
            socks_port: None,
            redir_port: None,
            tproxy_port: None,
            bind_address: "*".to_owned(),
            allow_lan: false,
            authentication: Vec::new(),
            skip_auth: Vec::new(),
            host_credential: None,
            lan_allowed_ips: vec![
                IpCidr {
                    addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    prefix: 0,
                },
                IpCidr {
                    addr: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    prefix: 0,
                },
            ],
            lan_disallowed_ips: Vec::new(),
            tcp_keepalive: true,
            keepalive_idle_secs: 0,
            keepalive_interval_secs: 0,
            mptcp: false,
        }
    }
}

/// A `user:pass` line, split at the first colon. A line without one is dropped.
pub fn parse_credential(line: &str) -> Option<(String, String)> {
    line.split_once(':')
        .map(|(user, pass)| (user.to_owned(), pass.to_owned()))
}

#[derive(Debug, Default)]
pub(crate) struct Authenticator {
    users: HashMap<String, String>,
}

impl Authenticator {
    pub(crate) fn new(credentials: &[(String, String)]) -> Option<Self> {
        if credentials.is_empty() {
            return None;
        }
        Some(Authenticator {
            users: credentials.iter().cloned().collect(),
        })
    }

    pub(crate) fn verify(&self, user: &[u8], pass: &[u8]) -> bool {
        let Ok(user) = std::str::from_utf8(user) else {
            return false;
        };
        self.users
            .get(user)
            .is_some_and(|known| known.as_bytes() == pass)
    }
}

#[derive(Debug)]
pub(crate) struct HostCredential {
    user: String,
    pass: String,
}

impl HostCredential {
    pub(crate) fn matches(&self, user: &[u8], pass: &[u8]) -> bool {
        self.user.as_bytes() == user && self.pass.as_bytes() == pass
    }
}

/// Result of authenticating a proxy handshake: carries the client identity once so
/// `Host` has a single representation across handshake and policy checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Authenticated {
    Unverified(Option<Arc<str>>),
    VerifiedUser(Option<Arc<str>>),
    Host,
}

impl Authenticated {
    pub(crate) fn into_client(self) -> crate::ctx::Client {
        match self {
            Self::Unverified(user) | Self::VerifiedUser(user) => {
                crate::ctx::Client { user, host: false }
            }
            Self::Host => crate::ctx::Client::host(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AuthMode<'a> {
    Open,
    Required(&'a Authenticator),
}

impl<'a> AuthMode<'a> {
    pub(crate) fn authenticate(self, credentials: Option<(&[u8], &[u8])>) -> Option<Authenticated> {
        let user_of = |raw: &[u8]| crate::ctx::user_of(&String::from_utf8_lossy(raw));
        match self {
            Self::Open => Some(Authenticated::Unverified(
                credentials.and_then(|(u, _)| user_of(u)),
            )),
            Self::Required(auth) => {
                let (user, pass) = credentials?;
                auth.verify(user, pass)
                    .then(|| Authenticated::VerifiedUser(user_of(user)))
            }
        }
    }
}

/// What a proxy handshake asks of the logins it checks a client against.
pub(crate) trait Asks: Copy {
    /// Whether a client has to log in at all.
    fn requires(self) -> bool;
    fn authenticate(self, credentials: Option<(&[u8], &[u8])>) -> Option<Authenticated>;
}

impl Asks for CredentialPolicy<'_> {
    fn requires(self) -> bool {
        matches!(self.mode, AuthMode::Required(_))
    }

    fn authenticate(self, credentials: Option<(&[u8], &[u8])>) -> Option<Authenticated> {
        CredentialPolicy::authenticate(self, credentials)
    }
}

/// Authentication policy shared by HTTP and SOCKS inbounds.
#[derive(Clone, Copy)]
pub(crate) struct CredentialPolicy<'a> {
    mode: AuthMode<'a>,
    host: Option<&'a HostCredential>,
}

impl<'a> CredentialPolicy<'a> {
    pub(crate) fn from_parts(
        auth: Option<&'a Authenticator>,
        host: Option<&'a HostCredential>,
    ) -> Self {
        Self {
            mode: auth.map_or(AuthMode::Open, AuthMode::Required),
            host,
        }
    }

    pub(crate) fn authenticate(self, credentials: Option<(&[u8], &[u8])>) -> Option<Authenticated> {
        match self.host {
            Some(host) if credentials.is_some_and(|(u, p)| host.matches(u, p)) => {
                Some(Authenticated::Host)
            }
            _ => self.mode.authenticate(credentials),
        }
    }
}

/// What a connection checks at accept and at handshake. Swapped as a whole on
/// every reconcile, so an unchanged listener still sees the new lists.
#[derive(Debug)]
pub(crate) struct Policy {
    auth: Option<Authenticator>,
    skip_auth: IpCidrSet,
    host: Option<HostCredential>,
    allowed: IpCidrSet,
    disallowed: IpCidrSet,
    pub(crate) keepalive: Option<Keepalive>,
}

fn cidr_set(items: &[IpCidr]) -> IpCidrSet {
    items.iter().map(|cidr| (cidr.addr, cidr.prefix)).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Keepalive {
    pub(crate) idle: Duration,
    pub(crate) interval: Duration,
}

fn keepalive_secs(secs: u32, default: Duration) -> Duration {
    if secs == 0 {
        default
    } else {
        Duration::from_secs(u64::from(secs))
    }
}

impl Policy {
    pub(crate) fn from_spec(spec: &ListenSpec) -> Self {
        Policy {
            auth: Authenticator::new(&spec.authentication),
            skip_auth: cidr_set(&spec.skip_auth),
            host: spec
                .host_credential
                .clone()
                .filter(|(user, pass)| !user.is_empty() && !pass.is_empty())
                .map(|(user, pass)| HostCredential { user, pass }),
            allowed: cidr_set(&spec.lan_allowed_ips),
            disallowed: cidr_set(&spec.lan_disallowed_ips),
            keepalive: spec.tcp_keepalive.then(|| Keepalive {
                idle: keepalive_secs(spec.keepalive_idle_secs, KEEP_ALIVE_IDLE),
                interval: keepalive_secs(spec.keepalive_interval_secs, KEEP_ALIVE_INTERVAL),
            }),
        }
    }

    pub(crate) fn admits(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        self.allowed.contains(ip) && !self.disallowed.contains(ip)
    }

    pub(crate) fn authenticator(&self, ip: IpAddr) -> Option<&Authenticator> {
        if self.skip_auth.contains(unmap(ip)) {
            return None;
        }
        self.auth.as_ref()
    }

    /// Offered to loopback clients only: the host connects over loopback, and a LAN client
    /// that learned the credential still cannot use it. A request that presents it passes
    /// whatever `authentication` and `skip-auth-prefixes` say and is the host's.
    pub(crate) fn host(&self, ip: IpAddr) -> Option<&HostCredential> {
        self.host.as_ref().filter(|_| ip.is_loopback())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> IpCidr {
        let text = match text.contains('/') {
            true => text.to_owned(),
            false => format!("{text}/{}", if text.contains(':') { 128 } else { 32 }),
        };
        IpCidr::parse(&text).unwrap()
    }

    #[test]
    fn cidr_matches_within_a_family_only() {
        assert!(cidr("10.0.0.0/8").contains("10.9.8.7".parse().unwrap()));
        assert!(!cidr("10.0.0.0/8").contains("11.0.0.1".parse().unwrap()));
        assert!(cidr("0.0.0.0/0").contains("203.0.113.9".parse().unwrap()));
        assert!(!cidr("0.0.0.0/0").contains("::1".parse().unwrap()));
        assert!(cidr("::/0").contains("::1".parse().unwrap()));
        assert!(cidr("fe80::/10").contains("fe80::1".parse().unwrap()));
        assert!(!cidr("fe80::/10").contains("fec0::1".parse().unwrap()));
    }

    #[test]
    fn keepalive_follows_the_spec_with_the_default_for_zero() {
        let secs = Duration::from_secs;
        let mut spec = ListenSpec::default();
        let default = Keepalive {
            idle: secs(300),
            interval: secs(75),
        };
        assert_eq!(Policy::from_spec(&spec).keepalive, Some(default));
        spec.keepalive_idle_secs = 120;
        spec.keepalive_interval_secs = 30;
        assert_eq!(
            Policy::from_spec(&spec).keepalive,
            Some(Keepalive {
                idle: secs(120),
                interval: secs(30),
            })
        );
        spec.tcp_keepalive = false;
        assert_eq!(Policy::from_spec(&spec).keepalive, None);
    }

    #[test]
    fn mapped_addresses_are_compared_as_ipv4() {
        let mapped = Policy::from_spec(&ListenSpec {
            lan_allowed_ips: vec![cidr("192.168.0.0/16")],
            ..Default::default()
        });
        assert!(mapped.admits("::ffff:192.168.1.1".parse().unwrap()));
        let v6_only = Policy::from_spec(&ListenSpec {
            lan_allowed_ips: vec![cidr("::/0")],
            ..Default::default()
        });
        assert!(!v6_only.admits("::ffff:192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn bare_addresses_are_host_prefixes_and_bad_lengths_fail() {
        assert!(cidr("1.2.3.4").contains("1.2.3.4".parse().unwrap()));
        assert!(!cidr("1.2.3.4").contains("1.2.3.5".parse().unwrap()));
        assert!(IpCidr::parse("1.2.3.4/33").is_none());
        assert!(IpCidr::parse("::/129").is_none());
        assert!(IpCidr::parse("nope").is_none());
    }

    #[test]
    fn an_empty_allow_list_admits_nobody_and_deny_wins() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let mut spec = ListenSpec::default();
        assert!(Policy::from_spec(&spec).admits(ip));
        spec.lan_disallowed_ips = vec![cidr("10.0.0.0/24")];
        assert!(!Policy::from_spec(&spec).admits(ip));
        spec.lan_disallowed_ips.clear();
        spec.lan_allowed_ips.clear();
        assert!(!Policy::from_spec(&spec).admits(ip));
    }

    #[test]
    fn the_lists_cover_ipv6_peers() {
        let ip: IpAddr = "fd00::1".parse().unwrap();
        let mut spec = ListenSpec::default();
        assert!(Policy::from_spec(&spec).admits(ip));
        spec.lan_allowed_ips = vec![cidr("0.0.0.0/0")];
        assert!(!Policy::from_spec(&spec).admits(ip));
        spec.lan_allowed_ips = vec![cidr("fd00::/8")];
        assert!(Policy::from_spec(&spec).admits(ip));
        spec.lan_disallowed_ips = vec![cidr("fd00::1")];
        assert!(!Policy::from_spec(&spec).admits(ip));
    }

    #[test]
    fn credentials_split_at_the_first_colon() {
        assert_eq!(
            parse_credential("a:b:c"),
            Some(("a".to_owned(), "b:c".to_owned()))
        );
        assert_eq!(parse_credential("nocolon"), None);
    }

    #[test]
    fn the_host_credential_is_offered_to_loopback_clients_only() {
        let policy = Policy::from_spec(&ListenSpec {
            host_credential: Some(("h".into(), "s".into())),
            ..Default::default()
        });
        for loopback in ["127.0.0.1", "127.8.9.1", "::1"] {
            let host = policy.host(loopback.parse().unwrap());
            assert!(
                host.is_some_and(|host| host.matches(b"h", b"s")),
                "{loopback}"
            );
        }
        for remote in ["192.168.1.2", "10.0.0.1", "fe80::1"] {
            assert!(policy.host(remote.parse().unwrap()).is_none(), "{remote}");
        }
        assert!(
            Policy::from_spec(&ListenSpec::default())
                .host(std::net::Ipv4Addr::LOCALHOST.into())
                .is_none()
        );
    }

    #[test]
    fn a_host_credential_missing_its_user_or_password_is_none() {
        for (user, pass) in [("", ""), ("", "s"), ("h", "")] {
            let policy = Policy::from_spec(&ListenSpec {
                host_credential: Some((user.into(), pass.into())),
                ..Default::default()
            });
            assert!(
                policy.host(std::net::Ipv4Addr::LOCALHOST.into()).is_none(),
                "{user:?}:{pass:?}"
            );
        }
    }

    #[test]
    fn policy_agrees_with_linear_cidr_scan() {
        let probes: Vec<IpAddr> = [
            "0.0.0.0",
            "10.0.0.1",
            "10.0.0.2",
            "192.168.1.1",
            "192.168.1.2",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:192.168.1.1",
            "::ffff:10.0.0.1",
            "fd00::1",
            "fd00::2",
            "2001:db8::1",
        ]
        .into_iter()
        .map(|text| text.parse().unwrap())
        .collect();

        let cases: &[(&[&str], &[&str], &[&str])] = &[
            (&[], &[], &[]),
            (&["0.0.0.0/0"], &["192.168.1.1/32"], &["10.0.0.0/8"]),
            (&["::/0"], &["fd00::1/128"], &["::1/128"]),
            (
                &["0.0.0.0/0", "::/0"],
                &["10.0.0.0/24", "192.168.1.0/24", "fd00::/8"],
                &["192.168.1.1/32", "fd00::2/128"],
            ),
            (
                &["192.168.1.0/24", "192.168.1.1/32", "fd00::1/128"],
                &["192.168.1.1/32"],
                &["0.0.0.0/0"],
            ),
        ];

        for &(allow, deny, skip) in cases {
            let allowed: Vec<IpCidr> = allow.iter().map(|s| cidr(s)).collect();
            let disallowed: Vec<IpCidr> = deny.iter().map(|s| cidr(s)).collect();
            let skip_auth: Vec<IpCidr> = skip.iter().map(|s| cidr(s)).collect();
            let spec = ListenSpec {
                authentication: vec![("u".into(), "p".into())],
                lan_allowed_ips: allowed.clone(),
                lan_disallowed_ips: disallowed.clone(),
                skip_auth: skip_auth.clone(),
                ..Default::default()
            };
            let policy = Policy::from_spec(&spec);
            for &ip in &probes {
                let linear_admit = allowed.iter().any(|net| net.contains(unmap(ip)))
                    && !disallowed.iter().any(|net| net.contains(unmap(ip)));
                assert_eq!(
                    policy.admits(ip),
                    linear_admit,
                    "admits {allow:?}/{deny:?} {ip}"
                );
                let linear_auth = !skip_auth.iter().any(|net| net.contains(unmap(ip)));
                assert_eq!(
                    policy.authenticator(ip).is_some(),
                    linear_auth,
                    "auth {skip:?} {ip}"
                );
            }
        }
    }
}
