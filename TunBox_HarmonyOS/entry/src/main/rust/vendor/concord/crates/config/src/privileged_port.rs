//! Linux lets only a process with `CAP_NET_BIND_SERVICE` bind a port below 1024
//! (`net/ipv4/af_inet.c`, `__inet_bind`), and Android gives an app none. A listener that names
//! such a port is kept, but its ports below 1024 are left closed as the profile loads and noted
//! at `info`, where binding one and failing would tell the host a service is down. mihomo logs
//! that failure and goes on.

use crate::listener::Binds;
use crate::net::{PortRange, listen_address};
use crate::profile::Profile;
use crate::report::{Kind, Notice, Platform};

const FIRST_UNPRIVILEGED_PORT: u16 = 1024;

const CLOSED: &str = "ports below 1024 are not opened: Android apps cannot listen on them";
const DNS_CLOSED: &str = "ports below 1024 are not opened: Android apps cannot listen on them; \
                          the TUN still answers DNS inside the VPN";

fn allowed(start: u16, end: u16) -> impl Iterator<Item = PortRange> {
    let zero = (start == 0).then_some(PortRange { start: 0, end: 0 });
    let start = start.max(FIRST_UNPRIVILEGED_PORT);
    zero.into_iter()
        .chain((start <= end).then_some(PortRange { start, end }))
}

fn refused(platform: Platform, port: u16) -> bool {
    platform == Platform::Android && allowed(port, port).next().is_none()
}

fn notice(path: impl Into<String>, text: &str) -> Notice {
    Notice::new(Kind::Info("privileged_port"), path, text)
}

pub(crate) fn inbound_notice(path: impl Into<String>, key: &str) -> Notice {
    notice(path, CLOSED).key(key)
}

pub(crate) fn close_binds(binds: &mut Binds, platform: Platform) -> bool {
    match binds {
        Binds::Addrs(addrs) => {
            let before = addrs.len();
            addrs.retain(|addr| !refused(platform, addr.port()));
            addrs.len() != before
        }
        Binds::Ports { .. } if platform != Platform::Android => false,
        Binds::Ports { ports, .. } => {
            let kept: Vec<_> = ports.iter().flat_map(|r| allowed(r.start, r.end)).collect();
            let took = kept != *ports;
            *ports = kept;
            // No ranges would mean a port the system chooses.
            if took && ports.is_empty() {
                *binds = Binds::Addrs(Vec::new());
            }
            took
        }
    }
}

/// The top-level ports, `dns.listen` and `tunnels`; a listener's binds are closed as it is read.
pub(crate) fn close_in(mut profile: Profile) -> Profile {
    let platform = profile.platform;
    let general = &mut profile.general;
    for (key, port) in [
        ("port", &mut general.port),
        ("socks-port", &mut general.socks_port),
        ("mixed-port", &mut general.mixed_port),
        ("redir-port", &mut general.redir_port),
        ("tproxy-port", &mut general.tproxy_port),
    ] {
        if refused(platform, *port) {
            *port = 0;
            profile.report.add(inbound_notice(key, key));
        }
    }
    let dns = &mut profile.dns;
    if dns.enable && listen_address(&dns.listen).is_some_and(|addr| refused(platform, addr.port()))
    {
        dns.listen.clear();
        profile
            .report
            .add(notice("dns.listen", DNS_CLOSED).key("dns.listen"));
    }
    let mut index = 0;
    profile.inbounds.tunnels.retain(|tunnel| {
        let closed = refused(platform, tunnel.address.port());
        if closed {
            let path = format!("tunnels[{index}]");
            profile.report.add(inbound_notice(path, "tunnels"));
        }
        index += 1;
        !closed
    });
    profile
}
