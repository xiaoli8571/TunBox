use std::fmt::Write as _;
use std::net::Ipv4Addr;

use concord_config::proxy::EasyTierOpts;

/// EasyTier's own MTU when `mtu` is unset (`easytier-proto` `common.proto` `Flags.mtu`).
pub(super) const DEFAULT_MTU: usize = 1380;

/// The TOML easytier-core reads, as mihomo's `RenderTOML` writes it, except for the flags: the
/// node runs in TUN mode with Concord's stack as the device, where mihomo sets `no_tun` and dials
/// through the core's smoltcp data plane.
pub(super) fn render(opts: &EasyTierOpts, instance_name: &str) -> String {
    let mut out = String::new();
    if !instance_name.is_empty() {
        field(&mut out, "instance_name", instance_name);
    }
    if !opts.hostname.is_empty() {
        field(&mut out, "hostname", &opts.hostname);
    }
    if !opts.ipv4.trim().is_empty() {
        field(&mut out, "ipv4", &opts.ipv4);
    }
    if opts.dhcp || opts.ipv4.trim().is_empty() {
        out.push_str("dhcp = true\n");
    }
    list(&mut out, "listeners", &opts.listeners());
    if !opts.mapped_listeners.is_empty() {
        list(&mut out, "mapped_listeners", &opts.mapped_listeners);
    }
    if !opts.exit_nodes.is_empty() {
        list(&mut out, "exit_nodes", &opts.exit_nodes);
    }
    out.push_str("\n[network_identity]\n");
    field(&mut out, "network_name", &opts.network_name);
    field(&mut out, "network_secret", &opts.network_secret);
    if opts.secure_mode_enabled() {
        out.push_str("\n[secure_mode]\nenabled = true\n");
        if !opts.local_private_key.is_empty() {
            field(&mut out, "local_private_key", &opts.local_private_key);
        }
        if !opts.local_public_key.is_empty() {
            field(&mut out, "local_public_key", &opts.local_public_key);
        }
    }
    for peer in &opts.peers {
        out.push_str("\n[[peer]]\n");
        field(&mut out, "uri", &peer.uri);
        if !peer.public_key.is_empty() {
            field(&mut out, "peer_public_key", &peer.public_key);
        }
    }
    for network in &opts.proxy_networks {
        out.push_str("\n[[proxy_network]]\n");
        field(&mut out, "cidr", network);
    }
    out.push_str("\n[flags]\nno_tun = false\nbind_device = false\n");
    let switches = [
        ("accept_dns", opts.accept_dns),
        ("enable_exit_node", opts.enable_exit_node),
        ("enable_encryption", opts.enable_encryption),
    ];
    flags(&mut out, &switches);
    if !opts.encryption_algorithm.is_empty() {
        field(&mut out, "encryption_algorithm", &opts.encryption_algorithm);
    }
    let switches = [
        ("private_mode", opts.private_mode),
        ("latency_first", opts.latency_first),
        ("disable_p2p", opts.disable_p2p),
        ("enable_kcp_proxy", opts.enable_kcp_proxy),
        ("disable_kcp_input", opts.disable_kcp_input),
        ("enable_quic_proxy", opts.enable_quic_proxy),
        ("disable_quic_input", opts.disable_quic_input),
    ];
    flags(&mut out, &switches);
    if opts.mtu > 0 {
        let _ = writeln!(out, "mtu = {}", opts.mtu);
    }
    if !opts.tld_dns_zone.is_empty() {
        field(&mut out, "tld_dns_zone", &opts.tld_dns_zone);
    }
    out
}

pub(super) fn mtu(opts: &EasyTierOpts) -> usize {
    match usize::try_from(opts.mtu) {
        Ok(mtu) if mtu > 0 => mtu,
        _ => DEFAULT_MTU,
    }
}

/// The node's own address when `ipv4` sets one, which DHCP otherwise assigns once running.
pub(super) fn static_ipv4(opts: &EasyTierOpts) -> Option<Ipv4Addr> {
    let text = opts.ipv4.trim();
    text.split('/').next().and_then(|addr| addr.parse().ok())
}

fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

fn field(out: &mut String, name: &str, value: &str) {
    let _ = writeln!(out, "{name} = {}", quote(value));
}

fn list(out: &mut String, name: &str, values: &[String]) {
    let quoted: Vec<String> = values.iter().map(|value| quote(value)).collect();
    let _ = writeln!(out, "{name} = [{}]", quoted.join(", "));
}

fn flags(out: &mut String, switches: &[(&str, Option<bool>)]) {
    for (name, value) in switches {
        if let Some(value) = value {
            let _ = writeln!(out, "{name} = {value}");
        }
    }
}
