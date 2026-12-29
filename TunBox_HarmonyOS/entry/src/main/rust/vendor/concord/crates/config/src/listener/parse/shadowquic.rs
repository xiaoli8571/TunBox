use std::net::IpAddr;

use super::jls::jls_user;
use super::{R, mux_option, skip, user_list};
use crate::error::ConfigError;
use crate::lenient::Fields;
use crate::listener::{ShadowQuicJlsUpstream, ShadowQuicServer};
use concord_common::addr::split_host_port;

/// `listener/inbound/shadowquic.go`, `listener/shadowquic/server.go:35-130`.
pub(super) fn shadowquic_server(f: &mut Fields<'_>) -> R<ShadowQuicServer> {
    let users = user_list(f, "users", jls_user)?;
    let upstream = parse_jls_upstream(f)?;
    let alpn = {
        let configured = f.strings("alpn")?;
        if configured.is_empty() {
            vec!["h3".to_owned()]
        } else {
            configured
        }
    };
    let quic_versions = f.strings("quic-versions")?;
    check_quic_versions(&quic_versions)?;
    let zero_rtt = f.boolean("zero-rtt")?;
    let congestion = f.string("congestion-controller")?;
    let up = f.string("up")?;
    let down = f.string("down")?;
    let ignore_client_bandwidth = f.boolean("ignore-client-bandwidth")?;
    let max_idle_ms: u64 = f.loose("max-idle-time", 0)?;
    let max_datagram_frame_size: u64 = f.loose("max-datagram-frame-size", 0)?;
    let recv_window_conn: u64 = f.loose("recv-window-conn", 0)?;
    let recv_window: u64 = f.loose("recv-window", 0)?;
    let disable_mtu_discovery = f.boolean("disable-mtu-discovery")?;
    let cwnd: u32 = f.loose("cwnd", 0)?;
    let bbr_profile = f.string("bbr-profile")?;
    let mux = mux_option(f)?;

    if users.is_empty() {
        return skip("shadowquic: at least one user is required");
    }
    for user in &users {
        if user.username.is_empty() {
            return skip("shadowquic: username is required");
        }
        if user.password.is_empty() {
            return skip("shadowquic: password is required");
        }
    }
    let Some(jls_upstream) = upstream else {
        return skip("shadowquic: jls-upstream.addr is required");
    };
    Ok(ShadowQuicServer {
        users,
        jls_upstream,
        alpn,
        zero_rtt,
        congestion,
        up,
        down,
        ignore_client_bandwidth,
        max_idle_ms,
        max_datagram_frame_size,
        recv_window_conn,
        recv_window,
        disable_mtu_discovery,
        cwnd,
        bbr_profile,
        mux,
    })
}

fn parse_jls_upstream(f: &mut Fields<'_>) -> R<Option<ShadowQuicJlsUpstream>> {
    let Some(mut block) = f.sub("jls-upstream")? else {
        return Ok(None);
    };
    let addr = block.string("addr")?.trim().to_owned();
    let mut sni = block.string("sni")?.trim().to_owned();
    let proxy = block.string("proxy")?;
    let rate_limit = block.u64("rate-limit")?;
    block.finish()?;
    if addr.is_empty() {
        return Ok(None);
    }
    let Some((host, _)) = split_host_port(&addr).filter(|(host, _)| !host.is_empty()) else {
        return skip(format!("shadowquic: invalid jls-upstream.addr {addr:?}"));
    };
    if sni.is_empty() {
        sni = default_jls_server_name(host);
    }
    Ok(Some(ShadowQuicJlsUpstream {
        addr,
        sni,
        proxy,
        rate_limit,
    }))
}

/// `listener/shadowquic/server.go:199-211`: use the upstream hostname unless it is an IP literal.
fn default_jls_server_name(host: &str) -> String {
    if host.parse::<IpAddr>().is_ok() || host.contains(':') {
        String::new()
    } else {
        host.to_owned()
    }
}

/// Accepts empty, `v1`, or `[v1, v2]` (serving QUIC v1 only); rejects `v2`-only or unknown names.
fn check_quic_versions(versions: &[String]) -> R<()> {
    if versions.is_empty() {
        return Ok(());
    }
    let mut has_v1 = false;
    for raw in versions {
        let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "v1" | "1" | "rfc9000" | "rfc-9000" => has_v1 = true,
            "v2" | "2" | "rfc9369" | "rfc-9369" => {}
            _ => {
                return Err(ConfigError::new(format!(
                    "shadowquic: unsupported quic-versions entry {raw:?} (only QUIC v1 is supported)"
                ))
                .into());
            }
        }
    }
    if !has_v1 {
        return Err(ConfigError::new(
            "shadowquic: quic-versions only supports QUIC v1 (v2-only is not supported)",
        )
        .into());
    }
    Ok(())
}
