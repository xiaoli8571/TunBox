use percent_encoding::percent_decode_str;

use super::super::easytier::{EasyTierOpts, EasyTierPeer};
use super::{Fail, R};
use crate::error::ConfigError;
use crate::lenient::Fields;

pub(super) fn parse(f: &mut Fields<'_>) -> R<EasyTierOpts> {
    let mut peers = Vec::new();
    for (index, raw) in f.strings("peers")?.iter().enumerate() {
        peers.push(peer(raw).map_err(|why| hard(format!("easytier: peers[{index}]: {why}")))?);
    }
    let out = EasyTierOpts {
        network_name: f.string("network-name")?,
        network_secret: f.string("network-secret")?,
        hostname: f.string("hostname")?,
        ipv4: f.string("ipv4")?,
        dhcp: f.boolean("dhcp")?,
        peers,
        listeners: f.strings("listeners")?,
        no_listener: f.opt_bool("no-listener")?,
        mapped_listeners: f.strings("mapped-listeners")?,
        exit_nodes: f.strings("exit-nodes")?,
        proxy_networks: f.strings("proxy-networks")?,
        instance_name: f.string("instance-name")?,
        state_dir: f.string("state-dir")?,
        accept_dns: f.opt_bool("accept-dns")?,
        enable_exit_node: f.opt_bool("enable-exit-node")?,
        enable_encryption: f.opt_bool("enable-encryption")?,
        encryption_algorithm: f.string("encryption-algorithm")?,
        private_mode: f.opt_bool("private-mode")?,
        latency_first: f.opt_bool("latency-first")?,
        disable_p2p: f.opt_bool("disable-p2p")?,
        enable_kcp_proxy: f.opt_bool("enable-kcp-proxy")?,
        disable_kcp_input: f.opt_bool("disable-kcp-input")?,
        enable_quic_proxy: f.opt_bool("enable-quic-proxy")?,
        disable_quic_input: f.opt_bool("disable-quic-input")?,
        mtu: f.loose("mtu", 0)?,
        tld_dns_zone: f.string("tld-dns-zone")?,
        secure_mode: f.opt_bool("secure-mode")?,
        local_private_key: f.string("local-private-key")?,
        local_public_key: f.string("local-public-key")?,
    };
    for (key, on) in [
        ("enable-kcp-proxy", out.enable_kcp_proxy),
        ("enable-quic-proxy", out.enable_quic_proxy),
    ] {
        if on == Some(true) {
            f.note_skipped(
                key,
                "EasyTier's KCP and QUIC proxies are not built into this core, as in mihomo's; TCP stays on the peer connection",
            );
        }
    }
    out.validate().map_err(hard)?;
    Ok(out)
}

fn hard(why: impl Into<String>) -> Fail {
    Fail::Hard(ConfigError::new(why.into()))
}

/// mihomo's `parsePeerURI`: the `peer-public-key` (or `peer_public_key`) query parameter moves
/// out of the URI, the other parameters stay in their order.
fn peer(raw: &str) -> Result<EasyTierPeer, &'static str> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("uri is required");
    }
    let (body, fragment) = match raw.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment)),
        None => (raw, None),
    };
    let Some((base, query)) = body.split_once('?') else {
        return Ok(EasyTierPeer {
            uri: raw.to_string(),
            public_key: String::new(),
        });
    };
    let mut kept = Vec::new();
    let mut public_key = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = unescape(name).map_err(|_| "invalid uri query")?;
        if name == "peer-public-key" || name == "peer_public_key" {
            public_key = Some(unescape(value).map_err(|_| "invalid peer-public-key")?);
        } else {
            kept.push(pair);
        }
    }
    let Some(public_key) = public_key else {
        return Ok(EasyTierPeer {
            uri: raw.to_string(),
            public_key: String::new(),
        });
    };
    let mut uri = base.to_string();
    if !kept.is_empty() {
        uri.push('?');
        uri.push_str(&kept.join("&"));
    }
    if let Some(fragment) = fragment {
        uri.push('#');
        uri.push_str(fragment);
    }
    Ok(EasyTierPeer { uri, public_key })
}

fn unescape(text: &str) -> Result<String, std::str::Utf8Error> {
    percent_decode_str(text)
        .decode_utf8()
        .map(|decoded| decoded.into_owned())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::proxy::easytier::DEFAULT_LISTENER;
    use crate::proxy::{Capabilities, ProxyKind, ProxyParse, parse_proxy};

    fn parse_node(node: Value) -> Result<ProxyParse, ConfigError> {
        parse_proxy(node.as_object().unwrap(), &Capabilities::full())
    }

    fn opts(extra: Value) -> EasyTierOpts {
        let mut node = json!({"name": "et", "type": "easytier", "network-name": "n",
            "peers": ["tcp://192.0.2.1:11010"]});
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let Ok(ProxyParse::Ok(def)) = parse_node(node) else {
            panic!("the node does not parse");
        };
        let ProxyKind::EasyTier(opts) = def.kind else {
            panic!("not an easytier node");
        };
        *opts
    }

    fn rejected(extra: Value) -> String {
        let mut node = json!({"name": "et", "type": "easytier"});
        node.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        parse_node(node)
            .expect_err("the node is rejected")
            .to_string()
    }

    #[test]
    fn peer_public_key_moves_out_of_the_uri() {
        let parsed = opts(json!({"peers": [
            "tcp://192.0.2.1:11010?peer-public-key=a%2Bb&x=1#f",
            "udp://192.0.2.2:11010?peer_public_key=k",
            "tcp://192.0.2.3:11010?x=1",
        ]}));
        assert_eq!(
            parsed.peers,
            [
                EasyTierPeer {
                    uri: "tcp://192.0.2.1:11010?x=1#f".into(),
                    public_key: "a+b".into()
                },
                EasyTierPeer {
                    uri: "udp://192.0.2.2:11010".into(),
                    public_key: "k".into()
                },
                EasyTierPeer {
                    uri: "tcp://192.0.2.3:11010?x=1".into(),
                    public_key: String::new()
                },
            ]
        );
        assert!(parsed.secure_mode_enabled());
    }

    #[test]
    fn listeners_follow_mihomo_defaults() {
        assert!(opts(json!({})).listeners().is_empty());
        assert_eq!(
            opts(json!({"no-listener": false})).listeners(),
            [DEFAULT_LISTENER]
        );
        assert_eq!(
            opts(json!({"listeners": ["udp://0.0.0.0:1"]})).listeners(),
            ["udp://0.0.0.0:1"]
        );
        assert!(opts(json!({"no-listener": true})).listeners().is_empty());
    }

    #[test]
    fn mihomo_validation_errors_reject_the_profile() {
        assert!(rejected(json!({"peers": ["tcp://h:1"]})).contains("network-name is required"));
        assert!(
            rejected(json!({"network-name": "n"})).contains("peers is required when listeners")
        );
        assert!(
            rejected(
                json!({"network-name": "n", "no-listener": true, "listeners": ["tcp://0.0.0.0:1"]})
            )
            .contains("cannot be combined")
        );
        assert!(
            rejected(json!({"network-name": "n", "peers": ["tcp://h:1"], "local-public-key": "k"}))
                .contains("requires local-private-key")
        );
        assert!(
            rejected(json!({"network-name": "n", "peers": ["tcp://h:1?peer-public-key=k"], "secure-mode": false}))
                .contains("require secure-mode")
        );
        assert!(rejected(json!({"network-name": "n", "peers": [" "]})).contains("peers[0]"));
    }
}
