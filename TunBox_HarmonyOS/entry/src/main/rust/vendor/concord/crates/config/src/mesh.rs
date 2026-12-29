//! `mesh`: the networks this device joins. Their traffic and names are theirs before any mode
//! or rule is asked, so a network is not a proxy and has no place among `proxies`.

use concord_common::mesh::{InboundPorts, PEERAPI_PORT, TAILSCALE};
use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};
use crate::lenient::Fields;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MeshConfig {
    pub tailscale: Option<TailscaleMesh>,
    /// `tailscale.inbound` as written. Only a core that owns its profile reads it, so nothing
    /// in it is refused before [`MeshConfig::inbound_ports`].
    pub inbound: Value,
}

/// mihomo's tailscale node keys, less the ones only a proxy has (`name`, `udp`, `ip-version`).
/// `state_dir` is as written; the engine resolves it against the home directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailscaleMesh {
    pub hostname: String,
    pub auth_key: String,
    pub control_url: String,
    pub state_dir: String,
    pub ephemeral: bool,
    pub accept_routes: bool,
    pub exit_node: String,
    pub exit_node_allow_lan_access: bool,
    pub dialer_proxy: String,
    pub interface_name: String,
    pub routing_mark: u32,
}

impl MeshConfig {
    pub fn read(map: &Map) -> Result<MeshConfig> {
        let joins = Self::joins(map)?;
        let mut f = Fields::new(map, "mesh", false);
        let tailscale = match f.sub("tailscale")? {
            Some(mut fields) => {
                let mesh = TailscaleMesh::read(&mut fields)?;
                joins.then_some(mesh)
            }
            None => None,
        };
        let inbound = map
            .get("tailscale")
            .and_then(|tailscale| tailscale.get("inbound"))
            .cloned()
            .unwrap_or_default();
        Ok(MeshConfig { tailscale, inbound })
    }

    /// Whether `mesh` joins the tailnet, from `enable` alone, so that a field a patch has yet to
    /// resolve leaves the answer as written. Omitted, empty or null `tailscale:` does not join.
    pub(crate) fn joins(map: &Map) -> Result<bool> {
        match Fields::new(map, "mesh", false).sub("tailscale")? {
            Some(mut fields) => fields.boolean("enable"),
            None => Ok(false),
        }
    }

    pub fn inbound_ports(&self) -> Result<InboundPorts> {
        let table = match &self.inbound {
            Value::Null => return Ok(InboundPorts::default()),
            Value::Object(table) => table,
            _ => {
                return Err(ConfigError::new(
                    "'mesh.tailscale.inbound' must be a map of 'tcp' and 'udp' port lists",
                ));
            }
        };
        if let Some(key) = table
            .keys()
            .find(|key| !matches!(key.as_str(), "tcp" | "udp"))
        {
            return Err(ConfigError::new(format!(
                "'mesh.tailscale.inbound' takes 'tcp' and 'udp', not {key:?}"
            )));
        }
        let list = |key: &str| -> Result<Vec<i64>> {
            let written = match table.get(key) {
                None | Some(Value::Null) => return Ok(Vec::new()),
                Some(Value::Array(ports)) => ports,
                Some(_) => {
                    return Err(ConfigError::new(format!(
                        "'mesh.tailscale.inbound.{key}' must be a list of ports"
                    )));
                }
            };
            let port = |value: &Value| {
                value.as_i64().ok_or_else(|| {
                    ConfigError::new(format!(
                        "'mesh.tailscale.inbound.{key}': {value} is not a port"
                    ))
                })
            };
            written.iter().map(port).collect()
        };
        inbound_table("mesh.tailscale.inbound", &list("tcp")?, &list("udp")?)
    }
}

/// Checks a port table as a profile or a host wrote it, naming it `at` in what it refuses.
pub fn inbound_table(at: &str, tcp: &[i64], udp: &[i64]) -> Result<InboundPorts> {
    let read = |key: &str, ports: &[i64]| {
        let mut read = std::collections::BTreeSet::new();
        for &written in ports {
            let port = u16::try_from(written).ok().filter(|port| *port != 0);
            let Some(port) = port else {
                return Err(ConfigError::new(format!(
                    "'{at}.{key}': {written} is not a port from 1 to 65535"
                )));
            };
            if !read.insert(port) {
                return Err(ConfigError::new(format!(
                    "'{at}.{key}' lists port {port} twice"
                )));
            }
        }
        Ok(read)
    };
    let ports = InboundPorts {
        tcp: read("tcp", tcp)?,
        udp: read("udp", udp)?,
    };
    if ports.tcp.contains(&PEERAPI_PORT) {
        return Err(ConfigError::new(format!(
            "'{at}.tcp': port {PEERAPI_PORT} is the node's own PeerAPI"
        )));
    }
    Ok(ports)
}

/// Whether `url` is an http or https URL whose authority is a host and, at most, a port.
fn names_a_server(url: &str) -> bool {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return false;
    };
    let (Some(scheme), Some(authority), Some(host)) =
        (uri.scheme_str(), uri.authority(), uri.host())
    else {
        return false;
    };
    let port = authority.as_str().strip_prefix(host);
    let bracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let host_ok = match bracketed {
        Some(inner) => inner.parse::<std::net::Ipv6Addr>().is_ok(),
        None => !host.is_empty() && !host.contains(['[', ']']),
    };
    matches!(scheme, "http" | "https")
        && host_ok
        && port.is_some_and(|port| port.is_empty() || uri.port_u16().is_some())
}

impl TailscaleMesh {
    fn read(f: &mut Fields<'_>) -> Result<TailscaleMesh> {
        let mesh = TailscaleMesh {
            hostname: f.string("hostname")?,
            auth_key: f.string("auth-key")?,
            control_url: f.string("control-url")?,
            state_dir: f.string("state-dir")?,
            ephemeral: f.boolean("ephemeral")?,
            accept_routes: f.boolean("accept-routes")?,
            exit_node: f.string("exit-node")?.trim().to_string(),
            exit_node_allow_lan_access: f.boolean("exit-node-allow-lan-access")?,
            dialer_proxy: f.string("dialer-proxy")?,
            interface_name: f.string("interface-name")?,
            routing_mark: f.mark("routing-mark")?,
        };
        let url = mesh.control_url.as_str();
        if !url.is_empty() && !names_a_server(url) {
            if url
                .split_once("://")
                .is_none_or(|(scheme, _)| scheme.is_empty())
            {
                return Err(ConfigError::new(
                    "'mesh.tailscale.control-url' is missing the http:// or https:// prefix",
                ));
            }
            return Err(ConfigError::new(format!(
                "'mesh.tailscale.control-url' must be an http or https URL, got {url:?}"
            )));
        }
        if mesh.dialer_proxy == TAILSCALE {
            return Err(ConfigError::new(
                "'mesh.tailscale.dialer-proxy' cannot be TAILSCALE: the tailnet cannot carry itself",
            ));
        }
        Ok(mesh)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(value: serde_json::Value) -> Result<MeshConfig> {
        MeshConfig::read(value.as_object().unwrap())
    }

    #[test]
    fn tailscale_joins_only_when_enable_is_true() {
        for disabled in [
            json!({}),
            json!({"tailscale": {}}),
            json!({"tailscale": null}),
            json!({"tailscale": {"hostname": "laptop", "state-dir": "ts"}}),
            json!({"tailscale": {"enable": false, "hostname": "laptop", "state-dir": "ts"}}),
        ] {
            assert_eq!(
                read(disabled.clone()).unwrap().tailscale,
                None,
                "{disabled}"
            );
        }
        let mesh = read(json!({"tailscale": {"enable": true}}))
            .unwrap()
            .tailscale
            .unwrap();
        assert_eq!(mesh, TailscaleMesh::default());
        assert!(!mesh.accept_routes && !mesh.ephemeral);
    }

    fn inbound(table: serde_json::Value) -> Result<InboundPorts> {
        read(json!({"tailscale": {"enable": true, "inbound": table}}))
            .unwrap()
            .inbound_ports()
    }

    #[test]
    fn a_profile_without_a_port_table_opens_nothing() {
        for value in [
            json!({}),
            json!({"tailscale": {"enable": true}}),
            json!({"tailscale": {"enable": true, "inbound": null}}),
            json!({"tailscale": {"enable": true, "inbound": {}}}),
            json!({"tailscale": {"enable": true, "inbound": {"tcp": [], "udp": null}}}),
        ] {
            let ports = read(value.clone()).unwrap().inbound_ports().unwrap();
            assert!(ports.is_empty(), "{value}");
        }
    }

    #[test]
    fn tcp_and_udp_ports_are_listed_separately() {
        let ports = inbound(json!({"tcp": [22, 3389], "udp": [3389, 65535, 1]})).unwrap();
        assert_eq!(ports.tcp.into_iter().collect::<Vec<_>>(), [22, 3389]);
        assert_eq!(ports.udp.into_iter().collect::<Vec<_>>(), [1, 3389, 65535]);
    }

    #[test]
    fn a_port_table_that_is_wrong_anywhere_is_refused_whole() {
        for bad in [
            json!([22]),
            json!({"tcp": 22}),
            json!({"tcp": ["22"]}),
            json!({"tcp": [22.5]}),
            json!({"tcp": [0]}),
            json!({"tcp": [65536]}),
            json!({"udp": [-1]}),
            json!({"tcp": [22, 22]}),
            json!({"tcp": [22, 1]}),
            json!({"tcp": [22], "sctp": [9]}),
        ] {
            assert!(inbound(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_wrong_port_table_does_not_stop_the_section_from_being_read() {
        let mesh = read(json!({"tailscale": {"enable": true, "inbound": {"tcp": "no"}}}));
        assert!(mesh.unwrap().tailscale.is_some());
    }

    #[test]
    fn the_keys_are_read_as_written() {
        let mesh = read(json!({"tailscale": {
            "enable": true,
            "hostname": "laptop", "auth-key": "tskey-auth-k", "control-url": "https://hs.test",
            "state-dir": "ts", "ephemeral": true, "accept-routes": true,
            "exit-node": " auto:any ", "exit-node-allow-lan-access": true,
            "dialer-proxy": "hop", "interface-name": "en0", "routing-mark": 7,
        }}))
        .unwrap()
        .tailscale
        .unwrap();
        assert_eq!(
            (
                mesh.hostname.as_str(),
                mesh.auth_key.as_str(),
                mesh.control_url.as_str()
            ),
            ("laptop", "tskey-auth-k", "https://hs.test")
        );
        assert_eq!(
            (mesh.state_dir.as_str(), mesh.exit_node.as_str()),
            ("ts", "auto:any")
        );
        assert!(mesh.ephemeral && mesh.accept_routes && mesh.exit_node_allow_lan_access);
        assert_eq!(
            (
                mesh.dialer_proxy.as_str(),
                mesh.interface_name.as_str(),
                mesh.routing_mark
            ),
            ("hop", "en0", 7)
        );
    }

    #[test]
    fn a_wrong_type_or_value_refuses_the_profile() {
        for bad in [
            json!({"tailscale": []}),
            json!({"tailscale": {"enable": "maybe"}}),
            json!({"tailscale": {"accept-routes": "maybe"}}),
            json!({"tailscale": {"enable": false, "hostname": {"a": 1}}}),
            json!({"tailscale": {"control-url": "hs.test"}}),
            json!({"tailscale": {"enable": true, "dialer-proxy": "TAILSCALE"}}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_control_url_without_a_scheme_names_the_missing_prefix() {
        for url in [
            "://hs.test/token",
            "hs.test",
            "alice:secret@hs.test/token?key=value",
        ] {
            let err = read(json!({"tailscale": {"control-url": url}})).unwrap_err();
            assert_eq!(
                err.to_string(),
                "'mesh.tailscale.control-url' is missing the http:// or https:// prefix"
            );
        }
    }

    #[test]
    fn a_rejected_control_url_is_quoted_in_full() {
        let url = "https://alice:secret@[fd7a::1]:8443/private?key=value#fragment";
        let err = read(json!({"tailscale": {"control-url": url}})).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("'mesh.tailscale.control-url' must be an http or https URL, got {url:?}")
        );
    }

    #[test]
    fn a_control_url_has_to_name_a_server() {
        let with = |url: &str| read(json!({"tailscale": {"control-url": url}}));
        for bad in [
            "https://",
            "https:///path",
            "https://:8443",
            "https://hs.test:port",
            "https://hs.test:70000",
            "https://hs .test",
            "ftp://hs.test",
            "HS.test",
            "https://[::1",
            "https://[::1]x",
            "https://[hs.test]",
            "https://hs.test:",
            "https://user@hs.test",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
        for good in [
            "https://hs.test",
            "http://127.0.0.1:8080",
            "https://[fd7a::1]:8443/base",
            "https://[fd7a::1]",
            "https://hs.test/path?x=1",
        ] {
            assert!(with(good).is_ok(), "{good}");
        }
    }
}
