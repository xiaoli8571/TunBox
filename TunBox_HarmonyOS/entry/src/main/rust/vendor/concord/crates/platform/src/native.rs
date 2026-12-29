use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use concord_common::sync;
use concord_common::{FlowKey, ProcessInfo, RawSocket};

use crate::{InterfaceInfo, Platform, netinfo, owner};

/// The desktop implementation. On Android only the embedding app can protect a
/// socket or name a flow's owner, so there it answers the rest and returns `None`.
#[derive(Default)]
pub struct NativePlatform {
    excluded: RwLock<Vec<String>>,
    #[cfg(any(linux_host, target_os = "macos"))]
    tun_dns: RwLock<Vec<IpAddr>>,
    tables: netinfo::Cache,
}

impl NativePlatform {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(target_os = "macos")]
    pub fn system_upstreams(&self, servers: Vec<SocketAddr>) -> Option<Vec<SocketAddr>> {
        netinfo::without_tun(servers, &sync::read(&self.tun_dns))
    }

    fn tables(&self) -> Arc<netinfo::Tables> {
        self.tables.get(|| {
            let excluded = sync::read(&self.excluded);
            netinfo::Tables::read(&excluded)
        })
    }
}

#[async_trait]
impl Platform for NativePlatform {
    fn protect(&self, _socket: RawSocket) -> crate::Protection {
        crate::Protection::Protected
    }

    async fn find_owner(&self, flow: &FlowKey) -> Option<ProcessInfo> {
        let (network, src) = (flow.network, flow.src);
        tokio::task::spawn_blocking(move || owner::find_owner_blocking(network, src))
            .await
            .inspect_err(|err| tracing::warn!("process lookup task failed: {err}"))
            .ok()
            .flatten()
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        self.tables().default_interface()
    }

    fn interface_for(&self, dest: IpAddr) -> Option<InterfaceInfo> {
        self.tables().interface_for(dest)
    }

    fn interface_by_name(&self, name: &str) -> Option<InterfaceInfo> {
        self.tables().by_name(name)
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        #[cfg(linux_host)]
        return netinfo::system_upstreams(&sync::read(&self.tun_dns).clone());
        #[cfg(target_os = "macos")]
        return self.system_upstreams(netinfo::system_dns());
        #[cfg(not(any(linux_host, target_os = "macos")))]
        Some(netinfo::system_dns())
    }

    fn is_local_ip(&self, ip: IpAddr) -> bool {
        self.tables().is_local_ip(ip)
    }

    fn local_prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.tables().local_prefixes()
    }

    #[cfg(any(linux_host, target_os = "macos"))]
    fn set_tun_dns_servers(&self, servers: Vec<IpAddr>) {
        *sync::write(&self.tun_dns) = servers;
    }

    fn set_excluded_interfaces(&self, names: Vec<String>) {
        *sync::write(&self.excluded) = names;
        self.tables.invalidate();
    }

    fn network_changed(&self) {
        self.tables.invalidate();
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};

    use concord_common::Network;

    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_excludes_only_published_dns_until_withdrawal() {
        let platform = NativePlatform::new();
        let servers = netinfo::parse_resolv_conf("nameserver 10.8.0.6\nnameserver fd00::9");
        assert_eq!(
            platform.system_upstreams(servers.clone()),
            Some(servers.clone())
        );
        platform.set_tun_dns_servers(servers.iter().map(SocketAddr::ip).collect());
        assert_eq!(platform.system_upstreams(servers.clone()), None);
        assert_eq!(platform.system_upstreams(Vec::new()), Some(Vec::new()));
        platform.network_changed();
        assert_eq!(platform.system_upstreams(servers.clone()), None);
        platform.set_tun_dns_servers(Vec::new());
        assert_eq!(platform.system_upstreams(servers.clone()), Some(servers));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keeps_other_dns_in_file_order() {
        let platform = NativePlatform::new();
        platform.set_tun_dns_servers(vec![
            "10.8.0.6".parse().unwrap(),
            "fd00::9".parse().unwrap(),
        ]);
        let servers = netinfo::parse_resolv_conf(
            "nameserver 10.8.0.7\nnameserver fd00::9\nnameserver fe80::1%7\n\
             nameserver 10.8.0.6\nnameserver 127.0.0.53\nnameserver 10.8.0.7",
        );
        let expected = vec![servers[0], servers[2], servers[4], servers[5]];
        assert_eq!(platform.system_upstreams(servers), Some(expected));
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "the test connects to its own loopback listener"
    )]
    fn a_connection_of_this_process_is_found_through_the_trait() {
        #[cfg(target_os = "macos")]
        let _spawn = concord_common::sync::lock(&crate::SPAWN_GUARD);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let flow = FlowKey {
            network: Network::Tcp,
            src: client.local_addr().unwrap(),
            dst: addr,
        };
        let platform: Box<dyn Platform> = Box::new(NativePlatform::new());
        if cfg!(any(target_os = "macos", linux_host, windows)) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let info = rt.block_on(platform.find_owner(&flow)).unwrap();
            assert!(!info.path.is_empty());
        }
        assert!(!platform.fd_pressure());
    }

    #[test]
    fn any_interface_address_is_local() {
        let platform = NativePlatform::new();
        assert!(platform.is_local_ip("127.0.0.1".parse().unwrap()));
        assert!(!platform.is_local_ip("203.0.113.9".parse().unwrap()));
        if let Some(default) = platform.default_interface() {
            assert!(default.addrs.iter().all(|ip| platform.is_local_ip(*ip)));
        }
    }

    #[test]
    fn a_destination_on_a_local_subnet_binds_to_that_interface() {
        let platform = NativePlatform::new();
        let Some(default) = platform.default_interface() else {
            return;
        };
        let Some(addr) = default.addrs.iter().find(|ip| ip.is_ipv4()) else {
            return;
        };
        assert_eq!(
            platform.interface_for(*addr).map(|i| i.name),
            Some(default.name.clone())
        );
        platform.set_excluded_interfaces(vec![default.name.to_string()]);
        assert_ne!(
            platform.interface_for(*addr).map(|i| i.name),
            Some(default.name)
        );
    }

    #[test]
    fn the_default_interface_honours_the_exclusion_list() {
        let platform = NativePlatform::new();
        let Some(found) = platform.default_interface() else {
            return;
        };
        assert!(found.index > 0);
        platform.set_excluded_interfaces(vec![found.name.to_string()]);
        assert_ne!(
            platform.default_interface().map(|i| i.name),
            Some(found.name)
        );
    }
}
