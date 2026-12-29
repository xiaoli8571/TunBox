use std::net::SocketAddr;

use async_trait::async_trait;
use concord_common::{FlowKey, ProcessInfo, RawSocket};
use concord_platform::{FdPressure, InterfaceInfo, Platform, Protection};

pub struct IosPlatform {
    pressure: FdPressure,
}

impl IosPlatform {
    pub fn new() -> Self {
        IosPlatform {
            pressure: FdPressure::new(),
        }
    }
}

#[async_trait]
impl Platform for IosPlatform {
    /// A Network Extension's own sockets never enter its tunnel.
    fn protect(&self, _socket: RawSocket) -> Protection {
        Protection::Protected
    }

    async fn find_owner(&self, _flow: &FlowKey) -> Option<ProcessInfo> {
        None
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        None
    }

    /// The system resolver is the tunnel's own while it is up; the host sends the network's servers.
    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(Vec::new())
    }

    fn fd_pressure(&self) -> bool {
        self.pressure.should_block()
    }
}
