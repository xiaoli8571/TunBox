//! The tailnet as the node library reports it (`crates/tsnet/go/netmap.go`'s `digest`).

use std::net::IpAddr;

use concord_common::mesh::MeshState;
use serde::Deserialize;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Digest {
    pub state: String,
    pub tailnet: String,
    pub magic_dns_suffix: String,
    #[serde(rename = "self")]
    pub own: Option<Peer>,
    pub peers: Vec<Peer>,
    pub exit_node: String,
    pub dns: Dns,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub dns_name: String,
    pub addrs: Vec<IpAddr>,
    pub os: String,
    pub online: bool,
    pub exit_option: bool,
    pub last_seen: String,
    pub key_expiry: String,
    pub routes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Dns {
    pub search: Vec<String>,
    pub local: Vec<String>,
    pub forward: Vec<String>,
    pub extra: Vec<Record>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Record {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}

impl Digest {
    pub(crate) fn effective_state(&self) -> MeshState {
        match self.state.as_str() {
            "Running" if self.own.is_some() => MeshState::Running,
            "NeedsLogin" => MeshState::NeedsLogin,
            "NeedsMachineAuth" => MeshState::NeedsApproval,
            "Stopped" => MeshState::Stopped,
            _ => MeshState::Starting,
        }
    }

    pub fn running(&self) -> bool {
        self.effective_state() == MeshState::Running
    }

    pub fn starting(&self) -> bool {
        self.effective_state() == MeshState::Starting
    }
}
